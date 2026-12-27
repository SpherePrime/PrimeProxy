mod bridge;
mod handshake;
pub mod lan;
mod routes;
mod splitter;
mod ws_conn;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

use handshake::{build_crypto, build_relay_init, parse_client_hello, HANDSHAKE_LEN};
use routes::{fallback_ip, redirect_ip, ws_domains, Balancer, CF_DOMAINS_URL, FRONTING_SNI, WS_PATH, WS_PATH_TEST};
use splitter::MsgSplitter;
use ws_conn::{connect, TlsConfigs, WsReader, WsTarget, WsWriter};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const PHONE_REPLY_TIMEOUT: Duration = Duration::from_secs(8);
const DIRECT_TIMEOUT: Duration = Duration::from_secs(6);
const CF_TIMEOUT: Duration = Duration::from_secs(8);
const CF_ATTEMPTS: usize = 6;
const DIRECT_BACKOFF: Duration = Duration::from_secs(60);
const DOMAIN_REFRESH: Duration = Duration::from_secs(3600);
const BAD_HANDSHAKE_DRAIN: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PhoneStage {
    Rejected,
    Check,
    Incomplete,
    Invalid,
    Routing,
    Forwarding,
    Unavailable,
    NoReply,
    Disconnected,
}

#[derive(Clone, serde::Serialize)]
pub struct PhoneDevice {
    ip: std::net::IpAddr,
    last_stage: PhoneStage,
    forwarding_connections: u64,
}

#[derive(Default)]
pub struct TunnelStats {
    devices: std::sync::Mutex<Vec<PhoneDevice>>,
    pub phone: Mutex<Option<(std::net::IpAddr, PhoneStage)>>,
    pub phone_active: AtomicU64,
    pub connections: AtomicU64,
    pub active: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
    pub last_error: Mutex<String>,
    pub last_front: Mutex<String>,
}

impl TunnelStats {
    pub fn devices(&self) -> Vec<PhoneDevice> {
        self.devices.lock().expect("devices lock").clone()
    }

    async fn phone_stage(&self, ip: std::net::IpAddr, stage: PhoneStage) {
        *self.phone.lock().await = Some((ip, stage));
        self.track_device(ip, stage, 0);
    }

    fn track_device(&self, ip: std::net::IpAddr, stage: PhoneStage, delta: i64) {
        let mut devices = self.devices.lock().expect("devices lock");
        let mut item = if let Some(index) = devices.iter().position(|item| item.ip == ip) {
            devices.remove(index)
        } else {
            if devices.len() >= 32 {
                let Some(index) = devices.iter().rposition(|item| item.forwarding_connections == 0) else { return };
                devices.remove(index);
            }
            PhoneDevice { ip, last_stage: stage, forwarding_connections: 0 }
        };
        item.last_stage = stage;
        item.forwarding_connections = item.forwarding_connections.saturating_add_signed(delta);
        devices.insert(0, item);
    }
}

#[test]
fn device_history_retains_forwarding_clients_and_is_bounded() {
    let stats = TunnelStats::default();
    let phone = "192.168.1.156".parse().unwrap();
    stats.track_device(phone, PhoneStage::Forwarding, 1);
    stats.track_device(phone, PhoneStage::Forwarding, 1);
    for i in 1..=50 {
        stats.track_device(std::net::Ipv4Addr::new(192, 168, 0, i).into(), PhoneStage::Check, 0);
    }
    let devices = stats.devices();
    assert_eq!(devices.len(), 32);
    assert_eq!(devices.iter().find(|item| item.ip == phone).unwrap().forwarding_connections, 2);
    stats.track_device(phone, PhoneStage::Disconnected, -1);
    assert_eq!(stats.devices()[0].forwarding_connections, 1);
    stats.track_device(phone, PhoneStage::Disconnected, -1);
    assert_eq!(stats.devices()[0].forwarding_connections, 0);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartedInfo {
    pub host: String,
    pub port: u16,
    pub front: String,
}

struct Running {
    lan: Option<lan::Lan>,
    info: StartedInfo,
    started_at: i64,
    shutdown: tokio::sync::oneshot::Sender<()>,
    accept: tokio::task::JoinHandle<()>,
    refresh: tokio::task::JoinHandle<()>,
}

struct Shared {
    secret: [u8; 16],
    worker: Option<String>,
    tls: TlsConfigs,
    balancer: Arc<std::sync::Mutex<Balancer>>,
    stats: Arc<TunnelStats>,
    direct_blocked_until: std::sync::Mutex<HashMap<(i32, bool), Instant>>,
    fronting_first: AtomicBool,
    rng: SystemRandom,
}

pub struct Tunnel {
    running: Mutex<Option<Running>>,
    stats: Arc<TunnelStats>,
    tls: TlsConfigs,
    balancer: Arc<std::sync::Mutex<Balancer>>,
}

impl Default for Tunnel {
    fn default() -> Self {
        Self::new()
    }
}

#[must_use]
pub fn generate_secret() -> String {
    let mut raw = [0_u8; 16];
    if SystemRandom::new().fill(&mut raw).is_err() {
        fastrand::fill(&mut raw);
    }
    raw.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[must_use]
pub fn parse_secret(hex: &str) -> Option<[u8; 16]> {
    let hex = hex.trim();
    if hex.len() != 32 {
        return None;
    }
    let mut secret = [0_u8; 16];
    for (index, slot) in secret.iter_mut().enumerate() {
        *slot = u8::from_str_radix(hex.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(secret)
}

#[must_use]
pub fn proxy_link(host: &str, port: u16, secret: &str) -> String {
    let host = match host {
        "0.0.0.0" => "127.0.0.1",
        "::" => "::1",
        other => other,
    };
    format!("tg://proxy?server={host}&port={port}&secret=dd{secret}")
}

impl Tunnel {
    #[must_use]
    pub fn new() -> Self {
        Self {
            running: Mutex::new(None),
            stats: Arc::new(TunnelStats::default()),
            tls: TlsConfigs::new(),
            balancer: Arc::new(std::sync::Mutex::new(Balancer::with_defaults())),
        }
    }

    #[must_use]
    pub fn stats(&self) -> Arc<TunnelStats> {
        self.stats.clone()
    }

    pub async fn running(&self) -> Option<(StartedInfo, i64, Option<lan::Lan>)> {
        let mut guard = self.running.lock().await;
        if guard.as_ref().is_some_and(|item| item.accept.is_finished()) {
            if let Some(item) = guard.take() {
                item.refresh.abort();
                let mut error = self.stats.last_error.lock().await;
                if error.is_empty() {
                    *error = "Прокси остановился. Запустите его снова.".to_string();
                }
            }
        }
        guard
            .as_ref()
            .map(|item| (item.info.clone(), item.started_at, item.lan.clone()))
    }

    pub async fn start(&self, host: &str, port: u16, secret: &str, worker: Option<String>, lan: Option<lan::Lan>) -> Result<StartedInfo, String> {
        let mut guard = self.running.lock().await;
        if guard.is_some() {
            return Err("прокси уже запущен".to_string());
        }
        let secret = parse_secret(secret).ok_or_else(|| "секрет прокси должен быть из 32 hex-символов".to_string())?;
        let listener = TcpListener::bind((host, port))
            .await
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::AddrInUse => format!("Порт {port} занят. Выберите другой порт в настройках прокси."),
                _ => format!("Не удалось занять {host}:{port}: {error}"),
            })?;
        let port = listener.local_addr().map_or(port, |address| address.port());

        let front = match worker.as_deref() {
            Some(domain) => format!("воркер {domain} + CF-прокси"),
            None => {
                let count = self.balancer.lock().map(|item| item.count()).unwrap_or(0);
                format!("прямой WS + CF-прокси ({count})")
            }
        };
        let shared = Arc::new(Shared {
            secret,
            worker,
            tls: self.tls.clone(),
            balancer: self.balancer.clone(),
            stats: self.stats.clone(),
            direct_blocked_until: std::sync::Mutex::new(HashMap::new()),
            fronting_first: AtomicBool::new(false),
            rng: SystemRandom::new(),
        });

        *self.stats.phone.lock().await = None;
        self.stats.devices.lock().expect("devices lock").clear();
        self.stats.phone_active.store(0, Ordering::Relaxed);
        self.stats.connections.store(0, Ordering::Relaxed);
        self.stats.bytes_up.store(0, Ordering::Relaxed);
        self.stats.bytes_down.store(0, Ordering::Relaxed);
        self.stats.last_error.lock().await.clear();
        self.stats.last_front.lock().await.clear();
        let (shutdown, mut stop) = tokio::sync::oneshot::channel();
        let network = lan.clone();
        let accept = tokio::spawn(async move {
            let mut adapter = network.clone();
            if let Some(selected) = adapter.as_mut() {
                selected.phone_ip = None;
            }
            let mut clients = tokio::task::JoinSet::new();
            let mut check = tokio::time::interval(Duration::from_secs(3));
            loop {
                let result = tokio::select! {
                    _ = &mut stop => break,
                    _ = clients.join_next(), if !clients.is_empty() => continue,
                    _ = check.tick(), if network.is_some() => {
                        if let Some(selected) = &adapter {
                            if !lan::interfaces().await.is_ok_and(|list| list.contains(selected)) {
                                *shared.stats.last_error.lock().await = "Сеть изменилась. Выберите адрес компьютера и запустите прокси заново.".into();
                                break;
                            }
                        }
                        continue;
                    }
                    result = listener.accept() => result,
                };
                let (stream, peer) = match result {
                    Ok(client) => client,
                    Err(error) => {
                        *shared.stats.last_error.lock().await = format!("Ошибка приёма соединения: {error}");
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        continue;
                    }
                };
                let Ok(local) = stream.local_addr() else { continue };
                let remote = matches!(peer.ip(), std::net::IpAddr::V4(ip) if ip.is_private() && peer.ip() != local.ip());
                if !lan::allows(network.as_ref(), local.ip(), peer.ip()) {
                    if remote && network.as_ref().is_some_and(|net| local.ip() == net.ip) {
                        shared.stats.phone_stage(peer.ip(), PhoneStage::Rejected).await;
                    }
                    continue;
                }
                let phone = remote.then_some(peer.ip());
                let shared = shared.clone();
                clients.spawn(async move {
                    let _ = stream.set_nodelay(true);
                    shared.stats.connections.fetch_add(1, Ordering::Relaxed);
                    shared.stats.active.fetch_add(1, Ordering::Relaxed);
                    if let Err(error) = serve_client(stream, shared.clone(), phone).await {
                        if phone.is_none() {
                            *shared.stats.last_error.lock().await = error;
                        }
                    }
                    shared.stats.active.fetch_sub(1, Ordering::Relaxed);
                });
            }
            clients.shutdown().await;
            shared.stats.phone_active.store(0, Ordering::Relaxed);
            shared.stats.active.store(0, Ordering::Relaxed);
        });
        let refresh = tokio::spawn(refresh_domains(self.balancer.clone()));

        let info = StartedInfo {
            host: host.to_string(),
            port,
            front,
        };
        *guard = Some(Running {
            lan,
            info: info.clone(),
            started_at: crate::ws_api::now_epoch_s(),
            shutdown,
            accept,
            refresh,
        });
        Ok(info)
    }

    pub async fn stop(&self) -> bool {
        let mut guard = self.running.lock().await;
        match guard.take() {
            Some(running) => {
                running.refresh.abort();
                let _ = running.shutdown.send(());
                if let Err(error) = running.accept.await {
                    *self.stats.last_error.lock().await = format!("Ошибка остановки прокси: {error}");
                }
                true
            }
            None => false,
        }
    }
}

async fn refresh_domains(balancer: Arc<std::sync::Mutex<Balancer>>) {
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent("tg-ws-proxy")
        .build()
    else {
        return;
    };
    loop {
        let url = format!("{CF_DOMAINS_URL}?{}", fastrand::u32(..));
        if let Ok(response) = client.get(&url).send().await {
            if let Ok(text) = response.text().await {
                if let Some(domains) = routes::parse_domain_list(&text) {
                    if let Ok(mut guard) = balancer.lock() {
                        guard.update(domains);
                    }
                }
            }
        }
        tokio::time::sleep(DOMAIN_REFRESH).await;
    }
}

enum Upstream {
    Ws {
        reader: WsReader,
        writer: WsWriter,
        label: String,
        split: bool,
    },
    Tcp {
        stream: TcpStream,
        label: String,
    },
}

enum Incoming {
    Init([u8; HANDSHAKE_LEN]),
    Check,
    OtherHttp,
}

async fn read_init(client: &mut TcpStream, lan: bool) -> std::io::Result<Incoming> {
    let mut init = [0_u8; HANDSHAKE_LEN];
    client.read_exact(&mut init[..4]).await?;
    if lan && &init[..4] == b"GET " {
        let mut request = Vec::with_capacity(512);
        let mut chunk = [0; 512];
        while request.len() < 8192 {
            let n = client.read(&mut chunk).await?;
            if n == 0 { break; }
            request.extend_from_slice(&chunk[..n]);
            if request.windows(4).any(|s| s == b"\r\n\r\n") { break; }
        }
        let check = request.starts_with(b"/check HTTP/1.") && request.ends_with(b"\r\n\r\n");
        let (status, body) = if check {
            ("200 OK", "PrimeBypass · Порт доступен. Вернитесь на ПК и откройте QR-код Telegram.")
        } else {
            ("404 Not Found", "")
        };
        let response = format!("HTTP/1.1 {status}\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        client.write_all(response.as_bytes()).await?;
        return Ok(if check { Incoming::Check } else { Incoming::OtherHttp });
    }
    client.read_exact(&mut init[4..]).await?;
    Ok(Incoming::Init(init))
}

async fn serve_client(mut client: TcpStream, shared: Arc<Shared>, phone: Option<std::net::IpAddr>) -> Result<(), String> {
    let lan = !client.local_addr().map_err(|e| e.to_string())?.ip().is_loopback();
    let init = match tokio::time::timeout(HANDSHAKE_TIMEOUT, read_init(&mut client, lan)).await {
        Ok(Ok(Incoming::Init(init))) => init,
        Ok(Ok(Incoming::OtherHttp)) => return Ok(()),
        Ok(Ok(Incoming::Check)) => {
            if let Some(ip) = phone {
                shared.stats.phone_stage(ip, PhoneStage::Check).await;
            }
            return Ok(());
        }
        result => {
            if let Some(ip) = phone {
                shared.stats.phone_stage(ip, PhoneStage::Incomplete).await;
            }
            return Err(if result.is_err() { "Telegram не прислал рукопожатие" } else { "Telegram закрыл соединение до рукопожатия" }.into());
        }
    };

    let Some(hello) = parse_client_hello(&init, &shared.secret) else {
        if let Some(ip) = phone {
            shared.stats.phone_stage(ip, PhoneStage::Invalid).await;
            return Err("Проверьте ссылку прокси в Telegram".into());
        }
        let mut sink = vec![0_u8; 4096];
        let mut drained = 0;
        while drained < BAD_HANDSHAKE_DRAIN {
            match tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read(&mut sink)).await {
                Ok(Ok(read)) if read > 0 => drained += read,
                _ => break,
            }
        }
        return Err("неверный секрет: обновите ссылку прокси в Telegram".to_string());
    };

    let is_test = hello.dc >= 10000;
    let dc = if is_test { hello.dc - 10000 } else { hello.dc };
    let dc_idx = i16::try_from(if hello.is_media { -dc } else { dc }).unwrap_or(2);
    let rng = &shared.rng;
    let relay_init = build_relay_init(hello.proto_tag, dc_idx, &mut |buffer: &mut [u8]| {
        if rng.fill(buffer).is_err() {
            fastrand::fill(buffer);
        }
    });
    let ctx = build_crypto(&hello, &shared.secret, &relay_init);

    if let Some(ip) = phone {
        shared.stats.phone_stage(ip, PhoneStage::Routing).await;
    }
    let result = async {
        let route = open_upstream(&shared, dc, hello.is_media, is_test);
        let upstream = if phone.is_some() {
            tokio::time::timeout(PHONE_REPLY_TIMEOUT, route).await
                .map_err(|_| "Истекло время поиска маршрута до Telegram".to_owned())??
        } else {
            route.await?
        };
        let replied = match upstream {
            Upstream::Ws { reader, writer, label, split } => {
                *shared.stats.last_front.lock().await = label;
                writer.send(&relay_init).await
                    .map_err(|error| format!("заголовок к Telegram не ушёл: {error}"))?;
                let splitter = split.then(|| MsgSplitter::new(hello.proto));
                shared.stats.last_error.lock().await.clear();
                bridge::bridge_ws(client, reader, writer, ctx, splitter, shared.stats.clone(), phone).await
            }
            Upstream::Tcp { mut stream, label } => {
                *shared.stats.last_front.lock().await = label;
                stream.write_all(&relay_init).await
                    .map_err(|error| format!("заголовок к Telegram не ушёл: {error}"))?;
                shared.stats.last_error.lock().await.clear();
                bridge::bridge_tcp(client, stream, ctx, shared.stats.clone(), phone).await
            }
        };
        Ok(replied)
    }.await;
    if let Some(ip) = phone {
        let stage = match result {
            Ok(true) => PhoneStage::Disconnected,
            Ok(false) => PhoneStage::NoReply,
            Err(_) => PhoneStage::Unavailable,
        };
        shared.stats.phone_stage(ip, stage).await;
    }
    result.map(|_| ())
}

async fn open_upstream(shared: &Shared, dc: i32, is_media: bool, is_test: bool) -> Result<Upstream, String> {
    let direct = try_direct(shared, dc, is_media, is_test);
    tokio::pin!(direct);
    tokio::select! {
        result = &mut direct => match result {
            Some(route) => return Ok(route),
            None => return try_backup(shared, dc, is_media, is_test).await,
        },
        _ = tokio::time::sleep(Duration::from_millis(1500)) => {}
    }
    let backup = try_backup(shared, dc, is_media, is_test);
    tokio::pin!(backup);
    tokio::select! {
        result = &mut direct => match result {
            Some(route) => Ok(route),
            None => backup.await,
        },
        result = &mut backup => match result {
            Ok(route) => Ok(route),
            Err(error) => direct.await.ok_or(error),
        }
    }
}

async fn try_backup(shared: &Shared, dc: i32, is_media: bool, is_test: bool) -> Result<Upstream, String> {
    let ws = try_backup_ws(shared, dc, is_media, is_test);
    let tcp = try_backup_tcp(dc, is_media, is_test);
    tokio::pin!(ws, tcp);
    tokio::select! {
        result = &mut ws => match result {
            Ok(route) => Ok(route),
            Err(ws_error) => tcp.await.map_err(|tcp_error| format!("{ws_error}; {tcp_error}")),
        },
        result = &mut tcp => match result {
            Ok(route) => Ok(route),
            Err(tcp_error) => ws.await.map_err(|ws_error| format!("{ws_error}; {tcp_error}")),
        },
    }
}

async fn try_backup_ws(shared: &Shared, dc: i32, is_media: bool, is_test: bool) -> Result<Upstream, String> {
    let mut errors: Vec<String> = Vec::new();
    let media = if is_media { " media" } else { "" };

    if let (Some(worker), Some(dst)) = (shared.worker.as_deref(), fallback_ip(dc, is_test)) {
        let path = format!("{WS_PATH}?dst={dst}&dc={dc}");
        let target = WsTarget {
            connect_host: worker,
            host_header: worker,
            sni: worker,
            path: &path,
            fronting: false,
        };
        match connect(&target, &shared.tls, CF_TIMEOUT).await {
            Ok((reader, writer)) => {
                return Ok(Upstream::Ws {
                    reader,
                    writer,
                    label: format!("DC{dc}{media} · воркер {worker}"),
                    split: false,
                })
            }
            Err(error) => errors.push(error),
        }
    }

    if !is_test {
        let norm_dc = routes::normalize_dc(dc);
        let candidates = shared
            .balancer
            .lock()
            .map(|balancer| balancer.domains_for_dc(norm_dc))
            .unwrap_or_default();
        for base in candidates.into_iter().take(CF_ATTEMPTS) {
            let host = format!("kws{norm_dc}.{base}");
            let target = WsTarget {
                connect_host: &host,
                host_header: &host,
                sni: &host,
                path: WS_PATH,
                fronting: false,
            };
            match connect(&target, &shared.tls, CF_TIMEOUT).await {
                Ok((reader, writer)) => {
                    if let Ok(mut balancer) = shared.balancer.lock() {
                        balancer.remember(norm_dc, &base);
                    }
                    return Ok(Upstream::Ws {
                        reader,
                        writer,
                        label: format!("DC{dc}{media} · CF {host}"),
                        split: true,
                    });
                }
                Err(error) => errors.push(error),
            }
        }
    }

    Err(format!("DC{dc}{media}: WebSocket недоступен ({})",
        errors.last().map(String::as_str).unwrap_or("нет маршрутов")))
}

async fn try_backup_tcp(dc: i32, is_media: bool, is_test: bool) -> Result<Upstream, String> {
    let media = if is_media { " media" } else { "" };
    let dst = fallback_ip(dc, is_test).ok_or_else(|| format!("Нет адреса TCP для DC{dc}{media}"))?;
    match tokio::time::timeout(Duration::from_secs(3), TcpStream::connect((dst, 443))).await {
        Ok(Ok(stream)) => {
            let _ = stream.set_nodelay(true);
            Ok(Upstream::Tcp { stream, label: format!("DC{dc}{media} · TCP {dst}") })
        }
        Ok(Err(error)) => Err(format!("TCP {dst}: {error}")),
        Err(_) => Err(format!("TCP {dst}: таймаут")),
    }
}

async fn try_direct(shared: &Shared, dc: i32, is_media: bool, is_test: bool) -> Option<Upstream> {
    let ip = redirect_ip(dc)?;
    let key = (dc, is_media);
    let now = Instant::now();
    if shared
        .direct_blocked_until
        .lock()
        .ok()
        .and_then(|map| map.get(&key).copied())
        .is_some_and(|until| until > now)
    {
        return None;
    }
    let path = if is_test { WS_PATH_TEST } else { WS_PATH };
    let fronting_first = shared.fronting_first.load(Ordering::Relaxed);
    let media = if is_media { " media" } else { "" };
    let mut domains = ws_domains(dc, is_media);
    domains.dedup();
    for domain in domains {
        for fronting in [fronting_first, !fronting_first] {
            let target = WsTarget {
                connect_host: ip,
                host_header: &domain,
                sni: if fronting { FRONTING_SNI } else { &domain },
                path,
                fronting,
            };
            if let Ok((reader, writer)) = connect(&target, &shared.tls, DIRECT_TIMEOUT).await {
                shared.fronting_first.store(fronting, Ordering::Relaxed);
                let mode = if fronting { "прямой WS, фронтинг" } else { "прямой WS" };
                return Some(Upstream::Ws {
                    reader,
                    writer,
                    label: format!("DC{dc}{media} · {mode} {domain}"),
                    split: true,
                });
            }
        }
    }
    if let Ok(mut map) = shared.direct_blocked_until.lock() {
        map.insert(key, now + DIRECT_BACKOFF);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stop_closes_active_clients_before_restarting_on_same_port() {
        let tunnel = Tunnel::new();
        let secret = generate_secret();
        let info = tunnel.start("127.0.0.1", 0, &secret, None, None).await.unwrap();
        let mut client = TcpStream::connect((info.host.as_str(), info.port)).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while tunnel.stats.active.load(Ordering::Relaxed) == 0 {
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        assert!(tunnel.stop().await);
        assert_eq!(tunnel.stats.active.load(Ordering::Relaxed), 0);
        let mut byte = [0];
        let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut byte)).await.unwrap();
        assert!(matches!(read, Ok(0) | Err(_)));
        tunnel.start(&info.host, info.port, &secret, None, None).await.unwrap();
        assert!(tunnel.stop().await);
    }

    #[tokio::test]
    async fn port_check_handles_fragmented_http_without_consuming_mtproto() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        for (request, expected) in [("/check", "200 OK"), ("/favicon.ico", "404 Not Found")] {
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            let (mut socket, _) = listener.accept().await.unwrap();
            client.write_all(b"GE").await.unwrap();
            client.write_all(format!("T {request} HTTP/1.1\r\nHost: local\r\n\r\n").as_bytes()).await.unwrap();
            let input = read_init(&mut socket, true).await.unwrap();
            assert_eq!(matches!(input, Incoming::Check), request == "/check");
            drop(socket);
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            assert!(response.starts_with(&format!("HTTP/1.1 {expected}")));
            assert!(!response.contains("secret"));
        }
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (mut socket, _) = listener.accept().await.unwrap();
        client.write_all(&[7; HANDSHAKE_LEN]).await.unwrap();
        assert!(matches!(read_init(&mut socket, true).await.unwrap(), Incoming::Init(bytes) if bytes == [7; HANDSHAKE_LEN]));
    }

    #[test]
    fn secret_roundtrip_and_link() {
        let secret = generate_secret();
        assert_eq!(secret.len(), 32);
        assert!(parse_secret(&secret).is_some());
        assert!(parse_secret("zz").is_none());
        assert_eq!(
            proxy_link("127.0.0.1", 1443, "00112233445566778899aabbccddeeff"),
            "tg://proxy?server=127.0.0.1&port=1443&secret=dd00112233445566778899aabbccddeeff"
        );
    }
}
