use axum::extract::{FromRef, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::tg_mtproto::{generate_secret, lan, parse_secret, proxy_link};
use crate::ws_api::{now_epoch_s, state_dir_path, ws_error};

pub const CONFIG_FILE_NAME: &str = "tg_proxy.json";
pub const DEFAULT_HOST: &str = "127.0.0.1";
pub const DEFAULT_PORT: u16 = 1443;

#[derive(Clone)]
pub struct TgState {
    state_dir: String,
    config: std::sync::Arc<tokio::sync::Mutex<Option<TgProxyConfig>>>,
    tunnel: std::sync::Arc<crate::tg_mtproto::Tunnel>,
    firewall_enabled: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl FromRef<crate::App> for TgState {
    fn from_ref(app: &crate::App) -> Self {
        app.tg.clone()
    }
}

impl TgState {
    #[must_use]
    pub fn production() -> Self {
        Self::new(state_dir_path())
    }

    #[must_use]
    pub fn new(state_dir: String) -> Self {
        Self {
            state_dir,
            config: Default::default(),
            firewall_enabled: Default::default(),
            tunnel: std::sync::Arc::new(crate::tg_mtproto::Tunnel::new()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TgProxyConfig {
    pub host: String,
    pub port: u16,
    pub secret: String,
    #[serde(default)]
    pub domain: String,
    pub saved_at: i64,
}

impl TgProxyConfig {
    #[must_use]
    pub fn normalized(mut self) -> Self {
        if !self.host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback()) {
            self.host = DEFAULT_HOST.into();
        }
        if parse_secret(&self.secret).is_none() {
            if self.domain.is_empty() && self.secret.contains('.') {
                self.domain = self.secret.clone();
            }
            self.secret = generate_secret();
        }
        self
    }
}

#[must_use]
pub fn config_path(state_dir: &str) -> String {
    format!("{state_dir}/{CONFIG_FILE_NAME}")
}

pub fn load_config(path: &str) -> Result<Option<TgProxyConfig>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).map(Some)
            .map_err(|error| format!("Некорректные настройки Telegram в {path}: {error}")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("Не удалось прочитать {path}: {error}")),
    }
}

pub fn save_config(path: &str, config: &TgProxyConfig) -> Result<(), String> {
    let text = serde_json::to_string_pretty(config)
        .map_err(|error| format!("конфиг Telegram не сериализовался: {error}"))?;
    write_private(path, &text).map_err(|error| format!("не удалось записать {path}: {error}"))
}

fn write_private(path: &str, text: &str) -> std::io::Result<()> {
    if let Some(parent) = std::path::Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(text.as_bytes())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, text)
    }
}

fn ensure_config(state_dir: &str) -> Result<(TgProxyConfig, bool), (StatusCode, Json<Value>)> {
    let path = config_path(state_dir);
    let failure = |error| ws_error(StatusCode::INTERNAL_SERVER_ERROR, error);
    let loaded = load_config(&path).map_err(failure)?;
    let existed = loaded.is_some();
    let config = loaded.clone()
        .map(TgProxyConfig::normalized)
        .unwrap_or_else(|| TgProxyConfig {
            host: DEFAULT_HOST.to_string(),
            port: DEFAULT_PORT,
            secret: generate_secret(),
            domain: String::new(),
            saved_at: now_epoch_s(),
        });
    if loaded.as_ref() != Some(&config) {
        save_config(&path, &config).map_err(failure)?;
    }
    Ok((config, existed))
}

pub async fn proxy(State(state): State<TgState>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mut cached = state.config.lock().await;
    let (config, existed) = if let Some(config) = cached.as_ref() {
        (config.clone(), true)
    } else {
        let result = ensure_config(&state.state_dir)?;
        *cached = Some(result.0.clone());
        result
    };
    let running = state.tunnel.running().await;
    let stats = state.tunnel.stats();
    let (host, port) = match &running {
        Some((info, _, _)) => (info.host.clone(), info.port),
        None => (config.host.clone(), config.port),
    };
    let order = std::sync::atomic::Ordering::Relaxed;
    Ok(Json(json!({
        "configured": existed,
        "domain": config.domain,
        "host": host,
        "port": port,
        "running": running.is_some(),
        "front": if config.domain.is_empty() { running.as_ref().map(|item| item.0.front.clone()) } else { Some(config.domain.clone()) },
        "started_at": running.as_ref().map(|item| item.1),
        "lan": running.as_ref().and_then(|item| item.2.as_ref()),
        "phone": stats.phone.lock().await.clone(),
        "firewall_available": cfg!(windows),
        "firewall_enabled": state.firewall_enabled.load(order),
        "devices": if running.is_some() { stats.devices() } else { Vec::new() },
        "phone_active": stats.phone_active.load(order),
        "connections": stats.connections.load(order),
        "active": stats.active.load(order),
        "bytes_up": stats.bytes_up.load(order),
        "bytes_down": stats.bytes_down.load(order),
        "last_front": stats.last_front.lock().await.clone(),
        "last_error": stats.last_error.lock().await.clone(),
        "link": proxy_link(&host, port, &config.secret),
        "saved_at": config.saved_at,
    })))
}

pub async fn networks() -> Result<Json<Vec<lan::Lan>>, (StatusCode, Json<Value>)> {
    lan::interfaces().await.map(Json).map_err(|error| ws_error(StatusCode::INTERNAL_SERVER_ERROR, error))
}

#[derive(Deserialize)]
pub struct TgProxyStartRequest {
    #[serde(default)]
    pub lan_ip: Option<std::net::Ipv4Addr>,
    #[serde(default)]
    pub phone_ip: Option<std::net::Ipv4Addr>,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub domain: String,
}

pub async fn proxy_start(
    State(state): State<TgState>,
    body: Result<Json<TgProxyStartRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Json(request) =
        body.map_err(|rejection| ws_error(StatusCode::BAD_REQUEST, rejection.to_string()))?;
    let host = if request.host.trim().is_empty() {
        DEFAULT_HOST.to_string()
    } else {
        request.host.trim().to_string()
    };
    if request.phone_ip.is_some_and(|ip| !ip.is_private() || Some(ip) == request.lan_ip || request.lan_ip.is_none()) {
        return Err(ws_error(StatusCode::BAD_REQUEST, "Укажите локальный IPv4 телефона из настроек Wi-Fi.".into()));
    }
    let lan = match (host.as_str(), request.lan_ip) {
        ("0.0.0.0", Some(ip)) => {
            let Json(adapters) = networks().await?;
            let mut selected = adapters.into_iter().find(|net| net.ip == ip).ok_or_else(|| {
                ws_error(StatusCode::BAD_REQUEST, "Адрес компьютера изменился. Обновите список сетей.".into())
            })?;
            selected.phone_ip = request.phone_ip;
            Some(selected)
        }
        (_, None) if host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback()) => None,
        _ => return Err(ws_error(StatusCode::BAD_REQUEST, "Для доступа с телефона включите локальную сеть и выберите адрес компьютера.".into())),
    };
    let domain = request.domain.trim().to_string();
    if !domain.is_empty() && !is_valid_domain(&domain) {
        return Err(ws_error(
            StatusCode::BAD_REQUEST,
            "домен воркера выглядит неверно".to_string(),
        ));
    }
    let mut cached = state.config.lock().await;
    if state.tunnel.running().await.is_some() {
        return Err(ws_error(StatusCode::CONFLICT, "Прокси уже запущен".into()));
    }
    *cached = None;
    let (config, _) = ensure_config(&state.state_dir)?;
    let port = if request.port == 0 { config.port } else { request.port };
    let port = if port == 0 { DEFAULT_PORT } else { port };
    let worker = (!domain.is_empty()).then(|| domain.clone());

    let info = state
        .tunnel
        .start(&host, port, &config.secret, worker, lan)
        .await
        .map_err(|error| {
            let status = if error.contains("уже запущен") {
                StatusCode::CONFLICT
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            ws_error(status, error)
        })?;

    let saved = TgProxyConfig {
        host: if info.host == "0.0.0.0" { DEFAULT_HOST.into() } else { info.host.clone() },
        port: info.port,
        secret: config.secret.clone(),
        domain,
        saved_at: now_epoch_s(),
    };
    if let Err(error) = save_config(&config_path(&state.state_dir), &saved) {
        state.tunnel.stop().await;
        return Err(ws_error(StatusCode::INTERNAL_SERVER_ERROR, error));
    }

    *cached = Some(saved);
    Ok(Json(json!({
        "ok": true,
        "running": true,
        "host": info.host,
        "port": info.port,
        "front": info.front,
        "link": proxy_link(&info.host, info.port, &config.secret),
    })))
}

#[derive(Deserialize)]
pub struct SecretRequest {
    secret: Option<String>,
}

pub async fn proxy_secret(State(state): State<TgState>, Json(body): Json<SecretRequest>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mut cached = state.config.lock().await;
    if state.tunnel.running().await.is_some() {
        return Err(ws_error(StatusCode::CONFLICT, "Остановите прокси перед сменой секрета.".into()));
    }
    let secret = match body.secret {
        None => generate_secret(),
        Some(value) => {
            let value = value.trim().to_ascii_lowercase();
            let raw = if value.len() == 34 { value.strip_prefix("dd").unwrap_or(&value) } else { &value };
            if parse_secret(raw).is_none() {
                return Err(ws_error(StatusCode::BAD_REQUEST, "Нужны 32 шестнадцатеричных символа, можно с префиксом dd.".into()));
            }
            raw.to_owned()
        }
    };
    let (mut config, _) = ensure_config(&state.state_dir)?;
    config.secret = secret;
    config.saved_at = now_epoch_s();
    save_config(&config_path(&state.state_dir), &config).map_err(|error| ws_error(StatusCode::INTERNAL_SERVER_ERROR, error))?;
    *cached = Some(config);
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct FirewallRequest {
    enabled: bool,
}

pub async fn firewall(State(state): State<TgState>, Json(body): Json<FirewallRequest>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let _guard = state.config.lock().await;
    let scope = if body.enabled {
        let (info, _, network) = state.tunnel.running().await.ok_or_else(|| ws_error(StatusCode::CONFLICT, "Сначала запустите прокси для телефона.".into()))?;
        let network = network.ok_or_else(|| ws_error(StatusCode::BAD_REQUEST, "Включите доступ с телефона.".into()))?;
        let phone = network.phone_ip.ok_or_else(|| ws_error(StatusCode::BAD_REQUEST, "Укажите IPv4 телефона перед запуском прокси.".into()))?;
        Some((network.ip, info.port, phone))
    } else { None };
    #[cfg(windows)]
    if !crate::win_tools::is_elevated().map_err(|error| ws_error(StatusCode::INTERNAL_SERVER_ERROR, error))? {
        return Err(ws_error(StatusCode::FORBIDDEN, "Откройте PrimeBypass от администратора, запустите прокси для телефона и повторите действие.".into()));
    }
    crate::tg_firewall::change(scope).await.map_err(|error| ws_error(StatusCode::BAD_REQUEST, error))?;
    state.firewall_enabled.store(body.enabled, std::sync::atomic::Ordering::Relaxed);
    Ok(Json(json!({ "ok": true, "enabled": body.enabled })))
}

pub async fn proxy_stop(State(state): State<TgState>) -> Json<Value> {
    let _guard = state.config.lock().await;
    let stopped = state.tunnel.stop().await;
    let order = std::sync::atomic::Ordering::Relaxed;
    if state.firewall_enabled.load(order) {
        if let Err(error) = crate::tg_firewall::change(None).await {
            return Json(json!({ "ok": true, "running": false, "stopped": stopped, "firewall_error": error }));
        }
        state.firewall_enabled.store(false, order);
    }
    Json(json!({ "ok": true, "running": false, "stopped": stopped }))
}

pub async fn proxy_worker() -> Json<Value> {
    Json(json!({
        "code": primecore_telegram::runtime::get_cloudflare_worker_code(),
        "dns": primecore_telegram::runtime::get_cloudflare_dns_records_text(),
        "path": primecore_telegram::proxy::route_catalog::WSS_PATH,
    }))
}

fn is_valid_domain(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 || value.starts_with('.') || value.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = value.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .chars()
                .all(|symbol| symbol.is_ascii_alphanumeric() || symbol == '-')
    }) && labels.last().is_some_and(|tld| tld.len() >= 2)
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use serde_json::Value;
    use tower::ServiceExt;

    use super::*;

    fn tmpdir(name: &str) -> String {
        let dir = std::env::temp_dir().join(format!(
            "primecore-server-tg-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("часы идут")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("tmpdir создан");
        dir.to_string_lossy().into_owned()
    }

    fn router(state_dir: &str) -> axum::Router {
        crate::router(crate::App {
            tg: TgState::new(state_dir.to_string()),
            ..crate::App::test_defaults()
        })
    }

    async fn get(router: axum::Router, uri: &str) -> (StatusCode, Value) {
        let response = router
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    async fn post_json(router: axum::Router, uri: &str, body: &str) -> (StatusCode, Value) {
        let request = Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = router.oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    #[test]
    fn config_roundtrip_through_file() {
        let dir = tmpdir("roundtrip");
        let path = config_path(&dir);
        assert!(load_config(&path).unwrap().is_none());
        let config = TgProxyConfig {
            host: "127.0.0.1".to_string(),
            port: 1443,
            secret: generate_secret(),
            domain: "example.com".to_string(),
            saved_at: 1739990000,
        };
        save_config(&path, &config).expect("конфиг сохранён");
        assert_eq!(load_config(&path).unwrap().expect("конфиг прочитан"), config);
    }

    #[test]
    fn legacy_config_moves_domain_out_of_secret() {
        let legacy: TgProxyConfig =
            serde_json::from_str(r#"{"host":"127.0.0.1","port":1353,"secret":"my.example.com","saved_at":1}"#)
                .expect("старый формат читается");
        let config = legacy.normalized();
        assert_eq!(config.domain, "my.example.com");
        assert!(parse_secret(&config.secret).is_some());
    }

    #[test]
    fn domain_check_accepts_real_domains() {
        assert!(is_valid_domain("example.com"));
        assert!(is_valid_domain("my-worker.example.co.uk"));
        assert!(!is_valid_domain("example"));
        assert!(!is_valid_domain(".example.com"));
        assert!(!is_valid_domain("example..com"));
        assert!(!is_valid_domain("пример.рф"));
    }

    #[tokio::test]
    async fn status_does_not_replace_a_broken_config_or_regenerate_its_secret() {
        let dir = tmpdir("broken");
        let path = config_path(&dir);
        std::fs::write(&path, "{").unwrap();
        let (status, _) = get(router(&dir), "/api/tg/proxy").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(std::fs::read_to_string(path).unwrap(), "{");
    }

    #[tokio::test]
    async fn secret_can_be_saved_rotated_and_reloaded() {
        let dir = tmpdir("secret");
        let app = router(&dir);
        let route = "/api/tg/proxy/secret";
        let (bad, _) = post_json(app.clone(), route, r#"{"secret":"invalid"}"#).await;
        assert_eq!(bad, StatusCode::BAD_REQUEST);
        let (ok, _) = post_json(app.clone(), route, r#"{"secret":"DD00112233445566778899AABBCCDDEEFF"}"#).await;
        assert_eq!(ok, StatusCode::OK);
        let (_, saved) = get(router(&dir), "/api/tg/proxy").await;
        assert!(saved["link"].as_str().unwrap().ends_with("dd00112233445566778899aabbccddeeff"));
        let (ok, _) = post_json(app.clone(), route, "{}").await;
        assert_eq!(ok, StatusCode::OK);
        let (_, rotated) = get(app, "/api/tg/proxy").await;
        assert_ne!(saved["link"], rotated["link"]);
    }

    #[tokio::test]
    async fn link_is_stable_mtproto_link_before_start() {
        let dir = tmpdir("empty");
        let (_, first) = get(router(&dir), "/api/tg/proxy").await;
        assert_eq!(first["running"], false);
        let link = first["link"].as_str().unwrap_or_default().to_string();
        assert!(link.starts_with("tg://proxy?server=127.0.0.1&port=1443&secret=dd"), "{link}");
        let (_, second) = get(router(&dir), "/api/tg/proxy").await;
        assert_eq!(second["link"], link.as_str());
    }

    #[tokio::test]
    async fn polling_uses_cached_config_but_start_rechecks_it() {
        let dir = tmpdir("cached");
        let app = router(&dir);
        let (_, first) = get(app.clone(), "/api/tg/proxy").await;
        assert_eq!(first["phone_active"], 0);
        assert!(first["phone"].is_null());
        std::fs::write(config_path(&dir), "{").unwrap();
        let (status, second) = get(app.clone(), "/api/tg/proxy").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(second["link"], first["link"]);
        let (status, _) = post_json(app, "/api/tg/proxy/start", "{}").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn start_raises_listener_and_stop_closes_it() {
        let dir = tmpdir("start");
        let app = router(&dir);
        let free_port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("свободный порт")
            .port();
        let (status, answer) = post_json(
            app.clone(),
            "/api/tg/proxy/start",
            &format!(r#"{{"host":"127.0.0.1","port":{free_port}}}"#),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["running"], true);
        let link = answer["link"].as_str().unwrap_or_default();
        assert!(link.starts_with("tg://proxy?"), "{link}");

        let old_link = answer["link"].clone();
        let (rotation, _) = post_json(app.clone(), "/api/tg/proxy/secret", "{}").await;
        assert_eq!(rotation, StatusCode::CONFLICT);
        let (_, answer) = get(app.clone(), "/api/tg/proxy").await;
        assert_eq!(answer["link"], old_link);
        assert_eq!(answer["configured"], true);
        assert_eq!(answer["running"], true);

        let (status, answer) = post_json(app.clone(), "/api/tg/proxy/stop", "{}").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer["stopped"], true);
    }

    #[tokio::test]
    async fn network_access_requires_an_explicit_current_adapter() {
        let dir = tmpdir("network");
        let app = router(&dir);
        for body in [
            r#"{"host":"127.0.0.1","phone_ip":"192.168.2.20"}"#,
            r#"{"host":"0.0.0.0","lan_ip":"192.168.1.25","phone_ip":"8.8.8.8"}"#,
            r#"{"host":"0.0.0.0"}"#,
            r#"{"host":"::"}"#,
            r#"{"host":"192.168.1.25"}"#,
            r#"{"host":"127.0.0.1","lan_ip":"192.168.1.25"}"#,
            r#"{"host":"0.0.0.0","lan_ip":"203.0.113.1"}"#,
        ] {
            let (code, _) = post_json(app.clone(), "/api/tg/proxy/start", body).await;
            assert_eq!(code, StatusCode::BAD_REQUEST);
        }
        let (_, status) = get(app, "/api/tg/proxy").await;
        assert_eq!(status["running"], false);
        assert!(status["lan"].is_null());
        assert_eq!(status["host"], DEFAULT_HOST);
    }

    #[test]
    fn legacy_wildcard_does_not_authorize_lan_on_restart() {
        let old = TgProxyConfig { host: "0.0.0.0".into(), port: 1443, secret: generate_secret(), domain: String::new(), saved_at: 1 };
        let local = old.clone().normalized();
        assert_eq!(local.host, DEFAULT_HOST);
        assert_eq!(local.secret, old.secret);
        assert_eq!(proxy_link(&old.host, old.port, &old.secret), proxy_link(DEFAULT_HOST, local.port, &local.secret));
    }

    #[tokio::test]
    async fn start_rejects_bad_domain() {
        let dir = tmpdir("bad-domain");
        let (status, answer) = post_json(
            router(&dir),
            "/api/tg/proxy/start",
            r#"{"host":"127.0.0.1","port":0,"domain":"не-домен"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(answer["error"].as_str().is_some_and(|e| !e.is_empty()));
    }

    #[tokio::test]
    async fn worker_endpoint_returns_code_and_dns() {
        let dir = tmpdir("worker");
        let (status, answer) = get(router(&dir), "/api/tg/proxy/worker").await;
        assert_eq!(status, StatusCode::OK);
        let code = answer["code"].as_str().unwrap_or_default();
        assert!(code.contains("cloudflare:sockets"), "{code}");
        assert_eq!(answer["path"], "/apiws");
    }
}
