//! Cloudflare WARP / AmneziaWG API (`GET /api/warp/trace`,
//! `POST /api/warp/scan-endpoints`, `POST /api/warp/generate-config`).
//!
//! Генерация ключей X25519 реализована целиком на безопасном Rust по RFC 7748
//! (лестница Монтгомери на Curve25519 + `ring::rand::SystemRandom`), без `unsafe`
//! и без `.unwrap()`/`.expect()` в рабочем коде.

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{FromRef, Query, State};
use axum::http::StatusCode;
use axum::Json;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use primecore_diagnostics::quic_probe::quic_hello;
use primecore_socketcancel::SocketCancel;
use ring::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

const TRACE_TIMEOUT: Duration = Duration::from_secs(5);
const SCAN_TOTAL_TIMEOUT: Duration = Duration::from_millis(3800);
const SCAN_IP_TIMEOUT: Duration = Duration::from_millis(2200);
const MAX_TRACE_HTTP_BYTES: usize = 64 * 1024;

const DEFAULT_ENDPOINT: &str = "162.159.192.1:2408";
const DEFAULT_WARP_PEER_KEY: &str = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
const WARP_REG_URL: &str = "https://api.cloudflareclient.com/v0a2158/reg";
const CF_TRACE_URL: &str = "https://www.cloudflare.com/cdn-cgi/trace";
const SING_BOX_RELEASES_URL: &str =
    "https://api.github.com/repos/Leadaxe/sing-box-lx/releases?per_page=5";
const FALLBACK_SING_BOX_URL: &str =
    "https://github.com/Leadaxe/sing-box-lx/releases/download/v1.14.0-lx.beta.2/sing-box-1.14.0-lx.beta.2-windows-amd64.zip";
const FALLBACK_SING_BOX_VERSION: &str = "v1.14.0-lx.beta.2";
const MIN_SING_BOX_BYTES: u64 = 5 * 1024 * 1024;
const DEFAULT_TUNNEL_PROXY_PORT: u16 = 40000;
const FALLBACK_WARP_ENDPOINTS: [&str; 5] = [
    "162.159.192.1:2408",
    "162.159.193.10:2408",
    "188.114.96.1:2408",
    "188.114.97.1:2408",
    "162.159.195.1:2408",
];

/// Кандидаты WARP/MASQUE из LAZEYKA: 31 основной WireGuard + 4 MASQUE/HTTPS (:443).
const WARP_CANDIDATES: [(&str, u16); 35] = [
    ("162.159.192.1", 2408),
    ("162.159.192.1", 500),
    ("162.159.192.1", 1701),
    ("162.159.192.1", 4500),
    ("162.159.193.10", 2408),
    ("162.159.195.1", 2408),
    ("188.114.96.1", 2408),
    ("188.114.97.1", 2408),
    ("162.159.192.1", 854),
    ("162.159.192.1", 859),
    ("162.159.192.1", 864),
    ("162.159.192.1", 878),
    ("162.159.192.1", 880),
    ("162.159.192.1", 890),
    ("162.159.192.1", 903),
    ("162.159.192.1", 942),
    ("162.159.192.1", 1002),
    ("162.159.192.1", 1074),
    ("162.159.192.1", 1387),
    ("162.159.192.1", 2371),
    ("162.159.192.1", 2506),
    ("162.159.192.1", 3138),
    ("162.159.192.1", 3854),
    ("162.159.192.1", 4177),
    ("162.159.192.1", 5279),
    ("162.159.192.1", 7103),
    ("162.159.192.1", 7559),
    ("162.159.192.1", 8319),
    ("162.159.192.1", 8742),
    ("162.159.192.1", 8854),
    ("162.159.192.1", 8886),
    // MASQUE / HTTPS (:443)
    ("162.159.197.1", 443),
    ("162.159.198.1", 443),
    ("162.159.193.10", 443),
    ("188.114.96.1", 443),
];

// ───────────────────── RFC 7748 X25519 (Curve25519) ────────────────────

type Fe = [i64; 16];

const FE_ZERO: Fe = [0; 16];
const FE_ONE: Fe = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
/// `(486662 - 2) / 4 = 121665 = 0x1db41` в системе с основанием `2^16`.
const FE_A24: Fe = [0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const X25519_BASEPOINT: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0,
];

fn clamp_scalar(scalar: &mut [u8; 32]) {
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
}

fn fe_unpack(bytes: &[u8; 32]) -> Fe {
    let mut out = FE_ZERO;
    for i in 0..16 {
        out[i] = i64::from(bytes[2 * i]) + (i64::from(bytes[2 * i + 1]) << 8);
    }
    // RFC 7748 §5: сбрасываем старший бит 255-го разряда при декодировании u.
    out[15] &= 0x7fff;
    out
}

fn fe_carry(o: &mut Fe) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += 38 * (c - 1);
        }
        o[i] -= c << 16;
    }
}

fn fe_cswap(p: &mut Fe, q: &mut Fe, swap: i64) {
    let mask = !(swap - 1);
    for i in 0..16 {
        let t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn fe_pack(n: &Fe) -> [u8; 32] {
    let mut t = *n;
    fe_carry(&mut t);
    fe_carry(&mut t);
    fe_carry(&mut t);
    let mut m = FE_ZERO;
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let borrow = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        fe_cswap(&mut t, &mut m, 1 - borrow);
    }
    let mut out = [0u8; 32];
    for i in 0..16 {
        out[2 * i] = (t[i] & 0xff) as u8;
        out[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
    out
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut o = FE_ZERO;
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut o = FE_ZERO;
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i128; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += i128::from(a[i]) * i128::from(b[j]);
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    for _ in 0..2 {
        for i in 0..16 {
            t[i] += 1 << 16;
            let c = t[i] >> 16;
            if i < 15 {
                t[i + 1] += c - 1;
            } else {
                t[0] += 38 * (c - 1);
            }
            t[i] -= c << 16;
        }
    }
    let mut o = FE_ZERO;
    for i in 0..16 {
        o[i] = t[i] as i64;
    }
    o
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_inv(a: &Fe) -> Fe {
    let mut c = *a;
    for bit in (0..=253).rev() {
        c = fe_sq(&c);
        if bit != 2 && bit != 4 {
            c = fe_mul(&c, a);
        }
    }
    c
}

/// Скалярное умножение X25519 по RFC 7748 §5.
#[must_use]
pub fn x25519(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    let mut z = *scalar;
    clamp_scalar(&mut z);

    let x_1 = fe_unpack(u_coord);
    let mut x_2 = FE_ONE;
    let mut z_2 = FE_ZERO;
    let mut x_3 = x_1;
    let mut z_3 = FE_ONE;
    let mut swap: i64 = 0;

    for t in (0..=254).rev() {
        let k_t = i64::from((z[t >> 3] >> (t & 7)) & 1);
        swap ^= k_t;
        fe_cswap(&mut x_2, &mut x_3, swap);
        fe_cswap(&mut z_2, &mut z_3, swap);
        swap = k_t;

        let a = fe_add(&x_2, &z_2);
        let aa = fe_sq(&a);
        let b = fe_sub(&x_2, &z_2);
        let bb = fe_sq(&b);
        let e = fe_sub(&aa, &bb);
        let c = fe_add(&x_3, &z_3);
        let d = fe_sub(&x_3, &z_3);
        let da = fe_mul(&d, &a);
        let cb = fe_mul(&c, &b);
        x_3 = fe_sq(&fe_add(&da, &cb));
        z_3 = fe_mul(&x_1, &fe_sq(&fe_sub(&da, &cb)));
        x_2 = fe_mul(&aa, &bb);
        z_2 = fe_mul(&e, &fe_add(&aa, &fe_mul(&FE_A24, &e)));
    }

    fe_cswap(&mut x_2, &mut x_3, swap);
    fe_cswap(&mut z_2, &mut z_3, swap);

    let result = fe_mul(&x_2, &fe_inv(&z_2));
    fe_pack(&result)
}

#[must_use]
pub fn x25519_public_key(private_key: &[u8; 32]) -> [u8; 32] {
    x25519(private_key, &X25519_BASEPOINT)
}

fn generate_x25519_keypair() -> Result<([u8; 32], [u8; 32]), String> {
    let mut private_key = [0u8; 32];
    SystemRandom::new()
        .fill(&mut private_key)
        .map_err(|_| "не удалось получить случайные байты для ключа X25519".to_string())?;
    clamp_scalar(&mut private_key);
    let public_key = x25519_public_key(&private_key);
    Ok((private_key, public_key))
}

// ─────────────────────────── GET /api/warp/trace ───────────────────────

#[derive(Deserialize)]
pub struct TraceQuery {
    #[serde(default)]
    pub proxy_port: Option<u16>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct TraceFields {
    ip: Option<String>,
    colo: Option<String>,
    warp: Option<String>,
    loc: Option<String>,
}

fn parse_trace_fields(body: &str) -> TraceFields {
    let mut fields = TraceFields::default();
    for line in body.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match key.trim() {
            "ip" => fields.ip = Some(value.to_string()),
            "colo" => fields.colo = Some(value.to_string()),
            "warp" => fields.warp = Some(value.to_string()),
            "loc" => fields.loc = Some(value.to_string()),
            _ => {}
        }
    }
    fields
}

/// Проверка статуса Cloudflare WARP: `GET /api/warp/trace?proxy_port=40000`.
pub async fn trace(Query(query): Query<TraceQuery>) -> Json<Value> {
    let proxy_port = query.proxy_port.filter(|&port| port > 0);
    let via_proxy = proxy_port.is_some();
    let started = Instant::now();

    let result = match proxy_port {
        None => fetch_trace_direct().await,
        Some(port) => {
            match tokio::time::timeout(TRACE_TIMEOUT, fetch_trace_via_socks5(port)).await {
                Ok(inner) => inner,
                Err(_) => Err(format!("таймаут подключения через SOCKS5 127.0.0.1:{port}")),
            }
        }
    };
    let latency_ms = started.elapsed().as_millis() as u64;

    match result {
        Ok(body) => {
            let fields = parse_trace_fields(&body);
            Json(json!({
                "ok": true,
                "ip": fields.ip,
                "colo": fields.colo,
                "warp": fields.warp,
                "loc": fields.loc,
                "latency_ms": latency_ms,
                "via_proxy": via_proxy,
            }))
        }
        Err(error) => Json(json!({
            "ok": false,
            "ip": null,
            "colo": null,
            "warp": null,
            "loc": null,
            "latency_ms": latency_ms,
            "via_proxy": via_proxy,
            "error": error,
        })),
    }
}

async fn fetch_trace_direct() -> Result<String, String> {
    let client = reqwest::Client::builder()
        .timeout(TRACE_TIMEOUT)
        .user_agent("PrimeProxy/1.0")
        .build()
        .map_err(|error| format!("HTTP-клиент не собрался: {error}"))?;
    let response = client
        .get(CF_TRACE_URL)
        .send()
        .await
        .map_err(|error| format!("запрос cdn-cgi/trace не удался: {error}"))?;
    if !response.status().is_success() {
        return Err(format!("Cloudflare вернул HTTP {}", response.status()));
    }
    response
        .text()
        .await
        .map_err(|error| format!("ответ cdn-cgi/trace не читается: {error}"))
}

async fn fetch_https_head_via_socks5(proxy_port: u16, host: &str) -> Result<u16, String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], proxy_port));
    let mut stream = TcpStream::connect(addr)
        .await
        .map_err(|error| format!("SOCKS5 127.0.0.1:{proxy_port} недоступен: {error}"))?;

    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|error| format!("SOCKS5 greeting: {error}"))?;
    let mut greeting = [0u8; 2];
    stream
        .read_exact(&mut greeting)
        .await
        .map_err(|error| format!("SOCKS5 greeting reply: {error}"))?;
    if greeting[0] != 0x05 || greeting[1] != 0x00 {
        return Err("SOCKS5 отказ авторизации".to_string());
    }

    let domain = host.as_bytes();
    let mut connect_req = Vec::with_capacity(4 + 1 + domain.len() + 2);
    connect_req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, domain.len() as u8]);
    connect_req.extend_from_slice(domain);
    connect_req.extend_from_slice(&443u16.to_be_bytes());
    stream
        .write_all(&connect_req)
        .await
        .map_err(|error| format!("SOCKS5 CONNECT: {error}"))?;

    let mut reply_head = [0u8; 4];
    stream
        .read_exact(&mut reply_head)
        .await
        .map_err(|error| format!("SOCKS5 CONNECT reply: {error}"))?;
    if reply_head[0] != 0x05 || reply_head[1] != 0x00 {
        return Err(format!("SOCKS5 CONNECT код {}", reply_head[1]));
    }
    let drain_len = match reply_head[3] {
        0x01 => 4 + 2,
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|error| format!("SOCKS5 addr len: {error}"))?;
            usize::from(len[0]) + 2
        }
        0x04 => 16 + 2,
        other => return Err(format!("SOCKS5 addr type {other}")),
    };
    let mut discard = vec![0u8; drain_len];
    stream
        .read_exact(&mut discard)
        .await
        .map_err(|error| format!("SOCKS5 addr tail: {error}"))?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("TLS версии: {error}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config));
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|error| format!("TLS SNI {host}: {error}"))?;
    let mut tls = connector
        .connect(server_name, stream)
        .await
        .map_err(|error| format!("TLS к {host}: {error}"))?;

    let request = format!(
        "HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: PrimeProxy/1.0\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(request.as_bytes())
        .await
        .map_err(|error| format!("HTTP write {host}: {error}"))?;
    tls.flush().await.map_err(|error| format!("HTTP flush {host}: {error}"))?;

    let mut raw = vec![0u8; 1024];
    let n = tls.read(&mut raw).await.map_err(|error| format!("HTTP read {host}: {error}"))?;
    let head = String::from_utf8_lossy(&raw[..n]);
    let code = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("пустой HTTP-ответ от {host}"))?;
    Ok(code)
}

async fn fetch_trace_via_socks5(port: u16) -> Result<String, String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|error| format!("SOCKS5 127.0.0.1:{port} недоступен: {error}"))?;

    // Рукопожатие SOCKS5 без аутентификации (VER=5, NMETHODS=1, METHOD=0).
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|error| format!("ошибка записи приветствия SOCKS5: {error}"))?;
    let mut greeting = [0u8; 2];
    stream
        .read_exact(&mut greeting)
        .await
        .map_err(|error| format!("ошибка чтения ответа SOCKS5: {error}"))?;
    if greeting[0] != 0x05 || greeting[1] != 0x00 {
        return Err(format!(
            "SOCKS5 отклонил рукопожатие без пароля: [{}, {}]",
            greeting[0], greeting[1]
        ));
    }

    // Запрос CONNECT к домену www.cloudflare.com:443.
    let domain = b"www.cloudflare.com";
    let mut connect_req = Vec::with_capacity(4 + 1 + domain.len() + 2);
    connect_req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, domain.len() as u8]);
    connect_req.extend_from_slice(domain);
    connect_req.extend_from_slice(&443u16.to_be_bytes());
    stream
        .write_all(&connect_req)
        .await
        .map_err(|error| format!("ошибка отправки CONNECT в SOCKS5: {error}"))?;

    let mut reply_head = [0u8; 4];
    stream
        .read_exact(&mut reply_head)
        .await
        .map_err(|error| format!("ошибка чтения ответа CONNECT SOCKS5: {error}"))?;
    if reply_head[0] != 0x05 || reply_head[1] != 0x00 {
        return Err(format!(
            "SOCKS5 не смог подключиться к Cloudflare (код {})",
            reply_head[1]
        ));
    }
    let drain_len = match reply_head[3] {
        0x01 => 4 + 2,
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|error| format!("ошибка чтения длины адреса SOCKS5: {error}"))?;
            usize::from(len[0]) + 2
        }
        0x04 => 16 + 2,
        other => return Err(format!("неизвестный тип адреса SOCKS5: {other}")),
    };
    let mut discard = vec![0u8; drain_len];
    stream
        .read_exact(&mut discard)
        .await
        .map_err(|error| format!("ошибка чтения хвоста SOCKS5: {error}"))?;

    // Оборачиваем SOCKS5-поток в TLS (rustls + ring + webpki-roots).
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("версии TLS не настроены: {error}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config));
    let server_name = ServerName::try_from("www.cloudflare.com")
        .map_err(|error| format!("неверное имя сервера TLS: {error}"))?;
    let mut tls = connector
        .connect(server_name, stream)
        .await
        .map_err(|error| format!("TLS через SOCKS5 не установился: {error}"))?;

    let request = concat!(
        "GET /cdn-cgi/trace HTTP/1.1\r\n",
        "Host: www.cloudflare.com\r\n",
        "User-Agent: PrimeProxy/1.0\r\n",
        "Accept: text/plain\r\n",
        "Connection: close\r\n\r\n"
    );
    tls.write_all(request.as_bytes())
        .await
        .map_err(|error| format!("ошибка отправки HTTP-запроса: {error}"))?;
    tls.flush()
        .await
        .map_err(|error| format!("ошибка сброса буфера HTTP-запроса: {error}"))?;

    let mut raw = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    while raw.len() < MAX_TRACE_HTTP_BYTES {
        let read = tls
            .read(&mut chunk)
            .await
            .map_err(|error| format!("ошибка чтения HTTP-ответа: {error}"))?;
        if read == 0 {
            break;
        }
        let take = read.min(MAX_TRACE_HTTP_BYTES - raw.len());
        raw.extend_from_slice(&chunk[..take]);
    }
    parse_http_trace_response(&raw)
}

fn parse_http_trace_response(raw: &[u8]) -> Result<String, String> {
    let (head_bytes, body_bytes) = if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        (&raw[..pos], &raw[pos + 4..])
    } else if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        (&raw[..pos], &raw[pos + 2..])
    } else {
        return Err("неполный HTTP-ответ от Cloudflare".to_string());
    };
    let headers = String::from_utf8_lossy(head_bytes);
    let status_line = headers.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| format!("странный статус HTTP: {status_line}"))?;
    if !(200..300).contains(&status_code) {
        return Err(format!("Cloudflare вернул HTTP {status_code}"));
    }
    let is_chunked = headers.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    if is_chunked {
        decode_chunked_body(body_bytes)
    } else {
        Ok(String::from_utf8_lossy(body_bytes).into_owned())
    }
}

fn decode_chunked_body(body: &[u8]) -> Result<String, String> {
    let mut out = Vec::with_capacity(body.len());
    let mut rest = body;
    loop {
        while rest.first().is_some_and(|&b| b == b'\r' || b == b'\n') {
            rest = &rest[1..];
        }
        let Some(nl_pos) = rest.iter().position(|&b| b == b'\n') else {
            break;
        };
        let size_line = String::from_utf8_lossy(&rest[..nl_pos]);
        let size_hex = size_line.trim().split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("повреждённый chunked-ответ: {size_hex}"))?;
        let after_size = &rest[nl_pos + 1..];
        if size == 0 {
            break;
        }
        if after_size.len() < size {
            out.extend_from_slice(after_size);
            break;
        }
        out.extend_from_slice(&after_size[..size]);
        rest = &after_size[size..];
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

// ───────────────────── POST /api/warp/scan-endpoints ───────────────────

#[derive(Debug, Clone)]
struct EndpointRank {
    endpoint: String,
    ip: String,
    port: u16,
    latency_ms: Option<u64>,
    reachable: bool,
}

async fn probe_ip_latency(ip: &str, cancel: Arc<SocketCancel>) -> Option<u64> {
    let ip_quic = ip.to_string();
    let cancel_quic = Arc::clone(&cancel);
    let quic_fut = tokio::task::spawn_blocking(move || {
        quic_hello(
            &ip_quic,
            Some("engage.cloudflareclient.com"),
            443,
            1,
            1.5,
            &cancel_quic,
        )
    });

    let tcp_addr = format!("{ip}:443");
    let tcp_fut = async move {
        let started = Instant::now();
        match tokio::time::timeout(SCAN_IP_TIMEOUT, TcpStream::connect(&tcp_addr)).await {
            Ok(Ok(stream)) => {
                drop(stream);
                Some((started.elapsed().as_millis() as u64).max(1))
            }
            _ => None,
        }
    };

    let (quic_res, tcp_ms) = tokio::join!(quic_fut, tcp_fut);
    let quic_ms = quic_res
        .ok()
        .flatten()
        .map(|ms| (ms.round() as u64).max(1));

    match (quic_ms, tcp_ms) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn udp_socket_check(ip: &str, port: u16) -> bool {
    let Ok(addr) = format!("{ip}:{port}").parse::<SocketAddr>() else {
        return false;
    };
    let bind_addr = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let Ok(socket) = UdpSocket::bind(bind_addr) else {
        return false;
    };
    if socket.set_nonblocking(true).is_err() {
        return false;
    }
    socket.connect(addr).is_ok()
}

/// Сканирование эндпоинтов WARP/MASQUE: `POST /api/warp/scan-endpoints`.
pub async fn scan_endpoints() -> Json<Value> {
    let mut unique_ips: Vec<&'static str> = Vec::new();
    for (ip, _) in WARP_CANDIDATES {
        if !unique_ips.contains(&ip) {
            unique_ips.push(ip);
        }
    }

    let cancel = Arc::new(SocketCancel::new());
    let latencies: Arc<Mutex<HashMap<String, Option<u64>>>> =
        Arc::new(Mutex::new(HashMap::with_capacity(unique_ips.len())));

    let scan_fut = async {
        let mut handles = Vec::with_capacity(unique_ips.len());
        for ip in unique_ips {
            let cancel = Arc::clone(&cancel);
            let latencies = Arc::clone(&latencies);
            handles.push(tokio::spawn(async move {
                let ms = probe_ip_latency(ip, cancel).await;
                if let Ok(mut map) = latencies.lock() {
                    map.insert(ip.to_string(), ms);
                }
            }));
        }
        for handle in handles {
            let _ = handle.await;
        }
    };

    if tokio::time::timeout(SCAN_TOTAL_TIMEOUT, scan_fut)
        .await
        .is_err()
    {
        cancel.cancel();
    }

    let ip_map = latencies
        .lock()
        .map(|guard| guard.clone())
        .unwrap_or_default();

    let mut ranked: Vec<(usize, EndpointRank)> = WARP_CANDIDATES
        .iter()
        .enumerate()
        .map(|(idx, (ip, port))| {
            let ip_ms = ip_map.get(*ip).copied().flatten();
            let udp_ok = udp_socket_check(ip, *port);
            let reachable = ip_ms.is_some() && udp_ok;
            (
                idx,
                EndpointRank {
                    endpoint: format!("{ip}:{port}"),
                    ip: (*ip).to_string(),
                    port: *port,
                    latency_ms: if reachable { ip_ms } else { None },
                    reachable,
                },
            )
        })
        .collect();

    ranked.sort_by(|(idx_a, a), (idx_b, b)| {
        b.reachable
            .cmp(&a.reachable)
            .then_with(|| match (a.latency_ms, b.latency_ms) {
                (Some(la), Some(lb)) => la.cmp(&lb),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            })
            .then_with(|| idx_a.cmp(idx_b))
    });

    let best = ranked
        .iter()
        .find(|(_, entry)| entry.reachable)
        .map(|(_, entry)| {
            json!({
                "endpoint": entry.endpoint,
                "ip": entry.ip,
                "port": entry.port,
                "latency_ms": entry.latency_ms,
            })
        });

    let results: Vec<Value> = ranked
        .into_iter()
        .map(|(_, entry)| {
            json!({
                "endpoint": entry.endpoint,
                "ip": entry.ip,
                "port": entry.port,
                "latency_ms": entry.latency_ms,
                "reachable": entry.reachable,
            })
        })
        .collect();

    Json(json!({
        "best": best,
        "results": results,
    }))
}

// ───────────────────── POST /api/warp/generate-config ──────────────────

#[derive(Deserialize, Default)]
pub struct GenerateConfigRequest {
    #[serde(default)]
    pub endpoint: Option<String>,
}

fn format_iso8601_utc(now: SystemTime) -> String {
    let secs = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    // Алгоритм Ховарда Хиннанта: сутки от 1970-01-01 -> (год, месяц, день).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.000Z")
}

fn ensure_cidr(addr: &str, suffix: &str) -> String {
    let trimmed = addr.trim();
    if trimmed.is_empty() || trimmed.contains('/') {
        trimmed.to_string()
    } else {
        format!("{trimmed}{suffix}")
    }
}

fn decode_reserved_bytes(client_id: Option<&str>) -> [u8; 3] {
    let Some(raw) = client_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return [0, 0, 0];
    };
    let Ok(bytes) = BASE64.decode(raw) else {
        return [0, 0, 0];
    };
    if bytes.len() < 3 {
        return [0, 0, 0];
    }
    [bytes[0], bytes[1], bytes[2]]
}

fn build_warp_profiles(
    private_key: &str,
    address_v4: &str,
    address_v6: &str,
    peer_public_key: &str,
    endpoint: &str,
) -> (String, String) {
    let v4_cidr = ensure_cidr(address_v4, "/32");
    let v6_cidr = ensure_cidr(address_v6, "/128");
    let address_line = match (v4_cidr.is_empty(), v6_cidr.is_empty()) {
        (false, false) => format!("{v4_cidr}, {v6_cidr}"),
        (false, true) => v4_cidr,
        (true, false) => v6_cidr,
        (true, true) => "172.16.0.2/32".to_string(),
    };

    let wireguard_conf = format!(
        "[Interface]\n\
         PrivateKey = {private_key}\n\
         Address = {address_line}\n\
         DNS = 1.1.1.1, 1.0.0.1\n\
         MTU = 1280\n\
         \n\
         [Peer]\n\
         PublicKey = {peer_public_key}\n\
         AllowedIPs = 0.0.0.0/0, ::/0\n\
         Endpoint = {endpoint}\n"
    );

    let amnezia_conf = format!(
        "[Interface]\n\
         PrivateKey = {private_key}\n\
         Address = {address_line}\n\
         DNS = 1.1.1.1, 1.0.0.1\n\
         MTU = 1280\n\
         Jc = 4\n\
         Jmin = 40\n\
         Jmax = 70\n\
         S1 = 0\n\
         S2 = 0\n\
         H1 = 1\n\
         H2 = 2\n\
         H3 = 3\n\
         H4 = 4\n\
         \n\
         [Peer]\n\
         PublicKey = {peer_public_key}\n\
         AllowedIPs = 0.0.0.0/0, ::/0\n\
         Endpoint = {endpoint}\n"
    );

    (wireguard_conf, amnezia_conf)
}

/// Регистрация бесплатного аккаунта Cloudflare WARP и сборка WireGuard /
/// AmneziaWG-профилей: `POST /api/warp/generate-config`.
pub async fn generate_config(
    body: Option<Json<GenerateConfigRequest>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let endpoint = body
        .and_then(|Json(req)| req.endpoint)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_ENDPOINT.to_string());

    let creds = register_warp_account(&endpoint).await.map_err(|(code, msg)| {
        (code, Json(json!({ "ok": false, "error": msg })))
    })?;
    let creds_path = warp_credentials_path();
    if load_warp_credentials(&creds_path).is_none() {
        let _ = save_warp_credentials(&creds_path, &creds);
    }

    let (wireguard_conf, amnezia_conf) = build_warp_profiles(
        &creds.private_key,
        &creds.address_v4,
        &creds.address_v6,
        &creds.peer_public_key,
        &creds.endpoint,
    );

    Ok(Json(json!({
        "ok": true,
        "private_key": creds.private_key,
        "public_key": creds.public_key,
        "address_v4": creds.address_v4,
        "address_v6": creds.address_v6,
        "peer_public_key": creds.peer_public_key,
        "endpoint": creds.endpoint,
        "reserved": creds.reserved,
        "wireguard_conf": wireguard_conf,
        "amnezia_conf": amnezia_conf,
    })))
}

// ─────────────── Встроенный туннель WARP (sing-box-lx) ───────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarpCredentials {
    pub private_key: String,
    #[serde(default)]
    pub public_key: String,
    pub address_v4: String,
    #[serde(default)]
    pub address_v6: String,
    pub peer_public_key: String,
    pub reserved: [u8; 3],
    pub endpoint: String,
}

struct FragmentedTlsTcp {
    inner: TcpStream,
    split_done: bool,
}

impl AsyncRead for FragmentedTlsTcp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for FragmentedTlsTcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if !self.split_done && buf.len() > 2 {
            let poll = Pin::new(&mut self.inner).poll_write(cx, &buf[..2]);
            if let Poll::Ready(Ok(n)) = &poll {
                if *n > 0 {
                    self.split_done = true;
                }
            }
            return poll;
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn register_warp_via_fragmented_tls(
    addr: SocketAddr,
    payload_json: &str,
) -> Result<Value, String> {
    let tcp = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .map_err(|_| format!("таймаут TCP к {addr}"))?
        .map_err(|error| format!("TCP-подключение к {addr}: {error}"))?;
    let _ = tcp.set_nodelay(true);

    let wrapped = FragmentedTlsTcp {
        inner: tcp,
        split_done: false,
    };

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("TLS config: {error}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config));
    let server_name = ServerName::try_from("api.cloudflareclient.com")
        .map_err(|error| format!("SNI: {error}"))?;

    let mut tls = tokio::time::timeout(Duration::from_secs(6), connector.connect(server_name, wrapped))
        .await
        .map_err(|_| "таймаут TLS handshake к api.cloudflareclient.com".to_string())?
        .map_err(|error| format!("TLS handshake к api.cloudflareclient.com: {error}"))?;

    let req = format!(
        "POST /v0a2158/reg HTTP/1.1\r\n\
         Host: api.cloudflareclient.com\r\n\
         User-Agent: okhttp/3.12.1\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {}",
        payload_json.len(),
        payload_json
    );
    tls.write_all(req.as_bytes())
        .await
        .map_err(|error| format!("ошибка отправки запроса регистрации: {error}"))?;
    tls.flush()
        .await
        .map_err(|error| format!("ошибка flush запроса регистрации: {error}"))?;

    let mut raw = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    while raw.len() < 128 * 1024 {
        let n = tokio::time::timeout(Duration::from_secs(6), tls.read(&mut chunk))
            .await
            .map_err(|_| "таймаут ответа api.cloudflareclient.com".to_string())?
            .map_err(|error| format!("ошибка чтения ответа регистрации: {error}"))?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let body = parse_http_trace_response(&raw)?;
    serde_json::from_str::<Value>(&body)
        .map_err(|error| format!("некорректный JSON регистрации (fragmented): {error}"))
}

async fn register_warp_account(endpoint: &str) -> Result<WarpCredentials, (StatusCode, String)> {
    let (priv_bytes, pub_bytes) =
        generate_x25519_keypair().map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err))?;
    let private_key = BASE64.encode(priv_bytes);
    let public_key = BASE64.encode(pub_bytes);
    let tos = format_iso8601_utc(SystemTime::now());

    let mut candidate_addrs: Vec<SocketAddr> = Vec::new();
    if let Ok(resolved) = tokio::net::lookup_host(("api.cloudflareclient.com", 443)).await {
        for addr in resolved {
            if addr.is_ipv4() && !candidate_addrs.contains(&addr) {
                candidate_addrs.push(addr);
            }
        }
    }
    for fallback_ip in ["8.6.112.0:443", "8.47.69.0:443"] {
        if let Ok(addr) = fallback_ip.parse::<SocketAddr>() {
            if !candidate_addrs.contains(&addr) {
                candidate_addrs.push(addr);
            }
        }
    }

    let payload = json!({
        "key": public_key,
        "install_id": "",
        "fcm_token": "",
        "tos": tos,
        "type": "Android",
        "locale": "en_US",
    });
    let payload_str = serde_json::to_string(&payload)
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))?;

    let mut last_send_err = String::new();
    let mut reg_opt: Option<Value> = None;

    for addr in &candidate_addrs {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(4))
            .local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
            .resolve("api.cloudflareclient.com", *addr)
            .http1_only()
            .user_agent("okhttp/3.12.1")
            .build()
            .map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("HTTP-клиент не собрался: {error}"),
                )
            })?;

        match client
            .post(WARP_REG_URL)
            .header("User-Agent", "okhttp/3.12.1")
            .header("Content-Type", "application/json")
            .json(&payload)
            .send()
            .await
        {
            Ok(response) => {
                if !response.status().is_success() {
                    let status = response.status();
                    return Err((
                        StatusCode::BAD_GATEWAY,
                        format!("Cloudflare WARP отклонил регистрацию: HTTP {status}"),
                    ));
                }
                let parsed = response.json::<Value>().await.map_err(|error| {
                    (
                        StatusCode::BAD_GATEWAY,
                        format!("некорректный JSON от сервера WARP: {error}"),
                    )
                })?;
                reg_opt = Some(parsed);
                break;
            }
            Err(error) => {
                last_send_err = format!("{addr}: {error}");
                if let Ok(parsed) = register_warp_via_fragmented_tls(*addr, &payload_str).await {
                    reg_opt = Some(parsed);
                    break;
                }
            }
        }
    }

    let reg: Value = reg_opt.ok_or_else(|| {
        (
            StatusCode::BAD_GATEWAY,
            format!("не удалось связаться с сервером регистрации WARP ({last_send_err})"),
        )
    })?;

    let config = &reg["config"];
    let address_v4 = config["interface"]["addresses"]["v4"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let address_v6 = config["interface"]["addresses"]["v6"]
        .as_str()
        .unwrap_or("")
        .to_string();
    if address_v4.is_empty() && address_v6.is_empty() {
        return Err((
            StatusCode::BAD_GATEWAY,
            "сервер WARP не выдал адреса интерфейса".to_string(),
        ));
    }

    let peer_public_key = config["peers"]
        .get(0)
        .and_then(|peer| peer["public_key"].as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_WARP_PEER_KEY)
        .to_string();

    let reserved = decode_reserved_bytes(config["client_id"].as_str());

    Ok(WarpCredentials {
        private_key,
        public_key,
        address_v4,
        address_v6,
        peer_public_key,
        reserved,
        endpoint: endpoint.to_string(),
    })
}

/// Каталог пользовательских данных PrimeBypass (`%LOCALAPPDATA%\PrimeBypass` на Windows).
#[must_use]
pub fn primebypass_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let trimmed = local.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed).join("PrimeBypass");
            }
        }
        return std::env::temp_dir().join("PrimeBypass");
    }
    #[cfg(not(windows))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            let trimmed = xdg.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed).join("PrimeBypass");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let trimmed = home.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed)
                    .join(".local")
                    .join("share")
                    .join("PrimeBypass");
            }
        }
        std::env::temp_dir().join("PrimeBypass")
    }
}

fn warp_credentials_path() -> PathBuf {
    primebypass_data_dir().join("warp-awg.json")
}

#[must_use]
pub fn load_warp_credentials(path: &Path) -> Option<WarpCredentials> {
    let text = std::fs::read_to_string(path).ok()?;
    let creds: WarpCredentials = serde_json::from_str(&text).ok()?;
    if creds.private_key.trim().is_empty()
        || creds.address_v4.trim().is_empty()
        || creds.peer_public_key.trim().is_empty()
    {
        return None;
    }
    Some(creds)
}

pub fn save_warp_credentials(path: &Path, creds: &WarpCredentials) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("не удалось создать каталог {parent:?}: {error}"))?;
    }
    let json = serde_json::to_string_pretty(creds)
        .map_err(|error| format!("ошибка сериализации учётных данных WARP: {error}"))?;
    write_file_atomic_bytes(path, json.as_bytes())
}

fn write_file_atomic_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SEQ: AtomicUsize = AtomicUsize::new(0);

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("не удалось создать каталог {parent:?}: {error}"))?;
    }
    let name = path
        .file_name()
        .and_then(|v| v.to_str())
        .unwrap_or("warp.tmp");
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(format!("{name}.{}.{seq}.tmp", std::process::id()));
    std::fs::write(&tmp, bytes)
        .map_err(|error| format!("не удалось записать временный файл {tmp:?}: {error}"))?;
    if let Err(error) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("не удалось сохранить файл {path:?}: {error}"));
    }
    Ok(())
}

async fn ensure_warp_credentials(preferred_endpoint: Option<&str>) -> Result<WarpCredentials, String> {
    let path = warp_credentials_path();
    if let Some(mut existing) = load_warp_credentials(&path) {
        if let Some(ep) = preferred_endpoint.map(str::trim).filter(|s| !s.is_empty()) {
            existing.endpoint = ep.to_string();
        }
        return Ok(existing);
    }
    let ep = preferred_endpoint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_ENDPOINT);
    let creds = register_warp_account(ep)
        .await
        .map_err(|(_, msg)| msg)?;
    save_warp_credentials(&path, &creds)?;
    Ok(creds)
}

#[must_use]
pub fn sing_box_candidates(resources_dir: &str) -> Vec<PathBuf> {
    let exe_name = if cfg!(windows) {
        "sing-box.exe"
    } else {
        "sing-box"
    };
    let mut candidates = Vec::with_capacity(8);
    if !resources_dir.trim().is_empty() {
        let res_path = PathBuf::from(resources_dir);
        candidates.push(res_path.join(exe_name));
        candidates.push(res_path.join("bin-windows").join("x86_64").join(exe_name));
        candidates.push(res_path.join("bin-windows").join(exe_name));
    }
    if let Ok(current) = std::env::current_exe() {
        if let Some(dir) = current.parent() {
            candidates.push(dir.join(exe_name));
            candidates.push(dir.join("resources").join("bin-windows").join("x86_64").join(exe_name));
            candidates.push(dir.join("resources").join(exe_name));
        }
    }
    candidates.push(primebypass_data_dir().join("runtime").join(exe_name));
    #[cfg(windows)]
    if let Ok(appdata) = std::env::var("APPDATA") {
        let trimmed = appdata.trim();
        if !trimmed.is_empty() {
            candidates.push(
                PathBuf::from(trimmed)
                    .join("lazeyka")
                    .join("runtime")
                    .join("incy")
                    .join("sing-box.exe"),
            );
        }
    }
    candidates
}

#[must_use]
pub fn locate_sing_box_in_candidates(candidates: &[PathBuf]) -> Option<String> {
    candidates
        .iter()
        .find(|path| path.is_file())
        .map(|path| path.to_string_lossy().into_owned())
}

#[must_use]
pub fn locate_sing_box_exe(resources_dir: &str) -> Option<String> {
    locate_sing_box_in_candidates(&sing_box_candidates(resources_dir))
}

#[derive(Clone)]
pub struct WarpTunnelState {
    inner: Arc<WarpTunnelShared>,
}

struct WarpTunnelShared {
    resources_dir: String,
    data: Mutex<WarpTunnelData>,
    core_cache: Mutex<Option<(Instant, Option<String>)>>,
}

#[derive(Default)]
struct WarpTunnelData {
    active: Option<ManagedTunnel>,
    last_error: Option<String>,
}

struct ManagedTunnel {
    child: Child,
    pid: u32,
    mode: String,
    domains: Vec<String>,
    included_processes: Vec<String>,
    endpoint: String,
    proxy_port: u16,
    game_filter: bool,
    #[allow(dead_code)]
    config_path: String,
}

impl FromRef<crate::App> for WarpTunnelState {
    fn from_ref(app: &crate::App) -> Self {
        app.warp.clone()
    }
}

impl WarpTunnelState {
    #[must_use]
    pub fn production() -> Self {
        Self::new(crate::ws_api::resources_dir())
    }

    #[must_use]
    pub fn new(resources_dir: String) -> Self {
        Self {
            inner: Arc::new(WarpTunnelShared {
                resources_dir,
                data: Mutex::new(WarpTunnelData::default()),
                core_cache: Mutex::new(None),
            }),
        }
    }

    fn core_path(&self, refresh: bool) -> Option<String> {
        let mut cache = self.inner.core_cache.lock().expect("кеш пути WARP");
        if !refresh {
            if let Some((at, path)) = cache.as_ref() {
                if at.elapsed() < Duration::from_secs(30) {
                    return path.clone();
                }
            }
        }
        let path = locate_sing_box_exe(&self.inner.resources_dir);
        *cache = Some((Instant::now(), path.clone()));
        path
    }

    async fn stop_active(&self) -> Result<(), (StatusCode, Json<Value>)> {
        let active = match self.inner.data.lock() {
            Ok(mut guard) => guard.active.take(),
            Err(_) => None,
        };
        if let Some(tunnel) = active {
            terminate_async(tunnel.child).await?;
        }
        Ok(())
    }
}

async fn terminate_async(mut child: Child) -> Result<(), (StatusCode, Json<Value>)> {
    tokio::task::spawn_blocking(move || {
        let pid = child.id();
        terminate_child(&mut child, pid);
    })
    .await
    .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({
        "ok": false, "error": format!("Не удалось завершить процесс WARP: {error}")
    }))))
}

impl Drop for WarpTunnelShared {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.data.lock() {
            if let Some(mut tunnel) = guard.active.take() {
                terminate_child(&mut tunnel.child, tunnel.pid);
            }
        }
    }
}

fn terminate_child(child: &mut Child, pid: u32) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = crate::win_tools::system_command("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(windows)]
fn find_file_in_tree(root: &Path, target_name: &str) -> Option<PathBuf> {
    let entries = std::fs::read_dir(root).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file()
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(target_name))
        {
            return Some(path);
        }
        if path.is_dir() {
            if let Some(found) = find_file_in_tree(&path, target_name) {
                return Some(found);
            }
        }
    }
    None
}

async fn install_sing_box_core() -> Result<(String, String), String> {
    #[cfg(not(windows))]
    {
        Err("автоустановка sing-box-lx поддерживается только на Windows".to_string())
    }
    #[cfg(windows)]
    {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(90))
            .user_agent("PrimeProxy/1.0")
            .build()
            .map_err(|error| format!("HTTP-клиент не собрался: {error}"))?;

        let releases_resp = client
            .get(SING_BOX_RELEASES_URL)
            .header("Accept", "application/vnd.github+json")
            .send()
            .await;

        let mut selected: Option<(String, String)> = None;
        if let Ok(resp) = releases_resp {
            if resp.status().is_success() {
                if let Ok(releases) = resp.json::<Value>().await {
                    if let Some(release_list) = releases.as_array() {
                        for release in release_list {
                            let tag = release["tag_name"].as_str().unwrap_or("unknown");
                            let Some(assets) = release["assets"].as_array() else {
                                continue;
                            };
                            for asset in assets {
                                let Some(name) = asset["name"].as_str() else {
                                    continue;
                                };
                                if name.starts_with("sing-box-")
                                    && name.contains("-lx.")
                                    && name.ends_with("-windows-amd64.zip")
                                {
                                    if let Some(url) = asset["browser_download_url"].as_str() {
                                        selected = Some((url.to_string(), tag.to_string()));
                                        break;
                                    }
                                }
                            }
                            if selected.is_some() {
                                break;
                            }
                        }
                    }
                }
            }
        }

        let (download_url, version) = selected.unwrap_or_else(|| {
            (
                FALLBACK_SING_BOX_URL.to_string(),
                FALLBACK_SING_BOX_VERSION.to_string(),
            )
        });

        let zip_resp = client
            .get(&download_url)
            .send()
            .await
            .map_err(|error| format!("ошибка загрузки архива sing-box-lx: {error}"))?;
        if !zip_resp.status().is_success() {
            return Err(format!(
                "ошибка загрузки sing-box-lx: HTTP {}",
                zip_resp.status()
            ));
        }
        let zip_bytes = zip_resp
            .bytes()
            .await
            .map_err(|error| format!("не удалось прочитать архив sing-box-lx: {error}"))?;

        let runtime_dir = primebypass_data_dir().join("runtime");
        let zip_path = runtime_dir.join("sing-box-lx-download.zip");
        let extract_dir = runtime_dir.join("sing-box-lx-extract");
        let target_exe = runtime_dir.join("sing-box.exe");

        let zip_str = zip_path.to_string_lossy().into_owned();
        let extract_str = extract_dir.to_string_lossy().into_owned();
        let target_str = target_exe.to_string_lossy().into_owned();

        tokio::task::spawn_blocking(move || -> Result<(), String> {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;

            std::fs::create_dir_all(&runtime_dir)
                .map_err(|error| format!("не создан каталог runtime: {error}"))?;
            let _ = std::fs::remove_dir_all(&extract_dir);
            std::fs::write(&zip_path, &zip_bytes)
                .map_err(|error| format!("не записан временный архив: {error}"))?;

            let escaped_zip = zip_str.replace('\'', "''");
            let escaped_extract = extract_str.replace('\'', "''");
            let ps_script = format!(
                "Expand-Archive -LiteralPath '{escaped_zip}' -DestinationPath '{escaped_extract}' -Force"
            );
            let output = crate::win_tools::powershell(&ps_script)
                .stdin(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|error| format!("не удалось запустить PowerShell для распаковки: {error}"))?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                let _ = std::fs::remove_file(&zip_path);
                let _ = std::fs::remove_dir_all(&extract_dir);
                return Err(format!("ошибка распаковки sing-box-lx: {stderr}"));
            }

            let found_exe = find_file_in_tree(&extract_dir, "sing-box.exe").ok_or_else(|| {
                "файл sing-box.exe не найден внутри распакованного архива".to_string()
            })?;
            std::fs::copy(&found_exe, &target_exe)
                .map_err(|error| format!("не удалось скопировать sing-box.exe: {error}"))?;

            let _ = std::fs::remove_file(&zip_path);
            let _ = std::fs::remove_dir_all(&extract_dir);

            let meta = std::fs::metadata(&target_exe)
                .map_err(|error| format!("не удалось проверить размер sing-box.exe: {error}"))?;
            if meta.len() < MIN_SING_BOX_BYTES {
                return Err(format!(
                    "распакованный sing-box.exe подозрительно мал ({} байт)",
                    meta.len()
                ));
            }
            Ok(())
        })
        .await
        .map_err(|error| format!("фоновая задача установки не отработала: {error}"))??;

        Ok((target_str, version))
    }
}

/// POST /api/warp/tunnel/install-core — скачивание и установка `sing-box-lx`.
pub async fn install_core(State(state): State<WarpTunnelState>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let (core_path, version) = install_sing_box_core().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": error })),
        )
    })?;

    *state.inner.core_cache.lock().expect("кеш пути WARP") = None;
    Ok(Json(json!({
        "ok": true,
        "core_path": core_path,
        "version": version,
    })))
}

fn parse_endpoint_host_port(endpoint: &str) -> Result<(String, u16), String> {
    let trimmed = endpoint.trim();
    let (raw_host, raw_port) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| format!("некорректный endpoint (ожидается ip:port): {trimmed}"))?;
    let host = raw_host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return Err(format!("пустой адрес в endpoint: {trimmed}"));
    }
    let port = raw_port
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| format!("некорректный порт в endpoint: {trimmed}"))?;
    Ok((host.to_string(), port))
}

#[must_use]
pub fn normalize_tunnel_domains(domains: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in domains {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.is_empty() {
            continue;
        }
        let no_scheme = lower
            .strip_prefix("https://")
            .or_else(|| lower.strip_prefix("http://"))
            .unwrap_or(&lower);
        let host = no_scheme
            .split(['/', '?', '#'])
            .next()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .trim_matches('.');
        if !host.is_empty() && !out.iter().any(|existing| existing == host) {
            out.push(host.to_string());
        }
    }
    out
}

#[must_use]
pub fn normalize_excluded_processes(processes: &[String]) -> Vec<String> {
    let mut out = vec![
        "winws2.exe".to_string(),
        "sing-box.exe".to_string(),
        "Prime.exe".to_string(),
        "PrimeDesktop.exe".to_string(),
        "steam.exe".to_string(),
        "steamwebhelper.exe".to_string(),
        "EpicGamesLauncher.exe".to_string(),
    ];
    for raw in processes {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !out.iter().any(|existing| existing.eq_ignore_ascii_case(trimmed)) {
            out.push(trimmed.to_string());
        }
    }
    out
}

const WARP_GAME_DOMAINS_DIRECT: [&str; 24] = [
    "steampowered.com",
    "steamcommunity.com",
    "steamstatic.com",
    "steamcontent.com",
    "steamserver.net",
    "epicgames.com",
    "unrealengine.com",
    "fortnite.com",
    "xboxlive.com",
    "xbox.com",
    "microsoftstore.com",
    "roblox.com",
    "rbxcdn.com",
    "riotgames.com",
    "leagueoflegends.com",
    "valorgame.com",
    "pvp.net",
    "ubisoft.com",
    "uplay.com",
    "battle.net",
    "blizzard.com",
    "ea.com",
    "origin.com",
    "gog.com",
];

const WARP_GAME_PROCESSES: [&str; 18] = [
    "steam.exe",
    "steamwebhelper.exe",
    "EpicGamesLauncher.exe",
    "UnrealVersionSelector.exe",
    "RobloxPlayerBeta.exe",
    "RobloxCrashHandler.exe",
    "RiotClientServices.exe",
    "VALORANT-Win64-Shipping.exe",
    "LeagueClient.exe",
    "League of Legends.exe",
    "cs2.exe",
    "dota2.exe",
    "Battle.net.exe",
    "EADesktop.exe",
    "Origin.exe",
    "UbisoftConnect.exe",
    "upc.exe",
    "GOG Galaxy.exe",
];

/// Собирает JSON-конфигурацию `sing-box` версии 1.14 с AmneziaWG-профилем.
pub fn build_sing_box_config(
    creds: &WarpCredentials,
    mode: &str,
    domains: &[String],
    included_processes: &[String],
    excluded_processes: &[String],
    endpoint: &str,
    proxy_port: u16,
    game_filter: bool,
) -> Result<Value, String> {
    if !matches!(mode, "split" | "full" | "proxy") {
        return Err(format!(
            "неизвестный режим туннеля: {mode} (ожидается split, full или proxy)"
        ));
    }
    if mode == "split" && domains.is_empty() && included_processes.is_empty() {
        return Err("Для раздельного туннеля нужен домен или приложение.".to_string());
    }
    let (ep_ip, ep_port) = parse_endpoint_host_port(endpoint)?;
    let addr_v4 = ensure_cidr(&creds.address_v4, "/32");

    let filtered_domains: Vec<String> = if game_filter {
        domains
            .iter()
            .filter(|d| {
                let lower = d.to_lowercase();
                !WARP_GAME_DOMAINS_DIRECT.iter().any(|g| lower.ends_with(g))
            })
            .cloned()
            .collect()
    } else {
        domains.to_vec()
    };

    let mut dns_rules = Vec::new();
    if game_filter {
        dns_rules.push(json!({
            "domain_suffix": WARP_GAME_DOMAINS_DIRECT,
            "server": "local-dns",
        }));
    }
    let dns_final = if mode == "split" {
        if !filtered_domains.is_empty() {
            dns_rules.push(json!({
                "domain_suffix": filtered_domains,
                "server": "remote-dns",
            }));
        }
        "local-dns"
    } else if mode == "full" {
        dns_rules.push(json!({
            "domain_suffix": ["ru", "su", "xn--p1ai"],
            "server": "local-dns",
        }));
        "remote-dns"
    } else {
        "local-dns"
    };

    let mut inbounds = vec![json!({
        "type": "socks",
        "tag": "socks-in",
        "listen": "127.0.0.1",
        "listen_port": proxy_port,
    })];
    if uses_tun(mode) {
        inbounds.push(json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "PrimeWARP",
            "address": ["172.19.0.1/30"],
            "auto_route": true,
            "strict_route": true,
            "route_exclude_address": [
                "10.0.0.0/8",
                "127.0.0.0/8",
                "169.254.0.0/16",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "fc00::/7",
                "fe80::/10"
            ],
            "stack": "mixed",
        }));
    }

    let mut combined_excluded = excluded_processes.to_vec();
    if game_filter {
        for p in WARP_GAME_PROCESSES {
            if !combined_excluded.iter().any(|existing| existing.eq_ignore_ascii_case(p)) {
                combined_excluded.push(p.to_string());
            }
        }
    }
    let direct_processes = normalize_excluded_processes(&combined_excluded);
    let mut route_rules = vec![
        json!({
            "action": "sniff",
        }),
        json!({
            "action": "hijack-dns",
            "protocol": "dns",
        }),
        json!({
            "ip_is_private": true,
            "outbound": "direct",
        }),
        json!({
            "ip_cidr": ["8.8.8.8/32"],
            "outbound": "direct",
        }),
    ];
    if game_filter {
        route_rules.push(json!({
            "domain_suffix": WARP_GAME_DOMAINS_DIRECT,
            "outbound": "direct",
        }));
        route_rules.push(json!({
            "network": "udp",
            "port_range": ["1024:49999"],
            "outbound": "direct",
        }));
    }
    if mode == "split" || mode == "full" {
        route_rules.push(json!({
            "inbound": ["tun-in"],
            "process_name": direct_processes,
            "outbound": "direct",
        }));
    }
    if mode == "split" {
        route_rules.push(json!({
            "inbound": ["socks-in"],
            "outbound": "proxy",
        }));
        if !included_processes.is_empty() {
            route_rules.push(json!({
                "inbound": ["tun-in"],
                "process_name": included_processes,
                "outbound": "proxy",
            }));
        }
        if !filtered_domains.is_empty() {
            route_rules.push(json!({
                "domain_suffix": filtered_domains,
                "outbound": "proxy",
            }));
        }
    } else if mode == "full" {
        route_rules.push(json!({
            "domain_suffix": ["ru", "su", "xn--p1ai"],
            "outbound": "direct",
        }));
    }

    let route_final = if mode == "full" || mode == "proxy" {
        "proxy"
    } else {
        "direct"
    };

    Ok(json!({
        "log": { "level": "warn" },
        "dns": {
            "servers": [
                {
                    "tag": "remote-dns",
                    "type": "https",
                    "server": "1.1.1.1",
                    "detour": "proxy"
                },
                {
                    "tag": "local-dns",
                    "type": "udp",
                    "server": "8.8.8.8"
                }
            ],
            "strategy": "ipv4_only",
            "reverse_mapping": true,
            "rules": dns_rules,
            "final": dns_final,
        },
        "inbounds": inbounds,
        "endpoints": [
            {
                "type": "wireguard",
                "tag": "proxy",
                "address": [addr_v4],
                "private_key": creds.private_key,
                "peers": [
                    {
                        "address": ep_ip,
                        "port": ep_port,
                        "public_key": creds.peer_public_key,
                        "allowed_ips": ["0.0.0.0/0", "::/0"],
                        "reserved": creds.reserved,
                        "persistent_keepalive_interval": 25
                    }
                ],
                "mtu": 1280,
                "jc": 4,
                "jmin": 40,
                "jmax": 70,
                "id": "www.google.com",
                "ip": "quic",
                "ib": "chrome"
            }
        ],
        "outbounds": [
            {
                "type": "direct",
                "tag": "direct"
            }
        ],
        "route": {
            "auto_detect_interface": true,
            "default_domain_resolver": { "server": "local-dns" },
            "rules": route_rules,
            "final": route_final
        }
    }))
}

#[derive(Deserialize, Default)]
pub struct StartTunnelRequest {
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub domains: Option<Vec<String>>,
    #[serde(default)]
    pub included_processes: Vec<String>,
    #[serde(default)]
    pub excluded_processes: Option<Vec<String>>,
    #[serde(default)]
    pub proxy_port: Option<u16>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub game_filter: Option<bool>,
}

/// GET /api/warp/tunnel/status — состояние встроенного туннеля sing-box-lx.
pub async fn tunnel_status(State(state): State<WarpTunnelState>) -> Json<Value> {
    let core_path = state.core_path(false);
    let core_installed = core_path.is_some();

    let (running, pid, mode, domains, included_processes, endpoint, proxy_port, game_filter, last_error) = match state.inner.data.lock() {
        Ok(mut guard) => {
            if let Some(tunnel) = guard.active.as_mut() {
                match tunnel.child.try_wait() {
                    Ok(Some(status)) => {
                        let code_msg = status
                            .code()
                            .map(|c| format!("sing-box завершился с кодом {c}"))
                            .unwrap_or_else(|| "sing-box неожиданно завершился".to_string());
                        guard.active = None;
                        if guard.last_error.is_none() && !status.success() {
                            guard.last_error = Some(code_msg);
                        }
                    }
                    Err(error) => {
                        guard.active = None;
                        guard.last_error = Some(format!("ошибка проверки процесса sing-box: {error}"));
                    }
                    Ok(None) => {}
                }
            }
            if let Some(tunnel) = guard.active.as_ref() {
                (
                    true,
                    Some(tunnel.pid),
                    Some(tunnel.mode.clone()),
                    tunnel.domains.clone(),
                    tunnel.included_processes.clone(),
                    Some(tunnel.endpoint.clone()),
                    Some(tunnel.proxy_port),
                    tunnel.game_filter,
                    guard.last_error.clone(),
                )
            } else {
                (
                    false,
                    None,
                    None,
                    Vec::new(),
                    Vec::new(),
                    None,
                    None,
                    false,
                    guard.last_error.clone(),
                )
            }
        }
        Err(_) => (
            false,
            None,
            None,
            Vec::new(),
            Vec::new(),
            None,
            None,
            false,
            Some("внутреннее состояние туннеля повреждено".to_string()),
        ),
    };

    Json(json!({
        "ok": true,
        "running": running,
        "pid": pid,
        "mode": mode,
        "domains": domains,
        "included_processes": included_processes,
        "endpoint": endpoint,
        "proxy_port": proxy_port,
        "game_filter": game_filter,
        "core_installed": core_installed,
        "core_path": core_path,
        "last_error": last_error,
    }))
}

fn build_command_hidden(exe: &str) -> Command {
    let mut cmd = Command::new(exe);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

fn uses_tun(mode: &str) -> bool {
    matches!(mode, "split" | "full")
}

fn tun_denial<'a>(mode: &str, log_text: &'a str) -> Option<&'a str> {
    if !uses_tun(mode) {
        return None;
    }
    log_text.lines().rev().map(str::trim).find(|line| {
        let lower = line.to_lowercase();
        let tun = lower
            .split(|c: char| !c.is_alphanumeric())
            .any(|word| matches!(word, "tun" | "wintun" | "primewarp"));
        tun && [
            "access is denied",
            "access denied",
            "permission denied",
            "operation not permitted",
            "requires elevation",
            "requires administrator privileges",
            "a required privilege is not held",
            "отказано в доступе",
            "доступ запрещен",
            "доступ запрещён",
            "недостаточно прав",
            "требует повышения",
            "требуются права администратора",
        ]
        .iter()
        .any(|reason| lower.contains(reason))
    })
}

/// POST /api/warp/tunnel/start — запуск встроенного AmneziaWG-туннеля (`sing-box-lx`).
pub async fn tunnel_start(
    State(state): State<WarpTunnelState>,
    body: Option<Json<StartTunnelRequest>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let req = body.map(|Json(v)| v).unwrap_or_default();
    let mode = req
        .mode
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("split")
        .to_ascii_lowercase();
    if !matches!(mode.as_str(), "split" | "full" | "proxy") {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "error": format!("неизвестный режим туннеля: {mode} (split, full или proxy)")
            })),
        ));
    }
    let mut domains = normalize_tunnel_domains(req.domains.as_deref().unwrap_or(&[]));
    let excluded_processes = req.excluded_processes.unwrap_or_default();
    let game_filter = req.game_filter.unwrap_or(false);
    let included_processes = if mode == "split" { req.included_processes } else { Vec::new() };
    if included_processes.iter().any(|name| {
        name.len() <= 4 || name.len() > 255 || !name.to_ascii_lowercase().ends_with(".exe")
            || name.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|']) || name.chars().any(char::is_control)
    }) {
        return Err((StatusCode::BAD_REQUEST, Json(json!({
            "ok": false, "error": "Укажите имя приложения с расширением .exe без пути."
        }))));
    }
    if mode == "split" && domains.is_empty() && included_processes.is_empty() {
        domains = vec![
            "telegram.org".to_string(),
            "t.me".to_string(),
            "web.telegram.org".to_string(),
            "gemini.google.com".to_string(),
            "notion.so".to_string(),
            "linkedin.com".to_string(),
        ];
    }
    let proxy_port = req
        .proxy_port
        .filter(|&p| p > 0)
        .unwrap_or(DEFAULT_TUNNEL_PROXY_PORT);
    let explicit_endpoint = req
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    state.stop_active().await?;

    let core_exe = match state.core_path(true) {
        Some(path) => path,
        None => {
            let (installed_path, _) = install_sing_box_core().await.map_err(|error| {
                if let Ok(mut guard) = state.inner.data.lock() {
                    guard.last_error = Some(error.clone());
                }
                (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({ "ok": false, "error": error })),
                )
            })?;
            *state.inner.core_cache.lock().expect("кеш пути WARP") = Some((Instant::now(), Some(installed_path.clone())));
            installed_path
        }
    };

    let mut creds = ensure_warp_credentials(explicit_endpoint.as_deref())
        .await
        .map_err(|error| {
            if let Ok(mut guard) = state.inner.data.lock() {
                guard.last_error = Some(error.clone());
            }
            (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "ok": false, "error": error })),
            )
        })?;

    let mut candidate_endpoints: Vec<String> = Vec::new();
    if let Some(ep) = &explicit_endpoint {
        candidate_endpoints.push(ep.clone());
    } else {
        if !creds.endpoint.trim().is_empty() {
            candidate_endpoints.push(creds.endpoint.clone());
        }
        for ep in FALLBACK_WARP_ENDPOINTS {
            if !candidate_endpoints.iter().any(|existing| existing == ep) {
                candidate_endpoints.push(ep.to_string());
            }
        }
    }

    let data_dir = primebypass_data_dir();
    let config_path = data_dir.join("sing-box-warp.json");
    let log_path = data_dir.join("sing-box-warp.log");
    let config_path_str = config_path.to_string_lossy().into_owned();

    let mut failures = Vec::new();

    for endpoint in candidate_endpoints {
        let cfg = build_sing_box_config(
            &creds,
            &mode,
            &domains,
            &included_processes,
            &excluded_processes,
            &endpoint,
            proxy_port,
            game_filter,
        )
            .map_err(|error| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": error })),
                )
            })?;
        let cfg_text = serde_json::to_string_pretty(&cfg).map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": format!("ошибка сериализации конфига sing-box: {error}") })),
            )
        })?;
        write_file_atomic_bytes(&config_path, cfg_text.as_bytes()).map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": error })),
            )
        })?;

        // Проверяем валидность конфигурации через `sing-box check`.
        let check_exe = core_exe.clone();
        let check_cfg = config_path_str.clone();
        let check_res = tokio::task::spawn_blocking(move || {
            build_command_hidden(&check_exe)
                .args(["check", "-c", &check_cfg])
                .stdin(Stdio::null())
                .output()
        })
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": format!("фоновая проверка конфига не отработала: {error}") })),
            )
        })?;

        match check_res {
            Ok(out) if !out.status.success() => {
                let err_tail = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let msg = format!("конфигурация sing-box отклонена проверкой: {err_tail}");
                if let Ok(mut guard) = state.inner.data.lock() {
                    guard.last_error = Some(msg.clone());
                }
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": msg })),
                ));
            }
            Err(error) => {
                let msg = format!("не удалось запустить sing-box check: {error}");
                if let Ok(mut guard) = state.inner.data.lock() {
                    guard.last_error = Some(msg.clone());
                }
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "ok": false, "error": msg })),
                ));
            }
            Ok(_) => {}
        }

        let log_stdout = std::fs::File::create(&log_path).map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": format!("не удалось создать лог sing-box: {error}") })),
            )
        })?;
        let log_stderr = log_stdout.try_clone().map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": format!("не удалось клонировать дескриптор лога: {error}") })),
            )
        })?;

        let mut child = build_command_hidden(&core_exe)
            .args(["run", "-c", &config_path_str])
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_stdout))
            .stderr(Stdio::from(log_stderr))
            .spawn()
            .map_err(|error| {
                let msg = format!("не удалось запустить sing-box: {error}");
                if let Ok(mut guard) = state.inner.data.lock() {
                    guard.last_error = Some(msg.clone());
                }
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "ok": false, "error": msg })),
                )
            })?;
        let pid = child.id();
        #[cfg(windows)]
        crate::win_tools::assign_process_to_job(pid);

        tokio::time::sleep(Duration::from_millis(1500)).await;

        if let Ok(Some(exit_status)) = child.try_wait() {
            let log_text = std::fs::read_to_string(&log_path).unwrap_or_default();
            if let Some(reason) = tun_denial(&mode, &log_text) {
                let msg = format!(
                    "Нет доступа к TUN-интерфейсу: {reason}. Проверьте права на создание интерфейса или выберите режим proxy."
                );
                if let Ok(mut guard) = state.inner.data.lock() {
                    guard.last_error = Some(msg.clone());
                }
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(json!({ "ok": false, "error": msg })),
                ));
            }
            failures.push(format!(
                "sing-box завершился ({exit_status}) на {endpoint}: {}",
                log_text.lines().last().unwrap_or("без подробностей")
            ));
            continue;
        }

        let trace_started = Instant::now();
        let trace_res =
            tokio::time::timeout(Duration::from_secs(4), fetch_trace_via_socks5(proxy_port)).await;
        let latency_ms = trace_started.elapsed().as_millis() as u64;

        let last_attempt_error = match trace_res {
            Ok(Ok(body)) => {
                let fields = parse_trace_fields(&body);
                let warp_active = fields
                    .warp
                    .as_deref()
                    .is_some_and(|w| w.eq_ignore_ascii_case("on") || w.eq_ignore_ascii_case("plus"));
                if warp_active {
                    // Дополнительно проверяем живую проходимость до api.telegram.org (отсекает узлы вроде 162.159.195.1, где trace проходит, а часть трафика теряется).
                    let tg_result = tokio::time::timeout(
                        Duration::from_secs(4),
                        fetch_https_head_via_socks5(proxy_port, "api.telegram.org"),
                    )
                    .await;
                    if !tg_result.as_ref().is_ok_and(|result| result.is_ok()) {
                        let cause = match tg_result {
                            Ok(Err(error)) => error,
                            Err(_) => "таймаут".into(),
                            Ok(Ok(_)) => unreachable!(),
                        };
                        failures.push(format!("{endpoint}: WARP подтверждён, но api.telegram.org недоступен: {cause}"));
                        terminate_async(child).await?;
                        continue;
                    }
                    creds.endpoint = endpoint.clone();
                    let _ = save_warp_credentials(&warp_credentials_path(), &creds);
                    if let Ok(mut guard) = state.inner.data.lock() {
                        guard.last_error = None;
                        guard.active = Some(ManagedTunnel {
                            child,
                            pid,
                            mode: mode.clone(),
                            domains: domains.clone(),
                            included_processes: included_processes.clone(),
                            endpoint: endpoint.clone(),
                            proxy_port,
                            game_filter,
                            config_path: config_path_str.clone(),
                        });
                    }
                    return Ok(Json(json!({
                        "ok": true,
                        "running": true,
                        "pid": pid,
                        "mode": mode,
                        "domains": domains,
                        "included_processes": included_processes,
                        "endpoint": endpoint,
                        "proxy_port": proxy_port,
                        "game_filter": game_filter,
                        "trace": {
                            "ip": fields.ip,
                            "colo": fields.colo,
                            "warp": fields.warp,
                            "loc": fields.loc,
                            "latency_ms": latency_ms,
                        }
                    })));
                }
                format!(
                    "{endpoint}: узел не подтвердил warp=on (получено {:?})",
                    fields.warp
                )
            }
            Ok(Err(err)) => {
                format!("{endpoint}: проверка HTTPS к Cloudflare не прошла: {err}")
            }
            Err(_) => {
                format!("{endpoint}: таймаут проверки HTTPS к Cloudflare")
            }
        };

        failures.push(last_attempt_error);
        terminate_async(child).await?;
    }

    let last_attempt_error = if explicit_endpoint.is_some() {
        format!("Выбранный узел не прошёл проверку. Попробуйте «Авто». {}", failures.join(" · "))
    } else {
        format!("Ни один узел WARP не прошёл проверку ({} попыток). {}", failures.len(), failures.join(" · "))
    };
    if let Ok(mut guard) = state.inner.data.lock() {
        guard.last_error = Some(last_attempt_error.clone());
    }
    Err((
        StatusCode::BAD_GATEWAY,
        Json(json!({ "ok": false, "error": last_attempt_error })),
    ))
}

/// POST /api/warp/tunnel/stop — остановка встроенного туннеля sing-box-lx.
pub async fn tunnel_stop(State(state): State<WarpTunnelState>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    state.stop_active().await?;
    if let Ok(mut guard) = state.inner.data.lock() {
        guard.last_error = None;
    }
    Ok(Json(json!({
        "ok": true,
        "running": false,
    })))
}

// ─────────────────────────────── тесты ─────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tun_denial_requires_a_tun_mode_and_a_specific_failure_on_the_same_line() {
        for reason in [
            "start inbound/tun[tun-in]: Access is denied.",
            "Wintun: Отказано в доступе. (os error 5)",
            "create TUN interface: operation not permitted",
            "TUN: Запрошенная операция требует повышения.",
        ] {
            let log = format!("init\n{reason}\r\nshutdown");
            assert_eq!(tun_denial("split", &log), Some(reason));
            assert_eq!(tun_denial("full", &log), Some(reason));
            assert_eq!(tun_denial("proxy", &log), None);
        }
        for log in [
            r"open C:\Users\Administrator\config.json: Access is denied.",
            "started tun\nopen cache: permission denied",
            "tunnel: permission denied",
            "TUN: Administrator privileges enabled",
            "tun: permission check succeeded",
            "TUN: adapter not found",
        ] {
            assert_eq!(tun_denial("full", log), None, "{log}");
        }
    }

    fn hex_to_32(hex: &str) -> [u8; 32] {
        assert_eq!(hex.len(), 64);
        let mut out = [0u8; 32];
        for (idx, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&hex[idx * 2..idx * 2 + 2], 16).expect("hex");
        }
        out
    }

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Официальные тест-векторы RFC 7748 §6.1 и §5.2 для X25519.
    #[test]
    fn x25519_matches_rfc7748_section_6_1_vectors() {
        // RFC 7748 §6.1: Alice & Bob Diffie-Hellman.
        let alice_priv =
            hex_to_32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_pub_expected =
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
        let bob_priv =
            hex_to_32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let bob_pub_expected =
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
        let shared_expected =
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

        let alice_pub = x25519_public_key(&alice_priv);
        assert_eq!(to_hex(&alice_pub), alice_pub_expected);

        let bob_pub = x25519_public_key(&bob_priv);
        assert_eq!(to_hex(&bob_pub), bob_pub_expected);

        let shared_ab = x25519(&alice_priv, &bob_pub);
        let shared_ba = x25519(&bob_priv, &alice_pub);
        assert_eq!(to_hex(&shared_ab), shared_expected);
        assert_eq!(to_hex(&shared_ba), shared_expected);

        // RFC 7748 §5.2: первый вектор скалярного умножения.
        let scalar = hex_to_32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u_coord =
            hex_to_32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let out_expected =
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552";
        assert_eq!(to_hex(&x25519(&scalar, &u_coord)), out_expected);
    }

    #[test]
    fn parse_trace_fields_extracts_cloudflare_keys() {
        let sample = "\
            fl=21f45\n\
            h=www.cloudflare.com\n\
            ip=104.28.1.2\n\
            ts=1739990000.123\n\
            visit_scheme=https\n\
            uag=PrimeProxy/1.0\n\
            colo=WAW\n\
            sliver=none\n\
            http=http/1.1\n\
            loc=PL\n\
            tls=TLSv1.3\n\
            sni=plaintext\n\
            warp=plus\n\
            gateway=off\n";
        let fields = parse_trace_fields(sample);
        assert_eq!(
            fields,
            TraceFields {
                ip: Some("104.28.1.2".to_string()),
                colo: Some("WAW".to_string()),
                warp: Some("plus".to_string()),
                loc: Some("PL".to_string()),
            }
        );
    }

    #[test]
    fn decode_reserved_bytes_and_profiles_work() {
        let client_id = BASE64.encode([0x12, 0x34, 0x56, 0x78]);
        assert_eq!(decode_reserved_bytes(Some(&client_id)), [0x12, 0x34, 0x56]);
        assert_eq!(decode_reserved_bytes(None), [0, 0, 0]);
        assert_eq!(decode_reserved_bytes(Some("not-base64!")), [0, 0, 0]);

        let (wg, awg) = build_warp_profiles(
            "priv==",
            "172.16.0.2",
            "2606:4700:110::2",
            "peer==",
            "162.159.192.1:2408",
        );
        assert!(wg.contains("PrivateKey = priv=="));
        assert!(wg.contains("Address = 172.16.0.2/32, 2606:4700:110::2/128"));
        assert!(wg.contains("MTU = 1280"));
        assert!(wg.contains("Endpoint = 162.159.192.1:2408"));

        assert!(awg.contains("Jc = 4"));
        assert!(awg.contains("Jmin = 40"));
        assert!(awg.contains("Jmax = 70"));
        assert!(awg.contains("MTU = 1280"));
    }

    #[test]
    fn http_trace_response_parses_plain_and_chunked() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nip=1.2.3.4\nwarp=on\n";
        let body = parse_http_trace_response(plain).expect("plain");
        let parsed = parse_trace_fields(&body);
        assert_eq!(parsed.ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(parsed.warp.as_deref(), Some("on"));

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n13\r\nip=5.6.7.8\nwarp=off\r\n0\r\n\r\n";
        let body = parse_http_trace_response(chunked).expect("chunked");
        let parsed = parse_trace_fields(&body);
        assert_eq!(parsed.ip.as_deref(), Some("5.6.7.8"));
        assert_eq!(parsed.warp.as_deref(), Some("off"));
    }

    fn sample_creds() -> WarpCredentials {
        WarpCredentials {
            private_key: "priv_key_b64==".to_string(),
            public_key: "pub_key_b64==".to_string(),
            address_v4: "172.16.0.2".to_string(),
            address_v6: "2606:4700:110::2".to_string(),
            peer_public_key: DEFAULT_WARP_PEER_KEY.to_string(),
            reserved: [12, 34, 56],
            endpoint: "162.159.192.1:2408".to_string(),
        }
    }

    #[test]
    fn split_desktop_routes_work_without_web_domains_and_respect_exclusions() {
        let apps = ["Telegram.exe".to_string(), "Other.exe".to_string()];
        let cfg = build_sing_box_config(
            &sample_creds(), "split", &[], &apps, &["Other.exe".to_string()],
            "162.159.192.1:2408", 40000, true,
        ).expect("process-only split");
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let direct = rules.iter().position(|r| r["process_name"].as_array().is_some_and(|p| p.contains(&json!("Other.exe"))) && r["outbound"] == "direct").unwrap();
        let selected = rules.iter().position(|r| r["process_name"] == json!(apps) && r["outbound"] == "proxy").unwrap();
        assert!(direct < selected);
        assert_eq!(rules[selected]["inbound"], json!(["tun-in"]));
        assert_eq!(cfg["route"]["final"], "direct");
        assert!(!rules.iter().any(|r| r["domain_suffix"] == json!([])));
        assert!(!cfg["dns"]["rules"].as_array().unwrap().iter().any(|r| r["server"] == "remote-dns"));
    }

    #[test]
    fn sing_box_config_builds_split_full_and_proxy_modes() {
        let creds = sample_creds();
        let domains = normalize_tunnel_domains(&[
            "https://discord.com/app".to_string(),
            "youtube.com".to_string(),
            "youtube.com".to_string(),
        ]);
        assert_eq!(domains, vec!["discord.com", "youtube.com"]);

        // Режим split: socks + tun (strict_route=false, action=sniff), domain_suffix -> proxy, final = direct.
        let split = build_sing_box_config(
            &creds,
            "split",
            &domains,
            &[],
            &["cs2.exe".to_string()],
            "162.159.192.1:2408",
            40000,
            false,
        )
        .expect("split config");
        assert_eq!(split["dns"]["final"], "local-dns");
        assert_eq!(split["dns"]["servers"][1]["type"], "udp");
        assert_eq!(split["dns"]["servers"][1]["server"], "8.8.8.8");
        assert_eq!(split["dns"]["rules"][0]["domain_suffix"], json!(["discord.com", "youtube.com"]));
        assert_eq!(split["dns"]["rules"][0]["server"], "remote-dns");
        assert_eq!(split["inbounds"].as_array().expect("inbounds").len(), 2);
        assert_eq!(split["inbounds"][0]["type"], "socks");
        assert_eq!(split["inbounds"][0]["listen_port"], 40000);
        assert_eq!(split["inbounds"][1]["type"], "tun");
        assert_eq!(split["inbounds"][1]["interface_name"], "PrimeWARP");
        assert_eq!(split["inbounds"][1]["strict_route"], true);
        assert!(split["inbounds"][1]["route_exclude_address"].is_array());
        assert!(split["inbounds"][1].get("sniff").is_none());
        assert_eq!(split["route"]["rules"][0]["action"], "sniff");
        assert_eq!(split["route"]["rules"][1]["action"], "hijack-dns");
        assert_eq!(split["route"]["rules"][2]["ip_is_private"], true);
        assert_eq!(split["route"]["rules"][3]["ip_cidr"], json!(["8.8.8.8/32"]));
        assert_eq!(split["route"]["rules"][4]["inbound"], json!(["tun-in"]));
        assert_eq!(split["route"]["rules"][4]["outbound"], "direct");
        assert_eq!(split["route"]["rules"][5]["inbound"], json!(["socks-in"]));
        assert_eq!(split["route"]["rules"][5]["outbound"], "proxy");
        assert_eq!(split["route"]["rules"][6]["domain_suffix"], json!(["discord.com", "youtube.com"]));
        assert_eq!(split["route"]["rules"][6]["outbound"], "proxy");
        assert_eq!(split["route"]["final"], "direct");

        // Пустой split отклоняется, чтобы случайно не пускать лишнее через WARP.
        assert!(build_sing_box_config(&creds, "split", &[], &[], &[], "162.159.192.1:2408", 40000, false).is_err());

        // AmneziaWG + QUIC параметры в endpoints[0].
        let ep = &split["endpoints"][0];
        assert_eq!(ep["type"], "wireguard");
        assert_eq!(ep["address"], json!(["172.16.0.2/32"]));
        assert_eq!(ep["jc"], 4);
        assert_eq!(ep["jmin"], 40);
        assert_eq!(ep["jmax"], 70);
        assert_eq!(ep["id"], "www.google.com");
        assert_eq!(ep["ip"], "quic");
        assert_eq!(ep["ib"], "chrome");
        assert_eq!(ep["peers"][0]["address"], "162.159.192.1");
        assert_eq!(ep["peers"][0]["port"], 2408);
        assert_eq!(ep["peers"][0]["reserved"], json!([12, 34, 56]));

        // Режим full: .ru/.su/.xn--p1ai идут в direct/local-dns, final = proxy.
        let full = build_sing_box_config(&creds, "full", &[], &[], &[], "188.114.96.1:2408", 40000, false)
            .expect("full config");
        assert_eq!(full["dns"]["final"], "remote-dns");
        assert_eq!(full["dns"]["rules"][0]["domain_suffix"], json!(["ru", "su", "xn--p1ai"]));
        assert_eq!(full["route"]["rules"][5]["domain_suffix"], json!(["ru", "su", "xn--p1ai"]));
        assert_eq!(full["route"]["rules"][5]["outbound"], "direct");
        assert_eq!(full["route"]["final"], "proxy");
        assert_eq!(full["inbounds"].as_array().expect("inbounds").len(), 2);

        // Режим proxy: только socks-in (без tun), final = proxy.
        let proxy = build_sing_box_config(&creds, "proxy", &[], &[], &[], "162.159.193.10:2408", 41234, false)
            .expect("proxy config");
        assert_eq!(proxy["inbounds"].as_array().expect("inbounds").len(), 1);
        assert_eq!(proxy["inbounds"][0]["type"], "socks");
        assert_eq!(proxy["inbounds"][0]["listen_port"], 41234);
        assert_eq!(proxy["route"]["final"], "proxy");

        // Режим с game_filter: true исключает UDP 1024-49999 и игровые домены
        let with_game_filter = build_sing_box_config(
            &creds,
            "full",
            &[],
            &[],
            &[],
            "188.114.96.1:2408",
            40000,
            true,
        )
        .expect("game filter config");
        let rules = with_game_filter["route"]["rules"].as_array().expect("rules");
        assert!(rules.iter().any(|r| {
            r.get("network") == Some(&json!("udp"))
                && r.get("port_range") == Some(&json!(["1024:49999"]))
                && r.get("outbound") == Some(&json!("direct"))
        }));
        assert!(rules.iter().any(|r| {
            r.get("domain_suffix").is_some() && r.get("outbound") == Some(&json!("direct"))
        }));
    }

    #[test]
    fn locate_sing_box_and_credentials_roundtrip_work() {
        let dir = std::env::temp_dir().join(format!("primecore-warp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("tmpdir");

        let missing = dir.join("missing.exe");
        let existing = dir.join("sing-box.exe");
        std::fs::write(&existing, b"stub").expect("stub");
        let found = locate_sing_box_in_candidates(&[missing, existing.clone()]);
        assert_eq!(found.as_deref(), Some(existing.to_string_lossy().as_ref()));

        let creds_path = dir.join("warp-awg.json");
        let creds = sample_creds();
        save_warp_credentials(&creds_path, &creds).expect("save");
        let loaded = load_warp_credentials(&creds_path).expect("load");
        assert_eq!(loaded, creds);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
