//! HTTP-дверь Rust-ядра для Linux/Docker (axum). Чистая логика крейтов
//! primecore-* выставляется наружу без стороннего состояния: сравнение
//! версий, сводка hosts, применение заплатки, проверка списка выпуска.
//! Живой чек выпуска (Forgejo+зеркала) идёт через resolver-гонку — HTTP
//! руки ставит reqwest::blocking внутри tokio::task::spawn_blocking.

use std::sync::Arc;
use std::time::Duration;

mod check_api;
mod dns_api;
mod dns_extra_api;
mod fakes_api;
mod hosts_file_api;
mod log_analyzer_api;
mod tg_api;
mod tg_firewall;
mod tg_mtproto;
pub mod system_api;
pub mod warp_api;
#[cfg(windows)]
mod dns_windows;
#[cfg(windows)]
mod win_tools;
mod ws_api;

use axum::extract::rejection::JsonRejection;
use axum::extract::Query;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};

use primecore_manifest::{self as manifest, Manifest, ManifestError};
use primecore_release as release;
use primecore_versions as versions;

const DEFAULT_PORT: u16 = 7290;

#[derive(Clone)]
struct App {
    ws: ws_api::WsState,
    check: check_api::CheckState,
    dns_extra: dns_extra_api::DnsExtraState,
    tg: tg_api::TgState,
    warp: warp_api::WarpTunnelState,
}

impl App {
    /// Живое состояние всех вкладок. Тесты отдельных вкладок строят `App`
    /// отсюда (struct update), подменяя только интересующие руки.
    #[must_use]
    pub(crate) fn test_defaults() -> Self {
        Self {
            ws: ws_api::WsState::production(),
            check: check_api::CheckState::production(),
            dns_extra: dns_extra_api::DnsExtraState::production(),
            tg: tg_api::TgState::production(),
            warp: warp_api::WarpTunnelState::production(),
        }
    }
}

// ───────────────────────── запросы/ответы ────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
struct VersionsRequest {
    a: String,
    b: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
struct HostsPreviewRequest {
    content: String,
    rows: Vec<Vec<String>>,
    #[serde(default)]
    allow_ipv6: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
struct PatchRequest {
    old_base64: String,
    patch_base64: String,
    #[serde(default)]
    expected_size: Option<usize>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
struct ManifestVerifyRequest {
    manifest_base64: String,
    signature_base64: String,
    channel: String,
    #[serde(default)]
    product: Option<String>,
    #[serde(default)]
    installed_version: String,
    #[serde(default)]
    allow_same: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
struct CheckQuery {
    channel: Option<String>,
    #[serde(default)]
    installed: Option<String>,
    #[serde(default)]
    allow_same: bool,
}

// Вспомогательное: одинаковый ответ на плохие входы.
fn bad_request(code: &str, message: String) -> (StatusCode, Json<Value>) {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "code": code, "message": message })),
    )
}

fn unprocessable(error: &ManifestError) -> (StatusCode, Json<Value>) {
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(json!({ "code": error.code, "message": error.message })),
    )
}

fn internal_error(code: &str, message: String) -> (StatusCode, Json<Value>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "code": code, "message": message })),
    )
}

fn json_reject(rejection: JsonRejection) -> (StatusCode, Json<Value>) {
    bad_request("query", rejection.to_string())
}

// ─────────────────────────── endpoints ─────────────────────────────────

async fn health() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "primecore-server",
    }))
}

async fn versions_compare(
    body: Result<Json<VersionsRequest>, JsonRejection>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Json(query) = body.map_err(json_reject)?;
    let ordering = versions::compare_versions(&query.a, &query.b)
        .map_err(|error| unprocessable(&ManifestError::new("value", error.0)))?;
    Ok(Json(json!({
        "a": query.a,
        "b": query.b,
        "compare": ordering_str(ordering),
    })))
}

fn ordering_str(ordering: std::cmp::Ordering) -> &'static str {
    match ordering {
        std::cmp::Ordering::Less => "less",
        std::cmp::Ordering::Equal => "equal",
        std::cmp::Ordering::Greater => "greater",
    }
}

async fn hosts_preview(
    body: Result<Json<HostsPreviewRequest>, JsonRejection>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Json(request) = body.map_err(json_reject)?;
    let rows: primecore_hosts::Rows = request
        .rows
        .iter()
        .filter_map(|pair| {
            let mut cells = pair.iter();
            let domain = cells.next()?.clone();
            let ip = cells.next()?.clone();
            Some((domain, ip))
        })
        .collect();
    let input_lines: primecore_hosts::Lines = request
        .content
        .split_inclusive('\n')
        .map(str::to_string)
        .collect();
    let (without_block, removed) = primecore_hosts::remove_managed_hosts_block(&input_lines);
    let (desired, had_requested) =
        primecore_hosts::filter_desired_hosts_rows(&rows, request.allow_ipv6);
    let (kept, dropped) = primecore_hosts::drop_conflicting_foreign_rows(&without_block, &desired);
    let mut final_lines = kept.clone();
    primecore_hosts::insert_managed_hosts_block(&mut final_lines, &desired, None);
    let block_now = primecore_hosts::iter_managed_hosts_block_rows(&final_lines);
    Ok(Json(json!({
        "had_requested_rows": had_requested,
        "removed_entries": removed,
        "dropped": dropped,
        "desired": desired,
        "content": final_lines.join(""),
        "block_rows": block_now,
    })))
}

async fn patch_apply(
    body: Result<Json<PatchRequest>, JsonRejection>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Json(request) = body.map_err(json_reject)?;
    let old = BASE64
        .decode(request.old_base64.trim())
        .map_err(|e| bad_request("patch", format!("old не base64: {e}")))?;
    let patch = BASE64
        .decode(request.patch_base64.trim())
        .map_err(|e| bad_request("patch", format!("patch не base64: {e}")))?;
    let new = primecore_patch::apply(&old, &patch).map_err(|error| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"code": error.code, "message": error.message})),
        )
    })?;
    if let Some(expected) = request.expected_size {
        if expected != new.len() {
            return Err(bad_request(
                "expected_size",
                format!(
                    "новый файл вышел {len}, а заявлено {expected}",
                    len = new.len()
                ),
            ));
        }
    }
    let digest = sha256_hex(&new);
    Ok(Json(json!({
        "size": new.len(),
        "sha256": digest,
    })))
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(bytes);
    let tail = hasher.finalize();
    tail.iter().map(|byte| format!("{byte:02x}")).collect()
}

async fn manifest_verify(
    body: Result<Json<ManifestVerifyRequest>, JsonRejection>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Json(request) = body.map_err(json_reject)?;
    let raw = BASE64
        .decode(request.manifest_base64.trim())
        .map_err(|e| bad_request("manifest", format!("манифест не base64: {e}")))?;
    let signature = BASE64
        .decode(request.signature_base64.trim())
        .map_err(|e| bad_request("manifest", format!("подпись не base64: {e}")))?;
    let product = request.product.as_deref().unwrap_or(manifest::PRODUCT);
    let manifest_data = manifest::load_signed(
        &raw,
        &signature,
        None,
        product,
        request.channel.trim(),
        request.installed_version.trim(),
        request.allow_same,
    )
    .map_err(|error| unprocessable(&error))?;
    Ok(Json(manifest_summary(&manifest_data)))
}

fn manifest_summary(data: &Manifest) -> Value {
    json!({
        "version": data.version,
        "channel": data.channel,
        "product": data.product,
        "key": data.key,
        "files": data.files.len(),
        "patches": data.patches.len(),
        "installer": data.installer.as_ref().map(|installer| json!({
            "name": installer.name,
            "size": installer.size,
            "sha256": installer.sha256,
        })),
    })
}

async fn check_latest(
    Query(query): Query<CheckQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let channel = query.channel.as_deref().unwrap_or("stable");
    let installed = query.installed.clone().unwrap_or_default();
    let channel = Arc::new(channel.trim().to_string());
    let fetch_forgejo = Arc::new({
        let channel = Arc::clone(&channel);
        move || forgejo_fetch(&channel)
    });
    let fetch_mirrors = Arc::new({
        let channel = Arc::clone(&channel);
        move || mirrors_fetch(&channel)
    });
    // Гонка resolver'а требует блокирующих рук; держим из async их в
    // отдельном потоке, как предписывает tokio.
    let lookup = tokio::task::spawn_blocking(move || {
        release::lookup_latest_release(
            &channel,
            fetch_forgejo,
            fetch_mirrors,
            release::MIRROR_FALLBACK_DELAY_SECONDS,
            release::FORGEJO_DEADLINE_SECONDS,
            release::MIRRORS_DEADLINE_SECONDS,
        )
    })
    .await
    .map_err(|e| bad_request("check", format!("фоновая задача не отработала: {e}")))?;
    let mut answer = json!({
        "ok": lookup.ok(),
        "error": lookup.error,
    });
    if let Some(release) = lookup.release.clone() {
        answer["release"] = release.clone();
    }
    if let (Some(release), false) = (lookup.release.as_ref(), installed.is_empty()) {
        if let Some(check) = check_stale(release, &installed, query.allow_same) {
            answer["stale"] = json!(check);
        }
    }
    Ok(Json(answer))
}

fn check_stale(release: &Value, installed: &str, allow_same: bool) -> Option<&'static str> {
    let latest = release
        .get("version")
        .and_then(Value::as_str)
        .map(str::to_string)?;
    let gap = versions::compare_versions(&latest, installed).ok()?;
    Some(match gap {
        std::cmp::Ordering::Less => "old",
        std::cmp::Ordering::Equal if allow_same => "same",
        std::cmp::Ordering::Equal => "same",
        std::cmp::Ordering::Greater => "newer",
    })
}

// ─────────────────────── Forgejo: живая рука ───────────────────────────

fn forgejo_fetch(channel: &str) -> Result<Value, String> {
    let selected = release::normalize_update_channel(channel);
    let client = reqwest::blocking::Client::builder()
        .user_agent("PrimeBypass-Updater/5.0")
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| format!("Forgejo клиент: {e}"))?;
    let mut candidates: Vec<Value> = Vec::new();
    let mut last_error = String::new();
    for page in 1..=release::MAX_RELEASE_PAGES {
        let url = forgejo_list_url(selected, page);
        let payload = fetch_json(&client, &url, "application/json", &mut last_error)?;
        if let Some(list) = release::candidates_from_release_list(&payload, selected) {
            candidates.extend(list);
            if !candidates.is_empty()
                || !payload
                    .as_array()
                    .map(|arr| arr.len() >= release::RELEASES_PAGE_LIMIT)
                    .unwrap_or(false)
            {
                break;
            }
        } else {
            return Err("Forgejo вернул неожиданный ответ вместо списка выпусков".to_string());
        }
    }
    if candidates.is_empty() {
        return Err(format!("нет готовых выпусков канала {selected}"));
    }
    let best = select_best(&candidates)
        .ok_or_else(|| "не удалось разобрать версии кандидатов".to_string())?;
    let url = best
        .get("sidecar_url")
        .and_then(Value::as_str)
        .expect("sidecar_url всегда есть у кандидата")
        .to_string();
    let text = fetch_text(&client, &url, "text/plain")?;
    if text.len() > release::MAX_SIDECAR_BYTES {
        return Err("Файл контрольной суммы слишком большой".to_string());
    }
    let sha256 = release::parse_sha256_sidecar(
        &text,
        best.get("file_name").and_then(Value::as_str).unwrap_or(""),
    )?;
    let mut answer = best.clone();
    answer["sha256"] = json!(sha256);
    answer["source"] = json!(release::FORGEJO_SOURCE);
    answer["verify_ssl"] = json!(true);
    let history: Vec<Value> = candidates.iter().map(release::history_entry).collect();
    answer["history"] = json!(history);
    if let Some(object) = answer.as_object_mut() {
        object.remove("sidecar_url");
    }
    Ok(answer)
}

fn forgejo_list_url(_channel: &str, page: usize) -> String {
    let repository = release::FORGEJO_REPOSITORY;
    format!(
        "https://{}/api/v1/repos/{repository}/releases?limit={}&page={page}",
        release::FORGEJO_HOST,
        release::RELEASES_PAGE_LIMIT
    )
}

fn select_best(candidates: &[Value]) -> Option<Value> {
    let mut best: Option<(Vec<u64>, Value)> = None;
    for candidate in candidates {
        let version = candidate.get("version")?.as_str()?;
        let key = primecore_versions::version_key(version).ok()?;
        let better = match &best {
            None => true,
            Some((best_key, _)) => key > *best_key,
        };
        if better {
            best = Some((key, candidate.clone()));
        }
    }
    best.map(|(_, release)| release)
}

fn fetch_json(
    client: &reqwest::blocking::Client,
    url: &str,
    accept: &str,
    error: &mut String,
) -> Result<Value, String> {
    let response = client
        .get(url)
        .header("Accept", accept)
        .send()
        .map_err(|e| {
            *error = format!("список выпусков недоступен — {e}");
            error.clone()
        })?;
    if !response.status().is_success() {
        let status = response.status();
        *error = format!("список выпусков недоступен — HTTP {status}");
        return Err(error.clone());
    }
    response
        .json::<Value>()
        .map_err(|e| format!("список выпусков недоступен — не JSON: {e}"))
}

fn fetch_text(
    client: &reqwest::blocking::Client,
    url: &str,
    accept: &str,
) -> Result<String, String> {
    let response = client
        .get(url)
        .header("Accept", accept)
        .send()
        .map_err(|e| format!("контрольная сумма недоступна — {e}"))?;
    if !response.status().is_success() {
        let status = response.status();
        return Err(format!("контрольная сумма недоступна — HTTP {status}"));
    }
    response
        .text()
        .map_err(|e| format!("контрольная сумма недоступна — {e}"))
}

// ─────────────────────── зеркала: живая рука ───────────────────────────

/// Зеркала из сборочной конфигурации: PRIMEBYPASS_MIRROR_SERVERS — JSON
/// массив [{name,host,https_port,http_port}].
fn mirror_servers() -> Vec<Value> {
    let raw = std::env::var("PRIMEBYPASS_MIRROR_SERVERS").unwrap_or_default();
    serde_json::from_str(&raw).unwrap_or_default()
}

fn mirrors_fetch(channel: &str) -> Result<Value, String> {
    let servers = mirror_servers();
    if servers.is_empty() {
        return Err("зеркала не настроены".to_string());
    }
    let channel = channel.trim().to_string();
    release::fetch_latest_release_mirrors(
        servers.len(),
        move |index: usize| fetch_mirror(servers.clone(), index, &channel),
        release::MIRRORS_DEADLINE_SECONDS,
        release::MIRRORS_SETTLE_SECONDS,
    )
}

fn fetch_mirror(servers: Vec<Value>, index: usize, channel: &str) -> Result<Value, String> {
    let server = servers
        .get(index)
        .cloned()
        .ok_or_else(|| "зеркало вне списка".to_string())?;
    let name = server
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(
            server
                .get("host")
                .and_then(Value::as_str)
                .unwrap_or("зеркало"),
        )
        .to_string();
    let client = reqwest::blocking::Client::builder()
        .user_agent("PrimeBypass-Updater/5.0")
        .timeout(Duration::from_secs(8))
        .build()
        .map_err(|e| format!("{name}: клиент: {e}"))?;
    let mut errors: Vec<String> = Vec::new();
    for (protocol, base_url, verify_ssl) in [
        (
            "HTTPS",
            format!(
                "https://{}:{}",
                server.get("host").and_then(Value::as_str).unwrap_or(""),
                server
                    .get("https_port")
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
            ),
            true,
        ),
        (
            "HTTP",
            format!(
                "http://{}:{}",
                server.get("host").and_then(Value::as_str).unwrap_or(""),
                server.get("http_port").and_then(Value::as_i64).unwrap_or(0)
            ),
            false,
        ),
    ] {
        let url = format!("{base_url}/api/all_versions.json");
        let response = client
            .get(&url)
            .header("Accept", "application/json")
            .header("Cache-Control", "no-cache")
            .send();
        let Err(error) = response else {
            let response = response.unwrap();
            if !response.status().is_success() {
                errors.push(format!("{protocol}: HTTP {}", response.status()));
                continue;
            }
            let data = match response.json::<Value>() {
                Ok(value) => value,
                Err(_) => {
                    errors.push(format!("{protocol}: неожиданный ответ"));
                    continue;
                }
            };
            match release::release_from_versions(
                &data,
                channel,
                &base_url,
                verify_ssl,
                &format!("{name} ({protocol})"),
            ) {
                Ok(release_json) => return Ok(release_json),
                Err(message) => errors.push(format!("{protocol}: {message}")),
            }
            continue;
        };
        errors.push(format!("{protocol}: {error}"));
    }
    Err(format!("{name}: {}", errors.join("; ")))
}

// ─────────────────────────── router ───────────────────────────────────

/// CORS для оболочки: Electron использует отдельный origin `primeproxy://app`,
/// а Vite — `:5173`. Чужие и opaque origin отклоняются до обработчиков.
async fn allow_shell_origin(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::http::header;
    use axum::http::HeaderValue;
    use axum::http::{HeaderMap, Method};
    use axum::response::IntoResponse;

    let origin = request.headers().get(header::ORIGIN).cloned();
    let has_origin = origin.is_some();
    let allowed_origin = origin.filter(|value| {
        value.to_str().is_ok_and(|origin| {
            matches!(
                origin,
                "primeproxy://app" | "http://localhost:5173" | "http://127.0.0.1:5173"
            )
        })
    });
    if has_origin && allowed_origin.is_none() {
        return axum::http::StatusCode::FORBIDDEN.into_response();
    }

    let mut response = if request.method() == Method::OPTIONS {
        axum::http::StatusCode::OK.into_response()
    } else {
        next.run(request).await
    };
    if let Some(origin) = allowed_origin {
        let headers: &mut HeaderMap = response.headers_mut();
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        headers.insert(header::VARY, HeaderValue::from_static("Origin"));
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, OPTIONS"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("content-type"),
        );
    }
    response
}

pub fn build_router() -> Router {
    router(App::test_defaults())
}

/// Router с готовым состоянием (тесты подставляют свои ресурсы и фейковые
/// привилегированные руки).
pub(crate) fn router(app: App) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/api/versions/compare", post(versions_compare))
        .route("/api/hosts/preview", post(hosts_preview))
        .route("/api/patch/apply", post(patch_apply))
        .route("/api/manifest/verify", post(manifest_verify))
        .route("/api/check", get(check_latest))
        .route("/api/dns/providers", get(dns_api::providers))
        .route("/api/dns/page_state", get(dns_api::page_state))
        .route("/api/dns/server_check", get(dns_api::server_check))
        .route("/api/dns/domain_lookup", get(dns_api::domain_lookup))
        .route("/api/check/sites", post(check_api::sites))
        .route("/api/check/sites/status", get(check_api::status))
        .route("/api/check/deep-site", post(check_api::deep_site))
        .route("/api/check/bufferbloat", post(check_api::bufferbloat))
        .route("/api/dns/current", get(dns_extra_api::current))
        .route("/api/dns/query", post(dns_extra_api::query))
        .route("/api/dns/set", post(dns_extra_api::set))
        .route("/api/tg/proxy", get(tg_api::proxy))
        .route("/api/hosts/file", get(hosts_file_api::file))
        .route("/api/hosts/apply", post(hosts_file_api::apply))
        .route("/api/logs/analyze", post(log_analyzer_api::analyze))
        .route(
            "/api/logs/analyze_file",
            post(log_analyzer_api::analyze_file),
        )
        .route("/api/fakes", get(fakes_api::fakes))
        .route("/api/tg/proxy/networks", get(tg_api::networks))
        .route("/api/tg/proxy/start", post(tg_api::proxy_start))
        .route("/api/tg/proxy/stop", post(tg_api::proxy_stop))
        .route("/api/tg/proxy/secret", post(tg_api::proxy_secret))
        .route("/api/tg/proxy/firewall", post(tg_api::firewall))
        .route("/api/tg/proxy/worker", get(tg_api::proxy_worker))
        .route("/api/ws/presets", get(ws_api::presets))
        .route("/api/ws/preset", get(ws_api::preset))
        .route("/api/ws/start", post(ws_api::start))
        .route("/api/ws/stop", post(ws_api::stop))
        .route("/api/ws/status", get(ws_api::status))
        .route("/api/ws/logs", get(ws_api::logs))
        .route("/api/ws/privilege", get(ws_api::privilege))
        .route("/api/ws/privilege/grant", post(ws_api::privilege_grant))
        .route("/api/warp/trace", get(warp_api::trace))
        .route("/api/warp/scan-endpoints", post(warp_api::scan_endpoints))
        .route("/api/warp/generate-config", post(warp_api::generate_config))
        .route("/api/warp/tunnel/status", get(warp_api::tunnel_status))
        .route("/api/warp/tunnel/start", post(warp_api::tunnel_start))
        .route("/api/warp/tunnel/stop", post(warp_api::tunnel_stop))
        .route("/api/warp/tunnel/install-core", post(warp_api::install_core))
        .route("/api/system/running-apps", get(system_api::running_apps))
        .route("/api/system/installed-games", get(system_api::installed_games))
        .route("/api/system/game-regions", get(system_api::game_regions))
        .with_state(app)
        // Оболочка грузит интерфейс из file:// (Electron) или :5173 (Vite):
        // без CORS-ответов fetch из этих источников блокируется.
        .layer(axum::middleware::from_fn(allow_shell_origin))
}

fn port(value: Option<&str>) -> std::io::Result<u16> {
    match value {
        None => Ok(DEFAULT_PORT),
        Some(value) => value.trim().parse::<u16>().ok().filter(|port| *port > 0).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "PRIMECORE_PORT должен быть числом от 1 до 65535")
        }),
    }
}

fn session_router(token: Option<String>) -> Router {
    let router = build_router();
    router.layer(axum::middleware::from_fn(move |request: axum::extract::Request, next: axum::middleware::Next| {
        let authorized = request.uri().path() == "/health"
            || request.method() == axum::http::Method::OPTIONS
            || match &token {
                Some(token) => request.headers().get("x-prime-session").is_some_and(|v| v.as_bytes() == token.as_bytes()),
                None => !matches!(request.uri().path(), "/api/tg/proxy/firewall" | "/api/tg/proxy/secret"),
            };
        async move {
            use axum::response::IntoResponse;
            if authorized {
                next.run(request).await
            } else {
                StatusCode::UNAUTHORIZED.into_response()
            }
        }
    }))
}

pub async fn run() -> std::io::Result<()> {
    let address = format!("127.0.0.1:{}", port(std::env::var("PRIMECORE_PORT").ok().as_deref())?);
    let listener = tokio::net::TcpListener::bind(&address).await.map_err(|error| {
        std::io::Error::new(error.kind(), format!("Не удалось занять {address}: {error}"))
    })?;
    let token = std::env::var("PRIMECORE_SESSION").ok().filter(|s| !s.is_empty());
    axum::serve(listener, session_router(token)).await
}

#[tokio::test]
async fn sidecar_session_protects_local_api_without_breaking_health() {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;
    let app = session_router(Some("test-session".into()));
    for (route, key, expected) in [
        ("/health", None, StatusCode::OK),
        ("/api/check/sites/status", None, StatusCode::UNAUTHORIZED),
        ("/api/check/sites/status", Some("wrong"), StatusCode::UNAUTHORIZED),
        ("/api/check/sites/status", Some("test-session"), StatusCode::OK),
    ] {
        let mut builder = Request::builder().uri(route);
        if let Some(key) = key {
            builder = builder.header("x-prime-session", key);
        }
        let response = app.clone().oneshot(builder.body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(response.status(), expected);
    }
}

#[tokio::test]
async fn changing_firewall_requires_a_sidecar_session() {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;
    for token in [None, Some("test-session".into())] {
        let response = session_router(token).oneshot(Request::post("/api/tg/proxy/firewall")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"enabled":true}"#)).unwrap()).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}

#[test]
fn startup_port_requires_a_valid_nonzero_number() {
    assert_eq!(port(None).unwrap(), DEFAULT_PORT);
    assert_eq!(port(Some(" 17290 ")).unwrap(), 17290);
    for value in ["0", "65536", "", "bad"] {
        assert!(port(Some(value)).is_err());
    }
}
