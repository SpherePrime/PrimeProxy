//! Проверка обхода (blockcheck): доступность сайтов по HTTPS.
//!
//! Порт идеи python-эталона `blockcheck` (`data_lists.HTTPS_TARGETS`,
//! `models.TestStatus`, фоновый воркер с частичными результатами): список
//! целей спрашивается HTTPS-запросами «как браузер», по каждой цели
//! собирается статус (`ok` / `slow` / `blocked`), время ответа и пояснение.
//!
//! Отличия от эталона (осознанные): python-проверка ходит через `curl_cffi`
//! с отпечатком ClientHello Chrome — Rust-крейт TLS-отпечатков не умеет,
//! поэтому запрос идёт обычным `reqwest` (blocking). Для blocked-статуса
//! этого достаточно: отказ соединения, сброс и таймаут видны и без
//! отпечатка; тонкие различия «пропустил пакет с другим ClientHello»
//! остаются за настоящим браузером.
//!
//! Прогон фоновый: `POST /api/check/sites` запускает задачу и сразу
//! отвечает; результаты по мере готовности отдаёт `GET
//! /api/check/sites/status` (как «частичный отчёт» воркера эталона).
//! Сетевые руки спрятаны за трейтом [`SiteProber`]: живой сервер ставит
//! [`RealProber`], тесты — фейк, сеть в тестах не трогается.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{FromRef, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::ws_api::now_epoch_s;

/// Таймаут одной попытки HTTPS-запроса.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Считать «медленно» ответы дольше этого срока (мс).
const SLOW_MS: u64 = 2000;
/// Сколько попыток на домен: блокировка иногда включается не с первой.
const ATTEMPTS: usize = 2;
/// Пауза между попытками.
const RETRY_PAUSE: Duration = Duration::from_millis(300);
/// Предел списка доменов в одном прогоне.
const MAX_DOMAINS: usize = 64;

/// Дефолтный набор целей: основные проверяемые сайты (как в python-эталоне
/// `blockcheck/data_lists.py::HTTPS_TARGETS`) плюс домены из листов
/// `resources/lists` (`rutracker.txt`, `twitter.txt`, `linkedin.txt`).
pub const DEFAULT_DOMAINS: [&str; 11] = [
    "www.youtube.com",
    "discord.com",
    "gateway.discord.gg",
    "chatgpt.com",
    "www.google.com",
    "www.twitch.tv",
    "instagram.com",
    "store.steampowered.com",
    "rutracker.org",
    "x.com",
    "www.linkedin.com",
];

// ─────────────────────────── модель пробы ──────────────────────────────

/// Итог пробы одного домена: статус, время ответа, пояснение.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResult {
    /// Итоговый статус: `ok`, `slow` или `blocked`.
    pub status: String,
    /// Время лучшего удачного ответа, мс (у blocked — нет).
    pub ms: Option<u64>,
    /// Код ответа или текст последней ошибки.
    pub detail: String,
}

/// Вид сетевой ошибки одной попытки (python `net_failure.classify`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeError {
    /// Ответ не пришёл за таймаут.
    Timeout,
    /// Соединение не установилось (отказ, недоступность, DNS).
    Connect,
    /// Соединение оборвано (reset) или прочий сбой.
    Other,
}

/// Исход одной попытки (python `TestStatus` в терминах пробы сайта).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptStatus {
    /// Ответ пришёл быстро.
    Ok,
    /// Ответ пришёл, но медленно (дольше [`SLOW_MS`]).
    Slow,
    /// Ответа нет: ошибка сети или код вне 2xx/3xx.
    Failed,
}

/// Классификация одной попытки по коду ответа, времени и ошибке.
///
/// Любой код HTTP означает, что транспорт до сайта работает (2xx/3xx —
/// `ok`; 4xx/5xx — тоже ответ сервера, а не блокировка канала: у части
/// сайтов обычное состояние — 403/429). Блокировка — это отказ соединения,
/// сброс или таймаут, и она решается на уровне попыток ([`combine_attempts`]).
#[must_use]
pub fn attempt_status(code: Option<u16>, ms: u64, error: Option<ProbeError>) -> AttemptStatus {
    match (error, code) {
        (Some(_), _) | (None, None) => AttemptStatus::Failed,
        (None, Some(_)) if ms > SLOW_MS => AttemptStatus::Slow,
        (None, Some(_)) => AttemptStatus::Ok,
    }
}

/// Итог по всем попыткам домена: все неудачные — `blocked`, иначе статус
/// лучшей удачной попытки.
#[must_use]
pub fn combine_attempts(attempts: &[AttemptStatus]) -> String {
    if attempts.is_empty()
        || attempts
            .iter()
            .all(|attempt| *attempt == AttemptStatus::Failed)
    {
        return "blocked".to_string();
    }
    if attempts.contains(&AttemptStatus::Ok) {
        "ok".to_string()
    } else {
        "slow".to_string()
    }
}

/// Сетевые руки проверки: проба одного домена. Сеть в тестах не трогается —
/// фейк подставляет заготовленные [`ProbeResult`].
pub trait SiteProber: Send + Sync {
    /// Проба одного домена: HTTPS-запрос с таймаутом, замер времени.
    fn probe(&self, domain: &str) -> ProbeResult;

    /// Проба одного домена с настраиваемым таймаутом (мс) и числом попыток.
    fn probe_with_options(
        &self,
        domain: &str,
        timeout_ms: Option<u64>,
        attempts: Option<usize>,
    ) -> ProbeResult {
        let _ = (timeout_ms, attempts);
        self.probe(domain)
    }
}

/// Нормализует таймаут пробы (мс): по умолчанию 5000, допустимо `800..=10000`.
#[must_use]
pub fn clamp_probe_timeout_ms(timeout_ms: Option<u64>) -> u64 {
    timeout_ms.unwrap_or(5000).clamp(800, 10_000)
}

/// Нормализует число попыток пробы: по умолчанию [`ATTEMPTS`], допустимо `1..=3`.
#[must_use]
pub fn clamp_probe_attempts(attempts: Option<usize>) -> usize {
    attempts.unwrap_or(ATTEMPTS).clamp(1, 3)
}

fn update_best_probe(best: &mut Option<(u64, u16)>, latency_ms: u64, http_code: u16) {
    if best.as_ref().map_or(true, |(best_latency, _)| latency_ms < *best_latency) {
        *best = Some((latency_ms, http_code));
    }
}

static SHARED_CLIENT: std::sync::OnceLock<Result<reqwest::blocking::Client, String>> =
    std::sync::OnceLock::new();

fn build_blocking_client() -> Result<reqwest::blocking::Client, String> {
    reqwest::blocking::Client::builder()
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
        .pool_max_idle_per_host(0)
        .connect_timeout(PROBE_TIMEOUT)
        .timeout(PROBE_TIMEOUT)
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .map_err(|error| format!("клиент HTTPS не собрался: {error}"))
}

/// Переиспользуем корневые сертификаты, но не соединения: между пробами
/// может смениться стратегия. GET `https://<домен>/`,
/// таймаут 5 с, [`ATTEMPTS`] попытки с паузой.
///
/// Клиент инициализируется лениво через [`std::sync::OnceLock`] только при
/// вызове [`SiteProber::probe`] (внутри `spawn_blocking`, вне async-контекста
/// Tokio) и хранится статически, чтобы не создаваться и не дропаться внутри
/// async-рантайма.
#[derive(Debug, Default)]
pub struct RealProber;

impl RealProber {
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    fn shared_client(&self) -> &'static Result<reqwest::blocking::Client, String> {
        SHARED_CLIENT.get_or_init(build_blocking_client)
    }

    fn probe_detailed(&self, domain: &str) -> DetailedProbeResult {
        let client = match self.shared_client() {
            Ok(client) => client,
            Err(error) => {
                return DetailedProbeResult {
                    status: "blocked".to_string(),
                    latency_ms: None,
                    http_code: None,
                    error: Some(error.clone()),
                }
            }
        };
        let mut attempts = Vec::with_capacity(ATTEMPTS);
        let mut last_error: Option<String> = None;
        let mut best_probe: Option<(u64, u16)> = None;
        for attempt in 0..ATTEMPTS {
            if attempt > 0 {
                std::thread::sleep(RETRY_PAUSE);
            }
            let started = std::time::Instant::now();
            let req = client
                .get(format!("https://{domain}/"))
                .header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
                .header("Accept-Language", "ru,en;q=0.9");
            match req.send() {
                Ok(response) => {
                    let ms = (started.elapsed().as_millis() as u64).max(1);
                    let code = response.status().as_u16();
                    attempts.push(attempt_status(Some(code), ms, None));
                    update_best_probe(&mut best_probe, ms, code);
                    last_error = None;
                    if ms <= SLOW_MS {
                        break;
                    }
                }
                Err(error) => {
                    let kind = if error.is_timeout() {
                        ProbeError::Timeout
                    } else if error.is_connect() {
                        ProbeError::Connect
                    } else {
                        ProbeError::Other
                    };
                    attempts.push(attempt_status(None, 0, Some(kind)));
                    last_error = Some(error.to_string());
                }
            }
        }
        let status = combine_attempts(&attempts);
        let error = if status == "blocked" {
            last_error
        } else {
            None
        };
        DetailedProbeResult {
            status,
            latency_ms: best_probe.map(|(latency, _)| latency),
            http_code: best_probe.map(|(_, code)| code),
            error,
        }
    }

    fn fetch_root_html(&self, domain: &str) -> Option<String> {
        use std::io::Read;

        let client = self.shared_client().as_ref().ok()?;
        let response = client
            .get(format!("https://{domain}/"))
            .header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
            .header("Accept-Language", "ru,en;q=0.9")
            .send()
            .ok()?;
        let mut buf = Vec::with_capacity(64 * 1024);
        let mut limited = response.take(512 * 1024);
        let _ = limited.read_to_end(&mut buf);
        Some(String::from_utf8_lossy(&buf).into_owned())
    }
}

#[derive(Debug, Clone)]
struct DetailedProbeResult {
    status: String,
    latency_ms: Option<u64>,
    http_code: Option<u16>,
    error: Option<String>,
}

impl SiteProber for RealProber {
    fn probe(&self, domain: &str) -> ProbeResult {
        self.probe_with_options(domain, None, None)
    }

    fn probe_with_options(
        &self,
        domain: &str,
        timeout_ms: Option<u64>,
        attempts: Option<usize>,
    ) -> ProbeResult {
        let client = match self.shared_client() {
            Ok(client) => client,
            Err(error) => {
                return ProbeResult {
                    status: "blocked".to_string(),
                    ms: None,
                    detail: error.clone(),
                }
            }
        };
        let effective_timeout = clamp_probe_timeout_ms(timeout_ms);
        let effective_attempts = clamp_probe_attempts(attempts);
        let mut attempt_results = Vec::with_capacity(effective_attempts);
        let mut last_error = String::new();
        let mut best_ms: Option<u64> = None;
        for attempt in 0..effective_attempts {
            if attempt > 0 && effective_timeout > 2500 {
                std::thread::sleep(RETRY_PAUSE);
            }
            let started = std::time::Instant::now();
            let req = client
                .get(format!("https://{domain}/"))
                .timeout(Duration::from_millis(effective_timeout))
                .header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
                .header("Accept-Language", "ru,en;q=0.9");
            match req.send() {
                Ok(response) => {
                    let ms = started.elapsed().as_millis() as u64;
                    let code = response.status().as_u16();
                    attempt_results.push(attempt_status(Some(code), ms, None));
                    if best_ms.map_or(true, |best| ms < best) {
                        best_ms = Some(ms);
                    }
                    last_error = format!("HTTP {code}");
                }
                Err(error) => {
                    let kind = if error.is_timeout() {
                        ProbeError::Timeout
                    } else if error.is_connect() {
                        ProbeError::Connect
                    } else {
                        ProbeError::Other
                    };
                    attempt_results.push(attempt_status(None, 0, Some(kind)));
                    last_error = error.to_string();
                }
            }
        }
        ProbeResult {
            status: combine_attempts(&attempt_results),
            ms: best_ms,
            detail: last_error,
        }
    }
}

// ─────────────────────────── состояние и job ───────────────────────────

/// Запись результата по одному домену.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteOutcome {
    pub domain: String,
    pub status: String,
    pub ms: Option<u64>,
    pub detail: String,
}

/// Прогон проверки: момент старта, признак завершения, накопленные записи.
#[derive(Debug, Default)]
struct JobInner {
    started_at: i64,
    done: bool,
    results: Vec<SiteOutcome>,
}

/// Состояние вкладки проверки: сетевые руки и текущий (или прошлый) прогон.
struct CheckInner {
    prober: Arc<dyn SiteProber>,
    job: Mutex<Option<Arc<Mutex<JobInner>>>>,
}

/// Клоняемая ручка состояния для ручек axum.
#[derive(Clone)]
pub struct CheckState {
    inner: Arc<CheckInner>,
}

impl FromRef<crate::App> for CheckState {
    fn from_ref(app: &crate::App) -> Self {
        app.check.clone()
    }
}

impl CheckState {
    /// Состояние живого сервера: реальные HTTPS-пробы.
    #[must_use]
    pub fn production() -> Self {
        Self::new(Arc::new(RealProber::new()))
    }

    /// Состояние с явными руками (тесты подставляют фейк).
    #[must_use]
    pub fn new(prober: Arc<dyn SiteProber>) -> Self {
        Self {
            inner: Arc::new(CheckInner {
                prober,
                job: Mutex::new(None),
            }),
        }
    }

    /// Зарегистрировать новый прогон. Идущий (`done == false`) прогон
    /// занимает слот — `Err` с записью; иначе старый заменяется.
    fn begin_job(&self) -> Result<Arc<Mutex<JobInner>>, Arc<Mutex<JobInner>>> {
        let mut slot = self.inner.job.lock().expect("реестр прогонов не отравлен");
        if let Some(job) = slot.as_ref() {
            if !job.lock().expect("прогон не отравлен").done {
                return Err(Arc::clone(job));
            }
        }
        let job = Arc::new(Mutex::new(JobInner {
            started_at: now_epoch_s(),
            ..JobInner::default()
        }));
        *slot = Some(Arc::clone(&job));
        Ok(job)
    }

    /// Сам прогон: каждая проба — блокирующий вызов, из async живёт в
    /// `spawn_blocking` (как живой server_check в [`crate::dns_api`]).
    async fn run_job(
        &self,
        job: Arc<Mutex<JobInner>>,
        domains: Vec<String>,
        timeout_ms: Option<u64>,
        attempts: Option<usize>,
    ) {
        let handles: Vec<_> = domains
            .into_iter()
            .map(|domain| {
                let prober = Arc::clone(&self.inner.prober);
                let job = Arc::clone(&job);
                tokio::task::spawn_blocking(move || {
                    let result = prober.probe_with_options(&domain, timeout_ms, attempts);
                    let mut inner = job.lock().expect("прогон не отравлен");
                    inner.results.push(SiteOutcome {
                        domain,
                        status: result.status,
                        ms: result.ms,
                        detail: result.detail,
                    });
                })
            })
            .collect();
        for handle in handles {
            let _ = handle.await;
        }
        job.lock().expect("прогон не отравлен").done = true;
    }
}

// ─────────────────────────── endpoints ─────────────────────────────────

/// Тело `POST /api/check/sites`. Пустое тело или пустой список — дефолтный
/// набор целей.
#[derive(Deserialize)]
pub struct SitesRequest {
    #[serde(default)]
    pub domains: Option<Vec<String>>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub attempts: Option<usize>,
}

/// Нормализация списка доменов: трим, пустые — прочь, дубли — прочь,
/// предел [`MAX_DOMAINS`].
#[must_use]
pub fn normalize_domains(domains: &[String]) -> Vec<String> {
    let mut seen: Vec<String> = Vec::with_capacity(domains.len());
    for domain in domains {
        let domain = domain.trim().to_lowercase();
        if domain.is_empty() || seen.contains(&domain) {
            continue;
        }
        if seen.len() == MAX_DOMAINS {
            break;
        }
        seen.push(domain);
    }
    seen
}

/// Запуск проверки: `POST /api/check/sites`.
///
/// ```json
/// {"domains":["www.youtube.com","discord.com"]}
/// ```
/// (тело можно не передавать — берётся дефолтный набор из
/// [`DEFAULT_DOMAINS`]; сломанный JSON отвечает встроенной ошибкой axum).
///
/// Ответ: `200 {"ok":true,"count":11,"started_at":1739990000}` — проверка
/// ушла в фон; `409 {"error":"проверка уже идёт"}`, если прошлый прогон
/// ещё не закончился.
pub async fn sites(
    State(state): State<CheckState>,
    body: Option<Json<SitesRequest>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let (domains, timeout_ms, attempts) = match body {
        Some(Json(request)) => (
            request.domains.unwrap_or_default(),
            request.timeout_ms,
            request.attempts,
        ),
        None => (Vec::new(), None, None),
    };
    let domains = if domains.is_empty() {
        DEFAULT_DOMAINS
            .iter()
            .map(|domain| (*domain).to_string())
            .collect()
    } else {
        normalize_domains(&domains)
    };
    if domains.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "список доменов пуст" })),
        ));
    }
    let count = domains.len();
    let started_at = {
        let job = match state.begin_job() {
            Ok(job) => job,
            Err(_running) => {
                return Err((
                    StatusCode::CONFLICT,
                    Json(json!({ "error": "проверка уже идёт" })),
                ))
            }
        };
        let started_at = job.lock().expect("прогон не отравлен").started_at;
        let run_state = state.clone();
        tokio::task::spawn(async move {
            run_state
                .run_job(job, domains, timeout_ms, attempts)
                .await
        });
        started_at
    };
    Ok(Json(
        json!({ "ok": true, "count": count, "started_at": started_at }),
    ))
}

/// Состояние проверки: `GET /api/check/sites/status`.
///
/// ```json
/// {"done":true,"started_at":1739990000,
///  "results":[{"domain":"discord.com","status":"ok","ms":123,"detail":"HTTP 200"}]}
/// ```
///
/// Пока прогон не запускался ни разу: `{"done":false,"started_at":null,
/// "results":[]}`.
pub async fn status(State(state): State<CheckState>) -> Json<Value> {
    let job = state.inner.job.lock().expect("реестр прогонов не отравлен");
    let Some(job) = job.as_ref() else {
        return Json(json!({ "done": false, "started_at": null, "results": [] }));
    };
    let inner = job.lock().expect("прогон не отравлен");
    let results: Vec<Value> = inner
        .results
        .iter()
        .map(|outcome| {
            json!({
                "domain": outcome.domain,
                "status": outcome.status,
                "ms": outcome.ms,
                "detail": outcome.detail,
            })
        })
        .collect();
    Json(json!({
        "done": inner.done,
        "started_at": inner.started_at,
        "results": results,
    }))
}

// ───────────────────── POST /api/check/deep-site ───────────────────────

#[derive(Deserialize)]
pub struct DeepSiteRequest {
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepHost {
    pub domain: String,
    pub role: String,
}

/// Нормализует ввод пользователя (URL или домен) в чистое имя хоста.
#[must_use]
pub fn normalize_target_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let without_scheme = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .or_else(|| lower.strip_prefix("//"))
        .unwrap_or(&lower);
    let host_port = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    let host = if let Some((h, port)) = host_port.split_once(':') {
        if port.chars().all(|c| c.is_ascii_digit()) {
            h
        } else {
            return None;
        }
    } else {
        host_port
    };
    let host = host.trim_end_matches('.');
    if host.is_empty()
        || host.len() > 253
        || !host.contains('.')
        || host.starts_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    Some(host.to_string())
}

/// Возвращает курированный список ключевых доменов и CDN для известных сервисов.
#[must_use]
pub fn curated_service_hosts(target: &str) -> Option<(String, Vec<DeepHost>)> {
    let key = target.trim().to_ascii_lowercase();
    let normalized = normalize_target_domain(&key);
    let lookup = normalized.as_deref().unwrap_or(key.as_str());

    let (main, list): (&str, &[(&str, &str)]) = match lookup {
        "youtube" | "www.youtube.com" | "youtube.com" | "youtu.be" | "m.youtube.com" => (
            "www.youtube.com",
            &[
                ("www.youtube.com", "Основной сайт"),
                ("i.ytimg.com", "Миниатюры и статика (CDN)"),
                ("yt3.ggpht.com", "Аватары и каналы"),
                ("redirector.googlevideo.com", "Видеопотоки (CDN)"),
                ("youtubei.googleapis.com", "API YouTube"),
            ],
        ),
        "discord" | "discord.com" | "www.discord.com" | "discordapp.com" => (
            "discord.com",
            &[
                ("discord.com", "Основной сайт"),
                ("cdn.discordapp.com", "Файлы и аватары (CDN)"),
                ("media.discordapp.net", "Медиапрокси"),
                ("gateway.discord.gg", "Шлюз WebSocket"),
            ],
        ),
        "twitch" | "www.twitch.tv" | "twitch.tv" => (
            "www.twitch.tv",
            &[
                ("www.twitch.tv", "Основной сайт"),
                ("gql.twitch.tv", "API GraphQL"),
                ("static-cdn.jtvnw.net", "Статика и плеер (CDN)"),
                ("usher.ttvnw.net", "Видеопотоки (HLS)"),
            ],
        ),
        "instagram" | "www.instagram.com" | "instagram.com" => (
            "www.instagram.com",
            &[
                ("www.instagram.com", "Основной сайт"),
                ("static.cdninstagram.com", "Статика (CDN)"),
                ("i.instagram.com", "API Instagram"),
            ],
        ),
        "steam"
        | "store.steampowered.com"
        | "steampowered.com"
        | "steamcommunity.com"
        | "www.steamcommunity.com" => (
            "store.steampowered.com",
            &[
                ("store.steampowered.com", "Магазин Steam"),
                ("steamcommunity.com", "Сообщество Steam"),
                ("cdn.cloudflare.steamstatic.com", "Статика и медиа (CDN)"),
            ],
        ),
        "telegram" | "web.telegram.org" | "core.telegram.org" | "t.me" | "telegram.org" => (
            "web.telegram.org",
            &[
                ("web.telegram.org", "Веб-клиент"),
                ("core.telegram.org", "Документация и API"),
                ("t.me", "Короткие ссылки"),
            ],
        ),
        _ => return None,
    };

    let hosts = list
        .iter()
        .map(|(domain, role)| DeepHost {
            domain: (*domain).to_string(),
            role: (*role).to_string(),
        })
        .collect();
    Some((main.to_string(), hosts))
}

/// Извлекает до `max_hosts` уникальных внешних CDN/ресурс-доменов из HTML
/// (`<script src>`, `<link href>`, `<img src>`), исключая `main_domain`.
#[must_use]
pub fn extract_asset_hosts(html: &str, main_domain: &str, max_hosts: usize) -> Vec<String> {
    if max_hosts == 0 {
        return Vec::new();
    }
    let main_lower = main_domain.to_ascii_lowercase();
    let bytes = html.as_bytes();
    let mut hosts = Vec::new();
    let mut idx = 0;

    while idx < bytes.len() && hosts.len() < max_hosts {
        let Some(lt_rel) = bytes[idx..].iter().position(|&b| b == b'<') else {
            break;
        };
        let tag_start = idx + lt_rel + 1;
        let Some(gt_rel) = bytes[tag_start..].iter().position(|&b| b == b'>') else {
            break;
        };
        let tag_end = tag_start + gt_rel;
        let tag_content = &html[tag_start..tag_end];
        idx = tag_end + 1;

        let trimmed = tag_content.trim_start();
        let tag_name_end = trimmed
            .find(|c: char| c.is_ascii_whitespace() || c == '/')
            .unwrap_or(trimmed.len());
        let tag_name = &trimmed[..tag_name_end];
        let attr_name = if tag_name.eq_ignore_ascii_case("script")
            || tag_name.eq_ignore_ascii_case("img")
        {
            "src"
        } else if tag_name.eq_ignore_ascii_case("link") {
            "href"
        } else {
            continue;
        };

        if let Some(raw_url) = find_html_attr(&trimmed[tag_name_end..], attr_name) {
            if let Some(host) = extract_external_url_host(raw_url) {
                if host != main_lower && !hosts.contains(&host) {
                    hosts.push(host);
                }
            }
        }
    }

    hosts
}

fn find_html_attr<'a>(attrs: &'a str, attr_name: &str) -> Option<&'a str> {
    let lower = attrs.to_ascii_lowercase();
    let needle = format!("{attr_name}=");
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find(&needle) {
        let abs = pos + rel;
        let preceded_by_ws = abs == 0
            || attrs.as_bytes()[abs - 1].is_ascii_whitespace();
        if !preceded_by_ws {
            pos = abs + needle.len();
            continue;
        }
        let val_part = attrs[abs + needle.len()..].trim_start();
        if let Some(after_quote) = val_part.strip_prefix('"') {
            return after_quote.split('"').next();
        }
        if let Some(after_quote) = val_part.strip_prefix('\'') {
            return after_quote.split('\'').next();
        }
        return val_part
            .split(|c: char| c.is_ascii_whitespace() || c == '>')
            .next();
    }
    None
}

fn extract_external_url_host(raw_url: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") || lower.starts_with("//") {
        normalize_target_domain(trimmed)
    } else {
        None
    }
}

/// POST /api/check/deep-site — глубокая проверка сервиса или домена с CDN/API-поддоменами.
pub async fn deep_site(
    Json(request): Json<DeepSiteRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let target = request.target.trim().to_string();
    if target.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "не указан сайт или сервис для проверки" })),
        ));
    }

    let (main_domain, hosts) = if let Some(curated) = curated_service_hosts(&target) {
        curated
    } else {
        let Some(main_domain) = normalize_target_domain(&target) else {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": "некорректный домен или URL" })),
            ));
        };
        let main_for_html = main_domain.clone();
        let html = tokio::task::spawn_blocking(move || RealProber::new().fetch_root_html(&main_for_html))
            .await
            .ok()
            .flatten();

        let mut hosts = vec![DeepHost {
            domain: main_domain.clone(),
            role: "Основной сайт".to_string(),
        }];
        if let Some(html_body) = html {
            for asset_host in extract_asset_hosts(&html_body, &main_domain, 6) {
                hosts.push(DeepHost {
                    domain: asset_host,
                    role: "Внешний ресурс / CDN".to_string(),
                });
            }
        }
        (main_domain, hosts)
    };

    let mut handles = Vec::with_capacity(hosts.len());
    for (idx, host) in hosts.into_iter().enumerate() {
        handles.push(tokio::task::spawn_blocking(move || {
            let probe = RealProber::new().probe_detailed(&host.domain);
            (idx, host, probe)
        }));
    }

    let mut collected = Vec::with_capacity(handles.len());
    for handle in handles {
        if let Ok(item) = handle.await {
            collected.push(item);
        }
    }
    collected.sort_by_key(|(idx, _, _)| *idx);

    let mut ok_count: usize = 0;
    let mut slow_count: usize = 0;
    let mut blocked_count: usize = 0;
    let mut results = Vec::with_capacity(collected.len());

    for (_, host, probe) in collected {
        match probe.status.as_str() {
            "ok" => ok_count += 1,
            "slow" => slow_count += 1,
            _ => blocked_count += 1,
        }
        results.push(json!({
            "domain": host.domain,
            "role": host.role,
            "status": probe.status,
            "latency_ms": probe.latency_ms,
            "http_code": probe.http_code,
            "error": probe.error,
        }));
    }

    Ok(Json(json!({
        "ok": true,
        "target": target,
        "main_domain": main_domain,
        "results": results,
        "summary": {
            "ok": ok_count,
            "slow": slow_count,
            "blocked": blocked_count,
        }
    })))
}

// ───────────────────── POST /api/check/bufferbloat ─────────────────────

const CF_SPEED_URL: &str = "https://speed.cloudflare.com/__down?bytes=5000000";
const OVH_SPEED_URL: &str = "https://proof.ovh.net/files/1Mb.dat";
const BUFFERBLOAT_MAX_BYTES: usize = 5_000_000;
const BUFFERBLOAT_MAX_DOWNLOAD: Duration = Duration::from_secs(5);
const BUFFERBLOAT_RTT_TIMEOUT: Duration = Duration::from_millis(1500);
const BUFFERBLOAT_PROBES: usize = 6;

#[derive(Deserialize, Default)]
pub struct BufferbloatRequest {
    #[serde(default)]
    pub download_url: Option<String>,
}

fn round1(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

#[must_use]
pub fn median_f64(samples: &[f64]) -> Option<f64> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        Some(round1(sorted[mid]))
    } else {
        Some(round1((sorted[mid - 1] + sorted[mid]) / 2.0))
    }
}

#[must_use]
pub fn jitter_f64(samples: &[f64]) -> f64 {
    if samples.len() < 2 {
        return 0.0;
    }
    let diffs: f64 = samples
        .windows(2)
        .map(|pair| (pair[1] - pair[0]).abs())
        .sum();
    round1(diffs / ((samples.len() - 1) as f64))
}

#[must_use]
pub fn grade_bufferbloat(delta_ms: Option<f64>, probes_ok: bool) -> (&'static str, &'static str) {
    if !probes_ok {
        return (
            "F",
            "Не удалось измерить задержку до контрольных серверов (1.1.1.1 / 8.8.8.8)",
        );
    }
    let Some(delta) = delta_ms else {
        return (
            "F",
            "Недостаточно данных для оценки роста задержки под нагрузкой",
        );
    };
    if delta <= 10.0 {
        (
            "A+",
            "Отличный канал: задержка под нагрузкой практически не растёт, идеально для игр и голоса",
        )
    } else if delta <= 25.0 {
        (
            "A",
            "Хороший канал: минимальный bufferbloat, игры и звонки работают стабильно",
        )
    } else if delta <= 60.0 {
        (
            "B",
            "Умеренный bufferbloat: при активных загрузках возможны небольшие скачки пинга",
        )
    } else if delta <= 150.0 {
        (
            "C",
            "Заметный bufferbloat: очередь роутера раздувается под нагрузкой — стоит включить SQM/QoS",
        )
    } else {
        (
            "D",
            "Сильный bufferbloat: пинг резко растёт при скачивании — рекомендуется настроить SQM/ограничение скорости",
        )
    }
}

async fn tcp_rtt_probe_once() -> Option<f64> {
    for target in ["1.1.1.1:443", "8.8.8.8:443"] {
        let started = std::time::Instant::now();
        if let Ok(Ok(stream)) =
            tokio::time::timeout(BUFFERBLOAT_RTT_TIMEOUT, tokio::net::TcpStream::connect(target))
                .await
        {
            drop(stream);
            let ms = started.elapsed().as_secs_f64() * 1000.0;
            return Some(ms.max(0.1));
        }
    }
    None
}

async fn run_rtt_series(count: usize, spacing: Duration) -> Vec<f64> {
    let mut rtts = Vec::with_capacity(count);
    for idx in 0..count {
        if idx > 0 {
            tokio::time::sleep(spacing).await;
        }
        if let Some(ms) = tcp_rtt_probe_once().await {
            rtts.push(ms);
        }
    }
    rtts
}

async fn bounded_download_stream(urls: Vec<String>) -> (usize, Duration) {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(7))
        .user_agent("PrimeProxy/1.0")
        .build()
    {
        Ok(c) => c,
        Err(_) => return (0, Duration::ZERO),
    };

    for url in urls {
        let Ok(mut response) = client.get(&url).send().await else {
            continue;
        };
        if !response.status().is_success() {
            continue;
        }
        let started = std::time::Instant::now();
        let deadline = started + BUFFERBLOAT_MAX_DOWNLOAD;
        let mut total_bytes: usize = 0;

        while total_bytes < BUFFERBLOAT_MAX_BYTES {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, response.chunk()).await {
                Ok(Ok(Some(chunk))) => {
                    total_bytes = total_bytes.saturating_add(chunk.len());
                }
                _ => break,
            }
        }
        if total_bytes > 0 {
            return (total_bytes, started.elapsed());
        }
    }

    (0, Duration::ZERO)
}

/// POST /api/check/bufferbloat — оценка bufferbloat (пинг в покое vs под нагрузкой).
pub async fn bufferbloat(
    body: Option<Json<BufferbloatRequest>>,
) -> Json<Value> {
    let custom_url = body
        .and_then(|Json(req)| req.download_url)
        .map(|s| s.trim().to_string())
        .filter(|s| s.starts_with("https://") || s.starts_with("http://"));

    // Фаза 1: пинг в покое (6 проб с интервалом 120 мс).
    let idle_rtts = run_rtt_series(BUFFERBLOAT_PROBES, Duration::from_millis(120)).await;
    let idle_ping_ms = median_f64(&idle_rtts);
    let idle_jitter_ms = jitter_f64(&idle_rtts);

    // Фаза 2: скачивание потока (до 5 с / 5 МБ) + 6 параллельных замеров RTT.
    let mut urls = Vec::with_capacity(3);
    if let Some(custom) = custom_url {
        urls.push(custom);
    }
    urls.push(CF_SPEED_URL.to_string());
    urls.push(OVH_SPEED_URL.to_string());

    let dl_fut = bounded_download_stream(urls);
    let loaded_probes_fut = async {
        tokio::time::sleep(Duration::from_millis(150)).await;
        run_rtt_series(BUFFERBLOAT_PROBES, Duration::from_millis(150)).await
    };

    let ((bytes_downloaded, dl_elapsed), loaded_rtts) = tokio::join!(dl_fut, loaded_probes_fut);
    let loaded_ping_ms = median_f64(&loaded_rtts);
    let loaded_jitter_ms = jitter_f64(&loaded_rtts);

    let total_probes = BUFFERBLOAT_PROBES * 2;
    let ok_probes = idle_rtts.len() + loaded_rtts.len();
    let packet_loss_pct = round1(
        ((total_probes.saturating_sub(ok_probes)) as f64 / total_probes as f64) * 100.0,
    );

    let delta_ms = match (idle_ping_ms, loaded_ping_ms) {
        (Some(idle), Some(loaded)) => Some(round1((loaded - idle).max(0.0))),
        _ => None,
    };

    let download_mbps = if dl_elapsed.as_secs_f64() > 0.0 && bytes_downloaded > 0 {
        round2((bytes_downloaded as f64 * 8.0) / (dl_elapsed.as_secs_f64() * 1_000_000.0))
    } else {
        0.0
    };

    let probes_ok = !idle_rtts.is_empty() && !loaded_rtts.is_empty();
    let (grade, diagnosis) = grade_bufferbloat(delta_ms, probes_ok);

    Json(json!({
        "ok": true,
        "idle_ping_ms": idle_ping_ms,
        "loaded_ping_ms": loaded_ping_ms,
        "delta_ms": delta_ms,
        "idle_jitter_ms": idle_jitter_ms,
        "loaded_jitter_ms": loaded_jitter_ms,
        "packet_loss_pct": packet_loss_pct,
        "download_mbps": download_mbps,
        "grade": grade,
        "diagnosis": diagnosis,
    }))
}

// ─────────────────────────── тесты ─────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::Duration;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use serde_json::Value;
    use tower::ServiceExt;

    use super::*;

    #[test]
    fn detailed_probe_keeps_latency_and_http_code_from_same_attempt() {
        let mut best = None;
        update_best_probe(&mut best, 100, 200);
        update_best_probe(&mut best, 400, 503);
        assert_eq!(best, Some((100, 200)));
        update_best_probe(&mut best, 50, 204);
        assert_eq!(best, Some((50, 204)));
    }

    /// Фейковые руки: заготовленные результаты по доменам, домены
    /// запоминаются.
    struct FakeProber {
        answers: HashMap<String, ProbeResult>,
        asked: Mutex<Vec<String>>,
    }

    impl FakeProber {
        fn new(answers: HashMap<String, ProbeResult>) -> Arc<Self> {
            Arc::new(Self {
                answers,
                asked: Mutex::new(Vec::new()),
            })
        }
    }

    impl SiteProber for FakeProber {
        fn probe(&self, domain: &str) -> ProbeResult {
            self.asked.lock().unwrap().push(domain.to_string());
            self.answers.get(domain).cloned().unwrap_or(ProbeResult {
                status: "blocked".to_string(),
                ms: None,
                detail: "нет заготовки".to_string(),
            })
        }
    }

    fn ok(ms: u64) -> ProbeResult {
        ProbeResult {
            status: "ok".to_string(),
            ms: Some(ms),
            detail: "HTTP 200".to_string(),
        }
    }

    fn blocked(detail: &str) -> ProbeResult {
        ProbeResult {
            status: "blocked".to_string(),
            ms: None,
            detail: detail.to_string(),
        }
    }

    fn state_with(answers: HashMap<String, ProbeResult>) -> (CheckState, Arc<FakeProber>) {
        let prober = FakeProber::new(answers);
        let state = CheckState::new(Arc::clone(&prober) as Arc<dyn SiteProber>);
        (state, prober)
    }

    async fn post_json(router: axum::Router, uri: &str, body: &str) -> (StatusCode, Value) {
        post_with(router, uri, body, true).await
    }

    /// POST без заголовка content-type: для axum это «тела нет» — ручка
    /// обязана взять дефолтный набор.
    async fn post_bodyless(router: axum::Router, uri: &str) -> (StatusCode, Value) {
        post_with(router, uri, "", false).await
    }

    async fn post_with(
        router: axum::Router,
        uri: &str,
        body: &str,
        with_content_type: bool,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder().method("POST").uri(uri);
        if with_content_type {
            request = request.header("content-type", "application/json");
        }
        let request = request.body(Body::from(body.to_string())).unwrap();
        let response = router.oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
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
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    fn router(state: CheckState) -> axum::Router {
        crate::router(crate::App {
            check: state,
            ..crate::App::test_defaults()
        })
    }

    #[test]
    fn attempt_status_classifies_codes_and_errors() {
        assert_eq!(attempt_status(Some(200), 100, None), AttemptStatus::Ok);
        assert_eq!(attempt_status(Some(301), 100, None), AttemptStatus::Ok);
        // Любой код HTTP — транспорт жив; медленный ответ — slow.
        assert_eq!(attempt_status(Some(403), 100, None), AttemptStatus::Ok);
        assert_eq!(attempt_status(Some(503), 100, None), AttemptStatus::Ok);
        assert_eq!(
            attempt_status(Some(200), SLOW_MS + 1, None),
            AttemptStatus::Slow
        );
        // Граница: ровно 2000 мс — ещё не slow.
        assert_eq!(attempt_status(Some(200), SLOW_MS, None), AttemptStatus::Ok);
        // Ошибки сети и отсутствие кода — провал попытки.
        for error in [ProbeError::Timeout, ProbeError::Connect, ProbeError::Other] {
            assert_eq!(attempt_status(None, 0, Some(error)), AttemptStatus::Failed);
        }
        assert_eq!(attempt_status(None, 0, None), AttemptStatus::Failed);
    }

    #[test]
    fn combine_attempts_blocks_only_when_all_failed() {
        assert_eq!(combine_attempts(&[]), "blocked");
        assert_eq!(
            combine_attempts(&[AttemptStatus::Failed, AttemptStatus::Failed]),
            "blocked"
        );
        assert_eq!(
            combine_attempts(&[AttemptStatus::Failed, AttemptStatus::Ok]),
            "ok"
        );
        assert_eq!(
            combine_attempts(&[AttemptStatus::Slow, AttemptStatus::Failed]),
            "slow"
        );
    }

    #[test]
    fn normalize_domains_trims_dedupes_and_caps() {
        let domains = normalize_domains(&[
            " YouTube.COM ".to_string(),
            "youtube.com".to_string(),
            String::new(),
            "discord.com".to_string(),
        ]);
        assert_eq!(domains, vec!["youtube.com", "discord.com"]);
        let many: Vec<String> = (0..MAX_DOMAINS + 5)
            .map(|i| format!("d{i}.example"))
            .collect();
        assert_eq!(normalize_domains(&many).len(), MAX_DOMAINS);
    }

    #[tokio::test]
    async fn sites_start_and_status_roundtrip() {
        let mut answers = HashMap::new();
        answers.insert("www.youtube.com".to_string(), ok(120));
        answers.insert("discord.com".to_string(), blocked("connect: отказ"));
        let (state, prober) = state_with(answers);
        let app = router(state.clone());

        let (status, answer) = post_json(
            app,
            "/api/check/sites",
            r#"{"domains":["www.youtube.com","discord.com"]}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer["ok"], true);
        assert_eq!(answer["count"], 2);
        assert!(answer["started_at"].as_i64().is_some());

        // Прогон фоновый: статус мог быть и до конца, дожидаемся done.
        for _ in 0..100 {
            let (_, snapshot) = get(router(state.clone()), "/api/check/sites/status").await;
            if snapshot["done"] == true {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let (_, snapshot) = get(router(state.clone()), "/api/check/sites/status").await;
        assert_eq!(snapshot["done"], true);
        let results = snapshot["results"].as_array().expect("результаты");
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["domain"], "www.youtube.com");
        assert_eq!(results[0]["status"], "ok");
        assert_eq!(results[0]["ms"], 120);
        assert_eq!(results[1]["domain"], "discord.com");
        assert_eq!(results[1]["status"], "blocked");
        assert!(results[1]["ms"].is_null());
        let asked = prober.asked.lock().unwrap();
        assert_eq!(
            *asked,
            vec!["www.youtube.com".to_string(), "discord.com".to_string()]
        );
    }

    #[tokio::test]
    async fn sites_start_accepts_empty_body_and_uses_defaults() {
        let (state, prober) = state_with(HashMap::new());
        let app = router(state.clone());
        let (status, answer) = post_bodyless(app, "/api/check/sites").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer["count"], DEFAULT_DOMAINS.len());
        // Прогон фоновый: дожидаемся, пока все дефолтные цели спросятся.
        for _ in 0..100 {
            if prober.asked.lock().unwrap().len() == DEFAULT_DOMAINS.len() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(prober.asked.lock().unwrap().len(), DEFAULT_DOMAINS.len());
    }

    #[tokio::test]
    async fn sites_start_rejects_running_job() {
        let (state, _prober) = state_with(HashMap::new());
        // Заняли слот незавершённым прогоном.
        state.begin_job().expect("слот занят");
        let (status, answer) = post_json(
            router(state),
            "/api/check/sites",
            r#"{"domains":["b.example"]}"#,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(answer["error"], "проверка уже идёт");
    }

    #[tokio::test]
    async fn sites_status_without_job_is_empty() {
        let (state, _prober) = state_with(HashMap::new());
        let (_, answer) = get(router(state), "/api/check/sites/status").await;
        assert_eq!(answer["done"], false);
        assert!(answer["started_at"].is_null());
        assert_eq!(answer["results"].as_array().expect("пусто").len(), 0);
    }

    #[tokio::test]
    async fn rerun_after_done_replaces_job() {
        let (state, _prober) = state_with(HashMap::new());
        let job = state.begin_job().expect("слот занят");
        job.lock().unwrap().done = true;
        let (status, answer) = post_json(
            router(state),
            "/api/check/sites",
            r#"{"domains":["b.example"]}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer["count"], 1);
    }

    #[test]
    fn real_prober_initializes_shared_client() {
        let prober = RealProber::default();
        assert!(prober.shared_client().is_ok());
    }

    #[test]
    fn curated_service_hosts_maps_services_and_domains() {
        let (main, yt) = curated_service_hosts("YouTube").expect("youtube");
        assert_eq!(main, "www.youtube.com");
        assert!(yt.iter().any(|h| h.domain == "i.ytimg.com"));
        assert!(yt.iter().any(|h| h.domain == "redirector.googlevideo.com"));

        let (main_dc, dc) = curated_service_hosts("https://discord.com/channels/@me").expect("discord");
        assert_eq!(main_dc, "discord.com");
        assert!(dc.iter().any(|h| h.domain == "gateway.discord.gg"));

        assert!(curated_service_hosts("Twitch").is_some());
        assert!(curated_service_hosts("Instagram").is_some());
        assert!(curated_service_hosts("Steam").is_some());
        assert!(curated_service_hosts("Telegram").is_some());
        assert!(curated_service_hosts("example.org").is_none());
    }

    #[test]
    fn extract_asset_hosts_parses_external_cdns_and_dedupes() {
        let html = r#"
            <html>
              <head>
                <link rel="stylesheet" href="https://example.com/main.css">
                <link rel="stylesheet" href="https://cdn1.example.net/style.css">
                <SCRIPT SRC="//cdn2.example.org/app.js"></SCRIPT>
                <script src="https://cdn1.example.net/dup.js"></script>
                <script src="/local/relative.js"></script>
              </head>
              <body>
                <img src='http://img1.example.io/a.png'>
                <img src="https://img2.example.io/b.png">
                <img src="https://img3.example.io/c.png">
                <img src="https://img4.example.io/d.png">
                <img src="https://img5.example.io/e.png">
              </body>
            </html>
        "#;
        let hosts = extract_asset_hosts(html, "example.com", 6);
        assert_eq!(
            hosts,
            vec![
                "cdn1.example.net",
                "cdn2.example.org",
                "img1.example.io",
                "img2.example.io",
                "img3.example.io",
                "img4.example.io",
            ]
        );
    }

    #[test]
    fn bufferbloat_math_and_grading_work() {
        assert_eq!(median_f64(&[]), None);
        assert_eq!(median_f64(&[30.0, 10.0, 20.0]), Some(20.0));
        assert_eq!(median_f64(&[10.0, 20.0, 30.0, 40.0]), Some(25.0));
        assert_eq!(jitter_f64(&[10.0]), 0.0);
        assert_eq!(jitter_f64(&[10.0, 14.0, 12.0]), 3.0);

        assert_eq!(grade_bufferbloat(Some(5.0), true).0, "A+");
        assert_eq!(grade_bufferbloat(Some(10.0), true).0, "A+");
        assert_eq!(grade_bufferbloat(Some(25.0), true).0, "A");
        assert_eq!(grade_bufferbloat(Some(60.0), true).0, "B");
        assert_eq!(grade_bufferbloat(Some(150.0), true).0, "C");
        assert_eq!(grade_bufferbloat(Some(150.1), true).0, "D");
        assert_eq!(grade_bufferbloat(Some(5.0), false).0, "F");
        assert_eq!(grade_bufferbloat(None, true).0, "F");
    }

    #[test]
    fn probe_options_clamp_bounds_and_defaults() {
        assert_eq!(clamp_probe_timeout_ms(None), 5000);
        assert_eq!(clamp_probe_timeout_ms(Some(100)), 800);
        assert_eq!(clamp_probe_timeout_ms(Some(800)), 800);
        assert_eq!(clamp_probe_timeout_ms(Some(2200)), 2200);
        assert_eq!(clamp_probe_timeout_ms(Some(10_000)), 10_000);
        assert_eq!(clamp_probe_timeout_ms(Some(99_999)), 10_000);

        assert_eq!(clamp_probe_attempts(None), ATTEMPTS);
        assert_eq!(clamp_probe_attempts(Some(0)), 1);
        assert_eq!(clamp_probe_attempts(Some(1)), 1);
        assert_eq!(clamp_probe_attempts(Some(3)), 3);
        assert_eq!(clamp_probe_attempts(Some(10)), 3);
    }

    #[tokio::test]
    async fn sites_passes_timeout_and_attempts_and_keeps_compat() {
        struct RecordingProber {
            calls: Mutex<Vec<(String, Option<u64>, Option<usize>)>>,
        }
        impl SiteProber for RecordingProber {
            fn probe(&self, _domain: &str) -> ProbeResult {
                ok(50)
            }
            fn probe_with_options(
                &self,
                domain: &str,
                timeout_ms: Option<u64>,
                attempts: Option<usize>,
            ) -> ProbeResult {
                self.calls
                    .lock()
                    .unwrap()
                    .push((domain.to_string(), timeout_ms, attempts));
                ok(50)
            }
        }

        let prober = Arc::new(RecordingProber {
            calls: Mutex::new(Vec::new()),
        });
        let state = CheckState::new(prober.clone());

        // Обратная совместимость: только domains, без timeout_ms/attempts.
        let (status, _) = post_json(
            router(state.clone()),
            "/api/check/sites",
            r#"{"domains":["example.com"]}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        for _ in 0..100 {
            let (_, snap) = get(router(state.clone()), "/api/check/sites/status").await;
            if snap["done"] == true {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            *prober.calls.lock().unwrap(),
            vec![("example.com".to_string(), None, None)]
        );

        // Явные timeout_ms и attempts передаются в пробер.
        let (status, _) = post_json(
            router(state.clone()),
            "/api/check/sites",
            r#"{"domains":["fast.example"],"timeout_ms":1500,"attempts":1}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        for _ in 0..100 {
            let (_, snap) = get(router(state.clone()), "/api/check/sites/status").await;
            if snap["done"] == true {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            *prober.calls.lock().unwrap(),
            vec![
                ("example.com".to_string(), None, None),
                ("fast.example".to_string(), Some(1500), Some(1)),
            ]
        );
    }
}
