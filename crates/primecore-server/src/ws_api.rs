//! HTTP-ручки управления обходом nfqws2 (zapret2) для вкладки интерфейса:
//! каталог пресетов, запуск и остановка обхода, статус, журнал и
//! привилегии (состояние повышения, запуск демон-помощника `privd`).
//!
//! Логика запуска собрана в [`primecore_ws::runner_nfqws2`] (стрип
//! Windows-only строк, подстановка маркеров листов, план запуска, текст
//! правил nftables); этот модуль только склеивает её с HTTP: хранит
//! состояние запущенного обхода и исполняет привилегированные операции
//! через демон `privd` по unix-сокету ([`PrivdExecutor`]).
//!
//! Привилегии: сервер сам не повышает права — все привилегированные
//! операции (`nft -f -`, удаление таблицы, spawn nfqws2) уходят JSON-
//! запросом демону `privd`, который один раз запускается через
//! `pkexec`/`sudo` (ручка `POST /api/ws/privilege/grant`). Если демон не
//! поднят, start/stop отвечают 409 с приглашением нажать «Разрешить».
//! В тестах руки подменяются фейком, сокет не трогается.

use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{FromRef, Query, State};
use axum::http::StatusCode;
use axum::Json;
use primecore_privilege::{
    client, helper_command, is_valid, load_state, needs_prompt, save_state, PrivilegeState,
};
use primecore_ws::runner::launch_args_from_preset_text;
use primecore_ws::runner_nfqws2::{
    nfqws2_launch_plan, nft_rules_text, strip_windows_only, substitute_hostlist_markers,
    HostlistFilterMode, HostlistSubstitution, Nfqws2LaunchPlan, Nfqws2NftFilters,
};
use serde::Deserialize;
use serde_json::{json, Value};

mod strategy;

use self::strategy::{normalize_exclusions, CustomSite, Scope, Strategy};
use crate::App;

const ENGINE_NAME: &str = if cfg!(windows) { "winws2" } else { "nfqws2" };
/// Ёмкость кольцевого буфера журнала.
const LOG_CAPACITY: usize = 2000;
/// Метка пакета nfqws2 (`NFQWS2_DESYNC_MARK`, та же в правилах nft).
const FWMARK: &str = "0x40000000";
/// Имя nft-таблицы обхода.
const NFT_TABLE: &str = "zapret2";
/// Очередь по умолчанию, если в запросе старта нет `qnum`.
const DEFAULT_QNUM: u32 = 300;
/// Порты TCP — эталонные `NFQWS2_PORTS_TCP` из `config.default`.
const TCP_PORTS: &str = "80,443";
/// Порты UDP — эталонные `NFQWS2_PORTS_UDP`.
const UDP_PORTS: &str = "443";
/// «Первые пакеты» — эталонные `NFQWS2_*_PKT_OUT/IN`.
const TCP_PKT_OUT: u32 = 20;
const TCP_PKT_IN: u32 = 10;
const UDP_PKT_OUT: u32 = 5;
const UDP_PKT_IN: u32 = 3;
/// Служебные подсети-исключения (как в example `nfqws2_plan`): локальный
/// трафик не должен попадать в очередь nfqws2.
const NOZAPRET4: [&str; 6] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
];
const NOZAPRET6: [&str; 3] = ["::1/128", "fe80::/10", "fc00::/7"];

/// Сокет демона `privd` по умолчанию.
const DEFAULT_PRIV_SOCK: &str = "/tmp/primecore-privd.sock";
/// Сообщение о не поднятых правах (демон `privd` не отвечает).
pub(crate) const NO_PRIVILEGE_ERROR: &str = "нет прав: нажмите «Разрешить» — запустится privd";
/// Сколько пресетов можно объединить в один запуск.
///
/// Это не технический предел, а защита от заведомо бессмысленных запросов:
/// на Windows объединённый пресет уходит в `@config`-файл, поэтому длина
/// командной строки (32767 символов) набор больше не ограничивает.
const MAX_NAMES: usize = 64;
/// Таймаут проверки пресета `--dry-run`.
const DRY_RUN_TIMEOUT: Duration = Duration::from_secs(15);
/// Сколько последних строк stderr показывать при неудаче `--dry-run`.
const DRY_RUN_TAIL_LINES: usize = 15;
/// Сколько ждать появления сокета `privd` после запуска помощника.
const GRANT_WAIT: Duration = Duration::from_secs(60);
/// Шаг опроса сокета `privd`.
const GRANT_INTERVAL: Duration = Duration::from_millis(500);

// ───────────────────────── состояние обхода ───────────────────────────

/// Кольцевой буфер журнала со сквозной нумерацией строк: номер растёт
/// навсегда, старые строки вытесняются по capacity.
pub struct RingBuffer {
    capacity: usize,
    /// Номер следующей строки (нумерация с 1).
    next_number: u64,
    lines: VecDeque<(u64, String)>,
}

impl RingBuffer {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            next_number: 1,
            lines: VecDeque::new(),
        }
    }

    /// Кладёт строку в буфер, выдавая ей очередной сквозной номер.
    pub fn push(&mut self, line: String) {
        let number = self.next_number;
        self.next_number += 1;
        if self.lines.len() == self.capacity {
            self.lines.pop_front();
        }
        self.lines.push_back((number, line));
    }

    /// Строки с номером больше `after`, по возрастанию номеров.
    #[must_use]
    pub fn since(&self, after: u64) -> Vec<String> {
        self.lines
            .iter()
            .filter(|(number, _)| *number > after)
            .map(|(_, line)| line.clone())
            .collect()
    }

    /// Всего строк записано за всё время.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.next_number - 1
    }

    /// Строк, вытесненных из буфера из-за capacity.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.total() - self.lines.len() as u64
    }
}

/// Общий журнал сообщений управления (статус-события и ошибки сервера).
///
/// Вывод самого nfqws2 уходит в stdout/stderr демона `privd` (он живёт
/// дольше соединения и не отдаёт трубы клиенту); реальный stdout можно
/// потом читать через journal — здесь буфер наполняют только события
/// запуска/остановки и ошибки сервера.
pub type LogSink = Arc<Mutex<RingBuffer>>;

/// Ошибка проверки пресета `--dry-run`: текст для пользователя и хвост
/// stderr (последние строки) для диагностики.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunFailure {
    /// Короткое человеко-читаемое сообщение.
    pub error: String,
    /// Последние строки вывода nfqws2.
    pub tail: String,
}

/// Привилегированные руки обхода: проверка живости демона, правила
/// nftables, запуск/убийство демона — всё через демон `privd`. Реализация
/// по умолчанию — [`PrivdExecutor`]; в тестах подставляется фейк.
pub trait PrivilegedExecutor: Send + Sync {
    /// Демон `privd` отвечает? Ошибка — человеко-читаемый текст.
    fn ping(&self) -> Result<(), String>;
    fn check_start_access(&self) -> Result<(), (StatusCode, String)> {
        self.ping()
            .map_err(|_| (StatusCode::CONFLICT, NO_PRIVILEGE_ERROR.to_string()))
    }
    /// Применяет полный текст правил (`nft -f -`). Ошибка — текст.
    fn run_nft_script(&self, text: &str) -> Result<(), String>;
    /// Удаляет таблицу `inet zapret2`. Отсутствие таблицы — не ошибка
    /// (эквивалент `2>/dev/null`).
    fn delete_nft_table(&self) -> Result<(), String>;
    /// Запускает демона по плану, возвращает ручку процесса.
    fn run_daemon(&self, plan: &Nfqws2LaunchPlan) -> Result<DaemonProcess, String>;
    /// Завершает процесс по pid.
    fn kill(&self, pid: u32) -> Result<(), String>;
    /// Жив ли процесс по pid.
    fn is_running(&self, pid: u32) -> Result<bool, String>;
    /// Проверка пресета без применения правил: запуск движка с
    /// `--dry-run` вместо `--pidfile`/`--daemon` (это НЕ привилегированная
    /// операция — процесс порождается напрямую из сервера).
    ///
    /// Берётся весь план, а не только аргументы: пресет ссылается на файлы
    /// относительно своей рабочей папки (`lua/…`, `lists/…`, `bin/…`), и без
    /// `cwd` движок их не находит.
    fn dry_run(&self, plan: &Nfqws2LaunchPlan) -> Result<(), DryRunFailure>;
    /// Гасит процессы движка, которые ядро не отслеживает (остались после
    /// аварийного завершения прошлого ядра). Иначе `--dry-run` падает с
    /// «A copy of winws2 is already running with the same filter».
    fn stop_strays(&self, _exe: &str) -> Result<(), String> {
        Ok(())
    }
}

/// Ручка запущенного через `privd` демона: только pid — процесс принадлежит
/// демону, поэтому kill/статус тоже идут операциями протокола.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonProcess {
    pid: u32,
    sock: String,
}

impl DaemonProcess {
    #[must_use]
    pub fn new(pid: u32, sock: String) -> Self {
        Self { pid, sock }
    }

    /// PID демона.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Завершить процесс (`op kill`).
    ///
    /// # Errors
    /// Сокет не отвечает или демон вернул ошибку — текст.
    #[cfg(unix)]
    pub fn kill(&self) -> Result<(), String> {
        let reply = request_privd(&self.sock, json!({ "op": "kill", "pid": self.pid }))?;
        if reply["ok"] == json!(true) {
            Ok(())
        } else {
            Err(error_text(&reply, "демон не завершил процесс"))
        }
    }

    /// Жив ли процесс (`op status`).
    ///
    /// # Errors
    /// Сокет не отвечает или демон вернул ошибку — текст.
    #[cfg(unix)]
    pub fn is_running(&self) -> Result<bool, String> {
        let reply = request_privd(&self.sock, json!({ "op": "status", "pid": self.pid }))?;
        if reply["ok"] == json!(true) {
            Ok(reply["running"].as_bool().unwrap_or(false))
        } else {
            Err(error_text(&reply, "демон не ответил на status"))
        }
    }
}

/// Руки через демон `privd`: каждый вызов — один запрос по unix-сокету.
///
/// Только unix: на Windows демона нет, там [`WindowsExecutor`].
#[cfg(unix)]
pub struct PrivdExecutor {
    sock: String,
}

#[cfg(unix)]
impl PrivdExecutor {
    #[must_use]
    pub fn new(sock: String) -> Self {
        Self { sock }
    }
}

#[cfg(unix)]
impl PrivilegedExecutor for PrivdExecutor {
    fn ping(&self) -> Result<(), String> {
        client::connect_and_ping(&self.sock)
    }

    fn run_nft_script(&self, text: &str) -> Result<(), String> {
        let reply = request_privd(&self.sock, json!({ "op": "nft", "script": text }))?;
        if reply["ok"] == json!(true) {
            Ok(())
        } else {
            Err(error_text(&reply, "nft отверг правила"))
        }
    }

    fn delete_nft_table(&self) -> Result<(), String> {
        let reply = request_privd(
            &self.sock,
            json!({ "op": "nft_delete", "table": NFT_TABLE }),
        )?;
        if reply["ok"] == json!(true) {
            Ok(())
        } else {
            Err(error_text(&reply, "nft не удалил таблицу"))
        }
    }

    fn run_daemon(&self, plan: &Nfqws2LaunchPlan) -> Result<DaemonProcess, String> {
        let reply = request_privd(
            &self.sock,
            json!({
                "op": "daemon",
                "exe": plan.exe,
                "args": plan.args,
                "cwd": plan.cwd,
                "env": plan.env,
                "pidfile": plan.pidfile,
            }),
        )?;
        if reply["ok"] != json!(true) {
            return Err(error_text(&reply, "демон не запустил nfqws2"));
        }
        let pid = reply["pid"]
            .as_u64()
            .ok_or_else(|| format!("демон не вернул pid: {reply}"))?;
        let pid = u32::try_from(pid).map_err(|error| format!("странный pid {pid}: {error}"))?;
        Ok(DaemonProcess::new(pid, self.sock.clone()))
    }

    fn kill(&self, pid: u32) -> Result<(), String> {
        DaemonProcess::new(pid, self.sock.clone()).kill()
    }

    fn is_running(&self, pid: u32) -> Result<bool, String> {
        DaemonProcess::new(pid, self.sock.clone()).is_running()
    }

    fn dry_run(&self, plan: &Nfqws2LaunchPlan) -> Result<(), DryRunFailure> {
        dry_run_process(plan)
    }
}

/// Руки обхода на Windows: постоянного демона привилегий там нет, поэтому
/// движок `winws2` запускается напрямую (права даёт UAC), а nftables не
/// нужен вовсе — фильтрацию и перехват движок делает сам через WinDivert.
#[cfg(windows)]
#[derive(Debug, Default)]
pub struct WindowsExecutor;

#[cfg(windows)]
impl WindowsExecutor {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[cfg(windows)]
impl PrivilegedExecutor for WindowsExecutor {
    fn ping(&self) -> Result<(), String> {
        // Демона нет и не требуется: движок — обычный процесс.
        Ok(())
    }

    fn check_start_access(&self) -> Result<(), (StatusCode, String)> {
        check_windivert_access(crate::win_tools::is_elevated())
    }

    fn run_nft_script(&self, _text: &str) -> Result<(), String> {
        // nftables на Windows нет: правила пометки пакетов не нужны.
        Ok(())
    }

    fn delete_nft_table(&self) -> Result<(), String> {
        Ok(())
    }

    fn run_daemon(&self, plan: &Nfqws2LaunchPlan) -> Result<DaemonProcess, String> {
        let mut cmd = std::process::Command::new(&plan.exe);
        cmd.args(&plan.args)
            .current_dir(&plan.cwd)
            .envs(&plan.env)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        configure_engine_command(&mut cmd, &plan.exe);
        let mut child = cmd
            .spawn()
            .map_err(|error| {
                elevation_hint(&plan.exe, &error).unwrap_or_else(|| {
                    format!("не удалось запустить {}: {error}", plan.exe)
                })
            })?;
        let pid = child.id();
        crate::win_tools::assign_process_to_job(pid);
        let readers = [
            startup_tail(child.stderr.take()),
            startup_tail(child.stdout.take()),
        ];
        let deadline = Instant::now() + Duration::from_millis(800);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let details = readers.iter().find_map(|reader| {
                        reader
                            .recv_timeout(Duration::from_millis(100))
                            .ok()
                            .filter(|s| !s.is_empty())
                    });
                    let reason = details.as_deref().unwrap_or(
                        "Проверьте наличие файлов WinDivert и доступ к драйверу.",
                    );
                    return Err(format!(
                        "{} завершился при запуске ({status}): {reason}", plan.exe
                    ));
                }
                Ok(None) if Instant::now() >= deadline => break,
                Ok(None) => std::thread::sleep(Duration::from_millis(40)),
                Err(error) => {
                    let _ = child.kill();
                    return Err(format!("Не удалось проверить запуск {}: {error}", plan.exe));
                }
            }
        }
        Ok(DaemonProcess::new(pid, String::new()))
    }

    fn kill(&self, pid: u32) -> Result<(), String> {
        let output = crate::win_tools::system_command("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .output()
            .map_err(|error| format!("не удалось запустить taskkill: {error}"))?;
        // Процесс уже умер — это не ошибка (idempotent-убийство).
        if output.status.success() || !self.is_running(pid)? {
            return Ok(());
        }
        Err(format!(
            "taskkill {pid}: {}",
            text_or_no_details(&output.stderr)
        ))
    }

    fn is_running(&self, pid: u32) -> Result<bool, String> {
        Ok(crate::win_tools::is_process_running(pid))
    }

    fn dry_run(&self, plan: &Nfqws2LaunchPlan) -> Result<(), DryRunFailure> {
        dry_run_process(plan)
    }

    fn stop_strays(&self, exe: &str) -> Result<(), String> {
        let absolute = std::fs::canonicalize(exe)
            .map_err(|error| format!("путь движка {exe}: {error}"))?;
        let absolute = absolute.to_string_lossy();
        let absolute = absolute.strip_prefix(r"\\?\").unwrap_or(&absolute).to_string();
        let script = "$p = $env:PB_ENGINE_PATH; \
            $found = @(Get-Process -Name winws2 -ErrorAction SilentlyContinue | \
            Where-Object { $_.Path -and ($_.Path -ieq $p) }); \
            $found | Stop-Process -Force -ErrorAction SilentlyContinue; \
            $found.Count";
        let output = crate::win_tools::powershell(script)
            .env("PB_ENGINE_PATH", &absolute)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .output()
            .map_err(|error| format!("не удалось проверить старые копии движка: {error}"))?;
        let stopped: u32 = String::from_utf8_lossy(&output.stdout).trim().parse().unwrap_or(0);
        if stopped > 0 {
            std::thread::sleep(Duration::from_millis(500));
        }
        Ok(())
    }
}

#[cfg(windows)]
fn check_windivert_access(elevated: Result<bool, String>) -> Result<(), (StatusCode, String)> {
    match elevated {
        Ok(true) => Ok(()),
        Ok(false) => Err((
            StatusCode::CONFLICT,
            "Для запуска winws2 с драйвером WinDivert перезапустите PrimeBypass от имени администратора.".to_string(),
        )),
        Err(error) => Err((StatusCode::INTERNAL_SERVER_ERROR, error)),
    }
}

// Читаем оба потока до выхода движка: закрытый или заполненный канал
// может оборвать его работу. Храним только последние 4 КиБ диагностики.
#[cfg(windows)]
fn startup_tail(
    stream: Option<impl std::io::Read + Send + 'static>,
) -> std::sync::mpsc::Receiver<String> {
    let (sender, receiver) = std::sync::mpsc::channel();
    if let Some(mut stream) = stream {
        std::thread::spawn(move || {
            let mut buf = [0; 4096];
            let mut tail = VecDeque::with_capacity(buf.len());
            loop {
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        tail.drain(..(tail.len() + n).saturating_sub(buf.len()));
                        tail.extend(&buf[..n]);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => {
                        let _ = sender.send(format!("Не удалось прочитать вывод движка: {error}"));
                        return;
                    }
                }
            }
            let text = String::from_utf8_lossy(tail.make_contiguous());
            let _ = sender.send(dry_run_tail(text.trim(), 4));
        });
    }
    receiver
}

/// Текст последней строки вывода одной строкой; пустой — «нет пояснений».
#[cfg(windows)]
fn text_or_no_details(bytes: &[u8]) -> String {
    let trimmed = String::from_utf8_lossy(bytes).trim().to_string();
    if trimmed.is_empty() {
        "нет пояснений".to_string()
    } else {
        trimmed
    }
}

/// Подсказка вместо сырой ошибки, если Windows требует повышения прав.
///
/// 740 = `ERROR_ELEVATION_REQUIRED`: у `winws2` в манифесте стоит
/// «запуск от имени администратора», а приложение открыто обычным способом.
/// Оболочка сама просит UAC при старте, поэтому помогает перезапуск
/// приложения с подтверждением запроса Windows.
#[cfg(windows)]
fn elevation_hint(exe: &str, error: &std::io::Error) -> Option<String> {
    (error.raw_os_error() == Some(740)).then(|| {
        format!(
            "движок {exe} требует прав администратора: закройте приложение и запустите его снова, подтвердив запрос Windows"
        )
    })
}

/// Повышение прав движку нужно только на Windows.
#[cfg(not(windows))]
fn elevation_hint(_exe: &str, _error: &std::io::Error) -> Option<String> {
    None
}

/// Один запрос к демону `privd`: строка-запрос → разобранный JSON-ответ.
///
/// На Windows демона нет: клиент ответит понятной ошибкой, и вызывающий код
/// покажет её пользователю (см. [`WindowsExecutor`]).
///
/// # Errors
/// Сокет не отвечает или ответ не JSON — текст.
#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn request_privd(sock: &str, request: Value) -> Result<Value, String> {
    let reply = client::request(sock, &request.to_string())?;
    serde_json::from_str(&reply).map_err(|error| format!("ответ демона не JSON: {error} ({reply})"))
}

/// Поле `error` ответа или запасной текст.
#[cfg(unix)]
fn error_text(reply: &Value, fallback: &str) -> String {
    reply["error"]
        .as_str()
        .filter(|text| !text.trim().is_empty())
        .map_or_else(|| fallback.to_string(), str::to_string)
}

#[cfg(windows)]
fn configure_engine_command(cmd: &mut std::process::Command, exe: &str) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
    if let Some(dir) = Path::new(exe).parent().filter(|p| !p.as_os_str().is_empty()) {
        let mut paths = vec![dir.to_path_buf()];
        if let Some(existing) = std::env::var_os("PATH") {
            paths.extend(std::env::split_paths(&existing));
        }
        if let Ok(joined) = std::env::join_paths(paths) {
            cmd.env("PATH", joined);
        }
    }
}

#[cfg(not(windows))]
fn configure_engine_command(_cmd: &mut std::process::Command, _exe: &str) {}

const STATUS_DLL_INIT_FAILED_CODE: i32 = -1073741502; // 0xC0000142

fn is_dll_init_failure_code(code: Option<i32>) -> bool {
    code == Some(STATUS_DLL_INIT_FAILED_CODE)
}

/// Проверка пресета `--dry-run`: прямой запуск движка (права не нужны)
/// с аргументами плана, где `--pidfile…`/`--daemon` заменены на
/// `--dry-run`. Успех — код возврата 0; иначе хвост stderr в ошибке.
///
/// Рабочая папка берётся из плана: пресет ссылается на `lua/…`, `lists/…`,
/// `bin/…` относительно неё, и при запуске из папки сервера движок падает
/// с «bad file 'lua/…'».
fn dry_run_process(plan: &Nfqws2LaunchPlan) -> Result<(), DryRunFailure> {
    let exe = plan.exe.as_str();
    let run_args = match dry_run_plan_args(plan) {
        Ok(args) => args,
        Err(error) => {
            return Err(DryRunFailure {
                error,
                tail: String::new(),
            })
        }
    };

    const MAX_ATTEMPTS: usize = 3;
    for attempt in 0..MAX_ATTEMPTS {
        let mut cmd = std::process::Command::new(exe);
        cmd.args(&run_args)
            .current_dir(&plan.cwd)
            .envs(&plan.env)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        configure_engine_command(&mut cmd, exe);

        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(error) => {
                let message = elevation_hint(exe, &error)
                    .unwrap_or_else(|| format!("не удалось запустить {exe}: {error}"));
                return Err(DryRunFailure {
                    error: message,
                    tail: String::new(),
                });
            }
        };
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let stdout_reader = std::thread::spawn(move || read_all_to_string(stdout));
        let stderr_reader = std::thread::spawn(move || read_all_to_string(stderr));

        let deadline = Instant::now() + DRY_RUN_TIMEOUT;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(error) => {
                    return Err(DryRunFailure {
                        error: format!("не дождались проверки пресета: {error}"),
                        tail: String::new(),
                    });
                }
            }
        };
        let output = format!(
            "{}{}",
            stdout_reader.join().unwrap_or_default(),
            stderr_reader.join().unwrap_or_default()
        );
        match status {
            None => {
                return Err(DryRunFailure {
                    error: format!(
                        "проверка пресета (--dry-run) не завершилась за {} с",
                        DRY_RUN_TIMEOUT.as_secs()
                    ),
                    tail: dry_run_tail(&output, DRY_RUN_TAIL_LINES),
                });
            }
            Some(status) if status.success() => return Ok(()),
            Some(status) => {
                if is_dll_init_failure_code(status.code()) && attempt + 1 < MAX_ATTEMPTS {
                    std::thread::sleep(Duration::from_millis(350));
                    continue;
                }
                return Err(DryRunFailure {
                    error: format!("проверка пресета (--dry-run) не прошла: код {status}"),
                    tail: dry_run_tail(&output, DRY_RUN_TAIL_LINES),
                });
            }
        }
    }

    Err(DryRunFailure {
        error: "проверка пресета (--dry-run) не прошла после повторов".to_string(),
        tail: String::new(),
    })
}

/// Аргументы проверки `--dry-run`: из аргументов плана убираются
/// `--pidfile…`/`--daemon`, в конец добавляется `--dry-run`.
#[must_use]
pub fn dry_run_args(args: &[String]) -> Vec<String> {
    args.iter()
        .filter(|arg| !arg.starts_with("--pidfile") && arg.as_str() != "--daemon")
        .cloned()
        .chain(["--dry-run".to_string()])
        .collect()
}

/// Аргументы проверки для плана целиком.
///
/// Windows-план несёт единственный `@config`: дописать `--dry-run` в конец
/// нельзя — движок принимает `@файл` только как единственный аргумент.
/// Поэтому рядом создаётся копия конфига с добавленным флагом.
fn dry_run_plan_args(plan: &Nfqws2LaunchPlan) -> Result<Vec<String>, String> {
    let [only] = plan.args.as_slice() else {
        return Ok(dry_run_args(&plan.args));
    };
    let Some(config_path) = only.strip_prefix('@') else {
        return Ok(dry_run_args(&plan.args));
    };
    let text = std::fs::read_to_string(config_path)
        .map_err(|error| format!("@config не прочитан: {error}"))?;
    let dry_path = dry_run_config_path(config_path);
    write_file_atomic(Path::new(&dry_path), &format!("{text}--dry-run\n"))?;
    Ok(vec![format!("@{dry_path}")])
}

/// Путь копии `@config` для проверки: рядом с исходным, с суффиксом `_dry`.
fn dry_run_config_path(config_path: &str) -> String {
    let path = Path::new(config_path);
    let stem = path
        .file_stem()
        .and_then(|value| value.to_str())
        .unwrap_or("winws2_at");
    path.with_file_name(format!("{stem}_dry.txt"))
        .to_string_lossy()
        .into_owned()
}

/// Читает поток целиком в строку (поток-читатель для фонового вывода).
fn read_all_to_string(stream: Option<impl std::io::Read + Send>) -> String {
    let Some(mut stream) = stream else {
        return String::new();
    };
    let mut text = String::new();
    let _ = std::io::Read::read_to_string(&mut stream, &mut text);
    text
}

/// Последние `max_lines` строк вывода одной строкой через `\n`.
#[must_use]
pub fn dry_run_tail(output: &str, max_lines: usize) -> String {
    let lines: Vec<&str> = output.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

// ─────────────────────── состояние и ручки axum ───────────────────────

/// Запущенный обход: имена пресетов, очередь, pid и pid-файл демона
/// (процесс принадлежит `privd`, поэтому хранится не `Child`, а pid).
#[derive(Clone)]
struct Running {
    names: Vec<String>,
    system_wide: bool,
    custom_sites: Vec<CustomSite>,
    excluded_domains: Vec<String>,
    hostlist_mode: String,
    game_filter: bool,
    qnum: u32,
    pid: Option<u32>,
    pidfile: String,
}

/// Состояние вкладки обхода: контроллер запуска, журнал, руки исполнения,
/// пути сокета `privd` и каталога состояния привилегий.
struct WsInner {
    resources_dir: String,
    executor: Arc<dyn PrivilegedExecutor>,
    controller: Mutex<Option<Running>>,
    logs: LogSink,
    sock_path: String,
    state_dir: String,
}

/// Клоняемая ручка состояния для ручек axum.
#[derive(Clone)]
pub struct WsState {
    inner: Arc<WsInner>,
}

impl FromRef<App> for WsState {
    fn from_ref(app: &App) -> Self {
        app.ws.clone()
    }
}

impl WsState {
    /// Состояние для живого сервера: ресурсы и пути из окружения, руки —
    /// демон `privd`.
    #[must_use]
    pub fn production() -> Self {
        // Платформенные руки обхода: на unix всё идёт через демон `privd`
        // (nftables + nfqws2), на Windows демона нет — движок запускается
        // напрямую, права даёт UAC.
        #[cfg(windows)]
        {
            Self::new(resources_dir(), Arc::new(WindowsExecutor::new()))
        }
        #[cfg(not(windows))]
        {
            Self::new(
                resources_dir(),
                Arc::new(PrivdExecutor::new(privd_sock_path())),
            )
        }
    }

    /// Состояние с явными ресурсами и руками; пути сокета и каталога
    /// состояния — из окружения (тесты, которым эти пути безразличны).
    #[must_use]
    pub fn new(resources_dir: String, executor: Arc<dyn PrivilegedExecutor>) -> Self {
        Self::new_with_paths(resources_dir, executor, privd_sock_path(), state_dir_path())
    }

    /// Состояние с явными путями (тесты ручек привилегий).
    #[must_use]
    pub fn new_with_paths(
        resources_dir: String,
        executor: Arc<dyn PrivilegedExecutor>,
        sock_path: String,
        state_dir: String,
    ) -> Self {
        Self {
            inner: Arc::new(WsInner {
                resources_dir,
                executor,
                controller: Mutex::new(None),
                logs: Arc::new(Mutex::new(RingBuffer::new(LOG_CAPACITY))),
                sock_path,
                state_dir,
            }),
        }
    }

    fn logs(&self) -> LogSink {
        Arc::clone(&self.inner.logs)
    }

    /// Сокет демона `privd` (для прямых операций смежных модулей).
    #[cfg_attr(windows, allow(dead_code))]
    #[must_use]
    pub fn sock_path(&self) -> &str {
        &self.inner.sock_path
    }
}

/// Каталог ресурсов: `PRIMECORE_RESOURCES`, иначе `resources` относительно
/// каталога запуска сервера (корень репозитория).
#[must_use]
pub fn resources_dir() -> String {
    std::env::var("PRIMECORE_RESOURCES")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "resources".to_string())
}

/// Сокет демона `privd`: `PRIMECORE_PRIV_SOCK`, иначе
/// `/tmp/primecore-privd.sock`.
#[must_use]
pub fn privd_sock_path() -> String {
    std::env::var("PRIMECORE_PRIV_SOCK")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_PRIV_SOCK.to_string())
}

/// Каталог состояния: `PRIMECORE_STATE_DIR`, иначе платформенный путь
/// (`$HOME/.local/state/primebypass` на unix, `%LOCALAPPDATA%\primebypass`
/// на Windows), иначе временный каталог.
#[must_use]
pub fn state_dir_path() -> String {
    if let Ok(dir) = std::env::var("PRIMECORE_STATE_DIR") {
        if !dir.trim().is_empty() {
            return dir;
        }
    }
    // Windows: `HOME` там обычно не задан, и состояние уезжало во временный
    // каталог. Правильное место — каталог локальных данных пользователя.
    if cfg!(windows) {
        if let Some(local) = std::env::var("LOCALAPPDATA")
            .ok()
            .filter(|value| !value.trim().is_empty())
        {
            return format!("{local}\\primebypass");
        }
    }
    match std::env::var("HOME")
        .ok()
        .filter(|home| !home.trim().is_empty())
    {
        Some(home) => format!("{home}/.local/state/primebypass"),
        None => std::env::temp_dir()
            .join("primebypass-state")
            .to_string_lossy()
            .into_owned(),
    }
}

/// Текущее unix-время в секундах (сбой часов — 0).
#[must_use]
pub fn now_epoch_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs() as i64)
        .unwrap_or(0)
}

/// Есть ли `pkexec` в PATH.
#[must_use]
pub fn has_pkexec() -> bool {
    let path = std::env::var("PATH").unwrap_or_default();
    find_in_path("pkexec", &path)
}

/// Поиск исполняемого файла по каталогам `PATH`-строки.
#[must_use]
pub fn find_in_path(name: &str, path_variable: &str) -> bool {
    // Разделитель PATH платформенный: на Windows это «;», на остальных «:».
    let separator = if cfg!(windows) { ';' } else { ':' };
    path_variable
        .split(separator)
        .filter(|dir| !dir.is_empty())
        .any(|dir| Path::new(dir).join(name).is_file())
}

// ─────────────────────────── endpoints ─────────────────────────────────

/// Каталог пресетов: `GET /api/ws/presets`.
///
/// ```json
/// {"presets":[{"name":"Universal V5","description":"Основной пресет. …",
///              "targets":["Discord","YouTube"]}]}
/// ```
pub async fn presets(State(state): State<WsState>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let dir = presets_dir(&state.inner.resources_dir);
    let entries = list_presets(&dir);
    if entries.is_empty() {
        return Err(ws_error(StatusCode::INTERNAL_SERVER_ERROR, format!("Нет доступных профилей в {dir}. Проверьте файлы приложения.")));
    }
    Ok(Json(json!({ "presets": entries })))
}

#[derive(Deserialize)]
pub struct PresetQuery {
    name: String,
}

/// Один пресет: `GET /api/ws/preset?name=<имя>`.
///
/// ```json
/// {"text":"…","stripped":"…","plan":{"exe":"…","args":[…],"cwd":"…","pidfile":"…"}}
/// ```
///
/// План строится на тексте для движка текущей платформы (см.
/// [`engine_preset_text`]): на Windows он совпадает с исходным, на unix из
/// него убраны `--wf-*`. Подстановка листов на этом этапе не применяется,
/// режим передаётся на старт. Пресеты с остаточными маркерами плана не
/// получают — фронтенд в этом случае видит 400 с пояснением.
pub async fn preset(
    State(state): State<WsState>,
    Query(query): Query<PresetQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let path = preset_path(&state.inner.resources_dir, &query.name)
        .map_err(|error| ws_error(StatusCode::BAD_REQUEST, error))?;
    let text =
        std::fs::read_to_string(&path).map_err(|error| preset_not_found(&query.name, error))?;
    let stripped = engine_preset_text(&text).map_err(|error| {
        ws_error(
            StatusCode::BAD_REQUEST,
            format!("пресет {} не годится: {error}", query.name),
        )
    })?;
    let plan = build_engine_plan(&state.inner.resources_dir, &stripped, DEFAULT_QNUM, false)
        .map_err(|error| ws_error(StatusCode::BAD_REQUEST, format!("план запуска: {error}")))?;
    Ok(Json(json!({
        "text": text,
        "stripped": stripped,
        "plan": plan_json(&plan),
    })))
}

/// Тело `POST /api/ws/start`.
///
/// `names` — обычные пресеты или одна общесистемная стратегия.
/// Для запуска только своих сайтов передаётся `names: []`.
#[derive(Deserialize)]
pub struct StartRequest {
    /// Имя пресета (имя файла без `.txt`) — старый одиночный формат.
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub names: Option<Vec<String>>,
    #[serde(default)]
    pub system_wide: bool,
    #[serde(default)]
    pub custom_sites: Vec<CustomSite>,
    /// Суффиксы доменов, исключаемые только в общесистемном режиме.
    #[serde(default)]
    pub excluded_domains: Vec<String>,
    /// Номер очереди netfilter.
    #[serde(default = "default_qnum")]
    pub qnum: u32,
    /// Режим листов: `none`, `hostlist`, `autohostlist`.
    #[serde(default = "default_hostlist_mode")]
    pub hostlist_mode: String,
    /// Игровой фильтр: исключает онлайн-игры и широкий UDP-трафик (1024-49999) из WinDivert.
    #[serde(default)]
    pub game_filter: Option<bool>,
}

fn default_qnum() -> u32 {
    DEFAULT_QNUM
}

fn default_hostlist_mode() -> String {
    "none".to_string()
}

fn resolve_names(request: &StartRequest) -> Result<Vec<String>, (StatusCode, Json<Value>)> {
    if (request.system_wide || !request.custom_sites.is_empty()) && request.name.is_some() {
        return Err(ws_error(
            StatusCode::BAD_REQUEST,
            "Для стратегий используйте names вместо name".to_string(),
        ));
    }
    if request.system_wide
        && (!request.custom_sites.is_empty()
            || !request.names.as_ref().is_some_and(|names| names.len() == 1))
    {
        return Err(ws_error(
            StatusCode::BAD_REQUEST,
            "Для всей системы выберите одну стратегию без отдельных сайтов".to_string(),
        ));
    }
    let names = match (&request.names, &request.name) {
        (Some(names), _) if !names.is_empty() || !request.custom_sites.is_empty() => names.clone(),
        (Some(_), _) => {
            return Err(ws_error(
                StatusCode::BAD_REQUEST,
                "список пресетов пуст".to_string(),
            ))
        }
        (_, Some(name)) => vec![name.clone()],
        (None, None) => {
            return Err(ws_error(
                StatusCode::BAD_REQUEST,
                "не указан пресет: ждётся name или names".to_string(),
            ))
        }
    };
    let names: Vec<String> = names.iter().map(|name| name.trim().to_string()).collect();
    if names.iter().any(|name| name.is_empty()) {
        return Err(ws_error(
            StatusCode::BAD_REQUEST,
            "имя пресета пустое".to_string(),
        ));
    }
    let count = names.len() + request.custom_sites.len();
    if count > MAX_NAMES {
        return Err(ws_error(
            StatusCode::BAD_REQUEST,
            format!("Пресетов и правил для сайтов должно быть не больше {MAX_NAMES}, а не {count}"),
        ));
    }
    Ok(names)
}

/// Объединение текстов пресетов: маркер `--new` между ними (одиночный
/// пресет остаётся без изменений).
#[must_use]
pub fn merge_preset_texts(texts: &[String]) -> String {
    texts.join("\n--new\n")
}

/// Разбирает токен порта/диапазона (`"80"` -> `(80, 80)`, `"443-65535"` -> `(443, 65535)`).
fn parse_port_range(token: &str) -> Option<(u16, u16)> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((a, b)) = trimmed.split_once('-') {
        let start = a.trim().parse::<u16>().ok()?;
        let end = b.trim().parse::<u16>().ok()?;
        Some((start.min(end), start.max(end)))
    } else {
        let port = trimmed.parse::<u16>().ok()?;
        Some((port, port))
    }
}

/// Нормализует и сливает список портов/диапазонов: перекрывающиеся,
/// вложенные и смежные диапазоны объединяются в минимальный отсортированный
/// набор (`80,443,1080,443-65535` -> `80,443-65535`); нечисловые токены
/// сохраняются в конце с дедупликацией.
fn merge_port_tokens(tokens: &[String]) -> String {
    let mut ranges: Vec<(u16, u16)> = Vec::new();
    let mut non_numeric: Vec<String> = Vec::new();

    for token in tokens {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(range) = parse_port_range(trimmed) {
            ranges.push(range);
        } else if !non_numeric.iter().any(|existing| existing == trimmed) {
            non_numeric.push(trimmed.to_string());
        }
    }

    ranges.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut() {
            if u32::from(start) <= u32::from(last.1) + 1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }

    let mut parts: Vec<String> = Vec::with_capacity(merged.len() + non_numeric.len());
    for (start, end) in merged {
        if start == end {
            parts.push(start.to_string());
        } else {
            parts.push(format!("{start}-{end}"));
        }
    }
    parts.extend(non_numeric);
    parts.join(",")
}

/// Очистка и объединение аргументов при склейке нескольких пресетов:
/// 1. Все глобальные флаги преамбулы (`--lua-init=`, `--ctrack-disable=`,
///    `--ipcache-lifetime=`, `--ipcache-hostname=`, `--qnum=`, `--fwmark=`,
///    `--wf-tcp-out=`, `--wf-udp-out=`, `--wf-tcp-in=`, `--wf-udp-in=`,
///    `--wf-tcp-empty=`, `--wf-raw-part=`, `--blob=`, прочие `--wf-*`)
///    поднимаются наверх до первого профиля/маркера `--new`.
/// 2. `--wf-tcp-out=`, `--wf-udp-out=`, `--wf-tcp-in=`, `--wf-udp-in=`
///    объединяются по ключу со слиянием и нормализацией диапазонов портов.
/// 3. `--blob=<имя>:…` дедуплицируется по `<имя>`, одиночные флаги — по
///    префиксу, `--lua-init=` и `--wf-raw-part=` — по точному совпадению.
/// 4. Блоки между `--new` дедуплицируются по `--name=<имя>` (без учёта
///    регистра), пустые блоки и лишние `--new` отбрасываются.
fn dedupe_repeated_args(args: &[String]) -> Vec<String> {
    const WF_PORT_KEYS: [&str; 4] = [
        "--wf-tcp-out=",
        "--wf-udp-out=",
        "--wf-tcp-in=",
        "--wf-udp-in=",
    ];
    const SINGLETON_PREFIXES: [&str; 6] = [
        "--wf-tcp-empty=",
        "--ctrack-disable=",
        "--ipcache-lifetime=",
        "--ipcache-hostname=",
        "--qnum=",
        "--fwmark=",
    ];

    let mut wf_merged: [Option<(usize, Vec<String>)>; 4] = [None, None, None, None];
    let mut seen_blobs: Vec<&str> = Vec::new();
    let mut seen_singletons: Vec<&str> = Vec::new();
    let mut seen_exact: Vec<&str> = Vec::new();
    let mut globals: Vec<String> = Vec::new();
    let mut blocks: Vec<Vec<String>> = vec![Vec::new()];

    for arg in args {
        if arg == "--new" {
            blocks.push(Vec::new());
            continue;
        }

        if let Some((key_idx, prefix)) = WF_PORT_KEYS
            .iter()
            .enumerate()
            .find(|(_, prefix)| arg.starts_with(**prefix))
        {
            let raw_ports = &arg[prefix.len()..];
            match &mut wf_merged[key_idx] {
                Some((_, tokens)) => {
                    for token in raw_ports
                        .split(',')
                        .map(str::trim)
                        .filter(|token| !token.is_empty())
                    {
                        tokens.push(token.to_string());
                    }
                }
                slot @ None => {
                    let tokens: Vec<String> = raw_ports
                        .split(',')
                        .map(str::trim)
                        .filter(|token| !token.is_empty())
                        .map(str::to_string)
                        .collect();
                    let first_pos = globals.len();
                    globals.push(String::new());
                    *slot = Some((first_pos, tokens));
                }
            }
            continue;
        }

        if let Some(rest) = arg.strip_prefix("--blob=") {
            let name = rest.split(':').next().unwrap_or(rest);
            if !seen_blobs.contains(&name) {
                seen_blobs.push(name);
                globals.push(arg.clone());
            }
            continue;
        }

        if let Some(prefix) = SINGLETON_PREFIXES
            .iter()
            .copied()
            .find(|prefix| arg.starts_with(prefix))
        {
            if !seen_singletons.contains(&prefix) {
                seen_singletons.push(prefix);
                globals.push(arg.clone());
            }
            continue;
        }

        if arg.starts_with("--lua-init=")
            || arg.starts_with("--wf-raw-part=")
            || arg.starts_with("--wf-")
        {
            if !seen_exact.contains(&arg.as_str()) {
                seen_exact.push(arg.as_str());
                globals.push(arg.clone());
            }
            continue;
        }

        if let Some(current_block) = blocks.last_mut() {
            current_block.push(arg.clone());
        }
    }

    for (key_idx, slot) in wf_merged.into_iter().enumerate() {
        if let Some((pos, tokens)) = slot {
            globals[pos] = format!("{}{}", WF_PORT_KEYS[key_idx], merge_port_tokens(&tokens));
        }
    }

    let mut seen_names: Vec<String> = Vec::new();
    let mut kept_blocks: Vec<Vec<String>> = Vec::new();
    for block in blocks {
        if block.is_empty() {
            continue;
        }
        let block_name = block
            .iter()
            .find_map(|item| item.strip_prefix("--name="))
            .map(|val| val.trim().to_lowercase())
            .filter(|val| !val.is_empty());
        if let Some(name_key) = block_name {
            if seen_names.contains(&name_key) {
                continue;
            }
            seen_names.push(name_key);
        }
        kept_blocks.push(block);
    }

    let mut result = globals;
    for (idx, block) in kept_blocks.into_iter().enumerate() {
        if idx > 0 {
            result.push("--new".to_string());
        }
        result.extend(block);
    }

    result
}

/// Запуск обхода: `POST /api/ws/start`.
///
/// ```json
/// {"names":["Preset.X1","ALL TCP & UDP v2"],"qnum":300,"hostlist_mode":"none"}
/// ```
/// (старый формат `{"name":"Preset.X1",…}` тоже принимается)
///
/// Ответ: `200 {"ok":true,"pid":1234,"names":["Preset.X1",…]}`,
/// `409 {"error":"уже запущено"}`, `409 {"error":"нет прав: нажмите
/// «Разрешить» — запустится privd"}` или `400 {"error":"…","tail":"…"}`.
///
/// Порядок: проверка живости `privd` (409), проверка пресетов `--dry-run`
/// напрямую (400 с хвостом stderr), затем правила nftables через `privd`,
/// затем spawn демона через `privd`; при неудаче spawn таблица убирается
/// обратно.
pub async fn start(
    State(state): State<WsState>,
    body: Result<Json<StartRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Json(request) =
        body.map_err(|rejection| ws_error(StatusCode::BAD_REQUEST, rejection.to_string()))?;
    // Применение правил и spawn — блокирующие вызовы: из async выносим в
    // отдельный поток, как предписывает tokio.
    let answer = tokio::task::spawn_blocking(move || start_sync(&state, request))
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("фоновая задача не отработала: {error}") })),
            )
        })??;
    Ok(Json(answer))
}

/// Синхронная начинка старта: вся работа под мьютексом контроллера, чтобы
/// два параллельных старта не породили два демона.
fn start_sync(state: &WsState, mut request: StartRequest) -> Result<Value, (StatusCode, Json<Value>)> {
    let mode = hostlist_mode(&request.hostlist_mode).ok_or_else(|| {
        ws_error(
            StatusCode::BAD_REQUEST,
            format!(
                "неизвестный режим листов: {} (none|hostlist|autohostlist)",
                request.hostlist_mode
            ),
        )
    })?;
    let names = resolve_names(&request)?;
    let mut prepared = Vec::new();
    let load_strategy = |name: &str| {
        Strategy::load(&state.inner.resources_dir, name)
            .map_err(|error| ws_error(StatusCode::BAD_REQUEST, error))
    };
    let excluded_domains = if request.system_wide {
        let domains = normalize_exclusions(&request.excluded_domains)
            .map_err(|error| ws_error(StatusCode::BAD_REQUEST, error))?;
        prepared.push(load_strategy(&names[0])?.render(
            0,
            Scope::System { excluded_domains: &domains },
        ));
        domains
    } else {
        Vec::new()
    };
    for (index, site) in request.custom_sites.iter_mut().enumerate() {
        site.normalize()
            .map_err(|error| ws_error(StatusCode::BAD_REQUEST, error))?;
        prepared.push(load_strategy(&site.name)?.render(index, Scope::Site(site)));
    }

    state
        .inner
        .executor
        .check_start_access()
        .map_err(|(status, error)| ws_error(status, error))?;

    // Пресеты: чтение, стрип, подстановка листов.
    let lists_dir = format!("{}/lists", state.inner.resources_dir);
    let autohostlist = mode == HostlistFilterMode::Autohostlist;
    let user = existing_list(&lists_dir, "zapret-hosts-user.txt");
    let main = existing_list(&lists_dir, "zapret-hosts.txt");
    let exclude = existing_list(&lists_dir, "zapret-hosts-user-exclude.txt");
    let auto = autohostlist
        .then(|| existing_list(&lists_dir, "zapret-hosts-auto.txt"))
        .flatten();
    let auto_debug = autohostlist
        .then(|| existing_list(&lists_dir, "zapret-hosts-auto-debug.log"))
        .flatten();
    let substitution = HostlistSubstitution {
        mode,
        hostlist_user: user.as_deref(),
        hostlist: main.as_deref(),
        hostlist_exclude: exclude.as_deref(),
        hostlist_auto: auto.as_deref(),
        hostlist_auto_debug: auto_debug.as_deref(),
        autohostlist_extra_params: Vec::new(),
    };
    let regular_names = if request.system_wide {
        &[][..]
    } else {
        names.as_slice()
    };
    for name in regular_names {
        let path = preset_path(&state.inner.resources_dir, name)
            .map_err(|error| ws_error(StatusCode::BAD_REQUEST, error))?;
        let text = std::fs::read_to_string(&path)
            .map_err(|error| ws_error(StatusCode::BAD_REQUEST, preset_error(name, error)))?;
        let stripped = engine_preset_text(&text).map_err(|error| {
            ws_error(
                StatusCode::BAD_REQUEST,
                format!("пресет {name} не годится: {error}"),
            )
        })?;
        let substituted =
            substitute_hostlist_markers(&stripped, &substitution).map_err(|error| {
                ws_error(
                    StatusCode::BAD_REQUEST,
                    format!("подстановка листов: {error}"),
                )
            })?;
        prepared.push(substituted);
    }

    let exe = engine_exe_path(&state.inner.resources_dir)
        .map_err(|error| ws_error(StatusCode::BAD_REQUEST, error))?;
    if !Path::new(&exe).exists() {
        return Err(ws_error(
            StatusCode::BAD_REQUEST,
            format!("движок обхода не найден: {exe}"),
        ));
    }

    // Объединённый текст: text1 + "\n--new\n" + text2 (если пресетов >1).
    let merged = merge_preset_texts(&prepared);
    let mut plan = build_engine_plan(
        &state.inner.resources_dir,
        &merged,
        request.qnum,
        request.game_filter.unwrap_or(false),
    )
    .map_err(|error| ws_error(StatusCode::BAD_REQUEST, format!("план запуска: {error}")))?;
    plan.args = dedupe_repeated_args(&plan.args);

    // Мьютекс держим до конца: проверка «уже запущено», dry-run и spawn —
    // атомарно. Проверка идёт раньше dry-run: иначе работающий движок
    // давал непонятный отказ dry-run вместо «уже запущено».
    let mut controller = state
        .inner
        .controller
        .lock()
        .expect("контроллер не отравлен");
    if controller.is_some() {
        // Мёртвый процесс (демон подтвердил) не считается запущенным —
        // поверх его записи можно стартовать заново.
        let alive = controller
            .as_ref()
            .and_then(|previous| previous.pid)
            .map(|pid| state.inner.executor.is_running(pid).unwrap_or(true))
            .unwrap_or(true);
        if alive {
            return Err((
                StatusCode::CONFLICT,
                Json(json!({ "error": "уже запущено" })),
            ));
        }
        *controller = None;
    }

    // Ядро движок не отслеживает — значит, любая живая копия этого же
    // бинарника осталась от прошлого ядра и заблокирует запуск.
    state
        .inner
        .executor
        .stop_strays(&plan.exe)
        .map_err(|error| ws_error(StatusCode::INTERNAL_SERVER_ERROR, error))?;

    // Валидация merged-конфигурации: dry-run напрямую, без привилегий.
    state.inner.executor.dry_run(&plan).map_err(|failure| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": failure.error, "tail": failure.tail })),
        )
    })?;

    let filters = default_filters();
    let nft = nft_rules_text(request.qnum, &[], &[], &NOZAPRET4, &NOZAPRET6, &filters);
    state.inner.executor.run_nft_script(&nft).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("правила nftables: {error}") })),
        )
    })?;
    let process = match state.inner.executor.run_daemon(&plan) {
        Ok(process) => process,
        // Таблица без демона не нужна: убираем обратно, ошибку spawn показываем.
        Err(error) => {
            if let Err(remove_error) = state.inner.executor.delete_nft_table() {
                state
                    .logs()
                    .lock()
                    .expect("журнал не отравлен")
                    .push(format!(
                        "nfqws2: не убрали таблицу после неудачного старта: {remove_error}"
                    ));
            }
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("запуск {ENGINE_NAME}: {error}") })),
            ));
        }
    };
    let pid = process.pid();
    let preset_label = preset_label(&names, &request.custom_sites);
    state
        .logs()
        .lock()
        .expect("журнал не отравлен")
        .push(format!(
            "запуск: пресет «{preset_label}» (PID {pid}, qnum {}, режим листов {})",
            request.qnum, request.hostlist_mode
        ));
    *controller = Some(Running {
        names: names.clone(),
        system_wide: request.system_wide,
        custom_sites: request.custom_sites,
        excluded_domains: excluded_domains.clone(),
        hostlist_mode: request.hostlist_mode.trim().to_ascii_lowercase(),
        game_filter: request.game_filter.unwrap_or(false),
        qnum: request.qnum,
        pid: Some(pid),
        pidfile: plan.pidfile,
    });
    Ok(json!({ "ok": true, "pid": pid, "names": names, "excluded_domains": excluded_domains }))
}

fn preset_label(names: &[String], sites: &[CustomSite]) -> String {
    let mut labels = names.to_vec();
    if !sites.is_empty() {
        labels.push(format!("Мои сайты: {}", sites.len()));
    }
    labels.join(" + ")
}

#[derive(Deserialize)]
pub struct StopQuery {
    pid: Option<u32>,
}

/// Остановка обхода: `POST /api/ws/stop[?pid=N]` → `200 {"ok":true}`.
/// Без `pid` идемпотентна. С `pid` останавливает только указанный запуск.
pub async fn stop(
    State(state): State<WsState>,
    Query(query): Query<StopQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let answer = tokio::task::spawn_blocking(move || stop_sync(&state, query.pid))
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("фоновая задача не отработала: {error}") })),
            )
        })??;
    Ok(Json(answer))
}

/// Синхронная начинка остановки.
fn stop_sync(state: &WsState, expected_pid: Option<u32>) -> Result<Value, (StatusCode, Json<Value>)> {
    state.inner.executor.ping().map_err(|_error| {
        (
            StatusCode::CONFLICT,
            Json(json!({ "error": NO_PRIVILEGE_ERROR })),
        )
    })?;
    let log = state.logs();
    let mut controller = state
        .inner
        .controller
        .lock()
        .expect("контроллер не отравлен");
    if expected_pid.is_some() && controller.as_ref().and_then(|r| r.pid) != expected_pid {
        return Err(ws_error(
            StatusCode::CONFLICT,
            "Запуск уже изменился или завершён".to_string(),
        ));
    }
    if let Some(running) = controller.as_ref() {
        if let Some(pid) = running.pid {
            let result = state.inner.executor.kill(pid);
            let label = preset_label(&running.names, &running.custom_sites);
            log.lock().expect("журнал не отравлен").push(match &result {
                // На Windows pid-файла нет (движок запускается напрямую),
                // поэтому строку не дополняем пустым «pidfile».
                Ok(()) if running.pidfile.is_empty() => {
                    format!("останов: пресет «{label}» (PID {pid})")
                }
                Ok(()) => format!(
                    "останов: пресет «{label}» (PID {pid}, pidfile {})",
                    running.pidfile
                ),
                Err(error) => format!("остановка с ошибкой: {error}"),
            });
            if let Err(error) = result {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": format!("Не удалось остановить движок: {error}") })),
                ));
            }
        }
        *controller = None;
    }
    if let Err(error) = state.inner.executor.delete_nft_table() {
        log.lock()
            .expect("журнал не отравлен")
            .push(format!("nfqws2: не убрали таблицу {NFT_TABLE}: {error}"));
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Не удалось снять сетевые правила: {error}") })),
        ));
    }
    Ok(json!({ "ok": true }))
}

/// Статус обхода: `GET /api/ws/status`.
///
/// ```json
/// {"running":true,"pid":1234,"preset":"A + B","names":["A","B"],"qnum":300,"root":false}
/// ```
pub async fn status(State(state): State<WsState>) -> Json<Value> {
    let record = {
        let controller = state
            .inner
            .controller
            .lock()
            .expect("контроллер не отравлен");
        controller.clone()
    };
    let pid = record.as_ref().and_then(|running| running.pid);
    // Запись есть, но процесс мог умереть: живость подтверждает демон
    // `privd` (op status). Ошибка опроса трактуется как «не жив».
    let alive = match pid {
        Some(pid) => {
            let executor = Arc::clone(&state.inner.executor);
            tokio::task::spawn_blocking(move || executor.is_running(pid))
                .await
                .ok()
                .and_then(|result| result.ok())
                .unwrap_or(false)
        }
        None => false,
    };
    let running = record.as_ref().filter(|_| alive);
    let root = is_root();
    let mut answer = json!({
        "running": running.is_some(),
        "pid": running.and_then(|r| r.pid),
        "preset": running.map(|r| preset_label(&r.names, &r.custom_sites)),
        "names": running.map(|r| &r.names),
        "system_wide": running.is_some_and(|r| r.system_wide),
        "custom_sites": running.map(|r| r.custom_sites.as_slice()).unwrap_or_default(),
        "excluded_domains": running.map(|r| r.excluded_domains.as_slice()).unwrap_or_default(),
        "hostlist_mode": running.map_or("none", |r| r.hostlist_mode.as_str()),
        "game_filter": running.is_some_and(|r| r.game_filter),
        "qnum": running.map(|r| r.qnum),
        "root": root.as_ref().ok(),
        // Интерфейсу нужна платформа: на Windows нет ни polkit, ни qnum —
        // движок winws2 фильтрует сам через WinDivert.
        "platform": std::env::consts::OS,
        "engine": ENGINE_NAME,
    });
    if let Err(error) = root {
        answer["privilege_error"] = json!(error);
    }
    Json(answer)
}

#[derive(Deserialize)]
pub struct LogsQuery {
    #[serde(default)]
    since: Option<u64>,
}

/// Журнал: `GET /api/ws/logs?since=<N>` — строки с номером больше `N`.
///
/// ```json
/// {"lines":["…"],"total":42,"dropped":0}
/// ```
pub async fn logs(State(state): State<WsState>, Query(query): Query<LogsQuery>) -> Json<Value> {
    let after = query.since.unwrap_or(0);
    let buffer = state.inner.logs.lock().expect("журнал не отравлен");
    Json(json!({
        "lines": buffer.since(after),
        "total": buffer.total(),
        "dropped": buffer.dropped(),
    }))
}

// ─────────────────────────── привилегии ───────────────────────────────

/// Состояние привилегий: `GET /api/ws/privilege`.
///
/// ```json
/// {"granted":true,"needs_prompt":false,"helper":["pkexec","privd"],
///  "sock":"/tmp/primecore-privd.sock"}
/// ```
///
/// `granted` — состояние валидно (не старше 12 часов) И демон `privd`
/// отвечает на сокете; `needs_prompt` — по сохранённому состоянию
/// (`needs_prompt(state, now)`, TTL 12 часов).
pub async fn privilege(
    State(state): State<WsState>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if cfg!(windows) {
        return windows_privilege(is_root());
    }
    let sock = state.inner.sock_path.clone();
    let state_dir = state.inner.state_dir.clone();
    // Соединение с сокетом — блокирующий вызов: выносим из async.
    let answer = tokio::task::spawn_blocking(move || privilege_info(&sock, &state_dir))
        .await
        .unwrap_or_else(|error| {
            json!({
                "granted": false,
                "needs_prompt": true,
                "error": format!("фоновая задача не отработала: {error}"),
            })
        });
    Ok(Json(answer))
}

fn windows_privilege(
    elevated: Result<bool, String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let granted = elevated.map_err(|error| ws_error(StatusCode::INTERNAL_SERVER_ERROR, error))?;
    Ok(Json(json!({
        "granted": granted,
        "needs_prompt": !granted,
        "helper": [],
        "sock": "",
    })))
}

/// Сборка статуса привилегий (блокирующая часть ручки).
fn privilege_info(sock: &str, state_dir: &str) -> Value {
    let saved = load_state(Path::new(state_dir)).ok().flatten();
    let now = now_epoch_s();
    let state_valid = saved
        .as_ref()
        .map(|state| is_valid(state, now))
        .unwrap_or(false);
    let daemon_alive = client::connect_and_ping(sock).is_ok();
    json!({
        "granted": state_valid && daemon_alive,
        "needs_prompt": needs_prompt(saved.as_ref(), now),
        "helper": helper_command(has_pkexec),
        "sock": sock,
    })
}

/// Запуск повышения: `POST /api/ws/privilege/grant`.
///
/// Запускает помощника (`pkexec privd` или `sudo privd` — pkexec сам
/// показывает диалог) и ждёт появления живого сокета до 60 секунд; при
/// успехе сохраняет состояние привилегий. Ответ:
/// `200 {"ok":true,"helper":["pkexec","privd"]}` или
/// `500 {"error":"…"}`.
pub async fn privilege_grant(
    State(state): State<WsState>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if cfg!(windows) {
        if is_root().map_err(|error| ws_error(StatusCode::INTERNAL_SERVER_ERROR, error))? {
            return Ok(Json(json!({ "ok": true, "helper": [] })));
        }
        return Err(ws_error(StatusCode::FORBIDDEN, "Перезапустите PrimeBypass от имени администратора.".to_string()));
    }
    let sock = state.inner.sock_path.clone();
    let state_dir = state.inner.state_dir.clone();
    let granted = tokio::task::spawn_blocking(move || grant_sync(&sock, &state_dir))
        .await
        .map_err(|error| {
            ws_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("фоновая задача не отработала: {error}"),
            )
        })?
        .map_err(|error| ws_error(StatusCode::INTERNAL_SERVER_ERROR, error))?;
    Ok(Json(json!({ "ok": true, "helper": granted })))
}

/// Синхронная начинка повышения: запуск помощника, ожидание сокета,
/// сохранение состояния. Возвращает использованную команду помощника.
fn grant_sync(sock: &str, state_dir: &str) -> Result<Vec<String>, String> {
    grant_sync_with(sock, state_dir, GRANT_WAIT, GRANT_INTERVAL, run_helper)
}

/// То же с подменяемым запуском помощника и таймаутами (тесты).
fn grant_sync_with<F>(
    sock: &str,
    state_dir: &str,
    wait: Duration,
    interval: Duration,
    spawn_helper: F,
) -> Result<Vec<String>, String>
where
    F: FnOnce(&[String]) -> Result<std::process::Child, String>,
{
    let helper = helper_command(has_pkexec);
    let mut child = spawn_helper(&helper).map_err(|error| format!("запуск помощника: {error}"))?;
    let deadline = Instant::now() + wait;
    loop {
        if client::connect_and_ping(sock).is_ok() {
            save_state(
                Path::new(state_dir),
                &PrivilegeState {
                    granted: true,
                    granted_at_epoch_s: now_epoch_s(),
                    helper_path: helper_path(&helper),
                },
            )?;
            return Ok(helper);
        }
        // Помощник завершился, не подняв демон (например, диалог
        // отменён) — ждать до таймаута бессмысленно.
        if child
            .try_wait()
            .map_err(|error| format!("помощник: {error}"))?
            .is_some()
        {
            return Err("помощник завершился, не подняв демон privd".to_string());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "демон privd не отвечает на {sock} за {} с",
                wait.as_secs()
            ));
        }
        std::thread::sleep(interval);
    }
}

/// Путь помощника для состояния: второй элемент команды (`privd`).
fn helper_path(helper: &[String]) -> String {
    helper.get(1).cloned().unwrap_or_default()
}

/// Запуск помощника без ожидания: stdout/stderr наследуются — pkexec сам
/// показывает диалог пользователю.
fn run_helper(helper: &[String]) -> Result<std::process::Child, String> {
    let Some(program) = helper.first() else {
        return Err("команда повышения пуста".to_string());
    };
    std::process::Command::new(program)
        .args(helper.iter().skip(1))
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .map_err(|error| format!("{program}: {error}"))
}

// ─────────────────────────── пресеты и пути ────────────────────────────

/// Каталог встроенных пресетов nfqws2.
fn presets_dir(resources_dir: &str) -> String {
    format!("{resources_dir}/presets/winws2_builtin")
}

/// Путь к пресету по имени с проверкой имени (без путей и `..`).
fn preset_path(resources_dir: &str, name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("имя пресета пустое".to_string());
    }
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        return Err(format!("недопустимое имя пресета: {name}"));
    }
    Ok(format!("{}/{}.txt", presets_dir(resources_dir), name))
}

fn preset_not_found(name: &str, error: std::io::Error) -> (StatusCode, Json<Value>) {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": format!("пресет {name} не найден: {error}") })),
    )
}

fn preset_error(name: &str, error: std::io::Error) -> String {
    format!("пресет {name} не читается: {error}")
}

#[derive(serde::Serialize)]
struct PresetInfo {
    name: String,
    description: String,
    targets: Vec<String>,
    strategy: bool,
}

fn list_presets(dir: &str) -> Vec<PresetInfo> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut presets: Vec<_> = entries
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("txt"))
        .filter_map(|path| {
            let name = path.file_stem()?.to_string_lossy().into_owned();
            let text = std::fs::read_to_string(&path).ok()?;
            let strategy = Strategy::from_preset(&name, &text);
            let description = strategy.as_ref().map_or_else(
                || preset_description(&text),
                |strategy| strategy.description.to_string(),
            );
            Some(PresetInfo {
                name,
                description,
                targets: preset_targets(&text),
                strategy: strategy.is_some(),
            })
        })
        .collect();
    presets.sort_by(|a, b| a.name.cmp(&b.name));
    presets
}

/// Описание из шапки пресета: первая строка `# Description: …`,
/// без описания — пустая строка.
#[must_use]
pub fn preset_description(preset_text: &str) -> String {
    for line in preset_text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("#") {
            let rest = rest.trim();
            if let Some(description) = rest.strip_prefix("Description:") {
                return description.trim().to_string();
            }
        }
    }
    String::new()
}

/// Цели пресета по ссылкам на списки: `--hostlist=lists/<имя>.txt` и
/// `--ipset=lists/<имя>.txt` (`--ipset-exclude` и общие `ipset-all`/`ipset-ru`/
/// `ipset-dns` игнорируются). Порядок — по каталогу целей `TARGET_CATALOG_LABELS`;
/// без совпадений — `["Общий"]`.
///
/// Порядок берётся из каталога, а не из текста пресета, потому что UI
/// группирует пресеты по профилям сервисов: у одного профиля должен быть
/// один и тот же список целей независимо от того, в каком порядке списки
/// перечислены в пресете.
#[must_use]
pub fn preset_targets(preset_text: &str) -> Vec<String> {
    let mut matched: Vec<&'static str> = Vec::new();
    for raw in preset_text.split('\n') {
        let line = raw.trim();
        if line.starts_with('#') {
            continue;
        }
        for token in line.split_whitespace() {
            if let Some(value) = token.strip_prefix("--hostlist=") {
                if let Some(name) = value.strip_prefix("lists/") {
                    let name = name.strip_suffix(".txt").unwrap_or(name);
                    for target in list_targets(name) {
                        if !matched.contains(&target) {
                            matched.push(target);
                        }
                    }
                }
            } else if let Some(value) = token.strip_prefix("--ipset=") {
                if let Some(name) = value.strip_prefix("lists/") {
                    let name = name.strip_suffix(".txt").unwrap_or(name);
                    for target in ipset_targets(name) {
                        if !matched.contains(&target) {
                            matched.push(target);
                        }
                    }
                }
            }
        }
    }
    // Порядок по каталогу целей.
    let mut targets = Vec::with_capacity(matched.len());
    for label in TARGET_CATALOG_LABELS {
        if matched.contains(&label) {
            targets.push((*label).to_string());
        }
    }
    if targets.is_empty() {
        targets.push("Общий".to_string());
    }
    targets
}

/// Метки целей в каталоговом порядке.
///
/// Порядок задаёт не текст пресета, а этот каталог: интерфейс группирует
/// пресеты по профилям сервисов, поэтому список должен быть стабильным.
const TARGET_CATALOG_LABELS: [&str; 36] = [
    "YouTube",
    "Twitch",
    "Instagram",
    "Facebook",
    "Twitter/X",
    "TikTok",
    "LinkedIn",
    "Discord",
    "Telegram",
    "WhatsApp",
    "ChatGPT",
    "Anthropic",
    "Gemini",
    "DeepSeek",
    "Steam",
    "Roblox",
    "Epic Games",
    "Riot/Valorant",
    "Ubisoft",
    "itch.io",
    "Microsoft Store",
    "SoundCloud",
    "Google",
    "Google бэкенд",
    "Cloudflare",
    "Amazon",
    "Apple",
    "GitHub",
    "Speedtest",
    "Торренты",
    "Obsidian",
    "Notion",
    "Fandom",
    "Vencord",
    "Мои сайты",
    "Все сайты",
];

/// Цели одного списка (в каталоговом порядке; несколько — допустимо).
///
/// Сравнение идёт по имени файла списка без `lists/` и `.txt`. Там, где имя
/// слишком общее (`itch` входит в `twitch`), используется точное равенство.
fn list_targets(list_name: &str) -> Vec<&'static str> {
    let name = list_name.to_lowercase();
    let mut targets = Vec::new();
    if name.contains("discord") {
        targets.push("Discord");
    }
    if name.contains("youtube")
        || name.contains("googlevideo")
        || name.contains("ytimg")
        || name.contains("ipset-russia-youtube")
    {
        targets.push("YouTube");
    }
    if name.contains("telegram") {
        targets.push("Telegram");
    }
    if name.contains("instagram") || name.contains("faceinsta") {
        targets.push("Instagram");
    }
    if name.contains("facebook") {
        targets.push("Facebook");
    }
    if name.contains("twitter") || name.contains("twimg") {
        targets.push("Twitter/X");
    }
    if name.contains("tiktok") {
        targets.push("TikTok");
    }
    if name.contains("linkedin") {
        targets.push("LinkedIn");
    }
    if name.contains("whatsapp") {
        targets.push("WhatsApp");
    }
    if name.contains("chatgpt") || name.contains("openai") {
        targets.push("ChatGPT");
    }
    if name.contains("claude") {
        targets.push("Anthropic");
    }
    if name.contains("gemini") {
        targets.push("Gemini");
    }
    if name.contains("deepseek") {
        targets.push("DeepSeek");
    }
    // Google разделён: поиск и сайты против служебного бэкенда — разные
    // списки и разные рецепты.
    if name.contains("google-backend") {
        targets.push("Google бэкенд");
    } else if name.starts_with("google") {
        targets.push("Google");
    }
    if name.contains("twitch") {
        targets.push("Twitch");
    }
    // Игры — отдельными профилями: у каждой площадки свои списки и свой
    // рецепт, объединять их в одну кучу незачем.
    if name.contains("steam") {
        targets.push("Steam");
    }
    if name.contains("roblox") {
        targets.push("Roblox");
    }
    if name.contains("epicgames") {
        targets.push("Epic Games");
    }
    if name.contains("riot-valorant") {
        targets.push("Riot/Valorant");
    }
    if name.contains("ubisoft") {
        targets.push("Ubisoft");
    }
    if name == "itch" {
        targets.push("itch.io");
    }
    if name.contains("microsoft-store") {
        targets.push("Microsoft Store");
    }
    if name.contains("soundcloud") {
        targets.push("SoundCloud");
    }
    if name.contains("cloudflare") || name.contains("cloudfront") {
        targets.push("Cloudflare");
    }
    if name.contains("amazon") {
        targets.push("Amazon");
    }
    if name.contains("apple") {
        targets.push("Apple");
    }
    if name.contains("github") {
        targets.push("GitHub");
    }
    if name.contains("speedtest") {
        targets.push("Speedtest");
    }
    if name.contains("rutracker") || name.contains("rutor") {
        targets.push("Торренты");
    }
    if name.contains("obsidian") {
        targets.push("Obsidian");
    }
    if name.contains("notion") {
        targets.push("Notion");
    }
    if name.contains("fandom") {
        targets.push("Fandom");
    }
    if name.contains("vencord") {
        targets.push("Vencord");
    }
    // Личные списки пользователя: сюда попадает всё, что он добавил сам.
    if name == "other" || name == "myhostlist" || name == "mycdnlist" {
        targets.push("Мои сайты");
    }
    if name.contains("russia-blacklist")
        || name.contains("zapret-moe")
        || name.contains("netrogat")
        || name.contains("allzone")
    {
        targets.push("Все сайты");
    }
    targets
}

/// Цели одного ipset-файла (`--ipset=lists/<имя>.txt`).
/// Общие списки (`ipset-all`, `ipset-ru`, `ipset-dns`, `ipset-exclude*`)
/// игнорируются, чтобы не вешать ложные теги на универсальные пресеты.
fn ipset_targets(list_name: &str) -> Vec<&'static str> {
    let name = list_name.to_lowercase();
    if matches!(
        name.as_str(),
        "ipset-all" | "ipset-ru" | "ipset-dns" | "ipset-exclude"
    ) || name.starts_with("ipset-exclude")
    {
        return Vec::new();
    }
    let mut targets = list_targets(&name);
    if (name == "ipset-lol-ru" || name == "ipset-lol-euw") && !targets.contains(&"Riot/Valorant") {
        targets.push("Riot/Valorant");
    }
    if name == "ipset-tankix" && !targets.contains(&"Мои сайты") {
        targets.push("Мои сайты");
    }
    targets
}

/// Путь к движку обхода в ресурсах для текущей платформы.
///
/// На unix это `nfqws2` из `bin-linux/<арх>/`; на Windows — `winws2.exe` из
/// `bin-windows/<арх>/`. Перехват пакетов движок делает сам (WinDivert),
/// поэтому отдельного бэкенда перехвата в коде не нужно.
fn engine_exe_path(resources_dir: &str) -> Result<String, String> {
    let arch = std::env::consts::ARCH;
    if cfg!(windows) {
        let dir = match arch {
            "x86_64" => "x86_64",
            "x86" => "x86",
            other => return Err(format!("нет сборки winws2 для архитектуры {other}")),
        };
        return Ok(format!("{resources_dir}/bin-windows/{dir}/winws2.exe"));
    }
    let dir = match arch {
        "x86_64" => "linux-x86_64",
        "x86" => "linux-x86",
        "aarch64" => "linux-arm64",
        "arm" => "linux-arm",
        "riscv64" => "linux-riscv64",
        other => return Err(format!("нет сборки nfqws2 для архитектуры {other}")),
    };
    Ok(format!("{resources_dir}/bin-linux/{dir}/nfqws2"))
}

/// План запуска движка для текущей платформы.
///
/// unix: `nfqws2` с nftables-пометкой (`--qnum`/`--fwmark`) и lua-стратегиями.
///
/// Windows: `winws2` с аргументами пресета **напрямую в командной строке**.
/// Windows: опции движка уходят в `@config`-файл, а не в командную строку.
///
/// `winws2` умеет читать опции из файла (`@<config_file>`), но тогда этот
/// аргумент должен быть единственным. Через файл объединённый пресет не
/// упирается в предел командной строки Windows (32767 символов), из-за
/// которого падали и большие одиночные пресеты («os error 206»), и наборы
/// из нескольких профилей. Фильтрацию и перехват движок делает сам через
/// WinDivert, поэтому ни qnum, ни nft, ни pid-файл не нужны.
/// Санитизация аргументов для игрового режима:
/// 1. Исключает блоки desync для игровых протоколов (Roblox, League of Legends, Valorant, Tanki и т.д.).
/// 2. Ограничивает широкие диапазоны портов перехвата `--wf-udp-out`/`--wf-udp-in` до безопасных web/voice (80,443,500,50000-65535).
/// 3. Игровые порты (1024-49999) гарантированно не затрагиваются драйвером WinDivert при любом пресете.
#[must_use]
pub fn apply_game_filter_to_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut skip_block = false;

    for arg in args {
        if arg == "--new" {
            skip_block = false;
            if out.last().map(String::as_str) != Some("--new") {
                out.push(arg.clone());
            }
            continue;
        }

        if arg.starts_with("--name=") {
            let lower = arg.to_lowercase();
            let is_game = lower.contains("roblox")
                || lower.contains("legends")
                || lower.contains("riot")
                || lower.contains("valorant")
                || lower.contains("tanki")
                || lower.contains("steam")
                || lower.contains("epic")
                || lower.contains("fortnite")
                || lower.contains("microsoft")
                || lower.contains("xbox")
                || lower.contains("ubisoft")
                || lower.contains("uplay")
                || lower.contains("blizzard")
                || lower.contains("battlenet")
                || lower.contains("gog")
                || lower.contains("dead by daylight")
                || lower.contains("игров")
                || lower.contains("game");
            if is_game {
                skip_block = true;
                if out.last().map(String::as_str) == Some("--new") {
                    out.pop();
                }
                continue;
            }
        }

        if arg.starts_with("--hostlist=") || arg.starts_with("--ipset=") {
            let lower = arg.to_lowercase();
            let is_game_list = lower.contains("steam")
                || lower.contains("epic")
                || lower.contains("fortnite")
                || lower.contains("microsoft-store")
                || lower.contains("riot")
                || lower.contains("valorant")
                || lower.contains("roblox")
                || lower.contains("ubisoft")
                || lower.contains("tankix")
                || lower.contains("lol-");
            if is_game_list {
                skip_block = true;
                if out.last().map(String::as_str) == Some("--new") {
                    out.pop();
                }
                continue;
            }
        }

        if skip_block {
            continue;
        }

        if arg.starts_with("--wf-udp-out=") || arg.starts_with("--wf-udp-in=") {
            let is_in = arg.starts_with("--wf-udp-in=");
            let prefix = if is_in { "--wf-udp-in=" } else { "--wf-udp-out=" };
            let val = &arg[prefix.len()..];
            if val.contains("443-65535")
                || val.contains("1-65535")
                || val.contains("1024-65535")
                || val.contains("444-65535")
                || val.contains("5000-65535")
            {
                out.push(format!("{prefix}80,443,500,50000-65535"));
                continue;
            }
        }

        if arg.starts_with("--filter-udp=") {
            let val = &arg["--filter-udp=".len()..];
            if val == "443-65535" || val == "1-65535" {
                out.push("--filter-udp=443,50000-65535".to_string());
                continue;
            }
        }

        out.push(arg.clone());
    }

    while out.last().map(|s| s.as_str()) == Some("--new") {
        out.pop();
    }

    out
}

fn build_engine_plan(
    resources_dir: &str,
    merged_text: &str,
    qnum: u32,
    game_filter: bool,
) -> Result<Nfqws2LaunchPlan, String> {
    let exe = engine_exe_path(resources_dir)?;
    if cfg!(windows) {
        // Повторяющиеся `--lua-init=@…` и `--blob=…` из разных пресетов
        // движок отвергает как дубли имён, поэтому чистим их до записи.
        let mut raw_args = launch_args_from_preset_text(merged_text);
        if game_filter {
            raw_args = apply_game_filter_to_args(&raw_args);
        }
        let args = dedupe_repeated_args(&raw_args);
        if args.is_empty() {
            return Err("пресет не даёт ни одного аргумента".to_string());
        }
        let config_path = write_at_config(&args)?;
        return Ok(Nfqws2LaunchPlan {
            exe,
            args: vec![format!("@{config_path}")],
            env: BTreeMap::new(),
            cwd: resources_dir.to_string(),
            pidfile: String::new(),
        });
    }
    let mut plan = nfqws2_launch_plan(&exe, resources_dir, merged_text, qnum, FWMARK)?;
    if game_filter {
        plan.args = apply_game_filter_to_args(&plan.args);
    }
    Ok(plan)
}

/// Запись файла без окна «пустого файла».
///
/// Готовый файл с тем же содержимым не трогаем, а первую запись делаем через
/// временный файл и переименование: `fs::write` сначала обнуляет файл, и
/// параллельный запуск (или сам движок) успел бы прочитать пустоту.
fn write_file_atomic(path: &Path, text: &str) -> Result<(), String> {
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQUENCE: AtomicUsize = AtomicUsize::new(0);

    if let Ok(existing) = std::fs::read_to_string(path) {
        if existing == text {
            return Ok(());
        }
    }
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("at_config");
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temp = path.with_file_name(format!("{name}.{}.{sequence}.tmp", std::process::id()));
    std::fs::write(&temp, text).map_err(|error| format!("временный файл не записан: {error}"))?;
    std::fs::rename(&temp, path).map_err(|error| format!("файл не подменён: {error}"))?;
    Ok(())
}

/// Запись `@config`-файла `winws2`: по одному аргументу на строку, каждый
/// экранирован как в шелле.
///
/// Каталог — временный: он доступен на запись всегда, а каталог ресурсов в
/// собранном приложении может быть только для чтения. Имя файла берётся от
/// содержимого, поэтому одинаковый набор пресетов переиспользует один файл.
#[cfg(windows)]
fn write_at_config(args: &[String]) -> Result<String, String> {
    use primecore_ws::runner_zapret2::shlex_quote;
    use sha2::{Digest, Sha256};

    let text: String = args
        .iter()
        .map(|arg| format!("{}\n", shlex_quote(arg)))
        .collect();
    let digest = format!("{:x}", Sha256::digest(text.as_bytes()));
    let dir = std::env::temp_dir().join("primecore-at-config");
    std::fs::create_dir_all(&dir)
        .map_err(|error| format!("каталог @config не создан: {error}"))?;
    let path = dir.join(format!("winws2_at_{}.txt", &digest[..20]));
    write_file_atomic(&path, &text)?;
    Ok(path.to_string_lossy().into_owned())
}

/// Текст пресета, пригодный для движка текущей платформы.
///
/// Windows: текст нужен целиком. Строки `--wf-*` (`--wf-tcp-out`,
/// `--wf-udp-out`, `--wf-raw-part`) — это и есть слой перехвата WinDivert;
/// без них winws2 падает с «windivert filter : must specify port or/and
/// partial raw filter».
///
/// unix: `--wf-*` вырезаются, у nfqws2 такого слоя нет.
fn engine_preset_text(preset_text: &str) -> Result<String, String> {
    if cfg!(windows) {
        Ok(preset_text.to_string())
    } else {
        strip_windows_only(preset_text)
    }
}

/// Режим листов из строки запроса.
fn hostlist_mode(value: &str) -> Option<HostlistFilterMode> {
    match value.trim().to_lowercase().as_str() {
        "none" => Some(HostlistFilterMode::None),
        "hostlist" => Some(HostlistFilterMode::Hostlist),
        "autohostlist" => Some(HostlistFilterMode::Autohostlist),
        _ => None,
    }
}

/// Существующий файл стандартного имени в каталоге листов (полный путь).
fn existing_list(lists_dir: &str, file_name: &str) -> Option<String> {
    let path = format!("{lists_dir}/{file_name}");
    Path::new(&path).is_file().then_some(path)
}

/// Фильтры очереди: эталонные значения по умолчанию.
#[must_use]
pub fn default_filters() -> Nfqws2NftFilters {
    Nfqws2NftFilters {
        disable_ipv4: false,
        disable_ipv6: false,
        postnat: false,
        filter_ttl_expired_icmp: false,
        tcp_ports: Some(TCP_PORTS.to_string()),
        udp_ports: Some(UDP_PORTS.to_string()),
        tcp_first_packets_out: TCP_PKT_OUT,
        tcp_first_packets_in: TCP_PKT_IN,
        udp_first_packets_out: UDP_PKT_OUT,
        udp_first_packets_in: UDP_PKT_IN,
    }
}

/// План запуска в JSON ответа.
fn plan_json(plan: &Nfqws2LaunchPlan) -> Value {
    json!({
        "exe": plan.exe,
        "args": plan.args,
        "cwd": plan.cwd,
        "pidfile": plan.pidfile,
    })
}

/// Ответ ошибки ws-API в формате контракта: `{"error":"…"}`.
pub(crate) fn ws_error(status: StatusCode, message: String) -> (StatusCode, Json<Value>) {
    (status, Json(json!({ "error": message })))
}

fn is_root() -> Result<bool, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(std::fs::metadata("/proc/self").is_ok_and(|metadata| metadata.uid() == 0))
    }
    #[cfg(windows)]
    {
        crate::win_tools::is_elevated()
    }
    #[cfg(not(any(unix, windows)))]
    {
        Ok(false)
    }
}

// ─────────────────────────── тесты ─────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    // Привилегии проверяются только там, где есть unix-сокет (см. ниже).
    #[cfg(unix)]
    use primecore_privilege::ops::PrivilegedOps;
    use serde_json::Value;
    use tower::ServiceExt;

    use super::*;

    /// Каталог ресурсов репозитория: проверяем путь от CARGO_MANIFEST_DIR, а затем текущую директорию.
    fn repo_resources() -> String {
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let candidate = manifest.join("../../resources");
        if candidate.exists() {
            return candidate.to_string_lossy().to_string();
        }
        let candidate = std::path::Path::new("resources");
        if candidate.exists() {
            return candidate.to_string_lossy().to_string();
        }
        "../../resources".to_string()
    }

    /// tmpdir с уникальным именем.
    #[allow(dead_code)]
    fn tmpdir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "primecore-server-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("часы идут")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("tmpdir создан");
        dir
    }

    /// Фейковые привилегированные руки: ничего не исполняет, только пишет.
    struct FakeExecutor {
        nft_scripts: Mutex<Vec<String>>,
        delete_calls: Mutex<u32>,
        daemon_calls: Mutex<Vec<Vec<String>>>,
        dry_runs: Mutex<Vec<Vec<String>>>,
        killed: Mutex<Vec<u32>>,
        fail_kill: Mutex<bool>,
        running: Mutex<HashMap<u32, bool>>,
        fail_nft: bool,
        fail_spawn: bool,
        fail_dry_run: Option<DryRunFailure>,
        ping_ok: bool,
    }

    impl FakeExecutor {
        fn new() -> Arc<Self> {
            Self::failing(false, false)
        }

        fn failing(fail_nft: bool, fail_spawn: bool) -> Arc<Self> {
            Arc::new(Self::raw(fail_nft, fail_spawn))
        }

        fn raw(fail_nft: bool, fail_spawn: bool) -> Self {
            Self {
                nft_scripts: Mutex::new(Vec::new()),
                delete_calls: Mutex::new(0),
                daemon_calls: Mutex::new(Vec::new()),
                dry_runs: Mutex::new(Vec::new()),
                killed: Mutex::new(Vec::new()),
                fail_kill: Mutex::new(false),
                running: Mutex::new(HashMap::new()),
                fail_nft,
                fail_spawn,
                fail_dry_run: None,
                ping_ok: true,
            }
        }

        fn failing_dry_run(tail: &str) -> Arc<Self> {
            let mut fake = Self::raw(false, false);
            fake.fail_dry_run = Some(DryRunFailure {
                error: "проверка пресета (--dry-run) не прошла: код 1".to_string(),
                tail: tail.to_string(),
            });
            Arc::new(fake)
        }

        fn without_privd() -> Arc<Self> {
            let mut fake = Self::raw(false, false);
            fake.ping_ok = false;
            Arc::new(fake)
        }
    }

    impl PrivilegedExecutor for FakeExecutor {
        fn ping(&self) -> Result<(), String> {
            if self.ping_ok {
                Ok(())
            } else {
                Err("демон не отвечает".to_string())
            }
        }

        fn run_nft_script(&self, text: &str) -> Result<(), String> {
            self.nft_scripts.lock().unwrap().push(text.to_string());
            if self.fail_nft {
                Err("nft отверг правила".to_string())
            } else {
                Ok(())
            }
        }

        fn delete_nft_table(&self) -> Result<(), String> {
            *self.delete_calls.lock().unwrap() += 1;
            Ok(())
        }

        fn run_daemon(&self, plan: &Nfqws2LaunchPlan) -> Result<DaemonProcess, String> {
            self.daemon_calls.lock().unwrap().push(plan.args.clone());
            if self.fail_spawn {
                return Err("spawn сорвался".to_string());
            }
            let pid = 4242;
            self.running.lock().unwrap().insert(pid, true);
            Ok(DaemonProcess::new(pid, "fake.sock".to_string()))
        }

        fn kill(&self, pid: u32) -> Result<(), String> {
            if *self.fail_kill.lock().unwrap() {
                return Err("нет доступа".to_string());
            }
            self.killed.lock().unwrap().push(pid);
            self.running.lock().unwrap().insert(pid, false);
            Ok(())
        }

        fn is_running(&self, pid: u32) -> Result<bool, String> {
            Ok(self
                .running
                .lock()
                .unwrap()
                .get(&pid)
                .copied()
                .unwrap_or(false))
        }

        fn dry_run(&self, plan: &Nfqws2LaunchPlan) -> Result<(), DryRunFailure> {
            self.dry_runs.lock().unwrap().push(plan.args.clone());
            match &self.fail_dry_run {
                Some(failure) => Err(failure.clone()),
                None => Ok(()),
            }
        }
    }

    fn app_with(executor: &Arc<FakeExecutor>, resources: &str) -> crate::App {
        let executor: Arc<dyn PrivilegedExecutor> = executor.clone();
        crate::App {
            ws: WsState::new(resources.to_string(), executor),
            ..crate::App::test_defaults()
        }
    }

    #[cfg(unix)]
    fn app_with_paths(executor: &Arc<FakeExecutor>, sock: &str, state_dir: &str) -> crate::App {
        let executor: Arc<dyn PrivilegedExecutor> = executor.clone();
        crate::App {
            ws: WsState::new_with_paths(
                repo_resources(),
                executor,
                sock.to_string(),
                state_dir.to_string(),
            ),
            ..crate::App::test_defaults()
        }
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
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    #[test]
    fn ring_buffer_keeps_through_numbering_and_reports_dropped() {
        let mut buffer = RingBuffer::new(3);
        for value in 1..=5 {
            buffer.push(format!("строка {value}"));
        }
        assert_eq!(buffer.total(), 5);
        assert_eq!(buffer.dropped(), 2);
        assert_eq!(buffer.since(0), vec!["строка 3", "строка 4", "строка 5"]);
        assert_eq!(buffer.since(3), vec!["строка 4", "строка 5"]);
        assert!(buffer.since(5).is_empty());
    }

    #[tokio::test]
    async fn presets_list_reads_real_catalog() {
        let app = app_with(&FakeExecutor::new(), &repo_resources());
        let (status, answer) = get(crate::router(app), "/api/ws/presets").await;
        assert_eq!(status, StatusCode::OK);
        let presets = answer["presets"].as_array().expect("список пресетов");
        assert!(!presets.is_empty(), "встроенных пресетов 136");
        let names: Vec<&str> = presets
            .iter()
            .filter_map(|preset| preset["name"].as_str())
            .collect();
        assert!(names.iter().all(|name| !name.contains(".txt")));
        assert!(names.iter().all(|name| !name.is_empty()));
        // Имена без расширения и с пробелами сохраняются как есть.
        assert!(
            names.iter().any(|name| name.contains(' ')),
            "имена пресетов содержат пробелы: {names:?}"
        );
        // Описание берётся из шапки; часть пресетов без описания — пустая строка.
        let described = presets.iter().any(|preset| {
            preset["description"]
                .as_str()
                .is_some_and(|d| !d.is_empty())
        });
        assert!(described, "есть пресеты с непустым Description");
        // У каждого пресета есть массив целей.
        assert!(presets
            .iter()
            .all(|preset| preset["targets"].as_array().is_some_and(|t| !t.is_empty())));
    }

    #[tokio::test]
    async fn preset_endpoint_builds_plan_on_stripped_text() {
        let app = app_with(&FakeExecutor::new(), &repo_resources());
        let (status, answer) = get(crate::router(app), "/api/ws/preset?name=Preset.X1").await;
        assert_eq!(status, StatusCode::OK);
        assert!(answer["text"].as_str().is_some_and(|text| !text.is_empty()));
        assert!(answer["stripped"]
            .as_str()
            .is_some_and(|text| !text.is_empty()));
        let plan = &answer["plan"];
        if cfg!(windows) {
            // Windows: движок winws2, опции пресета уходят в @config-файл
            // (qnum/fwmark нужны только nfqws2 с nftables, pid-файла нет).
            assert!(plan["exe"]
                .as_str()
                .is_some_and(|exe| exe.ends_with("winws2.exe")));
            let args = plan["args"].as_array().expect("args");
            assert_eq!(args.len(), 1, "движок принимает @файл только один: {args:?}");
            let config_text = args[0]
                .as_str()
                .and_then(|value| value.strip_prefix('@'))
                .and_then(|path| std::fs::read_to_string(path).ok())
                .expect("@config читается");
            assert!(config_text.contains("--lua-desync="), "{config_text}");
            // Слой перехвата WinDivert — это и есть строки `--wf-*`: без них
            // winws2 падает с «windivert filter : must specify port…».
            assert!(
                config_text.contains("--wf-tcp-out="),
                "на Windows WinDivert-фильтр пресета сохраняется: {config_text}"
            );
            assert!(plan["pidfile"].as_str().is_some_and(str::is_empty));
        } else {
            assert!(plan["exe"]
                .as_str()
                .is_some_and(|exe| exe.ends_with("/nfqws2")));
            assert_eq!(plan["args"][0], "--qnum=300");
            assert_eq!(plan["args"][1], "--fwmark=0x40000000");
            assert!(plan["pidfile"]
                .as_str()
                .is_some_and(|p| p.ends_with(".pid")));
        }
        assert!(plan["cwd"]
            .as_str()
            .is_some_and(|cwd| cwd.ends_with("resources")));
    }

    #[tokio::test]
    async fn preset_endpoint_404_on_unknown_name() {
        let app = app_with(&FakeExecutor::new(), &repo_resources());
        let (status, answer) = get(
            crate::router(app),
            "/api/ws/preset?name=%D0%BD%D0%B5%D1%82-%D1%82%D0%B0%D0%BA%D0%BE%D0%B3%D0%BE",
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(answer["error"]
            .as_str()
            .is_some_and(|e| e.contains("нет-такого")));
    }

    #[tokio::test]
    async fn stop_with_pid_only_stops_the_matching_run() {
        let executor = FakeExecutor::new();
        let router = crate::router(app_with(&executor, &repo_resources()));
        let (code, _) = post_json(router.clone(), "/api/ws/stop?pid=4242", "").await;
        assert_eq!(code, StatusCode::CONFLICT);
        let (code, body) = post_json(
            router.clone(),
            "/api/ws/start",
            r#"{"names":["general ALT"],"system_wide":true}"#,
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{body}");
        assert_eq!(body["pid"], 4242);
        let (code, _) = post_json(router.clone(), "/api/ws/stop?pid=42", "").await;
        assert_eq!(code, StatusCode::CONFLICT);
        assert!(executor.killed.lock().unwrap().is_empty());
        assert_eq!(*executor.delete_calls.lock().unwrap(), 0);
        let (_, status) = get(router.clone(), "/api/ws/status").await;
        assert_eq!(status["pid"], 4242);
        let (code, _) = post_json(router, "/api/ws/stop?pid=4242", "").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(*executor.killed.lock().unwrap(), vec![4242]);
        assert_eq!(*executor.delete_calls.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn failed_stop_preserves_running_process_for_retry() {
        let executor = FakeExecutor::new();
        let app = app_with(&executor, &repo_resources());
        let (status, _) = post_json(
            crate::router(app.clone()),
            "/api/ws/start",
            r#"{"name":"Preset.X1","qnum":300,"hostlist_mode":"none"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        *executor.fail_kill.lock().unwrap() = true;
        let (status, answer) = post_json(crate::router(app.clone()), "/api/ws/stop", "").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(answer["error"].as_str().unwrap().contains("нет доступа"));
        let (_, answer) = get(crate::router(app.clone()), "/api/ws/status").await;
        assert_eq!(answer["running"], true);
        assert_eq!(answer["pid"], 4242);
        assert_eq!(*executor.delete_calls.lock().unwrap(), 0);
        *executor.fail_kill.lock().unwrap() = false;
        let (status, _) = post_json(crate::router(app), "/api/ws/stop", "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(*executor.killed.lock().unwrap(), vec![4242]);
    }

    #[tokio::test]
    async fn start_stop_lifecycle_with_fake_executor() {
        let executor = FakeExecutor::new();
        let app = app_with(&executor, &repo_resources());

        // Неизвестный режим — 400.
        let (status, answer) = post_json(
            crate::router(app.clone()),
            "/api/ws/start",
            r#"{"name":"Preset.X1","qnum":300,"hostlist_mode":"ipset"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(answer["error"].as_str().is_some());

        // Неизвестный пресет — 400.
        let (status, answer) = post_json(
            crate::router(app.clone()),
            "/api/ws/start",
            r#"{"name":"нет-такого","qnum":300,"hostlist_mode":"none"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(answer["error"].as_str().is_some());

        // Успешный старт (старый одиночный формат).
        let (status, answer) = post_json(
            crate::router(app.clone()),
            "/api/ws/start",
            r#"{"name":"Preset.X1","qnum":300,"hostlist_mode":"none"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer["ok"], true);
        assert_eq!(answer["pid"], 4242);
        assert_eq!(answer["names"], json!(["Preset.X1"]));

        // Проверка dry-run прошла до nft, правила применены до демона,
        // демон запущен ровно один раз.
        assert_eq!(executor.dry_runs.lock().unwrap().len(), 1);
        assert_eq!(executor.nft_scripts.lock().unwrap().len(), 1);
        assert!(executor.nft_scripts.lock().unwrap()[0].contains("queue num 300"));
        assert_eq!(executor.daemon_calls.lock().unwrap().len(), 1);
        assert_eq!(*executor.delete_calls.lock().unwrap(), 0);

        // Повторный старт — 409.
        let (status, answer) = post_json(
            crate::router(app.clone()),
            "/api/ws/start",
            r#"{"name":"Preset.X1","qnum":300,"hostlist_mode":"none"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(answer["error"], "уже запущено");

        // Статус показывает запущенный обход.
        let (status, answer) = get(crate::router(app.clone()), "/api/ws/status").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer["running"], true);
        assert_eq!(answer["pid"], 4242);
        assert_eq!(answer["preset"], "Preset.X1");
        assert_eq!(answer["names"], json!(["Preset.X1"]));
        assert_eq!(answer["qnum"], 300);
        assert!(answer["root"].is_boolean());

        // Остановка: kill по pid и удаление таблицы.
        let (status, answer) = post_json(crate::router(app.clone()), "/api/ws/stop", "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer["ok"], true);
        assert_eq!(*executor.killed.lock().unwrap(), vec![4242]);
        assert_eq!(*executor.delete_calls.lock().unwrap(), 1);

        let (status, answer) = get(crate::router(app.clone()), "/api/ws/status").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer["running"], false);
        assert!(answer["pid"].is_null());

        // Повторная остановка idempotent: всё ещё 200, таблица удаляется снова.
        let (status, answer) = post_json(crate::router(app.clone()), "/api/ws/stop", "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer["ok"], true);
        assert_eq!(*executor.delete_calls.lock().unwrap(), 2);
    }

    fn launched_config(executor: &FakeExecutor) -> String {
        let calls = executor.daemon_calls.lock().unwrap();
        assert_eq!(*calls, *executor.dry_runs.lock().unwrap());
        assert_eq!(calls.len(), 1);
        match calls[0].as_slice() {
            [arg] => std::fs::read_to_string(arg.strip_prefix('@').unwrap()).unwrap(),
            args => args.join("\n"),
        }
    }

    #[tokio::test]
    async fn strategies_launch_only_web_actions_on_system_and_restore_selection() {
        let resources = repo_resources();
        let (_, catalog) = get(
            crate::router(app_with(&FakeExecutor::new(), &resources)),
            "/api/ws/presets",
        )
        .await;
        let mut variants = std::collections::HashSet::new();
        let mut names = std::collections::HashSet::new();
        for entry in catalog["presets"].as_array().unwrap() {
            let name = &entry["name"];
            if !entry["strategy"].as_bool().unwrap() {
                continue;
            }
            assert_ne!(name, "ALL TCP & UDP v2");
            names.insert(name.as_str().unwrap());
            assert!(!entry["description"].as_str().unwrap().is_empty());
            let executor = FakeExecutor::new();
            let router = crate::router(app_with(&executor, &resources));
            let request = json!({"names": [name], "system_wide": true, "game_filter": true});
            let (code, body) = post_json(router.clone(), "/api/ws/start", &request.to_string()).await;
            assert_eq!(code, StatusCode::OK, "{body}");
            let text = launched_config(&executor);
            for forbidden in [
                "--hostlist", "--ipset", "--wf-raw", "--lua-desync=pass", "--payload=all",
                "--filter-l7=stun", "--lua-desync=syndata", "game_active", "--filter-udp=*",
            ] {
                assert!(!text.contains(forbidden), "{name}: {text}");
            }
            if cfg!(windows) {
                assert!(text.contains("--wf-tcp-out=80,443\n"));
                assert!(text.contains("--wf-udp-out=443\n"));
            } else {
                assert!(!text.contains("--wf-"));
            }
            let blocks = text.split("\n--new\n").collect::<Vec<_>>();
            assert_eq!(blocks.len(), 3, "{text}");
            for (index, (protocol, ports, payload)) in [
                ("http", "tcp=80", "http_req"),
                ("tls", "tcp=443", "tls_client_hello"),
                ("quic", "udp=443", "quic_initial"),
            ].iter().enumerate() {
                let block = blocks[index];
                assert!(block.contains(&format!("--filter-{ports}\n")));
                assert!(block.contains(&format!("--filter-l7={protocol}\n")));
                assert!(block.contains(&format!("--payload={payload}\n")));
                assert!(block.contains("--out-range="));
                assert!(block.contains("--lua-desync="));
            }
            for file in text.lines().filter_map(|line| line.split_once("@bin/")) {
                assert!(Path::new(&resources).join("bin").join(file.1).is_file(), "{file:?}");
            }
            assert!(variants.insert(text), "повтор стратегии {name}");
            let (_, status) = get(router, "/api/ws/status").await;
            assert_eq!(status["names"], json!([name]));
            assert_eq!(status["system_wide"], true);
            assert_eq!(status["game_filter"], true);
            assert_eq!(status["custom_sites"], json!([]));
            assert_eq!(status["excluded_domains"], json!([]));
        }
        assert_eq!(variants.len(), 56, "{names:?}");
        for number in 1..=14 {
            let family = format!("general ALT{number}");
            assert!(names.iter().any(|name| {
                *name == family || name.starts_with(&format!("{family} "))
            }), "{family}");
        }
        for name in [
            "general ALT", "general ALT1 1.9.9 (game filter)", "general ALT1 1.10.3 (game filter)",
            "general ALT9 1.9.5", "general EXP 1.10.3 (game filter)", "general SIMPLE FAKE",
            "general SIMPLE FAKE ALT", "general SIMPLE FAKE ALT2", "general FAKE TLS AUTO",
            "general FAKE TLS AUTO v2", "general FAKE TLS AUTO ALT", "general FAKE TLS AUTO ALT2",
            "general FAKE TLS AUTO ALT3", "general FAKE TLS AUTO ALT4", "slow split", "slow disorder",
        ] {
            assert!(names.contains(name), "{name}");
        }
        for name in [
            "general ALT2 + syndata", "general ALT9 1.9.4", "general ALT7 1.9.9 (game filter)",
            "general ALT12 1.9.9 (game filter)", "general EXP 1.10.0 (game filter)",
        ] {
            assert!(!names.contains(name), "{name}");
        }
    }

    #[test]
    fn alt14_and_auto_alt4_keep_distinct_actions_and_bundled_templates() {
        let resources = repo_resources();
        let render = |name: &str| {
            Strategy::load(&resources, name)
                .unwrap()
                .render(0, Scope::System { excluded_domains: &[] })
        };
        let alt14 = render("general ALT14");
        let auto4 = render("general FAKE TLS AUTO ALT4");
        let actions = |config: &str| {
            config
                .split("\n--new\n")
                .map(|block| {
                    block.lines()
                        .filter_map(|line| line.strip_prefix("--lua-desync="))
                        .map(str::to_string)
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        };
        let alt = actions(&alt14);
        assert_eq!(alt[0], [
            "fake:blob=stun2:tcp_seq=-10000:tcp_ack=-66000:repeats=3",
            "fake:blob=tls_sochi:tcp_seq=-10000:tcp_ack=-66000:repeats=6",
            "multidisorder:pos=1,midsld",
        ]);
        assert_eq!(alt[1], alt[0]);
        assert_eq!(alt[2], [
            "fake:blob=quic_google:repeats=6",
            "fake:blob=quic_google_alt:repeats=1",
            "udplen:increment=32:min=1200:max=1300",
        ]);
        assert!(alt14.contains("--blob=quic_google_alt:@bin/quic_initial_google_com.bin"));
        let auto = actions(&auto4);
        assert_eq!(auto[0], [
            "fake:blob=tls_sferum:tcp_seq=-10000:tcp_ack=-66000:repeats=11",
            "multidisorder:pos=1,midsld",
        ]);
        assert_eq!(auto[1], [
            "fake:blob=0x00000000:tcp_seq=-10000:tcp_ack=-66000:repeats=11",
            "fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_seq=-10000:tcp_ack=-66000:repeats=11",
            "multidisorder:pos=1,midsld",
        ]);
        assert_eq!(auto[2], ["fake:blob=quic_google:repeats=11"]);
        assert!(auto4.contains("--blob=tls_sferum:@bin/tls_clienthello_www_sferum_ru.bin"));
        for entry in list_presets(&presets_dir(&resources)).iter().filter(|p| p.strategy) {
            let candidate = actions(&render(&entry.name));
            assert_eq!(candidate == alt, entry.name == "general ALT14", "{}", entry.name);
            assert_eq!(candidate == auto, entry.name == "general FAKE TLS AUTO ALT4", "{}", entry.name);
        }
    }

    #[test]
    fn versioned_profiles_reject_unreviewed_actions_and_apply_domain_scope() {
        let resources = repo_resources();
        let name = "general ALT13 1.10.3 (game filter)";
        let source = std::fs::read_to_string(preset_path(&resources, name).unwrap()).unwrap();
        let tampered = source.replace("hostfakesplit:host=mail.ru", "untrusted:host=mail.ru");
        assert!(Strategy::from_preset(name, &tampered).is_none());
        let site = CustomSite {
            name: name.to_string(),
            domains: vec!["example.org".to_string()],
        };
        for entry in list_presets(&presets_dir(&resources)).iter().filter(|p| p.strategy) {
            let strategy = Strategy::load(&resources, &entry.name).unwrap();
            let rendered = strategy.render(1, Scope::Site(&site));
            let args = apply_game_filter_to_args(&launch_args_from_preset_text(&rendered));
            assert_eq!(args.iter().filter(|arg| *arg == "--new").count(), 2);
            for block in args.split(|arg| arg == "--new") {
                assert!(block.iter().any(|arg| arg == "--hostlist-domains=example.org"));
                assert!(block.iter().any(|arg| arg.starts_with("--lua-desync=")));
            }
        }
    }

    #[tokio::test]
    async fn system_exclusions_cover_each_protocol_and_round_trip_in_status() {
        let executor = FakeExecutor::new();
        let router = crate::router(app_with(&executor, &repo_resources()));
        let request = json!({
            "system_wide": true,
            "names": ["general ALT13 1.10.3 (game filter)"],
            "game_filter": true,
            "excluded_domains": [" SteamPowered.COM. ", "steampowered.com", "SteamCommunity.com"]
        });
        let expected = json!(["steampowered.com", "steamcommunity.com"]);
        let (code, body) = post_json(router.clone(), "/api/ws/start", &request.to_string()).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        assert_eq!(body["excluded_domains"], expected);
        let text = launched_config(&executor);
        let blocks = text.split("\n--new\n").collect::<Vec<_>>();
        assert_eq!(blocks.len(), 3);
        for block in blocks {
            assert_eq!(block.matches("--hostlist").count(), 1);
            assert!(block.contains("--hostlist-exclude-domains=steampowered.com,steamcommunity.com\n"));
            assert!(block.contains("--lua-desync="));
        }
        let (_, status) = get(router.clone(), "/api/ws/status").await;
        assert_eq!(status["excluded_domains"], expected);
        post_json(router.clone(), "/api/ws/stop", "").await;
        let (_, stopped) = get(router, "/api/ws/status").await;
        assert_eq!(stopped["excluded_domains"], json!([]));
    }

    #[tokio::test]
    async fn invalid_system_exclusions_fail_before_dry_run() {
        let executor = FakeExecutor::new();
        let router = crate::router(app_with(&executor, &repo_resources()));
        for domains in [
            json!(["example.org", ""]),
            json!(["example.org\n--new"]),
            json!(["ok.org,another.org"]),
            json!(["*.example.org"]),
            json!(["https://example.org"]),
            json!(["192.0.2.1"]),
            json!(["пример.рф"]),
            json!(vec!["example.org"; 257]),
        ] {
            let request = json!({
                "system_wide": true,
                "names": ["general ALT"],
                "excluded_domains": domains,
            });
            let (code, body) = post_json(router.clone(), "/api/ws/start", &request.to_string()).await;
            assert_eq!(code, StatusCode::BAD_REQUEST, "{body}");
        }
        assert!(executor.dry_runs.lock().unwrap().is_empty());
        assert!(executor.daemon_calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn custom_strategies_precede_regular_and_keep_domains_on_every_block() {
        for regular in [json!([]), json!(["general ALT"])] {
            let executor = FakeExecutor::new();
            let router = crate::router(app_with(&executor, &repo_resources()));
            let sites = json!([
                {"name":"general ALT", "domains":[" Example.COM. ","EXAMPLE.com","steam.example"]},
                {"name":"general ALT", "domains":["test.example"]},
                {"name":"slow split", "domains":["xn--e1afmkfd.xn--p1ai"]}
            ]);
            let request = json!({
                "names": regular, "custom_sites": sites, "game_filter": true,
                "excluded_domains": ["example.com"],
                "hostlist_mode":"autohostlist", "qnum": 312
            });
            let (code, body) = post_json(router.clone(), "/api/ws/start", &request.to_string()).await;
            assert_eq!(code, StatusCode::OK, "{body}");
            assert_eq!(body["names"], regular);
            assert_eq!(body["excluded_domains"], json!([]));
            let text = launched_config(&executor);
            assert!(!text.contains("--hostlist-exclude-domains=example.com"));
            let blocks = text.split("\n--new\n").collect::<Vec<_>>();
            let mut names = std::collections::HashSet::new();
            for (index, domains) in ["example.com,steam.example", "test.example", "xn--e1afmkfd.xn--p1ai"].iter().enumerate() {
                for block in &blocks[index * 3..index * 3 + 3] {
                    let name = block.lines().find(|line| line.starts_with("--name=")).unwrap();
                    assert!(names.insert(name.to_lowercase()));
                    assert!(block.contains(&format!("--hostlist-domains={domains}\n")));
                    assert_eq!(block.matches("--hostlist").count(), 1);
                    assert!(!block.contains("--ipset"));
                    assert!(block.contains("--lua-desync="));
                }
            }
            assert!(blocks[0].contains("fake:blob=fake_default_http"));
            assert!(!blocks[0].contains("fake:blob=tls_google"));
            assert!(blocks[1].contains("fake:blob=tls_google"));
            assert!(blocks[2].contains("fake:blob=quic_google"));
            assert!(blocks[6].contains("slowsplit:pos=method+2"));
            assert!(blocks[7].contains("slowsplit:pos=1,midsld"));
            if regular == json!([]) {
                assert_eq!(blocks.len(), 9);
                assert!(!text.contains("lists/"));
            } else {
                assert!(blocks[9].contains("--hostlist=lists/zapret-moe.txt"));
            }
            let (_, status) = get(router.clone(), "/api/ws/status").await;
            let mut expected = sites.clone();
            expected[0]["domains"] = json!(["example.com", "steam.example"]);
            assert_eq!(status["custom_sites"], expected);
            assert_eq!(status["excluded_domains"], json!([]));
            assert_eq!(status["names"], regular);
            assert_eq!(status["system_wide"], false);
            assert_eq!(status["hostlist_mode"], "autohostlist");
            assert_eq!(status["game_filter"], true);
            assert_eq!(status["qnum"], 312);
            post_json(router.clone(), "/api/ws/stop", "").await;
            let (_, stopped) = get(router, "/api/ws/status").await;
            assert_eq!(stopped["custom_sites"], json!([]));
            assert_eq!(stopped["game_filter"], false);
        }
    }

    #[tokio::test]
    async fn invalid_strategy_or_scope_never_reaches_dry_run() {
        let executor = FakeExecutor::new();
        let router = crate::router(app_with(&executor, &repo_resources()));
        let mut requests = vec![
            json!({"system_wide":true,"names":[]}),
            json!({"system_wide":true,"name":"general ALT"}),
            json!({"system_wide":true,"names":["general ALT","general ALT2"]}),
            json!({"system_wide":true,"names":["ALL TCP & UDP v2"]}),
            json!({"system_wide":true,"names":["general ALT"],"custom_sites":[{"name":"slow split","domains":["example.org"]}]}),
            json!({"names":[],"custom_sites":[{"name":"Preset.X1","domains":["example.org"]}]}),
            json!({"names":[],"custom_sites":[{"name":"general ALT","domains":[]}]}),
            json!({"names":[],"custom_sites":[{"name":"general ALT","domains":vec!["example.com"; 65]}]}),
        ];
        for bad in ["", "com", "-x.org", "a-.com", "a..b", "*.org", "https://a.org", "127.0.0.1",
                    "x.org:80", "a.org,b.org", "a.org\n--new", "пример.рф", "x.org/path", &format!("{}.org", "x".repeat(64))] {
            requests.push(json!({"names":["Preset.X1"],"custom_sites":[{"name":"general ALT","domains":["ok.org",bad]}]}));
        }
        for request in requests {
            let (code, body) = post_json(router.clone(), "/api/ws/start", &request.to_string()).await;
            assert_eq!(code, StatusCode::BAD_REQUEST, "{request}: {body}");
        }
        assert!(executor.dry_runs.lock().unwrap().is_empty());
        assert!(executor.daemon_calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn start_accepts_names_array_and_merges_presets() {
        let executor = FakeExecutor::new();
        let app = app_with(&executor, &repo_resources());

        let (status, answer) = post_json(
            crate::router(app.clone()),
            "/api/ws/start",
            r#"{"names":["Preset.X1","ALL TCP & UDP v2"],"qnum":300,"hostlist_mode":"none"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["ok"], true);
        assert_eq!(answer["pid"], 4242);
        assert_eq!(answer["names"], json!(["Preset.X1", "ALL TCP & UDP v2"]));

        // Объединённый конфиг: маркер --new между пресетами попал в запуск,
        // дублей lua-init нет (общий `dedupe_repeated_args`). На Windows
        // аргументы — единственный `@config`, поэтому текст читаем из файла.
        let (call_count, launch_text, no_lua_dups) = {
            let daemon_calls = executor.daemon_calls.lock().unwrap();
            let args = daemon_calls.first().cloned().unwrap_or_default();
            let launch_text = match args.as_slice() {
                [only] => only
                    .strip_prefix('@')
                    .and_then(|path| std::fs::read_to_string(path).ok())
                    .unwrap_or_default(),
                _ => args.join("\n"),
            };
            let lua_inits: Vec<String> = launch_text
                .lines()
                .map(str::trim)
                .filter(|line| line.starts_with("--lua-init=@"))
                .map(str::to_string)
                .collect();
            let mut unique = lua_inits.clone();
            unique.sort_unstable();
            unique.dedup();
            (daemon_calls.len(), launch_text, lua_inits.len() == unique.len())
        };
        assert_eq!(call_count, 1);
        assert!(
            launch_text.contains("--new"),
            "маркер --new есть в конфиге запуска: {launch_text}"
        );
        assert!(no_lua_dups, "нет дублей lua-init");

        // Статус: пресеты через « + », names отдельным полем.
        let (_, answer) = get(crate::router(app.clone()), "/api/ws/status").await;
        assert_eq!(answer["preset"], "Preset.X1 + ALL TCP & UDP v2");
        assert_eq!(answer["names"], json!(["Preset.X1", "ALL TCP & UDP v2"]));
    }

    #[tokio::test]
    async fn start_validates_names_bounds() {
        let app = app_with(&FakeExecutor::new(), &repo_resources());
        // Пустой список — 400.
        let (status, _answer) = post_json(
            crate::router(app.clone()),
            "/api/ws/start",
            r#"{"names":[],"qnum":300}"#,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Ни name, ни names — 400.
        let (status, _answer) = post_json(
            crate::router(app.clone()),
            "/api/ws/start",
            r#"{"qnum":300}"#,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Девять пресетов по числу больше не отсекаются: набор уходит в
        // @config-файл, а не в командную строку. Имена несуществующих
        // пресетов дают другую ошибку — важно, что это не отказ по числу.
        let names = (1..=9)
            .map(|index| format!("Preset.X{index}"))
            .collect::<Vec<_>>();
        let body =
            serde_json::to_string(&serde_json::json!({"names": names, "qnum": 300})).expect("JSON");
        let (status, answer) = post_json(crate::router(app.clone()), "/api/ws/start", &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            !answer["error"]
                .as_str()
                .is_some_and(|error| error.contains("должно быть от")),
            "девять пресетов не должны отсекаться по числу: {answer}"
        );

        // Больше MAX_NAMES — 400 с понятным текстом.
        let names = (1..=MAX_NAMES + 1)
            .map(|index| format!("Preset.X{index}"))
            .collect::<Vec<_>>();
        let body =
            serde_json::to_string(&serde_json::json!({"names": names, "qnum": 300})).expect("JSON");
        let (status, answer) = post_json(crate::router(app.clone()), "/api/ws/start", &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(answer["error"]
            .as_str()
            .is_some_and(|error| error.contains(&MAX_NAMES.to_string())));
    }

    #[tokio::test]
    async fn start_dry_run_failure_answers_400_before_nft() {
        let executor = FakeExecutor::failing_dry_run("строка 1\nстрока 2\nошибка тут");
        let app = app_with(&executor, &repo_resources());

        let (status, answer) = post_json(
            crate::router(app.clone()),
            "/api/ws/start",
            r#"{"name":"Preset.X1","qnum":300,"hostlist_mode":"none"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(answer["error"]
            .as_str()
            .is_some_and(|e| e.contains("dry-run")));
        assert!(answer["tail"]
            .as_str()
            .is_some_and(|t| t.contains("ошибка тут")));
        // Привилегированные операции не начались.
        assert!(executor.nft_scripts.lock().unwrap().is_empty());
        assert!(executor.daemon_calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn start_and_stop_without_privd_answer_409() {
        let executor = FakeExecutor::without_privd();
        let app = app_with(&executor, &repo_resources());

        let (status, answer) = post_json(
            crate::router(app.clone()),
            "/api/ws/start",
            r#"{"name":"Preset.X1","qnum":300,"hostlist_mode":"none"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(answer["error"], NO_PRIVILEGE_ERROR);
        // Привилегированные шаги не начались.
        assert!(executor.nft_scripts.lock().unwrap().is_empty());

        let (status, answer) = post_json(crate::router(app.clone()), "/api/ws/stop", "").await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(answer["error"], NO_PRIVILEGE_ERROR);
    }

    #[tokio::test]
    async fn start_failure_leaves_nothing_running() {
        let executor = FakeExecutor::failing(false, true);
        let app = app_with(&executor, &repo_resources());

        let (status, answer) = post_json(
            crate::router(app.clone()),
            "/api/ws/start",
            r#"{"name":"Preset.X1","qnum":300,"hostlist_mode":"none"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        let engine = if cfg!(windows) { "winws2" } else { "nfqws2" };
        assert_eq!(answer["error"], format!("запуск {engine}: spawn сорвался"));

        // Демон не числится запущенным, таблица убрана обратно.
        let (status, answer) = get(crate::router(app.clone()), "/api/ws/status").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer["running"], false);
        assert_eq!(*executor.delete_calls.lock().unwrap(), 1);

        // Неудача применения правил тоже не оставляет демона.
        let executor2 = FakeExecutor::failing(true, false);
        let app2 = app_with(&executor2, &repo_resources());
        let (status, _answer) = post_json(
            crate::router(app2.clone()),
            "/api/ws/start",
            r#"{"name":"Preset.X1","qnum":300,"hostlist_mode":"none"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(executor2.daemon_calls.lock().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn logs_endpoint_returns_ring_buffer_state() {
        let executor = FakeExecutor::new();
        let app = app_with(&executor, &repo_resources());

        let (status, _answer) = post_json(
            crate::router(app.clone()),
            "/api/ws/start",
            r#"{"name":"Preset.X1","qnum":300,"hostlist_mode":"none"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, answer) = get(crate::router(app.clone()), "/api/ws/logs").await;
        assert_eq!(status, StatusCode::OK);
        let lines = answer["lines"].as_array().expect("список строк");
        assert!(!lines.is_empty());
        assert!(lines.iter().any(|line| {
            line.as_str()
                .is_some_and(|line| line.contains("запуск") && line.contains("PID 4242"))
        }));
        let total = answer["total"].as_u64().expect("total");
        assert!(total > 0);

        // since=total — новых строк нет.
        let (status, answer) = get(
            crate::router(app.clone()),
            &format!("/api/ws/logs?since={total}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(answer["lines"].as_array().is_some_and(Vec::is_empty));
        assert_eq!(answer["total"], total);

        // После остановки в журнале есть запись об остановке.
        let (_, _) = post_json(crate::router(app.clone()), "/api/ws/stop", "").await;
        let (status, answer) = get(
            crate::router(app.clone()),
            &format!("/api/ws/logs?since={total}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(answer["lines"]
            .as_array()
            .is_some_and(|lines| !lines.is_empty()));
        assert!(answer["lines"]
            .as_array()
            .unwrap()
            .iter()
            .any(|line| line.as_str().is_some_and(|line| line.contains("останов"))));
    }

    #[test]
    fn preset_description_parses_header_and_defaults_to_empty() {
        assert_eq!(
            preset_description("# Preset: X\n# Description: Тестовый пресет\n--qnum=1\n"),
            "Тестовый пресет"
        );
        assert_eq!(preset_description("--qnum=1\n"), "");
        assert_eq!(preset_description("# Description:\n"), "");
        assert_eq!(
            preset_description("#   Description:   с пробелами  \n"),
            "с пробелами"
        );
    }

    #[test]
    fn preset_path_rejects_traversal() {
        assert!(preset_path("resources", "Preset.X1").is_ok());
        assert!(preset_path("resources", "").is_err());
        assert!(preset_path("resources", "a/b").is_err());
        assert!(preset_path("resources", "..").is_err());
        assert!(preset_path("resources", "a..b").is_err());
    }

    #[test]
    fn engine_exe_path_maps_known_architectures() {
        // На хосте тестов архитектура известна; путь обязан указывать на её
        // каталог и на движок своей платформы.
        let path = engine_exe_path("resources").unwrap();
        if cfg!(windows) {
            assert!(path.starts_with("resources/bin-windows/"), "{path}");
            assert!(path.ends_with("/winws2.exe"), "{path}");
        } else {
            assert!(path.starts_with("resources/bin-linux/"), "{path}");
            assert!(path.ends_with("/nfqws2"), "{path}");
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_privilege_matches_process_token_and_status() {
        let elevated = crate::win_tools::is_elevated().expect("проверка токена процесса");
        let router = crate::build_router();
        let (status, info) = get(router.clone(), "/api/ws/privilege").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(info["granted"], elevated);
        assert_eq!(info["needs_prompt"], !elevated);
        assert_eq!(info["helper"], json!([]));
        let (status, info) = get(router.clone(), "/api/ws/status").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(info["root"], elevated);
        assert_eq!(info["engine"], "winws2");
        let (status, _) = post_json(router, "/api/ws/privilege/grant", "").await;
        assert_eq!(status, if elevated { StatusCode::OK } else { StatusCode::FORBIDDEN });
    }

    #[cfg(windows)]
    #[test]
    fn windows_access_distinguishes_denial_from_probe_failure() {
        let info = windows_privilege(Ok(false)).unwrap();
        assert_eq!(info["needs_prompt"], true);
        assert_eq!(info["granted"], false);
        assert!(check_windivert_access(Ok(true)).is_ok());
        let (status, reason) = check_windivert_access(Ok(false)).unwrap_err();
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(reason.contains("WinDivert") && reason.contains("администратора"));
        let error = "Сбой GetTokenInformation".to_string();
        let (status, info) = windows_privilege(Err(error.clone())).unwrap_err();
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(info["error"], error);
        assert_eq!(check_windivert_access(Err(error.clone())).unwrap_err(), (status, error));
    }

    /// Windows-руки обхода: демона нет, nft нет, движок — обычный процесс.
    /// Проверяем на живом процессе, чтобы spawn/kill/статус были настоящими.
    #[cfg(windows)]
    #[test]
    fn windows_executor_spawns_kills_and_reports_status() {
        let executor = WindowsExecutor::new();
        assert!(
            executor.ping().is_ok(),
            "демон привилегий на Windows не нужен"
        );
        assert!(executor.run_nft_script("add table inet t").is_ok());
        assert!(executor.delete_nft_table().is_ok());

        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let plan = Nfqws2LaunchPlan {
            exe: format!("{system_root}\\System32\\ping.exe"),
            args: vec!["-n".to_string(), "30".to_string(), "127.0.0.1".to_string()],
            env: BTreeMap::new(),
            cwd: system_root,
            pidfile: String::new(),
        };
        let process = executor.run_daemon(&plan).expect("процесс запущен");
        let pid = process.pid();
        assert!(executor.is_running(pid).unwrap(), "процесс должен быть жив");

        executor.kill(pid).expect("процесс завершён");
        let mut alive = true;
        for _ in 0..30 {
            if !executor.is_running(pid).unwrap() {
                alive = false;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(!alive, "процесс должен быть завершён");
        // Повторное убийство уже мёртвого процесса — не ошибка.
        executor.kill(pid).expect("повторное убийство не ошибка");
    }

    #[cfg(windows)]
    #[test]
    fn startup_diagnostics_are_bounded_and_keep_the_final_failure() {
        let output = format!("{}\nWinDivert error 5", "x".repeat(128 * 1024));
        let tail = startup_tail(Some(std::io::Cursor::new(output))).recv().unwrap();
        assert_eq!(tail.len(), 4096);
        assert!(tail.ends_with("WinDivert error 5"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_executor_rejects_an_immediate_exit() {
        let root = std::env::var("SystemRoot").unwrap();
        let plan = Nfqws2LaunchPlan {
            exe: format!("{root}\\System32\\cmd.exe"),
            args: ["/D", "/C", "echo WinDivertOpen-failure 1>&2 & exit /B 23"]
                .into_iter().map(String::from).collect(),
            env: BTreeMap::new(),
            cwd: root,
            pidfile: String::new(),
        };
        let failure = WindowsExecutor::new().run_daemon(&plan).err().expect("ранний выход");
        assert!(failure.contains("23"), "{failure}");
        assert!(failure.contains("WinDivertOpen-failure"), "{failure}");
    }

    /// Ошибка 740 (`ERROR_ELEVATION_REQUIRED`) объясняется словами, а не сырым
    /// текстом Windows: движку нужны права, а просит их оболочка при старте.
    #[cfg(windows)]
    #[test]
    fn elevation_error_gets_actionable_hint() {
        let denied = std::io::Error::from_raw_os_error(740);
        let hint = elevation_hint("resources/bin-windows/x86_64/winws2.exe", &denied)
            .expect("подсказка о правах");
        assert!(hint.contains("winws2.exe"), "{hint}");
        assert!(hint.contains("администратора"), "{hint}");

        let missing = std::io::Error::from_raw_os_error(2);
        assert!(
            elevation_hint("winws2.exe", &missing).is_none(),
            "обычная ошибка остаётся как есть"
        );
    }

    /// Windows-план запуска: опции пресета уходят в единственный `@config`
    /// (`@файл` движок принимает только как единственный аргумент), qnum и
    /// pid-файл не участвуют.
    #[cfg(windows)]
    #[test]
    fn windows_plan_keeps_preset_args_in_at_config() {
        let plan = build_engine_plan(
            "resources",
            "--wf-tcp=443\n--lua-desync=fake:blob=tls_google\n",
            DEFAULT_QNUM,
            false,
        )
        .expect("план собран");

        assert!(plan.exe.ends_with("winws2.exe"), "{}", plan.exe);
        assert_eq!(plan.cwd, "resources");
        assert!(plan.pidfile.is_empty(), "pid-файла на Windows нет");
        assert_eq!(plan.args.len(), 1, "один аргумент: {:?}", plan.args);
        let config_text = plan.args[0]
            .strip_prefix('@')
            .and_then(|path| std::fs::read_to_string(path).ok())
            .expect("@config читается");
        assert!(config_text.contains("--wf-tcp=443"), "{config_text}");
        assert!(
            config_text.contains("--lua-desync=fake:blob=tls_google"),
            "{config_text}"
        );
        assert!(
            !config_text.contains("--qnum"),
            "qnum — только для nfqws2: {config_text}"
        );
    }

    #[test]
    fn merge_preset_texts_joins_with_new_marker() {
        assert_eq!(
            merge_preset_texts(&["--qnum=1".to_string()]),
            "--qnum=1",
            "одиночный пресет без изменений"
        );
        assert_eq!(
            merge_preset_texts(&["a".to_string(), "b".to_string(), "c".to_string()]),
            "a\n--new\nb\n--new\nc"
        );
    }

    #[test]
    fn dedupe_repeated_args_keeps_first_occurrence() {
        let args = vec![
            "--qnum=300".to_string(),
            "--lua-init=@lua/zapret-lib.lua".to_string(),
            "--filter-tcp=443".to_string(),
            "--lua-init=@lua/zapret-lib.lua".to_string(),
            "--blob=tls_google:@bin/x.bin".to_string(),
            "--blob=tls_google:@bin/x.bin".to_string(),
            "--lua-init=@lua/другой.lua".to_string(),
        ];
        assert_eq!(
            dedupe_repeated_args(&args),
            vec![
                "--qnum=300".to_string(),
                "--lua-init=@lua/zapret-lib.lua".to_string(),
                "--blob=tls_google:@bin/x.bin".to_string(),
                "--lua-init=@lua/другой.lua".to_string(),
                "--filter-tcp=443".to_string(),
            ]
        );
        // Не повторяемые аргументы не трогаются.
        let args = vec![
            "--filter-tcp=443".to_string(),
            "--filter-tcp=443".to_string(),
        ];
        assert_eq!(dedupe_repeated_args(&args), args);
    }

    /// Слой WinDivert объявляет каждый пресет, поэтому `--wf-*-out`/`--wf-*-in`
    /// объединяются в одну директиву со слиянием/нормализацией диапазонов
    /// портов, а одинаковые `--wf-raw-part` схлопываются.
    #[test]
    fn dedupe_repeated_args_collapses_windivert_filters() {
        let args = vec![
            "--wf-tcp-out=80,443-65535".to_string(),
            "--wf-tcp-out=80,443-65535".to_string(),
            "--wf-udp-out=443-65535".to_string(),
            "--wf-udp-out=80,443".to_string(),
            "--wf-raw-part=@windivert.filter/windivert_part.stun.txt".to_string(),
            "--wf-raw-part=@windivert.filter/windivert_part.stun.txt".to_string(),
        ];
        assert_eq!(
            dedupe_repeated_args(&args),
            vec![
                "--wf-tcp-out=80,443-65535".to_string(),
                "--wf-udp-out=80,443-65535".to_string(),
                "--wf-raw-part=@windivert.filter/windivert_part.stun.txt".to_string(),
            ]
        );
    }

    #[test]
    fn dedupe_repeated_args_merges_wf_ports_and_dedupes_blobs_and_singletons() {
        let args = vec![
            "--wf-tcp-out=80,443".to_string(),
            "--wf-udp-out=80,443".to_string(),
            "--wf-tcp-in=80".to_string(),
            "--wf-udp-in=443".to_string(),
            "--blob=tls_google:@bin/a.bin".to_string(),
            "--wf-tcp-empty=1".to_string(),
            "--ctrack-disable=1".to_string(),
            "--ipcache-lifetime=600".to_string(),
            "--ipcache-hostname=1".to_string(),
            "--qnum=300".to_string(),
            "--fwmark=0x40000000".to_string(),
            "--new".to_string(),
            "--wf-tcp-out=443,8443".to_string(),
            "--wf-udp-out=443,19294-19344".to_string(),
            "--wf-tcp-in=443,80".to_string(),
            "--wf-udp-in=50000-50099,443".to_string(),
            "--blob=tls_google:@bin/b.bin".to_string(),
            "--blob=quic_vk:@bin/q.bin".to_string(),
            "--wf-tcp-empty=0".to_string(),
            "--ctrack-disable=0".to_string(),
            "--ipcache-lifetime=1200".to_string(),
            "--ipcache-hostname=0".to_string(),
            "--qnum=400".to_string(),
            "--fwmark=0x10000000".to_string(),
            "--filter-tcp=443".to_string(),
        ];
        assert_eq!(
            dedupe_repeated_args(&args),
            vec![
                "--wf-tcp-out=80,443,8443".to_string(),
                "--wf-udp-out=80,443,19294-19344".to_string(),
                "--wf-tcp-in=80,443".to_string(),
                "--wf-udp-in=443,50000-50099".to_string(),
                "--blob=tls_google:@bin/a.bin".to_string(),
                "--wf-tcp-empty=1".to_string(),
                "--ctrack-disable=1".to_string(),
                "--ipcache-lifetime=600".to_string(),
                "--ipcache-hostname=1".to_string(),
                "--qnum=300".to_string(),
                "--fwmark=0x40000000".to_string(),
                "--blob=quic_vk:@bin/q.bin".to_string(),
                "--filter-tcp=443".to_string(),
            ]
        );
    }

    #[test]
    fn dedupe_repeated_args_hoists_globals_merges_ranges_and_dedupes_name_blocks() {
        let args = vec![
            "--wf-tcp-out=80,443,1080".to_string(),
            "--lua-init=@lua/zapret-lib.lua".to_string(),
            "--name=YouTube · сайт и приложение".to_string(),
            "--filter-tcp=443".to_string(),
            "--lua-desync=multisplit".to_string(),
            "--new".to_string(),
            // Пресет 2: глобальные флаги после --new + дубликат блока YouTube
            "--wf-tcp-out=443-65535".to_string(),
            "--lua-init=@lua/zapret-lib.lua".to_string(),
            "--blob=fake_tls:@bin/tls.bin".to_string(),
            "--ctrack-disable=1".to_string(),
            "--ipcache-lifetime=86400".to_string(),
            "--name=youtube · сайт и приложение".to_string(),
            "--filter-tcp=443".to_string(),
            "--lua-desync=fake".to_string(),
            "--new".to_string(),
            // Пресет 3: только глобальный флаг -> пустой блок, не должен оставлять --new
            "--ipcache-hostname=1".to_string(),
            "--new".to_string(),
            // Пресет 4: уникальный блок Discord
            "--name=Discord".to_string(),
            "--filter-udp=50000-50099".to_string(),
            "--lua-desync=fake".to_string(),
        ];
        assert_eq!(
            dedupe_repeated_args(&args),
            vec![
                "--wf-tcp-out=80,443-65535".to_string(),
                "--lua-init=@lua/zapret-lib.lua".to_string(),
                "--blob=fake_tls:@bin/tls.bin".to_string(),
                "--ctrack-disable=1".to_string(),
                "--ipcache-lifetime=86400".to_string(),
                "--ipcache-hostname=1".to_string(),
                "--name=YouTube · сайт и приложение".to_string(),
                "--filter-tcp=443".to_string(),
                "--lua-desync=multisplit".to_string(),
                "--new".to_string(),
                "--name=Discord".to_string(),
                "--filter-udp=50000-50099".to_string(),
                "--lua-desync=fake".to_string(),
            ]
        );
    }

    #[test]
    fn dry_run_tail_takes_last_lines() {
        let text = "1\n2\n3\n4\n5";
        assert_eq!(dry_run_tail(text, 2), "4\n5");
        assert_eq!(dry_run_tail(text, 10), text);
        assert_eq!(dry_run_tail("", 5), "");
    }

    #[test]
    fn resolve_names_accepts_new_and_legacy_bodies() {
        let legacy = StartRequest {
            name: Some(" Solo ".to_string()),
            names: None,
            qnum: 300,
            hostlist_mode: "none".to_string(),
            game_filter: None,
            system_wide: false,
            custom_sites: Vec::new(),
            excluded_domains: Vec::new(),
        };
        assert_eq!(resolve_names(&legacy).unwrap(), vec!["Solo"]);

        let multiple = StartRequest {
            name: None,
            names: Some(vec!["A".to_string(), "B".to_string()]),
            qnum: 300,
            hostlist_mode: "none".to_string(),
            game_filter: None,
            system_wide: false,
            custom_sites: Vec::new(),
            excluded_domains: Vec::new(),
        };
        assert_eq!(resolve_names(&multiple).unwrap(), vec!["A", "B"]);

        // names имеет приоритет над name.
        let both = StartRequest {
            name: Some("ignored".to_string()),
            names: Some(vec!["A".to_string()]),
            qnum: 300,
            hostlist_mode: "none".to_string(),
            game_filter: None,
            system_wide: false,
            custom_sites: Vec::new(),
            excluded_domains: Vec::new(),
        };
        assert_eq!(resolve_names(&both).unwrap(), vec!["A"]);

        let empty = StartRequest {
            name: None,
            names: Some(Vec::new()),
            qnum: 300,
            hostlist_mode: "none".to_string(),
            game_filter: None,
            system_wide: false,
            custom_sites: Vec::new(),
            excluded_domains: Vec::new(),
        };
        assert!(resolve_names(&empty).is_err());

        // Девять пресетов уходят в @config-файл, а не в командную строку,
        // поэтому по числу они больше не отсекаются.
        let nine = StartRequest {
            name: None,
            names: Some((1..=9).map(|i| format!("p{i}")).collect()),
            qnum: 300,
            hostlist_mode: "none".to_string(),
            game_filter: None,
            system_wide: false,
            custom_sites: Vec::new(),
            excluded_domains: Vec::new(),
        };
        assert_eq!(resolve_names(&nine).unwrap().len(), 9);

        // Больше MAX_NAMES — ошибка.
        let too_many = StartRequest {
            name: None,
            names: Some((1..=MAX_NAMES + 1).map(|i| format!("p{i}")).collect()),
            qnum: 300,
            hostlist_mode: "none".to_string(),
            game_filter: None,
            system_wide: false,
            custom_sites: Vec::new(),
            excluded_domains: Vec::new(),
        };
        assert!(resolve_names(&too_many).is_err());
    }

    #[test]
    fn find_in_path_scans_directories() {
        // Имена программ и разделитель PATH — платформенные.
        if cfg!(windows) {
            let system32 = std::env::var("SystemRoot")
                .map(|root| format!("{root}\\System32"))
                .unwrap_or_else(|_| "C:\\Windows\\System32".to_string());
            assert!(find_in_path("cmd.exe", &system32));
            assert!(!find_in_path("нет-такого", &system32));
            assert!(!find_in_path("cmd.exe", "C:\\нет\\такого"));
            assert!(!find_in_path("cmd.exe", ""));
        } else {
            assert!(find_in_path("sh", "/bin:/usr/bin"));
            assert!(!find_in_path("нет-такого", "/bin"));
            assert!(!find_in_path("sh", "/нет/такого"));
            assert!(!find_in_path("sh", ""));
        }
    }

    #[test]
    fn state_dir_path_prefers_env_then_home() {
        // Приоритет: переменная окружения, иначе платформенный каталог
        // состояния (на unix — от HOME, на Windows — от LOCALAPPDATA).
        let saved = std::env::var("PRIMECORE_STATE_DIR").ok();
        std::env::remove_var("PRIMECORE_STATE_DIR");
        let dir = state_dir_path();
        if cfg!(windows) {
            if std::env::var("LOCALAPPDATA").is_ok_and(|local| !local.trim().is_empty()) {
                assert!(dir.ends_with("primebypass"), "{dir}");
                assert!(dir.contains("AppData"), "{dir}");
            }
        } else if std::env::var("HOME").is_ok_and(|home| !home.trim().is_empty()) {
            assert!(dir.ends_with(".local/state/primebypass"), "{dir}");
        }
        std::env::set_var("PRIMECORE_STATE_DIR", "/tmp/явный-каталог");
        assert_eq!(state_dir_path(), "/tmp/явный-каталог");
        match saved {
            Some(value) => std::env::set_var("PRIMECORE_STATE_DIR", value),
            None => std::env::remove_var("PRIMECORE_STATE_DIR"),
        }
    }

    #[test]
    fn dry_run_args_replaces_pidfile_and_daemon() {
        let args = vec![
            "--qnum=300".to_string(),
            "--pidfile=/run/x.pid".to_string(),
            "--daemon".to_string(),
        ];
        assert_eq!(
            dry_run_args(&args),
            vec!["--qnum=300".to_string(), "--dry-run".to_string()]
        );
        // Без pidfile/daemon просто добавляется флаг.
        assert_eq!(
            dry_run_args(&["--qnum=1".to_string()]),
            vec!["--qnum=1".to_string(), "--dry-run".to_string()]
        );
    }

    /// `@config`-план: флаг проверки дописывается в копию файла, а не в
    /// аргументы — движок принимает `@файл` только единственным аргументом.
    #[test]
    fn dry_run_plan_args_rewrite_at_config() {
        let plain = Nfqws2LaunchPlan {
            exe: "winws2.exe".to_string(),
            args: vec!["--qnum=300".to_string()],
            env: BTreeMap::new(),
            cwd: ".".to_string(),
            pidfile: String::new(),
        };
        assert_eq!(
            dry_run_plan_args(&plain).expect("аргументы"),
            vec!["--qnum=300".to_string(), "--dry-run".to_string()]
        );

        let dir = std::env::temp_dir().join("primecore-dry-run-test");
        std::fs::create_dir_all(&dir).expect("каталог");
        let config = dir.join("winws2_at_test.txt");
        std::fs::write(&config, "--qnum=300\n").expect("@config");
        let at_config = Nfqws2LaunchPlan {
            exe: "winws2.exe".to_string(),
            args: vec![format!("@{}", config.display())],
            env: BTreeMap::new(),
            cwd: ".".to_string(),
            pidfile: String::new(),
        };

        let args = dry_run_plan_args(&at_config).expect("аргументы");
        assert_eq!(args.len(), 1, "движок принимает @файл только один: {args:?}");
        let dry_path = args[0].strip_prefix('@').expect("@ в аргументе");
        assert!(dry_path.ends_with("winws2_at_test_dry.txt"), "{dry_path}");
        assert_eq!(
            std::fs::read_to_string(dry_path).expect("текст"),
            "--qnum=300\n--dry-run\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dll_init_failure_detects_status_c0000142() {
        assert!(is_dll_init_failure_code(Some(0xC000_0142_u32 as i32)));
        assert!(!is_dll_init_failure_code(Some(1)));
        assert!(!is_dll_init_failure_code(Some(0)));
        assert!(!is_dll_init_failure_code(None));
    }

    /// Windows-план несёт единственный `@config`, а сам конфиг содержит
    /// аргументы пресета и экранирован как в шелле.
    #[cfg(windows)]
    #[test]
    fn windows_plan_uses_single_at_config() {
        let resources = repo_resources();
        let merged = "--wf-tcp=80,443\n--name=youtube.com (QUIC)\n";
        let plan = build_engine_plan(&resources, merged, DEFAULT_QNUM, false).expect("план");

        assert_eq!(plan.args.len(), 1, "ожидается один аргумент: {:?}", plan.args);
        let path = plan.args[0].strip_prefix('@').expect("@ в аргументе");
        let text = std::fs::read_to_string(path).expect("@config читается");
        assert!(text.contains("--wf-tcp=80,443"), "{text}");
        // Аргумент с пробелом и скобками обязан быть в кавычках.
        assert!(text.contains("'--name=youtube.com (QUIC)'"), "{text}");
    }

    #[test]
    fn apply_game_filter_sanitizes_udp_and_drops_game_blocks() {
        let input = vec![
            "--wf-tcp-out=80,443-65535".to_string(),
            "--wf-udp-out=443-65535".to_string(),
            "--name=YouTube".to_string(),
            "--filter-tcp=443".to_string(),
            "--new".to_string(),
            "--name=Roblox · игра (UDP)".to_string(),
            "--filter-udp=443-65535".to_string(),
            "--lua-desync=fake".to_string(),
            "--new".to_string(),
            "--name=Steam Community".to_string(),
            "--hostlist=lists/steam.txt".to_string(),
            "--filter-tcp=443".to_string(),
            "--new".to_string(),
            "--name=Epic Games Store".to_string(),
            "--hostlist=lists/epicgames-fortnite.txt".to_string(),
            "--filter-tcp=443".to_string(),
            "--new".to_string(),
            "--name=Microsoft Store".to_string(),
            "--hostlist=lists/microsoft-store.txt".to_string(),
            "--filter-tcp=443".to_string(),
            "--new".to_string(),
            "--name=Discord Voice".to_string(),
            "--filter-udp=50000-50100".to_string(),
        ];
        let cleaned = apply_game_filter_to_args(&input);
        assert!(cleaned.contains(&"--wf-udp-out=80,443,500,50000-65535".to_string()));
        assert!(!cleaned.contains(&"--wf-udp-out=443-65535".to_string()));
        assert!(!cleaned.iter().any(|arg| arg.contains("Roblox · игра (UDP)")));
        assert!(!cleaned.iter().any(|arg| arg.contains("Steam Community")));
        assert!(!cleaned.iter().any(|arg| arg.contains("lists/steam.txt")));
        assert!(!cleaned.iter().any(|arg| arg.contains("Epic Games Store")));
        assert!(!cleaned.iter().any(|arg| arg.contains("lists/epicgames-fortnite.txt")));
        assert!(!cleaned.iter().any(|arg| arg.contains("Microsoft Store")));
        assert!(!cleaned.iter().any(|arg| arg.contains("lists/microsoft-store.txt")));
        assert!(cleaned.iter().any(|arg| arg.contains("YouTube")));
        assert!(cleaned.iter().any(|arg| arg.contains("Discord Voice")));
    }

    // ── цели пресетов ────────────────────────────────────────────────

    #[test]
    fn preset_targets_maps_catalog_and_orders() {
        let text = "--hostlist=lists/netrogat.txt\n--hostlist=lists/discord.txt --hostlist=lists/googlevideo.txt\n";
        assert_eq!(
            preset_targets(text),
            vec![
                "YouTube".to_string(),
                "Discord".to_string(),
                "Google".to_string(),
                "Все сайты".to_string()
            ]
        );
        // Дедуп: один и тот же список дважды — одна цель.
        let text = "--hostlist=lists/discord.txt\n--hostlist=lists/discord-images.txt\n";
        assert_eq!(preset_targets(text), vec!["Discord".to_string()]);
        // Без совпадений — «Общий» (tankix.txt не входит ни в один профиль).
        assert_eq!(
            preset_targets("--hostlist=lists/tankix.txt\n"),
            vec!["Общий"]
        );
        // ipset-ссылки распознаются для профильных списков.
        assert_eq!(
            preset_targets("--ipset=lists/ipset-discord.txt\n"),
            vec!["Discord"]
        );
        // Игры: у каждой площадки свой профиль.
        assert_eq!(
            preset_targets("--hostlist=lists/steam.txt --hostlist=lists/roblox.txt"),
            vec!["Steam".to_string(), "Roblox".to_string()]
        );
        // Instagram и Facebook — разные профили, порядок по каталогу.
        assert_eq!(
            preset_targets("--hostlist=lists/instagram.txt\n--hostlist=lists/facebook.txt"),
            vec!["Instagram".to_string(), "Facebook".to_string()]
        );
        // Торренты: rutor теперь распознаётся.
        assert_eq!(
            preset_targets("--hostlist=lists/rutor.txt\n"),
            vec!["Торренты"]
        );
    }

    #[test]
    fn preset_targets_maps_new_service_profiles() {
        // Anthropic (Claude) — новый профиль.
        assert_eq!(
            preset_targets("--hostlist=lists/claude.txt"),
            vec!["Anthropic"]
        );
        // Twitter/X: и twitter, и twimg.
        assert_eq!(
            preset_targets("--hostlist=lists/twitter.txt --hostlist=lists/twimg.txt"),
            vec!["Twitter/X"]
        );
        assert_eq!(
            preset_targets("--hostlist=lists/tiktok.txt"),
            vec!["TikTok"]
        );
        assert_eq!(
            preset_targets("--hostlist=lists/telegram.txt"),
            vec!["Telegram"]
        );
        // WhatsApp: имя списка отличается от метки.
        assert_eq!(
            preset_targets("--hostlist=lists/static-whatsapp-net.txt"),
            vec!["WhatsApp"]
        );
        // Игры: epicgames-fortnite — отдельный профиль от steam.
        assert_eq!(
            preset_targets("--hostlist=lists/steam.txt --hostlist=lists/epicgames-fortnite.txt"),
            vec!["Steam".to_string(), "Epic Games".to_string()]
        );
        assert_eq!(
            preset_targets("--hostlist=lists/rutracker.txt"),
            vec!["Торренты"]
        );
        // YouTube: i-ytimg покрывается проверкой на ytimg.
        assert_eq!(
            preset_targets("--hostlist=lists/i-ytimg.txt"),
            vec!["YouTube"]
        );
    }

    #[test]
    fn preset_targets_maps_extra_profiles() {
        // Каталог целей растёт: у каждого списка — свой профиль.
        assert_eq!(
            preset_targets("--hostlist=lists/github.txt --hostlist=lists/githubusercontent.txt"),
            vec!["GitHub"]
        );
        assert_eq!(
            preset_targets("--hostlist=lists/amazon.txt"),
            vec!["Amazon"]
        );
        // cloudflare и cloudfront — один профиль инфраструктуры.
        assert_eq!(
            preset_targets("--hostlist=lists/cloudflare.txt --hostlist=lists/cloudfront.txt"),
            vec!["Cloudflare"]
        );
        assert_eq!(
            preset_targets("--hostlist=lists/microsoft-store.txt"),
            vec!["Microsoft Store"]
        );
        assert_eq!(
            preset_targets("--hostlist=lists/soundcloud.txt"),
            vec!["SoundCloud"]
        );
        assert_eq!(
            preset_targets("--hostlist=lists/ubisoft.txt"),
            vec!["Ubisoft"]
        );
        assert_eq!(
            preset_targets("--hostlist=lists/riot-valorant.txt"),
            vec!["Riot/Valorant"]
        );
        // itch — точное имя: иначе «itch» поймало бы twitch.
        assert_eq!(
            preset_targets("--hostlist=lists/itch.txt"),
            vec!["itch.io"]
        );
        assert_eq!(
            preset_targets("--hostlist=lists/twitch.txt"),
            vec!["Twitch"]
        );
        assert_eq!(
            preset_targets("--hostlist=lists/obsidian.txt"),
            vec!["Obsidian"]
        );
        assert_eq!(
            preset_targets("--hostlist=lists/notion.txt"),
            vec!["Notion"]
        );
        assert_eq!(
            preset_targets("--hostlist=lists/speedtest.txt"),
            vec!["Speedtest"]
        );
        assert_eq!(
            preset_targets("--hostlist=lists/fandom.txt"),
            vec!["Fandom"]
        );
        assert_eq!(
            preset_targets("--hostlist=lists/vencord.txt"),
            vec!["Vencord"]
        );
        assert_eq!(
            preset_targets("--hostlist=lists/linkedin.txt"),
            vec!["LinkedIn"]
        );
        assert_eq!(
            preset_targets("--hostlist=lists/gemini.txt"),
            vec!["Gemini"]
        );
        assert_eq!(
            preset_targets("--hostlist=lists/deepseek.txt"),
            vec!["DeepSeek"]
        );
        assert_eq!(
            preset_targets("--hostlist=lists/apple.txt"),
            vec!["Apple"]
        );
        // Google разделён: служебный бэкенд — отдельный профиль.
        assert_eq!(
            preset_targets("--hostlist=lists/google.txt"),
            vec!["Google"]
        );
        assert_eq!(
            preset_targets("--hostlist=lists/google-backend.txt"),
            vec!["Google бэкенд"]
        );
        assert_eq!(
            preset_targets("--hostlist=lists/roblox.txt"),
            vec!["Roblox"]
        );
        // Личные списки пользователя — один профиль «Мои сайты».
        assert_eq!(
            preset_targets("--hostlist=lists/other.txt --hostlist=lists/myhostlist.txt"),
            vec!["Мои сайты"]
        );
    }

    #[test]
    fn preset_targets_maps_ipset_and_ignores_excludes_and_generics() {
        assert_eq!(
            preset_targets("--ipset=lists/ipset-cloudflare.txt"),
            vec!["Cloudflare"]
        );
        assert_eq!(
            preset_targets("--ipset=lists/cloudflare-ipset.txt"),
            vec!["Cloudflare"]
        );
        assert_eq!(
            preset_targets("--ipset=lists/ipset-russia-youtube-rtmps.txt"),
            vec!["YouTube"]
        );
        assert_eq!(
            preset_targets("--ipset=lists/ipset-youtube.txt"),
            vec!["YouTube"]
        );
        assert_eq!(
            preset_targets("--ipset=lists/ipset-telegram.txt"),
            vec!["Telegram"]
        );
        assert_eq!(
            preset_targets("--ipset=lists/ipset-roblox.txt"),
            vec!["Roblox"]
        );
        assert_eq!(
            preset_targets("--ipset=lists/ipset-lol-ru.txt --ipset=lists/ipset-lol-euw.txt"),
            vec!["Riot/Valorant"]
        );
        assert_eq!(
            preset_targets("--ipset=lists/ipset-tankix.txt"),
            vec!["Мои сайты"]
        );
        // --ipset-exclude и общие ipset-all/ipset-ru/ipset-dns игнорируются.
        assert_eq!(
            preset_targets(
                "--ipset-exclude=lists/ipset-discord.txt \
                 --ipset=lists/ipset-all.txt \
                 --ipset=lists/ipset-ru.txt \
                 --ipset=lists/ipset-dns.txt \
                 --ipset=lists/ipset-exclude.txt"
            ),
            vec!["Общий"]
        );
    }

    #[tokio::test]
    async fn preset_targets_on_real_corpus() {
        let dir = presets_dir(&repo_resources());
        let presets = list_presets(&dir);
        assert!(!presets.is_empty(), "пресеты читаются из репозитория");
        let all_targets: Vec<String> = presets
            .iter()
            .flat_map(|preset| preset.targets.clone())
            .collect();
        assert!(
            all_targets.iter().any(|t| t == "Discord"),
            "{all_targets:?}"
        );
        assert!(all_targets.iter().any(|t| t == "YouTube"));
        assert!(all_targets.iter().any(|t| t == "Все сайты"));
        // Новые профили сервисов должны находиться в реальном каталоге.
        for label in [
            "Anthropic",
            "Instagram",
            "Facebook",
            "Twitter/X",
            "TikTok",
            "Торренты",
            "LinkedIn",
            "GitHub",
            "Amazon",
            "Cloudflare",
            "SoundCloud",
            "Ubisoft",
            "Riot/Valorant",
            "itch.io",
            "Microsoft Store",
            "Obsidian",
            "Speedtest",
            "Fandom",
            "Vencord",
            "Gemini",
            "DeepSeek",
            "Apple",
            "Notion",
            "Мои сайты",
            "Steam",
            "Roblox",
            "Epic Games",
            "Google бэкенд",
        ] {
            assert!(
                all_targets.iter().any(|t| t == label),
                "нет цели {label} в {all_targets:?}"
            );
        }
        // У каждого пресета каталога есть непустой список целей (встроенный
        // каталог подобран под сервисы); fallback «Общий» покрыт
        // синтетическим тестом выше.
    }

    // ── привилегии ───────────────────────────────────────────────────

    /// Поднимает фейковый privd на tmp-сокете (обслуживает соединения,
    /// пока жив слушатель).
    #[cfg(unix)]
    fn spawn_fake_privd(sock: std::path::PathBuf) {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        let listener = UnixListener::bind(&sock).expect("сокет привязан");
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut reader = BufReader::new(stream.try_clone().expect("клон"));
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            if writeln!(stream, r#"{{"ok":true}}"#).is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn privilege_endpoint_reports_state_socket_and_helper() {
        let dir = tmpdir("privilege");
        let sock = dir.join("privd.sock");
        let state_dir = dir.join("state");
        let sock_str = sock.to_string_lossy().into_owned();
        let state_str = state_dir.to_string_lossy().into_owned();
        let app = app_with_paths(&FakeExecutor::new(), &sock_str, &state_str);

        // Нет состояния и нет демона: granted=false, needs_prompt=true.
        let (status, answer) = get(crate::router(app.clone()), "/api/ws/privilege").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer["granted"], false);
        assert_eq!(answer["needs_prompt"], true);
        assert_eq!(answer["sock"], json!(sock_str));
        let helper = answer["helper"].as_array().expect("helper");
        assert_eq!(helper.len(), 2);
        assert_eq!(helper[1], "privd");
        assert!(helper[0] == "pkexec" || helper[0] == "sudo");

        // Валидное состояние, но демон молчит: granted всё ещё false,
        // needs_prompt уже false.
        save_state(
            &state_dir,
            &PrivilegeState {
                granted: true,
                granted_at_epoch_s: now_epoch_s(),
                helper_path: "privd".to_string(),
            },
        )
        .expect("состояние сохранено");
        let (_, answer) = get(crate::router(app.clone()), "/api/ws/privilege").await;
        assert_eq!(answer["granted"], false);
        assert_eq!(answer["needs_prompt"], false);

        // Живой демон на tmp-сокете: granted=true.
        spawn_fake_privd(sock.clone());
        let (_, answer) = get(crate::router(app.clone()), "/api/ws/privilege").await;
        assert_eq!(answer["granted"], true);
        assert_eq!(answer["needs_prompt"], false);

        std::fs::remove_dir_all(&dir).expect("убрали tmpdir");
    }

    #[cfg(unix)]
    #[test]
    fn grant_sync_times_out_without_socket() {
        let dir = tmpdir("grant-timeout");
        let sock = dir.join("never.sock");
        let state_dir = dir.join("state");
        let sock_str = sock.to_string_lossy().into_owned();
        let state_str = state_dir.to_string_lossy().into_owned();
        let error = grant_sync_with(
            &sock_str,
            &state_str,
            Duration::from_millis(500),
            Duration::from_millis(100),
            |_helper| {
                // Помощник жив, но демон так и не поднялся.
                std::process::Command::new("sleep")
                    .arg("5")
                    .spawn()
                    .map_err(|error| error.to_string())
            },
        )
        .expect_err("сокет не появился");
        assert!(error.contains("не отвечает"), "{error}");
        assert!(load_state(&state_dir).expect("читается").is_none());
        std::fs::remove_dir_all(&dir).expect("убрали tmpdir");
    }

    #[cfg(unix)]
    #[test]
    fn grant_sync_saves_state_when_socket_appears() {
        let dir = tmpdir("grant-ok");
        let sock = dir.join("grant.sock");
        let state_dir = dir.join("state");
        std::fs::create_dir_all(&state_dir).expect("каталог состояния");
        let sock_for_thread = sock.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            spawn_fake_privd(sock_for_thread);
        });
        let sock_str = sock.to_string_lossy().into_owned();
        let state_str = state_dir.to_string_lossy().into_owned();
        let helper = grant_sync_with(
            &sock_str,
            &state_str,
            Duration::from_secs(3),
            Duration::from_millis(100),
            |_helper| {
                // Фейковый помощник: живёт, пока сокет не поднимется.
                std::process::Command::new("sleep")
                    .arg("5")
                    .spawn()
                    .map_err(|error| error.to_string())
            },
        )
        .expect("повышение прошло");
        assert_eq!(helper[1], "privd");
        let saved = load_state(&state_dir)
            .expect("состояние читается")
            .expect("сохранено");
        assert!(saved.granted);
        assert_eq!(saved.helper_path, "privd");
        assert!(is_valid(&saved, now_epoch_s()));
        std::fs::remove_dir_all(&dir).expect("убрали tmpdir");
    }

    #[cfg(unix)]
    #[test]
    fn grant_sync_fails_fast_when_helper_exits() {
        let dir = tmpdir("grant-fail");
        let sock = dir.join("grant.sock");
        let state_dir = dir.join("state");
        let sock_str = sock.to_string_lossy().into_owned();
        let state_str = state_dir.to_string_lossy().into_owned();
        let error = grant_sync_with(
            &sock_str,
            &state_str,
            Duration::from_secs(3),
            Duration::from_millis(100),
            |_helper| {
                // Помощник сразу выходит, не подняв демон.
                std::process::Command::new("true")
                    .spawn()
                    .map_err(|error| error.to_string())
            },
        )
        .expect_err("сокет не появился");
        assert!(error.contains("помощник завершился"), "{error}");
        assert!(load_state(&state_dir).expect("читается").is_none());
        std::fs::remove_dir_all(&dir).expect("убрали tmpdir");
    }

    #[cfg(unix)]
    #[test]
    fn daemon_process_talks_over_ops_protocol() {
        // Ручка DaemonProcess поверх реального протокола: проверяем на
        // fake-исполнителе, что kill/status уходят операциями kill/status.

        struct RecordingOps {
            kill_pids: Mutex<Vec<u32>>,
            status_pids: Mutex<Vec<u32>>,
        }
        impl PrivilegedOps for RecordingOps {
            fn handle(&mut self, request: &str) -> String {
                let value: Value = serde_json::from_str(request.trim()).unwrap();
                match value["op"].as_str() {
                    Some("kill") => {
                        self.kill_pids
                            .lock()
                            .unwrap()
                            .push(value["pid"].as_u64().unwrap() as u32);
                        r#"{"ok":true}"#.to_string()
                    }
                    Some("status") => {
                        self.status_pids
                            .lock()
                            .unwrap()
                            .push(value["pid"].as_u64().unwrap() as u32);
                        r#"{"ok":true,"running":true}"#.to_string()
                    }
                    _ => r#"{"ok":true}"#.to_string(),
                }
            }
        }

        let dir = tmpdir("daemon-handle");
        let sock = dir.join("handle.sock");
        let ops = Arc::new(Mutex::new(RecordingOps {
            kill_pids: Mutex::new(Vec::new()),
            status_pids: Mutex::new(Vec::new()),
        }));
        // Сервер-нитка на 2 соединения, ручки идут через общий ops.
        let listener = std::os::unix::net::UnixListener::bind(&sock).expect("сокет");
        let ops_for_server = Arc::clone(&ops);
        use std::io::BufRead;
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut reader = std::io::BufReader::new(stream.try_clone().expect("клон"));
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            let reply = ops_for_server.lock().unwrap().handle(&line);
                            use std::io::Write;
                            if writeln!(stream, "{reply}").is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });

        let sock_str = sock.to_string_lossy().into_owned();
        let process = DaemonProcess::new(777, sock_str.clone());
        assert_eq!(process.pid(), 777);
        assert!(process.is_running().expect("status"));
        process.kill().expect("kill");

        let recorder = ops.lock().unwrap();
        assert_eq!(*recorder.status_pids.lock().unwrap(), vec![777]);
        assert_eq!(*recorder.kill_pids.lock().unwrap(), vec![777]);
        std::fs::remove_dir_all(&dir).expect("убрали tmpdir");
    }
}
