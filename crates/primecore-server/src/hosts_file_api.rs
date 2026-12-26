//! Работа с файлом hosts (страница «Разблокировка сервисов»): чтение
//! текущего файла, применение блока PrimeProxy через крейт
//! [`primecore_hosts`], привилегированная запись через демон `privd`.
//!
//! Запись файла — операция `file_write` демона `privd` (root): при первой
//! перезаписи демон сам создаёт бэкап `<path>.primebak`.

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
#[cfg(not(windows))]
use base64::Engine;
use primecore_hosts::{self, Rows};
use serde::Deserialize;
use serde_json::{json, Value};

#[cfg(not(windows))]
use primecore_privilege::client;

use crate::ws_api::WsState;

/// Путь к файлу hosts: `PRIMECORE_HOSTS_PATH`, иначе системный.
///
/// Платформенный: на unix это `/etc/hosts`, на Windows файл лежит в системном
/// каталоге (`%SystemRoot%\System32\drivers\etc\hosts`).
#[must_use]
pub fn hosts_path() -> String {
    if let Some(value) = std::env::var("PRIMECORE_HOSTS_PATH")
        .ok()
        .filter(|value| !value.trim().is_empty())
    {
        return value;
    }
    if cfg!(windows) {
        if let Ok(root) = std::env::var("SystemRoot") {
            if !root.trim().is_empty() {
                return format!("{root}\\System32\\drivers\\etc\\hosts");
            }
        }
        return "C:\\Windows\\System32\\drivers\\etc\\hosts".to_string();
    }
    "/etc/hosts".to_string()
}

/// Тело запроса применения блока.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyRequest {
    /// Пары «домен, ip» желаемого блока.
    pub rows: Rows,
    #[serde(default)]
    pub expected_rows: Option<Rows>,
    /// Разрешать IPv6-записи (эталон `allow_ipv6`).
    #[serde(default = "default_true")]
    pub allow_ipv6: bool,
}

fn default_true() -> bool {
    true
}

/// Прочитать файл hosts и собрать описание страницы.
fn read_hosts(path: &str) -> Value {
    let content = match std::fs::read_to_string(path) {
        Ok(content) => content,
        Err(error) => {
            return json!({
                "path": path,
                "content": null,
                "managed_rows": [],
                "blocked_count": 0,
                "error": format!("файл не читается: {error}"),
            });
        }
    };
    let lines: primecore_hosts::Lines = content.split_inclusive('\n').map(str::to_string).collect();
    let rows: Vec<Value> = primecore_hosts::iter_managed_hosts_block_rows(&lines)
        .iter()
        .map(|(domain, ip)| json!([domain, ip]))
        .collect();
    json!({
        "path": path,
        "content": content,
        "managed_rows": rows,
        "blocked_count": rows.len(),
    })
}

/// GET /api/hosts/file — текущий файл hosts и его блок PrimeProxy.
pub async fn file() -> Json<Value> {
    Json(read_hosts(&hosts_path()))
}

/// POST /api/hosts/apply — пересобрать блок и записать файл через privd.
pub async fn apply(
    State(state): State<WsState>,
    Json(request): Json<ApplyRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    tokio::task::spawn_blocking(move || apply_to_path(&state, &hosts_path(), request))
        .await
        .map_err(|error| internal(error.to_string()))?
}

fn apply_to_path(
    state: &WsState,
    path: &str,
    request: ApplyRequest,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    static WRITE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = WRITE_LOCK.lock().map_err(|_| internal("запись hosts недоступна".into()))?;
    let current = std::fs::read_to_string(path)
        .map_err(|error| internal(format!("hosts не прочитан ({path}), запись отменена: {error}")))?;
    let input_lines: primecore_hosts::Lines =
        current.split_inclusive('\n').map(str::to_string).collect();
    if let Some(expected) = request.expected_rows {
        if expected != primecore_hosts::iter_managed_hosts_block_rows(&input_lines) {
            return Err((StatusCode::CONFLICT, Json(json!({
                "error": "Содержимое hosts изменилось. Обновите список и повторите попытку."
            }))));
        }
    }
    let rows = request.rows;
    if rows.iter().any(|(domain, ip)| {
        domain.is_empty() || domain.chars().any(|c| c.is_whitespace() || c.is_control() || c == '#')
            || ip.parse::<std::net::IpAddr>().is_err()
    }) {
        return Err((StatusCode::BAD_REQUEST, Json(json!({"error": "Некорректная запись hosts"}))));
    }
    let (without_block, _removed) = primecore_hosts::remove_managed_hosts_block(&input_lines);
    let (desired, _had) = primecore_hosts::filter_desired_hosts_rows(&rows, request.allow_ipv6);
    let (kept, dropped) = primecore_hosts::drop_conflicting_foreign_rows(&without_block, &desired);
    let mut final_lines = kept;
    primecore_hosts::insert_managed_hosts_block(&mut final_lines, &desired, None);
    let new_rows: Vec<Value> = primecore_hosts::iter_managed_hosts_block_rows(&final_lines)
        .iter()
        .map(|(domain, ip)| json!([domain, ip]))
        .collect();

    let content = final_lines.into_iter().collect::<String>();
    if content != current {
        write_hosts_content(state, path, &content)?;
    }
    Ok(Json(json!({
        "ok": true,
        "path": path,
        "managed_rows": new_rows,
        "dropped": dropped,
        "blocked_count": new_rows.len(),
    })))
}

#[cfg(windows)]
fn write_hosts_content(
    _state: &WsState,
    path: &str,
    content: &str,
) -> Result<(), (StatusCode, Json<Value>)> {
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQUENCE: AtomicUsize = AtomicUsize::new(0);

    let target = std::path::Path::new(path);
    if target.try_exists().map_err(|error| {
        map_windows_write_error(&error, "не удалось проверить файл hosts", target)
    })? {
        let backup = std::path::PathBuf::from(format!("{path}.primebak"));
        if !backup.try_exists().map_err(|error| {
            map_windows_write_error(&error, "не удалось проверить резервную копию", &backup)
        })? {
            std::fs::copy(target, &backup).map_err(|error| {
                map_windows_write_error(&error, "не удалось создать резервную копию hosts", &backup)
            })?;
        }
    }
    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|error| {
            map_windows_write_error(&error, "не удалось создать каталог hosts", parent)
        })?;
    }
    let file_name = target
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("hosts");
    let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temp = target.with_file_name(format!("{file_name}.{}.{seq}.tmp", std::process::id()));
    if let Err(error) = std::fs::write(&temp, content.as_bytes()) {
        let _ = std::fs::remove_file(&temp);
        return Err(map_windows_write_error(&error, "не удалось записать временный файл hosts", &temp));
    }
    if let Err(error) = std::fs::rename(&temp, target) {
        let _ = std::fs::remove_file(&temp);
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            return Err(map_windows_write_error(&error, "не удалось заменить файл hosts", target));
        }
        // Если файл открыт системным кэшем, пробуем запись на месте.
        std::fs::write(target, content.as_bytes()).map_err(|write_error| {
            map_windows_write_error(
                &write_error,
                &format!("не удалось заменить hosts ({error}) и записать файл напрямую"),
                target,
            )
        })?;
    }
    Ok(())
}

#[cfg(not(windows))]
fn write_hosts_content(
    state: &WsState,
    path: &str,
    content: &str,
) -> Result<(), (StatusCode, Json<Value>)> {
    // Привилегированная запись через privd (root): бэкап создаёт демон.
    let encoded = base64::engine::general_purpose::STANDARD.encode(content.as_bytes());
    let request_line = format!(
        "{{\"op\":\"file_write\",\"path\":{},\"content_b64\":\"{encoded}\"}}",
        json_string(path),
    );
    let reply = client::request(state.sock_path(), &request_line).map_err(no_privileges)?;
    let reply: Value = serde_json::from_str(&reply)
        .map_err(|error| internal(format!("странный ответ privd: {error}")))?;
    if reply["ok"].as_bool() != Some(true) {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": reply["error"].as_str().unwrap_or("запись не удалась")})),
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn map_windows_write_error(
    error: &std::io::Error,
    operation: &str,
    path: &std::path::Path,
) -> (StatusCode, Json<Value>) {
    let message = format!("{operation} ({}): {error}", path.display());
    if error.kind() != std::io::ErrorKind::PermissionDenied {
        return internal(message);
    }
    windows_access_denied(message, crate::win_tools::is_elevated())
}

#[cfg(windows)]
fn windows_access_denied(
    message: String,
    elevated: Result<bool, String>,
) -> (StatusCode, Json<Value>) {
    match elevated {
        Ok(false) => crate::ws_api::ws_error(
            StatusCode::FORBIDDEN,
            format!("{message}. Перезапустите PrimeBypass от имени администратора."),
        ),
        Ok(true) => internal(format!(
            "{message}. Проверьте права доступа, атрибут «только чтение» и защиту файла."
        )),
        Err(reason) => internal(format!("{message}. {reason}")),
    }
}

/// Строка как JSON-строка (кавычки и экранирование).
#[cfg(not(windows))]
fn json_string(value: &str) -> String {
    Value::String(value.to_string()).to_string()
}

/// 409 «нет прав» из ошибки сокета privd.
#[cfg(not(windows))]
fn no_privileges(error: String) -> (StatusCode, Json<Value>) {
    (
        StatusCode::CONFLICT,
        Json(json!({"error": format!("нет прав: {error} — нажмите «Разрешить» на вкладке Обход")})),
    )
}

/// 500 внутренней ошибки.
fn internal(message: String) -> (StatusCode, Json<Value>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"error": message})),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_unreadable_stale_and_invalid_hosts_without_writing() {
        let file = std::env::temp_dir().join(format!("primecore-guard-{}", std::process::id()));
        let path = file.to_str().expect("path");
        let state = WsState::production();
        let apply = |body| apply_to_path(&state, path, serde_json::from_value(body).unwrap())
            .expect_err("write must fail").0;
        std::fs::write(&file, [0xff, 0xfe]).unwrap();
        assert_eq!(apply(json!({"rows": []})), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(std::fs::read(&file).unwrap(), [0xff, 0xfe]);
        std::fs::write(&file, "# keep\n").unwrap();
        assert_eq!(apply(json!({"rows": [], "expected_rows": [["a.test","1.2.3.4"]]})), StatusCode::CONFLICT);
        assert_eq!(apply(json!({"rows": [["a.test\nb.test","1.2.3.4"]]})), StatusCode::BAD_REQUEST);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "# keep\n");
        std::fs::remove_file(file).unwrap();
    }

    /// Конвейер применения (без записи) на временных данных: блок
    /// вставляется, чужие конфликтные строки уходят.
    #[test]
    fn apply_pipeline_builds_block() {
        let current = "# header\n1.2.3.4 someone.example\n";
        let input_lines: primecore_hosts::Lines =
            current.split_inclusive('\n').map(str::to_string).collect();
        let rows: Rows = vec![
            ("youtube.com".to_string(), "127.0.0.2".to_string()),
            ("discord.com".to_string(), "127.0.0.2".to_string()),
        ];
        let (without_block, removed) = primecore_hosts::remove_managed_hosts_block(&input_lines);
        assert_eq!(removed, 0, "блока ещё нет");
        let (desired, _had) = primecore_hosts::filter_desired_hosts_rows(&rows, true);
        let (kept, dropped) =
            primecore_hosts::drop_conflicting_foreign_rows(&without_block, &desired);
        assert!(dropped.is_empty());
        let mut final_lines = kept;
        primecore_hosts::insert_managed_hosts_block(&mut final_lines, &desired, None);
        let text: String = final_lines.into_iter().collect();
        assert!(text.contains("youtube.com"), "{text}");
        assert!(
            text.contains("primebypass") || text.contains("primeproxy"),
            "{text}"
        );
    }

    /// Чтение файла hosts: путь и разбор блока из содержимого.
    #[test]
    fn read_hosts_reports_error_for_missing_file() {
        let answer = read_hosts("/nonexistent/hosts-test-path");
        assert!(answer["error"].is_string());
        assert_eq!(answer["blocked_count"], json!(0));
    }

    #[cfg(windows)]
    #[test]
    fn windows_write_creates_backup_once() {
        let dir = std::env::temp_dir().join(format!("primecore-hosts-win-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmpdir создан");
        let hosts = dir.join("hosts");
        let backup = dir.join("hosts.primebak");
        std::fs::write(&hosts, "127.0.0.1 localhost\n").expect("исходный hosts");

        let state = WsState::production();
        let path_str = hosts.to_string_lossy().into_owned();
        write_hosts_content(&state, &path_str, "127.0.0.1 localhost\n127.0.0.2 a.test\n")
            .expect("первая запись");
        assert_eq!(
            std::fs::read_to_string(&backup).expect("бэкап создан"),
            "127.0.0.1 localhost\n"
        );

        // Повторная запись не затирает исходный .primebak.
        write_hosts_content(&state, &path_str, "127.0.0.1 localhost\n127.0.0.2 b.test\n")
            .expect("вторая запись");
        assert_eq!(
            std::fs::read_to_string(&backup).expect("бэкап сохранён"),
            "127.0.0.1 localhost\n"
        );
        assert!(std::fs::read_to_string(&hosts)
            .expect("hosts обновлён")
            .contains("b.test"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn windows_hosts_errors_preserve_cause_and_only_prompt_if_not_elevated() {
        let path = std::path::Path::new(r"C:\test\hosts.primebak");
        let operation = "не удалось создать резервную копию";
        let error = std::io::Error::from_raw_os_error(32);
        let (status, body) = map_windows_write_error(&error, operation, path);
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        let text = body["error"].as_str().unwrap();
        assert!(text.contains(operation) && text.contains(r"C:\test\hosts.primebak"));
        assert!(text.contains("32") && !text.contains("администратора"));

        let denial = format!("{operation}: {}", std::io::Error::from_raw_os_error(5));
        for elevated in [Ok(true), Err("Сбой OpenProcessToken".to_string())] {
            let (status, body) = windows_access_denied(denial.clone(), elevated.clone());
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
            let text = body["error"].as_str().unwrap();
            assert!(text.contains(&denial) && !text.contains("администратора"));
            if let Err(reason) = elevated {
                assert!(text.contains(&reason));
            }
        }
        let (status, body) = windows_access_denied(denial.clone(), Ok(false));
        assert_eq!(status, StatusCode::FORBIDDEN);
        let text = body["error"].as_str().unwrap();
        assert!(text.contains(&denial) && text.contains("администратора"));
    }
}
