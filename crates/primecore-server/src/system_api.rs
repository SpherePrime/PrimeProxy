//! Системные списки приложений и установленных игр (`GET /api/system/running-apps`,
//! `GET /api/system/installed-games`).
//!
//! Чистые парсеры CSV, VDF/ACF и манифестов Epic Games скомпилированы на всех
//! платформах, чтобы юнит-тесты работали и на Windows, и на Linux.

use std::collections::HashMap;
#[cfg(windows)]
use std::collections::HashSet;
use std::net::SocketAddr;
#[cfg(windows)]
use std::path::Path;
use std::time::{Duration, Instant};

use axum::Json;
use serde::Serialize;
use serde_json::{json, Value};
use tokio::net::TcpStream;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunningApp {
    pub name: String,
    pub pid: u32,
    pub title: String,
    pub is_game: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstalledGame {
    pub id: String,
    pub name: String,
    pub source: String,
    pub exe_hint: String,
}

/// Системные фоновые процессы Windows, которые не нужно показывать пользователю.
const SYSTEM_PROCESSES: [&str; 28] = [
    "svchost.exe",
    "dwm.exe",
    "csrss.exe",
    "lsass.exe",
    "conhost.exe",
    "taskhostw.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "smss.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "ctfmon.exe",
    "searchhost.exe",
    "runtimebroker.exe",
    "audiodg.exe",
    "spoolsv.exe",
    "explorer.exe",
    "system",
    "system idle process",
    "taskmgr.exe",
    "textinputhost.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "applicationframehost.exe",
    "registry",
    "memory compression",
    "tasklist.exe",
];

/// Таблица соответствия верхней половины OEM-кодировки CP866 (`0x80..=0xFF`)
/// для корректного чтения вывода `tasklist.exe` на русской Windows.
#[cfg_attr(not(windows), allow(dead_code))]
const CP866_HIGH: [char; 128] = [
    'А', 'Б', 'В', 'Г', 'Д', 'Е', 'Ж', 'З', 'И', 'Й', 'К', 'Л', 'М', 'Н', 'О', 'П',
    'Р', 'С', 'Т', 'У', 'Ф', 'Х', 'Ц', 'Ч', 'Ш', 'Щ', 'Ъ', 'Ы', 'Ь', 'Э', 'Ю', 'Я',
    'а', 'б', 'в', 'г', 'д', 'е', 'ж', 'з', 'и', 'й', 'к', 'л', 'м', 'н', 'о', 'п',
    '░', '▒', '▓', '│', '┤', '╡', '╢', '╖', '╕', '╣', '║', '╗', '╝', '╜', '╛', '┐',
    '└', '┴', '┬', '├', '─', '┼', '╞', '╟', '╚', '╔', '╩', '╦', '╠', '═', '╬', '╧',
    '╨', '╤', '╥', '╙', '╘', '╒', '╓', '╫', '╪', '┘', '┌', '█', '▄', '▌', '▐', '▀',
    'р', 'с', 'т', 'у', 'ф', 'х', 'ц', 'ч', 'ш', 'щ', 'ъ', 'ы', 'ь', 'э', 'ю', 'я',
    'Ё', 'ё', 'Є', 'є', 'Ї', 'ї', 'Ў', 'ў', '°', '∙', '·', '√', '№', '¤', '■', '\u{00A0}',
];

#[cfg_attr(not(windows), allow(dead_code))]
pub fn decode_windows_output(bytes: &[u8]) -> String {
    if let Ok(text) = std::str::from_utf8(bytes) {
        return text.to_string();
    }
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b < 0x80 {
            out.push(char::from(b));
        } else {
            out.push(CP866_HIGH[usize::from(b - 0x80)]);
        }
    }
    out
}

/// Разбор одной строки RFC-4180 CSV (`"a","b""c","d,e"`).
#[must_use]
pub fn parse_csv_line(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.trim_end_matches(['\r', '\n']).chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                if in_quotes {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        current.push('"');
                    } else {
                        in_quotes = false;
                    }
                } else {
                    in_quotes = true;
                }
            }
            ',' if !in_quotes => {
                fields.push(std::mem::take(&mut current));
            }
            other => current.push(other),
        }
    }
    fields.push(current);
    fields
}

#[must_use]
pub fn is_system_process(exe_name: &str) -> bool {
    let lower = exe_name.trim().to_ascii_lowercase();
    SYSTEM_PROCESSES.contains(&lower.as_str())
}

#[must_use]
pub fn is_game_process(exe_name: &str) -> bool {
    let lower = exe_name.trim().to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    const EXACT_OR_PREFIX: [&str; 12] = [
        "cs2", "csgo", "javaw", "aces", "upc", "wow", "bg3", "osu!", "tf2", "hl2", "apex",
        "r5apex",
    ];
    if EXACT_OR_PREFIX.iter().any(|&tag| stem == tag) {
        return true;
    }
    const CONTAINS_TAGS: [&str; 42] = [
        "steam",
        "roblox",
        "dota2",
        "valorant",
        "riot",
        "league",
        "epicgames",
        "fortnite",
        "pubg",
        "tslgame",
        "overwatch",
        "gta5",
        "gtav",
        "minecraft",
        "deadbydaylight",
        "genshin",
        "starrail",
        "zenless",
        "warthunder",
        "worldoftanks",
        "tarkov",
        "rustclient",
        "helldivers2",
        "battle.net",
        "ubisoft",
        "eadesktop",
        "eaapp",
        "galaxyclient",
        "terraria",
        "witcher3",
        "cyberpunk2077",
        "baldursgate",
        "eldenring",
        "palworld",
        "rocketleague",
        "warframe",
        "destiny2",
        "pathofexile",
        "hearthstone",
        "starcraft",
        "stalcraft",
        "left4dead2",
    ];
    CONTAINS_TAGS.iter().any(|&tag| stem.contains(tag))
}

fn clean_window_title(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("N/A")
        || trimmed == "Н/Д"
        || trimmed.eq_ignore_ascii_case("OleMainThreadWndName")
    {
        String::new()
    } else {
        trimmed.to_string()
    }
}

/// Разбирает вывод `tasklist /V /FO CSV /NH`, фильтрует системные процессы,
/// дедуплицирует по имени (отдавая приоритет окну с заголовком), тегирует игры
/// и сортирует оконные приложения и игры наверх.
#[must_use]
pub fn parse_tasklist_csv(output: &str) -> Vec<RunningApp> {
    let mut by_name: HashMap<String, RunningApp> = HashMap::new();

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let fields = parse_csv_line(line);
        if fields.len() < 9 {
            continue;
        }
        let name = fields[0].trim();
        if name.is_empty() || is_system_process(name) {
            continue;
        }
        let Ok(pid) = fields[1].trim().parse::<u32>() else {
            continue;
        };
        let title = clean_window_title(&fields[8]);
        let key = name.to_ascii_lowercase();
        let is_game = is_game_process(name);

        match by_name.get_mut(&key) {
            Some(existing) => {
                if existing.title.is_empty() && !title.is_empty() {
                    existing.pid = pid;
                    existing.title = title;
                }
            }
            None => {
                by_name.insert(
                    key,
                    RunningApp {
                        name: name.to_string(),
                        pid,
                        title,
                        is_game,
                    },
                );
            }
        }
    }

    let mut apps: Vec<RunningApp> = by_name.into_values().collect();
    apps.sort_by(|a, b| {
        let a_priority = !(a.is_game || !a.title.is_empty());
        let b_priority = !(b.is_game || !b.title.is_empty());
        a_priority
            .cmp(&b_priority)
            .then_with(|| (!a.is_game).cmp(&(!b.is_game)))
            .then_with(|| a.title.is_empty().cmp(&b.title.is_empty()))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    apps
}

/// GET /api/system/running-apps — список запущенных приложений и игр.
pub async fn running_apps() -> Json<Value> {
    #[cfg(windows)]
    {
        let apps = tokio::task::spawn_blocking(collect_running_apps_windows)
            .await
            .unwrap_or_default();
        Json(json!({ "apps": apps }))
    }
    #[cfg(not(windows))]
    {
        Json(json!({ "apps": Vec::<RunningApp>::new() }))
    }
}

#[cfg(windows)]
fn collect_running_apps_windows() -> Vec<RunningApp> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let output = crate::win_tools::system_command("tasklist")
        .args(["/V", "/FO", "CSV", "/NH"])
        .stdin(std::process::Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let Ok(output) = output else {
        return Vec::new();
    };
    if !output.status.success() && output.stdout.is_empty() {
        return Vec::new();
    }
    let decoded = decode_windows_output(&output.stdout);
    parse_tasklist_csv(&decoded)
}

// ─────────────────────── установленные игры ────────────────────────────

/// Извлекает пары `"ключ" "значение"` из строк формата Valve KeyValues (VDF/ACF).
fn parse_kv_line(line: &str) -> Option<(String, String)> {
    let mut tokens = Vec::new();
    let mut chars = line.trim().chars().peekable();
    while let Some(ch) = chars.next() {
        if ch.is_whitespace() {
            continue;
        }
        if ch == '/' && chars.peek() == Some(&'/') {
            break;
        }
        if ch == '"' {
            let mut buf = String::new();
            while let Some(inner) = chars.next() {
                if inner == '\\' {
                    if let Some(escaped) = chars.next() {
                        buf.push(escaped);
                    }
                } else if inner == '"' {
                    break;
                } else {
                    buf.push(inner);
                }
            }
            tokens.push(buf);
            if tokens.len() >= 2 {
                break;
            }
        } else {
            // Некавыченный токен (`{` / `}`) — строка не является парой ключ-значение.
            return None;
        }
    }
    if tokens.len() == 2 {
        let key = tokens.remove(0);
        let value = tokens.remove(0);
        Some((key, value))
    } else {
        None
    }
}

/// Извлекает пути библиотек из `libraryfolders.vdf` (Valve KeyValues).
#[must_use]
pub fn parse_vdf_library_paths(vdf_text: &str) -> Vec<String> {
    let mut paths = Vec::new();
    for line in vdf_text.lines() {
        if let Some((key, value)) = parse_kv_line(line) {
            if key.eq_ignore_ascii_case("path") {
                let trimmed = value.trim();
                if !trimmed.is_empty() && !paths.iter().any(|p| p == trimmed) {
                    paths.push(trimmed.to_string());
                }
            }
        }
    }
    paths
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SteamAcfEntry {
    pub appid: String,
    pub name: String,
    pub installdir: String,
}

/// Разбирает содержимое `appmanifest_<id>.acf`.
#[must_use]
pub fn parse_steam_acf(acf_text: &str) -> Option<SteamAcfEntry> {
    let mut appid = String::new();
    let mut name = String::new();
    let mut installdir = String::new();

    for line in acf_text.lines() {
        let Some((key, value)) = parse_kv_line(line) else {
            continue;
        };
        if key.eq_ignore_ascii_case("appid") && appid.is_empty() {
            appid = value;
        } else if key.eq_ignore_ascii_case("name") && name.is_empty() {
            name = value;
        } else if key.eq_ignore_ascii_case("installdir") && installdir.is_empty() {
            installdir = value;
        }
    }

    if appid.is_empty() || name.trim().is_empty() || appid == "228980" {
        return None;
    }
    Some(SteamAcfEntry {
        appid,
        name: name.trim().to_string(),
        installdir: installdir.trim().to_string(),
    })
}

/// Разбирает JSON-манифест Epic Games (`*.item`).
#[must_use]
pub fn parse_epic_manifest(json_text: &str) -> Option<InstalledGame> {
    let parsed: Value = serde_json::from_str(json_text).ok()?;
    if parsed["bIsIncompleteInstall"].as_bool() == Some(true) {
        return None;
    }
    let name = parsed["DisplayName"].as_str()?.trim();
    if name.is_empty() {
        return None;
    }
    let id = parsed["AppName"]
        .as_str()
        .or_else(|| parsed["CatalogItemId"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;

    let launch_exe = parsed["LaunchExecutable"].as_str().unwrap_or("").trim();
    let exe_hint = if launch_exe.is_empty() {
        String::new()
    } else {
        // Обрабатываем оба разделителя путей (`/` и `\`) кроссплатформенно.
        launch_exe
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .trim()
            .to_string()
    };

    Some(InstalledGame {
        id: id.to_string(),
        name: name.to_string(),
        source: "epic".to_string(),
        exe_hint,
    })
}

/// GET /api/system/installed-games — установленные игры Steam и Epic Games.
pub async fn installed_games() -> Json<Value> {
    #[cfg(windows)]
    {
        let games = tokio::task::spawn_blocking(collect_installed_games_windows)
            .await
            .unwrap_or_default();
        Json(json!({ "games": games }))
    }
    #[cfg(not(windows))]
    {
        Json(json!({ "games": Vec::<InstalledGame>::new() }))
    }
}

#[cfg(windows)]
fn collect_installed_games_windows() -> Vec<InstalledGame> {
    let mut games = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    for game in scan_steam_games_windows() {
        let key = (game.source.clone(), game.id.to_ascii_lowercase());
        if seen.insert(key) {
            games.push(game);
        }
    }
    for game in scan_epic_games_windows() {
        let key = (game.source.clone(), game.id.to_ascii_lowercase());
        if seen.insert(key) {
            games.push(game);
        }
    }

    games.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.source.cmp(&b.source))
            .then_with(|| a.id.cmp(&b.id))
    });
    games
}

#[cfg(windows)]
fn query_registry_value(key: &str, value_name: &str) -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let output = crate::win_tools::system_command("reg")
        .args(["query", key, "/v", value_name])
        .stdin(std::process::Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = decode_windows_output(&output.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.to_ascii_lowercase().starts_with(&value_name.to_ascii_lowercase()) {
            if let Some((_, rest)) = trimmed.split_once("REG_SZ") {
                let val = rest.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

#[cfg(windows)]
fn find_steam_exe_hint(install_path: &Path, installdir: &str) -> String {
    let Ok(entries) = std::fs::read_dir(install_path) else {
        return String::new();
    };
    let dir_lower = installdir.to_ascii_lowercase();
    let mut candidates = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let is_exe = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"));
        if !is_exe {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = file_name.to_ascii_lowercase();
        if lower.starts_with("unins")
            || lower.contains("crash")
            || lower.contains("vc_redist")
            || lower.contains("vcredist")
            || lower.contains("dxsetup")
            || lower.contains("redist")
            || lower.contains("setup")
        {
            continue;
        }
        candidates.push(file_name.to_string());
    }
    candidates.sort();
    if let Some(best) = candidates
        .iter()
        .find(|name| name.to_ascii_lowercase().contains(&dir_lower))
    {
        return best.clone();
    }
    candidates.into_iter().next().unwrap_or_default()
}

#[cfg(windows)]
fn scan_steam_games_windows() -> Vec<InstalledGame> {
    let mut steam_roots = vec![
        "C:\\Program Files (x86)\\Steam".to_string(),
        "C:\\Program Files\\Steam".to_string(),
    ];
    if let Some(path) = query_registry_value(r"HKCU\Software\Valve\Steam", "SteamPath") {
        steam_roots.push(path);
    }
    if let Some(path) =
        query_registry_value(r"HKLM\SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath")
    {
        steam_roots.push(path);
    }

    let mut libraries: Vec<std::path::PathBuf> = Vec::new();
    let mut seen_libs: HashSet<String> = HashSet::new();

    for root in steam_roots {
        let root_path = std::path::PathBuf::from(root.trim());
        if !root_path.is_dir() {
            continue;
        }
        let norm = root_path
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if seen_libs.insert(norm) {
            libraries.push(root_path.clone());
        }
        for vdf_rel in ["steamapps\\libraryfolders.vdf", "config\\libraryfolders.vdf"] {
            let vdf_path = root_path.join(vdf_rel);
            if let Ok(vdf_text) = std::fs::read_to_string(&vdf_path) {
                for lib in parse_vdf_library_paths(&vdf_text) {
                    let lib_norm = lib
                        .replace('/', "\\")
                        .trim_end_matches('\\')
                        .to_ascii_lowercase();
                    if seen_libs.insert(lib_norm) {
                        libraries.push(std::path::PathBuf::from(lib));
                    }
                }
            }
        }
    }

    let mut games = Vec::new();
    for lib in libraries {
        let steamapps = lib.join("steamapps");
        let Ok(entries) = std::fs::read_dir(&steamapps) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !file_name.starts_with("appmanifest_") || !file_name.ends_with(".acf") {
                continue;
            }
            let Ok(acf_text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Some(acf) = parse_steam_acf(&acf_text) else {
                continue;
            };
            let exe_hint = if acf.installdir.is_empty() {
                String::new()
            } else {
                let common_dir = steamapps.join("common").join(&acf.installdir);
                find_steam_exe_hint(&common_dir, &acf.installdir)
            };
            games.push(InstalledGame {
                id: acf.appid,
                name: acf.name,
                source: "steam".to_string(),
                exe_hint,
            });
        }
    }
    games
}

#[cfg(windows)]
fn scan_epic_games_windows() -> Vec<InstalledGame> {
    let mut dirs = vec![std::path::PathBuf::from(
        r"C:\ProgramData\Epic\EpicGamesLauncher\Data\Manifests",
    )];
    if let Ok(program_data) = std::env::var("ProgramData") {
        let candidate = std::path::PathBuf::from(program_data)
            .join("Epic")
            .join("EpicGamesLauncher")
            .join("Data")
            .join("Manifests");
        if !dirs.contains(&candidate) {
            dirs.push(candidate);
        }
    }

    let mut games = Vec::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("item") {
                continue;
            }
            let Ok(content) = std::fs::read_to_string(&path) else {
                continue;
            };
            if let Some(game) = parse_epic_manifest(&content) {
                games.push(game);
            }
        }
    }
    games
}

// ─────────────────────── игровые регионы (RTT) ─────────────────────────

const REGION_TCP_TIMEOUT: Duration = Duration::from_millis(1500);
const REGION_SAMPLES: usize = 3;

struct GameRegionSpec {
    id: &'static str,
    name: &'static str,
    city: &'static str,
    host: &'static str,
    primary_ip: &'static str,
    fallback_host: Option<&'static str>,
}

const GAME_REGIONS: [GameRegionSpec; 8] = [
    GameRegionSpec {
        id: "fra",
        name: "Франкфурт (Valve/DE)",
        city: "Frankfurt",
        host: "155.133.226.71:443",
        primary_ip: "155.133.226.71",
        fallback_host: Some("fsn1-speed.hetzner.com:443"),
    },
    GameRegionSpec {
        id: "sto",
        name: "Стокгольм (Valve/SE)",
        city: "Stockholm",
        host: "155.133.252.99:443",
        primary_ip: "155.133.252.99",
        fallback_host: Some("sto-se-ping.vultr.com:443"),
    },
    GameRegionSpec {
        id: "hel",
        name: "Хельсинки (Hetzner/FI)",
        city: "Helsinki",
        host: "95.216.195.226:443",
        primary_ip: "95.216.195.226",
        fallback_host: Some("hel1-speed.hetzner.com:443"),
    },
    GameRegionSpec {
        id: "waw",
        name: "Варшава (Valve/PL)",
        city: "Warsaw",
        host: "155.133.230.35:443",
        primary_ip: "155.133.230.35",
        fallback_host: Some("waw-pl-ping.vultr.com:443"),
    },
    GameRegionSpec {
        id: "vie",
        name: "Вена (Valve/AT)",
        city: "Vienna",
        host: "155.133.249.163:443",
        primary_ip: "155.133.249.163",
        fallback_host: None,
    },
    GameRegionSpec {
        id: "ams",
        name: "Амстердам (Valve/NL)",
        city: "Amsterdam",
        host: "155.133.248.35:443",
        primary_ip: "155.133.248.35",
        fallback_host: Some("ams-nl-ping.vultr.com:443"),
    },
    GameRegionSpec {
        id: "lhr",
        name: "Лондон (Valve/UK)",
        city: "London",
        host: "162.254.196.71:443",
        primary_ip: "162.254.196.71",
        fallback_host: Some("lon-gb-ping.vultr.com:443"),
    },
    GameRegionSpec {
        id: "cf",
        name: "Cloudflare Edge (Anycast)",
        city: "Anycast",
        host: "1.1.1.1:443",
        primary_ip: "1.1.1.1",
        fallback_host: Some("1.0.0.1:443"),
    },
];

#[must_use]
pub fn median_u64(samples: &[u64]) -> Option<u64> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        Some(sorted[mid])
    } else {
        Some((sorted[mid - 1] + sorted[mid]) / 2)
    }
}

/// Извлекает медианный RTT (мс) из вывода `ping` (EN `time=24ms`/`time<1ms`,
/// RU `время=24мс`/`время<1мс`).
#[must_use]
pub fn parse_ping_rtt_ms(output: &str) -> Option<u64> {
    let mut samples = Vec::new();
    for line in output.lines() {
        let lower = line.to_ascii_lowercase();
        let lower_ru = line.to_lowercase();
        if lower.contains("time<1ms") || lower_ru.contains("время<1мс") {
            samples.push(1);
            continue;
        }
        let val = lower
            .split("time=")
            .nth(1)
            .or_else(|| lower_ru.split("время=").nth(1))
            .and_then(|rest| {
                let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                digits.parse::<u64>().ok()
            });
        if let Some(ms) = val {
            samples.push(ms.max(1));
        }
    }
    median_u64(&samples)
}

async fn tcp_median_rtt(addr: SocketAddr) -> Option<u64> {
    let mut samples = Vec::with_capacity(REGION_SAMPLES);
    for _ in 0..REGION_SAMPLES {
        let started = Instant::now();
        if let Ok(Ok(stream)) =
            tokio::time::timeout(REGION_TCP_TIMEOUT, TcpStream::connect(addr)).await
        {
            drop(stream);
            samples.push((started.elapsed().as_millis() as u64).max(1));
        }
    }
    median_u64(&samples)
}

#[cfg(windows)]
async fn icmp_ping_fallback(ip: &str) -> Option<u64> {
    let ip = ip.to_string();
    tokio::task::spawn_blocking(move || {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let output = crate::win_tools::system_command("ping")
            .args(["-n", "2", "-w", "1200", &ip])
            .stdin(std::process::Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        let decoded = decode_windows_output(&output.stdout);
        parse_ping_rtt_ms(&decoded)
    })
    .await
    .ok()
    .flatten()
}

#[cfg(not(windows))]
async fn icmp_ping_fallback(_ip: &str) -> Option<u64> {
    None
}

async fn probe_region(spec: &'static GameRegionSpec) -> Option<u64> {
    if let Ok(primary_addr) = spec.host.parse::<SocketAddr>() {
        if let Some(ms) = tcp_median_rtt(primary_addr).await {
            return Some(ms);
        }
    }
    if let Some(fallback) = spec.fallback_host {
        if let Ok(Ok(mut addrs)) =
            tokio::time::timeout(Duration::from_millis(1000), tokio::net::lookup_host(fallback))
                .await
        {
            if let Some(addr) = addrs.next() {
                if let Some(ms) = tcp_median_rtt(addr).await {
                    return Some(ms);
                }
            }
        }
    }
    icmp_ping_fallback(spec.primary_ip).await
}

/// GET /api/system/game-regions — пинг основных игровых датацентров.
pub async fn game_regions() -> Json<Value> {
    let mut handles = Vec::with_capacity(GAME_REGIONS.len());
    for (idx, spec) in GAME_REGIONS.iter().enumerate() {
        handles.push(tokio::spawn(async move {
            let latency_ms = probe_region(spec).await;
            (idx, spec, latency_ms)
        }));
    }

    let mut results = Vec::with_capacity(GAME_REGIONS.len());
    for handle in handles {
        if let Ok(item) = handle.await {
            results.push(item);
        }
    }
    results.sort_by(|(idx_a, _, lat_a), (idx_b, _, lat_b)| {
        lat_a
            .is_none()
            .cmp(&lat_b.is_none())
            .then_with(|| lat_a.unwrap_or(u64::MAX).cmp(&lat_b.unwrap_or(u64::MAX)))
            .then_with(|| idx_a.cmp(idx_b))
    });

    let regions: Vec<Value> = results
        .into_iter()
        .map(|(_, spec, latency_ms)| {
            json!({
                "id": spec.id,
                "name": spec.name,
                "city": spec.city,
                "host": spec.host,
                "latency_ms": latency_ms,
                "reachable": latency_ms.is_some(),
            })
        })
        .collect();

    Json(json!({
        "ok": true,
        "regions": regions,
    }))
}

// ─────────────────────────────── тесты ─────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_csv_line_handles_quotes_commas_and_escaped_quotes() {
        let line = r#""app.exe","1234","Console","1","10,240 K","Running","PC\User","0:00:05","My ""Cool"", Window""#;
        let fields = parse_csv_line(line);
        assert_eq!(fields.len(), 9);
        assert_eq!(fields[0], "app.exe");
        assert_eq!(fields[1], "1234");
        assert_eq!(fields[4], "10,240 K");
        assert_eq!(fields[8], r#"My "Cool", Window"#);
    }

    #[test]
    fn parse_tasklist_csv_filters_dedupes_tags_and_sorts() {
        let csv = concat!(
            "\"svchost.exe\",\"400\",\"Services\",\"0\",\"10,000 K\",\"Running\",\"NT AUTHORITY\\SYSTEM\",\"0:00:01\",\"N/A\"\n",
            "\"dwm.exe\",\"500\",\"Console\",\"1\",\"50,000 K\",\"Running\",\"PC\\User\",\"0:00:10\",\"N/A\"\n",
            "\"chrome.exe\",\"1000\",\"Console\",\"1\",\"100,000 K\",\"Running\",\"PC\\User\",\"0:00:02\",\"N/A\"\n",
            "\"chrome.exe\",\"1001\",\"Console\",\"1\",\"200,000 K\",\"Running\",\"PC\\User\",\"0:00:15\",\"YouTube - Google Chrome\"\n",
            "\"Discord.exe\",\"2000\",\"Console\",\"1\",\"150,000 K\",\"Running\",\"PC\\User\",\"0:00:20\",\"Discord\"\n",
            "\"RobloxPlayerBeta.exe\",\"3000\",\"Console\",\"1\",\"300,000 K\",\"Running\",\"PC\\User\",\"0:01:00\",\"Roblox\"\n",
            "\"cs2.exe\",\"3100\",\"Console\",\"1\",\"900,000 K\",\"Running\",\"PC\\User\",\"0:05:00\",\"Counter-Strike 2\"\n",
            "\"background_util.exe\",\"4000\",\"Console\",\"1\",\"5,000 K\",\"Running\",\"PC\\User\",\"0:00:00\",\"Н/Д\"\n",
        );

        let apps = parse_tasklist_csv(csv);
        let names: Vec<&str> = apps.iter().map(|a| a.name.as_str()).collect();
        // Игры первые (cs2.exe, RobloxPlayerBeta.exe), затем оконные приложения (chrome.exe, Discord.exe), затем фоновые (background_util.exe).
        assert_eq!(
            names,
            vec![
                "cs2.exe",
                "RobloxPlayerBeta.exe",
                "chrome.exe",
                "Discord.exe",
                "background_util.exe",
            ]
        );
        // chrome.exe дедуплицирован с сохранением заголовка окна от второго процесса.
        let chrome = apps.iter().find(|a| a.name == "chrome.exe").expect("chrome");
        assert_eq!(chrome.pid, 1001);
        assert_eq!(chrome.title, "YouTube - Google Chrome");
        assert!(!chrome.is_game);

        assert!(apps.iter().find(|a| a.name == "cs2.exe").expect("cs2").is_game);
        assert!(
            apps.iter()
                .find(|a| a.name == "RobloxPlayerBeta.exe")
                .expect("roblox")
                .is_game
        );
        let bg = apps
            .iter()
            .find(|a| a.name == "background_util.exe")
            .expect("bg");
        assert_eq!(bg.title, "");
    }

    #[test]
    fn is_game_process_detects_known_games_and_ignores_browsers() {
        assert!(is_game_process("steam.exe"));
        assert!(is_game_process("VALORANT-Win64-Shipping.exe"));
        assert!(is_game_process("javaw.exe"));
        assert!(is_game_process("DeadByDaylight-Win64-Shipping.exe"));
        assert!(is_game_process("dota2.exe"));
        assert!(!is_game_process("firefox.exe"));
        assert!(!is_game_process("notepad.exe"));
    }

    #[test]
    fn parse_vdf_and_acf_extract_steam_libraries_and_games() {
        let vdf = r#"
"libraryfolders"
{
    "0"
    {
        "path"        "C:\\Program Files (x86)\\Steam"
        "label"       ""
    }
    "1"
    {
        "path"        "D:\\Games\\SteamLibrary"
    }
}
"#;
        let libs = parse_vdf_library_paths(vdf);
        assert_eq!(
            libs,
            vec![
                r"C:\Program Files (x86)\Steam".to_string(),
                r"D:\Games\SteamLibrary".to_string()
            ]
        );

        let acf = r#"
"AppState"
{
    "appid"         "730"
    "Universe"      "1"
    "name"          "Counter-Strike 2"
    "installdir"    "Counter-Strike Global Offensive"
}
"#;
        let entry = parse_steam_acf(acf).expect("acf разобран");
        assert_eq!(entry.appid, "730");
        assert_eq!(entry.name, "Counter-Strike 2");
        assert_eq!(entry.installdir, "Counter-Strike Global Offensive");

        // Steamworks Common Redistributables отфильтровываются.
        let redist = r#"
"AppState"
{
    "appid" "228980"
    "name" "Steamworks Common Redistributables"
}
"#;
        assert!(parse_steam_acf(redist).is_none());
    }

    #[test]
    fn parse_epic_manifest_extracts_game_and_skips_incomplete() {
        let item = r#"{
            "FormatVersion": 0,
            "bIsIncompleteInstall": false,
            "AppName": "Fortnite",
            "CatalogItemId": "4fe75bbc5a674f4f9b356b5c9036703b",
            "DisplayName": "Fortnite",
            "LaunchExecutable": "FortniteGame/Binaries/Win64/FortniteLauncher.exe"
        }"#;
        let game = parse_epic_manifest(item).expect("epic item");
        assert_eq!(game.id, "Fortnite");
        assert_eq!(game.name, "Fortnite");
        assert_eq!(game.source, "epic");
        assert_eq!(game.exe_hint, "FortniteLauncher.exe");

        let incomplete = r#"{
            "bIsIncompleteInstall": true,
            "AppName": "Test",
            "DisplayName": "Test"
        }"#;
        assert!(parse_epic_manifest(incomplete).is_none());
    }

    #[test]
    fn decode_windows_output_decodes_cp866_fallback() {
        // "Н/Д" в CP866: 0x8D ('Н'), 0x2F ('/'), 0x84 ('Д').
        let bytes = [0x8Du8, 0x2F, 0x84];
        assert_eq!(decode_windows_output(&bytes), "Н/Д");
        assert_eq!(decode_windows_output("Привет".as_bytes()), "Привет");
    }

    #[test]
    fn game_regions_median_and_ping_parser_work() {
        assert_eq!(median_u64(&[]), None);
        assert_eq!(median_u64(&[42, 18, 25]), Some(25));
        assert_eq!(median_u64(&[10, 20, 30, 40]), Some(25));

        let en = "Pinging 155.133.226.71 with 32 bytes of data:\n\
                  Reply from 155.133.226.71: bytes=32 time=34ms TTL=56\n\
                  Reply from 155.133.226.71: bytes=32 time=38ms TTL=56\n";
        assert_eq!(parse_ping_rtt_ms(en), Some(36));

        let ru = "Обмен пакетами с 1.1.1.1 по с 32 байтами данных:\n\
                  Ответ от 1.1.1.1: число байт=32 время=14мс TTL=57\n\
                  Ответ от 1.1.1.1: число байт=32 время<1мс TTL=57\n";
        assert_eq!(parse_ping_rtt_ms(ru), Some(7));

        let timeout = "Request timed out.\nПревышен интервал ожидания для запроса.\n";
        assert_eq!(parse_ping_rtt_ms(timeout), None);
        assert_eq!(GAME_REGIONS.len(), 8);
    }
}
