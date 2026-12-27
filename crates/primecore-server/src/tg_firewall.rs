#[cfg(windows)]
pub async fn change(scope: Option<(std::net::Ipv4Addr, u16, std::net::Ipv4Addr)>) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        use std::os::windows::process::CommandExt;
        let exe = std::env::current_exe().map_err(|error| error.to_string())?;
        let program = exe.to_str().ok_or("Не удалось определить путь ядра.")?.replace('\'', "''");
        let name = "PrimeBypass.Telegram.Phone";
        let mut script = format!("$ErrorActionPreference='Stop'; $rule=Get-NetFirewallRule -Name '{name}' -ErrorAction SilentlyContinue; if ($rule) {{ $rule | Remove-NetFirewallRule }};");
        if let Some((local, port, phone)) = scope {
            script.push_str(&format!("New-NetFirewallRule -Name '{name}' -DisplayName 'PrimeBypass Telegram phone access' -Direction Inbound -Action Allow -Program '{program}' -Protocol TCP -LocalAddress {local} -LocalPort {port} -RemoteAddress {phone} -EdgeTraversalPolicy Block | Out-Null;"));
        }
        let result = crate::win_tools::powershell(&script).creation_flags(0x0800_0000).output().map_err(|error| error.to_string())?;
        if result.status.success() {
            Ok(())
        } else {
            Err(format!("Брандмауэр Windows отклонил изменение: {}", String::from_utf8_lossy(&result.stderr).trim()))
        }
    }).await.map_err(|error| error.to_string())?
}

#[cfg(not(windows))]
pub async fn change(_: Option<(std::net::Ipv4Addr, u16, std::net::Ipv4Addr)>) -> Result<(), String> {
    Err("Управление брандмауэром доступно только в Windows.".into())
}
