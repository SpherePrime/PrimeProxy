use crate::dns_extra_api::DnsSetExecutor;
use crate::win_tools::powershell;

const ACTIVE_DNS_SCRIPT: &str = "$ErrorActionPreference = 'Stop'; Get-NetIPConfiguration | \
    Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } | \
    ForEach-Object { $alias = $_.InterfaceAlias; \
      $servers = @($_.DNSServer | Where-Object { $_.AddressFamily -eq 2 } | \
        ForEach-Object { $_.ServerAddresses }); \
      if ($servers.Count -eq 0) { \"$alias`t\" } else { $servers | ForEach-Object { \"$alias`t$_\" } } }";

const SET_DNS_SCRIPT: &str = "$ErrorActionPreference = 'Stop'; \
    if ($env:PB_DNS_RESET -eq '1') { \
      Set-DnsClientServerAddress -InterfaceAlias $env:PB_DNS_IF -ResetServerAddresses \
    } else { \
      Set-DnsClientServerAddress -InterfaceAlias $env:PB_DNS_IF -ServerAddresses ($env:PB_DNS_SERVERS -split ',') \
    }; \
    Clear-DnsClientCache";

fn check_output(operation: &str, output: std::process::Output) -> Result<String, String> {
    if !output.status.success() {
        let details = String::from_utf8_lossy(&output.stderr);
        let reason = details.trim();
        let status = output.status;
        return Err(if reason.is_empty() {
            format!("Ошибка PowerShell при выполнении {operation} ({status})")
        } else {
            format!("Ошибка PowerShell при выполнении {operation} ({status}): {reason}")
        });
    }
    String::from_utf8(output.stdout)
        .map_err(|error| format!("Не удалось прочитать вывод {operation}: {error}"))
}

pub fn active_dns() -> Result<Vec<(String, String)>, String> {
    let output = powershell(ACTIVE_DNS_SCRIPT)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|error| format!("Не удалось запустить PowerShell для чтения DNS: {error}"))?;
    let text = check_output("Get-NetIPConfiguration", output)?;
    let pairs = parse_active_dns(&text);
    if pairs.is_empty() && !text.trim().is_empty() {
        return Err("Не удалось разобрать вывод Get-NetIPConfiguration".to_string());
    }
    Ok(pairs)
}

#[must_use]
pub fn parse_active_dns(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let (alias, server) = line.trim_end_matches('\r').split_once('\t')?;
            let alias = alias.trim();
            (!alias.is_empty()).then(|| (alias.to_string(), server.trim().to_string()))
        })
        .collect()
}

#[derive(Debug, Default)]
pub struct WindowsDnsExecutor;

impl DnsSetExecutor for WindowsDnsExecutor {
    fn has_privileges(&self) -> Result<bool, String> {
        crate::win_tools::is_elevated()
    }

    fn dns_set(&self, ifname: &str, servers: &[String]) -> Result<(), String> {
        let output = powershell(SET_DNS_SCRIPT)
            .env("PB_DNS_IF", ifname)
            .env("PB_DNS_SERVERS", servers.join(","))
            .env("PB_DNS_RESET", if servers.is_empty() { "1" } else { "0" })
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|error| format!("не удалось запустить PowerShell: {error}"))?;
        check_output("Set-DnsClientServerAddress / Clear-DnsClientCache", output).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::{check_output, parse_active_dns};

    #[test]
    fn command_failure_is_not_an_empty_route_table() {
        use std::os::windows::process::ExitStatusExt;
        use std::process::{ExitStatus, Output};

        let result = |code| check_output("Get-NetIPConfiguration", Output {
            status: ExitStatus::from_raw(code),
            stdout: Vec::new(),
            stderr: "Сбой WMI".as_bytes().to_vec(),
        });
        let failure = result(7).unwrap_err();
        assert!(failure.contains("Get-NetIPConfiguration"));
        assert!(failure.contains("Сбой WMI"));
        assert!(failure.contains('7'));
        assert!(parse_active_dns(&result(0).unwrap()).is_empty());
    }

    #[test]
    fn parses_alias_server_pairs() {
        let text = "Ethernet\t1.1.1.1\r\nEthernet\t8.8.8.8\r\nWi-Fi\t\r\n\r\n";
        assert_eq!(
            parse_active_dns(text),
            vec![
                ("Ethernet".to_string(), "1.1.1.1".to_string()),
                ("Ethernet".to_string(), "8.8.8.8".to_string()),
                ("Wi-Fi".to_string(), String::new()),
            ]
        );
    }
}
