use serde::{Deserialize, Serialize};

use super::{launch_args_from_preset_text, preset_error, preset_path, TCP_PORTS, UDP_PORTS};

const MAX_DOMAINS: usize = 64;

#[derive(Clone, Deserialize, Serialize)]
pub struct CustomSite {
    pub name: String,
    pub domains: Vec<String>,
}

impl CustomSite {
    pub(super) fn normalize(&mut self) -> Result<(), String> {
        if !(1..=MAX_DOMAINS).contains(&self.domains.len()) {
            return Err(format!("Для сайта укажите от 1 до {MAX_DOMAINS} доменов"));
        }
        self.name = self.name.trim().to_string();
        let mut domains = Vec::new();
        for raw in &self.domains {
            let host = raw.trim_matches(' ');
            let host = host.strip_suffix('.').unwrap_or(host);
            if host.len() > 253
                || !host.rsplit_once('.').is_some_and(|(_, tld)| {
                    tld.bytes().any(|b| b.is_ascii_alphabetic())
                })
                || !host.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
                return Err("Укажите домен в ASCII без протокола, порта и пути (например, example.com)".to_string());
            }
            let domain = host.to_ascii_lowercase();
            if !domains.contains(&domain) {
                domains.push(domain);
            }
        }
        self.domains = domains;
        Ok(())
    }
}

pub(super) struct Strategy {
    pub description: &'static str,
    http: String,
    tls: String,
    quic: String,
}

impl Strategy {
    pub(super) fn from_preset(name: &str, text: &str) -> Option<Self> {
        let description = match name {
            "general ALT" => "Ложные пакеты и разделение запроса (Fake + FakeDSplit)",
            "general ALT2" => "Разделение запроса с перекрытием 652 байта (MultiSplit)",
            "general ALT3" => "Подмена имени хоста в ложных пакетах (Fake + HostFakeSplit)",
            "general ALT4" => "Ложный TLS-пакет и разделение запроса (Fake + MultiSplit)",
            "general ALT6" => "Разделение запроса с перекрытием 681 байт (MultiSplit)",
            "general ALT8" => "Ложные пакеты со сдвигом номера TCP (Fake)",
            "general ALT11" => "Ложные пакеты и перекрытие 664 байта (Fake + MultiSplit)",
            "general SIMPLE FAKE ALT2" => "Ложные пакеты со сдвигом времени TCP (Fake)",
            "slow split" => "Разделение запроса с паузой 150 мс",
            "slow disorder" => "Обратный порядок частей запроса с паузой 60 мс",
            _ => return None,
        };
        let args = launch_args_from_preset_text(text);
        let mut blocks = args.split(|arg| arg == "--new");
        let tcp = blocks.clone().find(|block| {
            block.first().is_some_and(|s| s == "--name=Все сайты (айпи)")
        })?;
        let udp = blocks.find(|block| {
            block.first().is_some_and(|s| s == "--name=Все сайты UDP (айпи)")
        })?;
        Some(Self {
            description,
            http: branch(tcp, "http_req")?,
            tls: branch(tcp, "tls_client_hello")?,
            quic: branch(udp, "quic_initial")?,
        })
    }

    pub(super) fn load(resources: &str, name: &str) -> Result<Self, String> {
        let path = preset_path(resources, name)?;
        let text = std::fs::read_to_string(path).map_err(|error| preset_error(name, error))?;
        Self::from_preset(name, &text)
            .ok_or_else(|| format!("Пресет «{name}» не поддерживает выбор стратегии для сайтов"))
    }

    pub(super) fn render(&self, index: usize, site: Option<&CustomSite>) -> String {
        let mut args = vec![
            "--lua-init=@lua/zapret-lib.lua".to_string(),
            "--lua-init=@lua/zapret-antidpi.lua".to_string(),
            "--lua-init=@lua/zapret-auto.lua".to_string(),
            format!("--wf-tcp-out={TCP_PORTS}"),
            format!("--wf-udp-out={UDP_PORTS}"),
            "--blob=quic_google:@bin/quic_initial_www_google_com.bin".to_string(),
        ];
        if self.tls.contains("slowsplit:") {
            args.push("--lua-init=@lua/custom_funcs.lua".to_string());
        }
        for (blob, file) in [("tls_google", "www_google_com"), ("tls_max", "max_ru")] {
            if self.tls.contains(blob) || self.http.contains(blob) {
                args.push(format!("--blob={blob}:@bin/tls_clienthello_{file}.bin"));
            }
        }
        for (protocol, ports, actions) in [
            ("http", "--filter-tcp=80", &self.http),
            ("tls", "--filter-tcp=443", &self.tls),
            ("quic", "--filter-udp=443", &self.quic),
        ] {
            if protocol != "http" {
                args.push("--new".to_string());
            }
            args.push(format!("--name=prime-web-{index}-{protocol}"));
            args.push(ports.to_string());
            args.push(format!("--filter-l7={protocol}"));
            if let Some(site) = site {
                args.push(format!("--hostlist-domains={}", site.domains.join(",")));
            }
            args.push(actions.clone());
        }
        args.join("\n")
    }
}

// --payload и --out-range действуют на следующие действия. Переносим только
// проверенные ветви общих веб-профилей, а не произвольный блок без списков.
fn branch(block: &[String], payload: &str) -> Option<String> {
    let udp = payload == "quic_initial";
    let expected_filter = if udp { "--filter-udp=443,50000-65535" } else { "--filter-tcp=80,443-65535" };
    if block.get(1)? != expected_filter {
        return None;
    }
    let mut selected = !udp;
    let mut range = None;
    let mut previous_range = None;
    let mut actions = Vec::new();
    for arg in &block[2..] {
        match arg.as_str() {
            "--ipset-exclude=lists/ipset-ru.txt" | "--ipset-exclude=lists/ipset-dns.txt"
            | "--ipset-exclude=lists/ipset-exclude.txt" => (),
            "--out-range=-d8" | "--out-range=-d10" | "--out-range=-n8" => range = Some(arg),
            "--payload=http_req" | "--payload=tls_client_hello" | "--payload=tls_client_hello,http_req"
            | "--payload=quic_initial" => selected = arg.strip_prefix("--payload=")?.split(',').any(|p| p == payload),
            _ => {
                let action = arg.strip_prefix("--lua-desync=")?;
                if !allowed_action(action, udp) {
                    return None;
                }
                if selected {
                    if actions.is_empty() {
                        actions.push(format!("--payload={payload}"));
                    }
                    let current_range = range?;
                    if previous_range != range {
                        actions.push(current_range.clone());
                        previous_range = range;
                    }
                    actions.push(arg.clone());
                }
            }
        }
    }
    (!actions.is_empty()).then(|| actions.join("\n"))
}

fn allowed_action(action: &str, udp: bool) -> bool {
    if udp {
        return matches!(action, "fake:blob=quic_google:repeats=6" | "fake:blob=quic_google:repeats=11");
    }
    matches!(action,
        "fake:blob=tls_google:repeats=6:tcp_ts=-600000"
        | "fake:blob=fake_default_http:repeats=6:tcp_ts=-600000"
        | "fakedsplit:pattern=0x00:repeats=6:tcp_ts=-600000"
        | "multisplit:pos=2:seqovl=652:seqovl_pattern=tls_google"
        | "fake:blob=tls_google:tls_mod=rnd,dupsid,sni=ya.ru:tcp_ts=-600000"
        | "hostfakesplit:host=ya.ru:tcp_ts=-600000"
        | "fake:blob=fake_default_http:tcp_ts=-600000"
        | "fake:blob=tls_google:repeats=6:tcp_seq=1000"
        | "multisplit:pos=2"
        | "multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google"
        | "fake:blob=tls_google:repeats=6:tcp_seq=2"
        | "fake:blob=fake_default_http:repeats=6:tcp_seq=2"
        | "fake:blob=tls_max:repeats=8:tcp_ts=-600000"
        | "multisplit:pos=2:seqovl=664:seqovl_pattern=tls_max:repeats=8:tcp_ts=-600000"
        | "fake:blob=tls_max:repeats=6:tcp_ts=-600000"
        | "slowsplit:pos=1,midsld:delay=150"
        | "slowsplit:pos=method+2,midsld:delay=150"
        | "slowsplit:pos=1,midsld:delay=60:disorder"
        | "slowsplit:pos=method+2,midsld:delay=60:disorder"
    )
}
