use serde::{Deserialize, Serialize};

use super::{launch_args_from_preset_text, preset_error, preset_path, TCP_PORTS, UDP_PORTS};

const MAX_DOMAINS: usize = 64;
const MAX_EXCLUDED_DOMAINS: usize = 256;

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
        self.domains = normalize_domains(&self.domains)?;
        Ok(())
    }
}

pub(super) fn normalize_exclusions(raw: &[String]) -> Result<Vec<String>, String> {
    if raw.len() > MAX_EXCLUDED_DOMAINS {
        return Err(format!("Можно исключить не больше {MAX_EXCLUDED_DOMAINS} доменов"));
    }
    normalize_domains(raw)
}

fn normalize_domains(raw_domains: &[String]) -> Result<Vec<String>, String> {
    let mut domains = Vec::new();
    for raw in raw_domains {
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
    Ok(domains)
}

pub(super) enum Scope<'a> {
    System { excluded_domains: &'a [String] },
    Site(&'a CustomSite),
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
            "general ALT5" => "Обратный порядок частей запроса (MultiDisorder)",
            "general ALT6" => "Разделение запроса с перекрытием 681 байт (MultiSplit)",
            "general ALT7" => "Разделение у расширения SNI с перекрытием 679 байт",
            "general ALT8" => "Ложные пакеты со сдвигом номера TCP (Fake)",
            "general ALT9 1.9.5" => "Подмена хоста с TCP MD5 (HostFakeSplit)",
            "general ALT10" => "Ложный пакет 4PDA со сдвигом времени TCP",
            "general ALT11" => "Ложные пакеты и перекрытие 664 байта (Fake + MultiSplit)",
            "general ALT14" => "STUN и Сочи Парк, MultiDisorder и UDP +32 (локальные шаблоны QUIC)",
            "general SIMPLE FAKE" => "Ложный пакет Google со сдвигом времени TCP",
            "general SIMPLE FAKE ALT" => "Ложный пакет Google со сдвигом номера TCP",
            "general SIMPLE FAKE ALT2" => "Ложные пакеты со сдвигом времени TCP (Fake)",
            "general FAKE TLS AUTO" => "Два ложных пакета и обратный порядок частей (Legacy)",
            "general FAKE TLS AUTO v2" => "Ложный ClientHello и обратный порядок частей",
            "general FAKE TLS AUTO ALT" => "Ложный ClientHello и FakeDSplit со сдвигом TCP",
            "general FAKE TLS AUTO ALT2" => "Ложный ClientHello и MultiSplit со сдвигом номера TCP",
            "general FAKE TLS AUTO ALT3" => "Ложный ClientHello и MultiSplit со сдвигом времени TCP",
            "general FAKE TLS AUTO ALT4" => "Ложный ClientHello, Сферум для HTTP и MultiDisorder (IP QUIC)",
            "slow split" => "Разделение запроса с паузой 150 мс",
            "slow disorder" => "Обратный порядок частей запроса с паузой 60 мс",
            _ => versioned_description(name)?,
        };
        let args = launch_args_from_preset_text(text);
        let first_profile = args.iter().position(|arg| arg.starts_with("--name="))?;
        let find = |header: &[&str]| {
            args[first_profile..]
                .split(|arg| arg == "--new")
                .find(|block| block.get(..header.len()).is_some_and(|args| args == header))
                .map(|block| &block[header.len()..])
        };
        let (tcp, udp) = if matches!(name, "general ALT14" | "general FAKE TLS AUTO ALT4") {
            let tcp = find(&[
                &format!("--name={name} TCP"),
                "--filter-tcp=80,443",
                "--hostlist=lists/list-general.txt",
            ])?;
            let udp = find(&[
                &format!("--name={name} QUIC"),
                "--filter-udp=443",
                "--hostlist=lists/list-general.txt",
            ])?;
            (tcp, udp)
        } else if name.ends_with("1.10.3 (game filter)") {
            let tcp = find(&[
                "--name=General list TCP",
                "--filter-tcp=80,443",
                "--hostlist=lists/list-general.txt",
            ])?;
            // В «Мои сайты UDP» за QUIC идут другие протоколы и игровые правила.
            let udp = find(&[
                "--name=Мои сайты UDP",
                "--filter-udp=*",
                "--ipset=lists/ipset-all.txt",
                "--payload=quic_initial",
            ])?;
            (tcp, udp.get(..1)?)
        } else if name.ends_with("1.9.9 (game filter)") {
            let tcp = find(&[
                "--name=Мои сайты",
                "--filter-tcp=80,443-65535",
                "--hostlist=lists/other.txt",
                "--payload=all",
            ])?;
            // В 1.9.9 это единственный профиль QUIC с выделенным портом 443.
            let udp = find(&[
                "--name=YouTube · быстрый протокол QUIC",
                "--filter-udp=443",
                "--ipset=lists/ipset-youtube.txt",
                "--payload=all",
            ])?;
            (tcp, udp)
        } else {
            let tcp = find(&["--name=Все сайты (айпи)", "--filter-tcp=80,443-65535"])?;
            let udp = find(&["--name=Все сайты UDP (айпи)", "--filter-udp=443,50000-65535"])?;
            (tcp, udp)
        };
        // Эти три общих TCP-профиля ограничены TLS. Для HTTP берём
        // соответствующий TCP-профиль «Мои сайты» из того же файла.
        let http = match name {
            "general ALT10" | "general FAKE TLS AUTO" | "general FAKE TLS AUTO v2" => find(&[
                "--name=Мои сайты",
                "--filter-tcp=80,443-65535",
                "--ipset=lists/ipset-all.txt",
            ])?,
            _ => tcp,
        };
        Some(Self {
            description,
            http: branch(http, "http_req")?,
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

    pub(super) fn render(&self, index: usize, scope: Scope<'_>) -> String {
        let host_filter = match scope {
            Scope::Site(site) => Some(format!("--hostlist-domains={}", site.domains.join(","))),
            Scope::System { excluded_domains } => (!excluded_domains.is_empty()).then(|| {
                format!("--hostlist-exclude-domains={}", excluded_domains.join(","))
            }),
        };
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
        for (blob, file) in [
            ("tls_google", "tls_clienthello_www_google_com.bin"),
            ("tls_max", "tls_clienthello_max_ru.bin"),
            ("tls_4pda", "tls_clienthello_4pda_to.bin"),
            ("tls_sochi", "tls_clienthello_sochi_park.bin"),
            ("tls_sferum", "tls_clienthello_www_sferum_ru.bin"),
            ("quic_google_alt", "quic_initial_google_com.bin"),
            ("stun_pat", "stun.bin"),
            ("stun2", "stun2.bin"),
        ] {
            if self.tls.contains(blob) || self.http.contains(blob) || self.quic.contains(blob) {
                args.push(format!("--blob={blob}:@bin/{file}"));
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
            if let Some(filter) = &host_filter {
                args.push(filter.clone());
            }
            args.push(actions.clone());
        }
        args.join("\n")
    }
}

// Одинаковые после ограничения веб-трафиком варианты оставляем под одним
// именем: ALT2/6/7 — без версии, ALT11/12 1.9.9 используют один и тот же stun.bin.
fn versioned_description(name: &str) -> Option<&'static str> {
    let name = name.strip_prefix("general ")?;
    if name == "1.10.3 (game filter)" {
        return Some("Разделение запроса с перекрытием 568 байт (MultiSplit)");
    }
    let (family, latest) = match name.strip_suffix(" 1.10.3 (game filter)") {
        Some(family) => (family, true),
        None => (name.strip_suffix(" 1.9.9 (game filter)")?, false),
    };
    Some(match family {
        "ALT1" => "Ложные пакеты Google и разделение запроса (FakeDSplit)",
        "ALT3" => "Подмена хоста с одним ложным именем (HostFakeSplit)",
        "ALT4" => "Сдвиг номера TCP на 1000 и разделение запроса",
        "ALT5" if latest => "Обратный порядок частей запроса (MultiDisorder Legacy)",
        "ALT8" => "Ложный ClientHello со сдвигом номера TCP на 2",
        "ALT9" if latest => "Подмена хоста с TCP MD5 и обновлением времени TCP",
        "ALT9" => "Подмена хоста со сдвигом времени TCP",
        "ALT10" => "Два ложных пакета, включая 4PDA",
        "ALT11" => "Два ложных пакета и перекрытие 664 байта",
        "ALT12" if latest => "Другой шаблон ложного пакета и перекрытие 664 байта",
        "ALT13" if latest => "Ложные пакеты и подмена хоста (HostFakeSplit)",
        "EXP" if latest => "Ложные пакеты и перекрытие 480 байт",
        "FAKE TLS AUTO" => "Ложный ClientHello и обратный порядок частей (Legacy)",
        "FAKE TLS AUTO ALT" => "Ложный ClientHello и разделение с первой позиции (FakeDSplit)",
        "FAKE TLS AUTO ALT2" => "Сдвиг номера TCP и перекрытие 681 байт",
        "FAKE TLS AUTO ALT3" => "Сдвиг времени TCP и перекрытие 681 байт",
        "SIMPLE FAKE" => "Ложные пакеты Google и MAX со сдвигом времени TCP",
        "SIMPLE FAKE ALT" => "Два ложных пакета со сдвигом номера TCP",
        "SIMPLE FAKE ALT2" => "Два ложных пакета со сдвигом времени TCP",
        _ => return None,
    })
}

// --payload и --out-range действуют на следующие действия. Переносим только
// проверенные ветви общих веб-профилей, а не произвольный блок без списков.
fn branch(block: &[String], payload: &str) -> Option<String> {
    let udp = payload == "quic_initial";
    let mut selected = true;
    let mut range = if udp { "--out-range=-n8" } else { "--out-range=-d8" };
    let mut previous_range = None;
    let mut actions = Vec::new();
    let split_fakes = block.iter().any(|arg| arg.contains("http_max:"));
    for arg in block {
        match arg.as_str() {
            "--ipset-exclude=lists/ipset-ru.txt" | "--ipset-exclude=lists/ipset-dns.txt"
            | "--ipset-exclude=lists/ipset-exclude.txt" => (),
            "--out-range=-d8" | "--out-range=-d10" | "--out-range=-n8" => range = arg,
            // В момент SYN ещё нет ни Host, ни SNI. Остаётся только веб-часть ALT5.
            "--payload=all" | "--lua-desync=syndata" => (),
            "--payload=http_req" | "--payload=tls_client_hello" | "--payload=tls_client_hello,http_req"
            | "--payload=quic_initial" => {
                selected = arg.strip_prefix("--payload=")?.split(',').any(|p| p == payload);
            }
            _ => {
                let mut action = arg.strip_prefix("--lua-desync=")?.to_string();
                // В 1.9.9 назначения шаблонов HTTP и TLS отмечены в именах blob.
                if split_fakes && action.starts_with("fake:")
                    && action.contains("http_max:") != (payload == "http_req")
                {
                    continue;
                }
                for (alias, blob) in [
                    ("fake_stun_as_tls", "stun_pat"), ("fake_stun", "stun_pat"),
                    ("tls_stun", "stun_pat"), ("fake_http_max", "tls_max"),
                    ("http_max", "tls_max"), ("tls_zero4", "0x00000000"),
                ] {
                    if let Some(params) = action.strip_prefix(&format!("fake:blob={alias}:")) {
                        action = format!("fake:blob={blob}:{params}");
                        break;
                    }
                }
                if !allowed_action(&action, udp) {
                    return None;
                }
                if selected {
                    if actions.is_empty() {
                        actions.push(format!("--payload={payload}"));
                    }
                    if previous_range != Some(range) {
                        actions.push(range.to_string());
                        previous_range = Some(range);
                    }
                    actions.push(format!("--lua-desync={action}"));
                }
            }
        }
    }
    (!actions.is_empty()).then(|| actions.join("\n"))
}

fn allowed_action(action: &str, udp: bool) -> bool {
    if udp {
        return matches!(action,
            "fake:blob=quic_google:repeats=6"
            | "fake:blob=quic_google:repeats=11"
            | "fake:blob=quic_google_alt:repeats=1"
            | "udplen:increment=32:min=1200:max=1300"
        );
    }
    matches!(action,
        "fake:blob=tls_google:repeats=6:tcp_ts=-600000"
        | "fake:blob=0x00000000:repeats=11:tcp_ack=-66000:tcp_ts_up"
        | "fake:blob=0x00000000:tcp_seq=-10000:tcp_ack=-66000:repeats=11"
        | "fake:blob=0x00000000:tcp_seq=-10000:tcp_ack=-66000:tcp_ts_up:repeats=11"
        | "fake:blob=0x00000000:tcp_seq=-10000:repeats=11"
        | "fake:blob=fake_default_tls:tcp_seq=-10000:repeats=11:tls_mod=rnd,dupsid,sni=www.google.com"
        | "fake:blob=fake_default_tls:tcp_seq=10000000:repeats=8:tls_mod=rnd,dupsid,sni=www.google.com"
        | "fake:blob=fake_default_tls:tcp_seq=2:repeats=6"
        | "fake:blob=fake_default_tls:tcp_seq=2:repeats=8:tls_mod=rnd,dupsid,sni=www.google.com"
        | "fake:blob=fake_default_tls:tcp_seq=2:tcp_ack=-66000:tcp_ts_up:repeats=6"
        | "fake:blob=fake_default_tls:tcp_ts=-600000:repeats=8:tls_mod=rnd,dupsid,sni=www.google.com"
        | "fake:blob=fake_default_tls:tcp_ts=-600000:tls_mod=rnd,dupsid,sni=ya.ru"
        | "fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:repeats=11:tcp_ack=-66000:tcp_ts_up"
        | "fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:repeats=8:tcp_seq=1000"
        | "fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:repeats=8:tcp_seq=2"
        | "fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:repeats=8:tcp_ts=-600000"
        | "fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_ack=-66000:repeats=11"
        | "fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_seq=-10000:tcp_ack=-66000:repeats=11"
        | "fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_seq=-10000:tcp_ack=-66000:tcp_ts_up:repeats=11"
        | "fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_seq=10000000:tcp_ack=-66000:tcp_ts_up:repeats=8"
        | "fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_seq=2:tcp_ack=-66000:tcp_ts_up:repeats=8"
        | "fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_ts=-600000:tcp_ts_up:repeats=8"
        | "fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=ya.ru:tcp_ts=-600000:tcp_ts_up"
        | "fake:blob=stun2:tcp_seq=-10000:tcp_ack=-66000:repeats=3"
        | "fake:blob=stun2:tcp_seq=2:tcp_ack=-66000:tcp_ts_up:repeats=6"
        | "fake:blob=stun2:tcp_ts=-600000:tcp_ts_up:repeats=5"
        | "fake:blob=stun2:tcp_ts=-600000:tcp_ts_up:repeats=6"
        | "fake:blob=stun2:tcp_ts=-600000:tcp_ts_up:repeats=8"
        | "fake:blob=stun_pat:tcp_seq=1000:tcp_ack=-66000:tcp_ts_up:repeats=6"
        | "fake:blob=stun_pat:tcp_ts=-600000:tcp_ts_up:repeats=6"
        | "fake:blob=stun_pat:tcp_ts=-600000:tcp_ts_up:repeats=8"
        | "fake:blob=stun_pat:tcp_ts=-600000:repeats=6"
        | "fake:blob=stun_pat:tcp_ts=-600000:repeats=8"
        | "fake:blob=stun_pat:tcp_seq=1000:repeats=6"
        | "fake:blob=stun_pat:tcp_seq=2:repeats=6"
        | "fake:blob=tls_4pda:repeats=6:tcp_ts=-600000"
        | "fake:blob=tls_4pda:tcp_ts=-600000:repeats=6"
        | "fake:blob=tls_4pda:tcp_ts=-600000:tcp_ts_up:repeats=6"
        | "fake:blob=tls_google:tcp_seq=1000:repeats=6"
        | "fake:blob=tls_google:tcp_seq=1000:tcp_ack=-66000:tcp_ts_up:repeats=6"
        | "fake:blob=tls_google:tcp_seq=2:repeats=6"
        | "fake:blob=tls_google:tcp_seq=2:tcp_ack=-66000:tcp_ts_up:repeats=6"
        | "fake:blob=tls_google:tcp_ts=-600000:repeats=6"
        | "fake:blob=tls_google:tcp_ts=-600000:tcp_ts_up:repeats=6"
        | "fake:blob=tls_max:tcp_seq=-10000:tcp_ack=-66000:tcp_ts_up:repeats=11"
        | "fake:blob=tls_max:tcp_seq=10000000:tcp_ack=-66000:tcp_ts_up:repeats=8"
        | "fake:blob=tls_max:tcp_seq=1000:tcp_ack=-66000:tcp_ts_up:repeats=6"
        | "fake:blob=tls_max:tcp_seq=2:tcp_ack=-66000:tcp_ts_up:repeats=6"
        | "fake:blob=tls_max:tcp_seq=2:tcp_ack=-66000:tcp_ts_up:repeats=8"
        | "fake:blob=tls_max:tcp_ts=-600000:repeats=6"
        | "fake:blob=tls_max:tcp_ts=-600000:repeats=8"
        | "fake:blob=tls_max:tcp_ts=-600000:tcp_ts_up"
        | "fake:blob=tls_max:tcp_ts=-600000:tcp_ts_up:repeats=4"
        | "fake:blob=tls_max:tcp_ts=-600000:tcp_ts_up:repeats=6"
        | "fake:blob=tls_max:tcp_ts=-600000:tcp_ts_up:repeats=8"
        | "fake:blob=tls_max:tcp_seq=-10000:repeats=11"
        | "fake:blob=tls_max:tcp_seq=10000000:repeats=8"
        | "fake:blob=tls_max:tcp_seq=1000:repeats=6"
        | "fake:blob=tls_max:tcp_seq=2:repeats=6"
        | "fake:blob=tls_max:tcp_seq=2:repeats=8"
        | "fake:blob=tls_max:tcp_ts=-600000"
        | "fake:blob=tls_sferum:tcp_seq=-10000:tcp_ack=-66000:repeats=11"
        | "fake:blob=tls_sochi:tcp_seq=-10000:tcp_ack=-66000:repeats=6"
        | "fake:blob=tls_sochi:tcp_ts=-600000:tcp_ts_up:repeats=5"
        | "fakedsplit:pattern=0x00:tcp_ts=-600000:repeats=6"
        | "fakedsplit:pos=1:tcp_seq=2:repeats=8"
        | "fakedsplit:pos=1:tcp_seq=2:tcp_ack=-66000:tcp_ts_up:repeats=8"
        | "fakedsplit:pos=2:pattern=0x00:tcp_ts=-600000:tcp_ts_up:repeats=6"
        | "fakedsplit:pos=2:repeats=8:tcp_seq=2"
        | "hostfakesplit:host=mail.ru:nofake2:tcp_ts=-600000:tcp_ts_up:repeats=5"
        | "hostfakesplit:host=ozon.ru:repeats=4:tcp_ts=-600000:tcp_md5"
        | "hostfakesplit:host=ozon.ru:tcp_ts=-600000:repeats=4"
        | "hostfakesplit:host=ozon.ru:tcp_ts=-600000:tcp_ts_up:tcp_md5:repeats=4"
        | "hostfakesplit:host=ya.ru:nofake2:tcp_ts=-600000:tcp_ts_up"
        | "hostfakesplit:host=ya.ru:tcp_ts=-600000:nofake2"
        | "multidisorder:pos=1,midsld"
        | "multidisorder:pos=1,midsld:tcp_ack=-66000:repeats=11"
        | "multidisorder:pos=2"
        | "multidisorder_legacy:pos=1,midsld"
        | "multidisorder_legacy:pos=1,midsld:repeats=11"
        | "multidisorder_legacy:pos=2"
        | "multisplit:pos=1:seqovl=480:seqovl_pattern=stun2"
        | "multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda"
        | "multisplit:pos=1:seqovl=664:seqovl_pattern=tls_max"
        | "multisplit:pos=2,sniext+1:seqovl=679:seqovl_pattern=tls_google"
        | "multisplit:pos=2:seqovl=681:seqovl_pattern=tls_google:repeats=8"
        | "multisplit:pos=2:seqovl=681:seqovl_pattern=tls_google:repeats=8:tcp_ts=-600000"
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
