use std::net::{IpAddr, Ipv4Addr};

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Lan {
    pub name: String,
    pub ip: Ipv4Addr,
    prefix: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone_ip: Option<Ipv4Addr>,
    #[serde(skip)]
    index: Option<u32>,
}

impl Lan {
    fn accepts(&self, local: IpAddr, peer: IpAddr) -> bool {
        let IpAddr::V4(peer) = peer else { return false };
        local == self.ip
            && peer.is_private()
            && (Some(peer) == self.phone_ip
                || u32::from(peer) >> (32 - self.prefix) == u32::from(self.ip) >> (32 - self.prefix))
    }
}

pub fn allows(lan: Option<&Lan>, local: IpAddr, peer: IpAddr) -> bool {
    (local.is_loopback() && peer.is_loopback()) || lan.is_some_and(|net| net.accepts(local, peer))
}

pub async fn interfaces() -> Result<Vec<Lan>, String> {
    let adapters = tokio::task::spawn_blocking(if_addrs::get_if_addrs)
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| format!("Не удалось получить сетевые адреса: {error}"))?;
    Ok(adapters
        .into_iter()
        .filter(|a| a.is_oper_up() && !a.is_p2p())
        .filter_map(|a| {
            let if_addrs::IfAddr::V4(addr) = a.addr else {
                return None;
            };
            (addr.ip.is_private() && (1..=30).contains(&addr.prefixlen)).then_some(Lan {
                name: a.name,
                ip: addr.ip,
                prefix: addr.prefixlen,
                phone_ip: None,
                index: a.index,
            })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_only_accepts_loopback_and_the_selected_private_subnet() {
        let mut lan = Lan {
            name: "Ethernet".into(),
            ip: Ipv4Addr::new(192, 168, 1, 150),
            prefix: 25,
            phone_ip: None,
            index: Some(5),
        };
        let local = IpAddr::V4(lan.ip);
        let phone = "192.168.1.201".parse().unwrap();
        let pc = "127.0.0.1".parse().unwrap();
        assert!(allows(Some(&lan), pc, pc));
        assert!(allows(Some(&lan), local, phone));
        assert!(!allows(None, local, phone));
        assert!(!allows(Some(&lan), pc, phone));
        assert!(!allows(Some(&lan), "192.168.1.151".parse().unwrap(), phone));
        for ip in ["192.168.1.5", "192.168.2.201", "203.0.113.1", "::1"] {
            assert!(!allows(Some(&lan), local, ip.parse().unwrap()));
        }
        let routed = "192.168.2.201".parse::<Ipv4Addr>().unwrap();
        lan.phone_ip = Some(routed);
        assert!(allows(Some(&lan), local, routed.into()));
        assert!(!allows(Some(&lan), pc, routed.into()));
        assert!(!allows(Some(&lan), local, "192.168.2.202".parse().unwrap()));
        lan.phone_ip = Some("203.0.113.1".parse().unwrap());
        assert!(!allows(Some(&lan), local, "203.0.113.1".parse().unwrap()));
    }
}
