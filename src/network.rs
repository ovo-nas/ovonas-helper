//! 网络信息采集（只读）。
//!
//! 接口与地址来自 `getifaddrs(3)`（`nix` 的安全封装，不引入 `unsafe`）；
//! MAC、网关与 DNS 分别读 `/sys/class/net`、`/proc/net/route` 与 `/etc/resolv.conf`。
//! 所有解析函数都是纯函数，可用 fixture 测试。

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use nix::ifaddrs::getifaddrs;
use nix::net::if_::InterfaceFlags;
use ovonas_common::rpc::{InterfaceAddress, NetworkInfo, NetworkInterface};

/// 采集网络快照。
pub fn collect() -> NetworkInfo {
    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|text| text.trim().to_owned())
        .unwrap_or_else(|_| "unknown".to_owned());

    let (default_gateway, gateway_interface) = std::fs::read_to_string("/proc/net/route")
        .ok()
        .and_then(|text| parse_proc_net_route(&text))
        .map_or((None, None), |route| {
            (Some(route.gateway), Some(route.interface))
        });

    let resolv = std::fs::read_to_string("/etc/resolv.conf")
        .map(|text| parse_resolv_conf(&text))
        .unwrap_or_default();

    NetworkInfo {
        hostname,
        interfaces: collect_interfaces(),
        default_gateway,
        gateway_interface,
        dns_servers: resolv.nameservers,
        search_domains: resolv.search,
    }
}

fn collect_interfaces() -> Vec<NetworkInterface> {
    let mut interfaces: BTreeMap<String, NetworkInterface> = BTreeMap::new();

    let Ok(addresses) = getifaddrs() else {
        return Vec::new();
    };

    for entry in addresses {
        let iface = interfaces
            .entry(entry.interface_name.clone())
            .or_insert_with(|| NetworkInterface {
                name: entry.interface_name.clone(),
                mac: read_mac(&entry.interface_name),
                up: false,
                loopback: false,
                addresses: Vec::new(),
            });

        if entry.flags.contains(InterfaceFlags::IFF_UP) {
            iface.up = true;
        }
        if entry.flags.contains(InterfaceFlags::IFF_LOOPBACK) {
            iface.loopback = true;
        }

        let Some(address) = entry.address else {
            continue;
        };
        let netmask = entry.netmask;

        if let Some(sockaddr) = address.as_sockaddr_in() {
            let ip = sockaddr.ip();
            if ip.is_unspecified() {
                continue;
            }
            iface.addresses.push(InterfaceAddress {
                address: ip.to_string(),
                prefix_len: netmask
                    .and_then(|mask| mask.as_sockaddr_in().map(|mask| u32::from(mask.ip())))
                    .map_or(32, |mask| mask.count_ones().try_into().unwrap_or(32)),
                family: "ipv4".to_owned(),
            });
        } else if let Some(sockaddr) = address.as_sockaddr_in6() {
            let ip = sockaddr.ip();
            if ip.is_unspecified() {
                continue;
            }
            iface.addresses.push(InterfaceAddress {
                address: ip.to_string(),
                prefix_len: netmask
                    .and_then(|mask| mask.as_sockaddr_in6().map(|mask| u128::from(mask.ip())))
                    .map_or(128, |mask| mask.count_ones().try_into().unwrap_or(128)),
                family: "ipv6".to_owned(),
            });
        }
    }

    interfaces.into_values().collect()
}

/// MAC 地址来自 sysfs；不存在时返回 `None`（虚拟接口没有 MAC）。
fn read_mac(interface: &str) -> Option<String> {
    let text = std::fs::read_to_string(format!("/sys/class/net/{interface}/address")).ok()?;
    let mac = text.trim();
    if mac.is_empty() || mac == "00:00:00:00:00:00" {
        None
    } else {
        Some(mac.to_owned())
    }
}

/// 默认路由。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultRoute {
    pub interface: String,
    pub gateway: String,
}

/// 解析 `/proc/net/route`，返回 metric 最小的默认路由。
#[must_use]
pub fn parse_proc_net_route(text: &str) -> Option<DefaultRoute> {
    let mut best: Option<(u64, DefaultRoute)> = None;

    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            continue;
        }
        let interface = fields[0];
        let destination = fields[1];
        let gateway = fields[2];
        let flags = u64::from_str_radix(fields[3], 16).unwrap_or(0);
        let metric = fields[6].parse::<u64>().unwrap_or(u64::MAX);
        let mask = fields[7];

        // RTF_UP (0x1) + RTF_GATEWAY (0x2)
        if destination != "00000000" || mask != "00000000" || flags & 0x3 != 0x3 {
            continue;
        }
        let Some(gateway) = hex_to_ipv4(gateway) else {
            continue;
        };

        let route = DefaultRoute {
            interface: interface.to_owned(),
            gateway: gateway.to_string(),
        };
        if best
            .as_ref()
            .is_none_or(|(best_metric, _)| metric < *best_metric)
        {
            best = Some((metric, route));
        }
    }

    best.map(|(_, route)| route)
}

/// `/proc/net/route` 的地址是**小端**十六进制（`0101A8C0` → `192.168.1.1`）。
#[must_use]
pub fn hex_to_ipv4(value: &str) -> Option<Ipv4Addr> {
    let raw = u32::from_str_radix(value, 16).ok()?;
    Some(Ipv4Addr::from(raw.to_le_bytes()))
}

/// `/etc/resolv.conf` 解析结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvConf {
    pub nameservers: Vec<String>,
    pub search: Vec<String>,
}

/// 解析 `nameserver` 与 `search`（兼容 `domain` 单域名写法）。
#[must_use]
pub fn parse_resolv_conf(text: &str) -> ResolvConf {
    let mut result = ResolvConf::default();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        let mut fields = line.split_whitespace();
        match fields.next() {
            Some("nameserver") => {
                if let Some(value) = fields.next() {
                    let value = value.to_owned();
                    if !result.nameservers.contains(&value) {
                        result.nameservers.push(value);
                    }
                }
            }
            Some("search") => {
                for value in fields {
                    let value = value.to_owned();
                    if !result.search.contains(&value) {
                        result.search.push(value);
                    }
                }
            }
            Some("domain") => {
                if let Some(value) = fields.next() {
                    let value = value.to_owned();
                    if !result.search.contains(&value) {
                        result.search.push(value);
                    }
                }
            }
            _ => {}
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTE: &str = include_str!("../tests/fixtures/route.txt");
    const RESOLV: &str = include_str!("../tests/fixtures/resolv.conf");

    #[test]
    fn parses_default_route_and_gateway() {
        let route = parse_proc_net_route(ROUTE).expect("应找到默认路由");
        assert_eq!(route.interface, "eth0");
        assert_eq!(route.gateway, "192.168.1.1");
    }

    #[test]
    fn hex_gateway_is_little_endian() {
        assert_eq!(hex_to_ipv4("0101A8C0"), Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(hex_to_ipv4("00000000"), Some(Ipv4Addr::UNSPECIFIED));
        assert_eq!(hex_to_ipv4("zzz"), None);
    }

    #[test]
    fn route_without_gateway_flag_is_ignored() {
        let text = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
                    eth0\t00000000\t0101A8C0\t0001\t0\t0\t100\t00000000\n";
        assert!(parse_proc_net_route(text).is_none());
    }

    #[test]
    fn parses_resolv_conf() {
        let resolv = parse_resolv_conf(RESOLV);
        assert_eq!(
            resolv.nameservers,
            vec!["1.1.1.1".to_owned(), "2606:4700:4700::1111".to_owned()]
        );
        assert_eq!(
            resolv.search,
            vec!["lan.example".to_owned(), "home.arpa".to_owned()]
        );
    }
}
