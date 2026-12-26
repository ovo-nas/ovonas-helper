//! 网络信息采集与配置快照（Helper 只读视图）。
//!
//! 接口与地址来自 `getifaddrs(3)`；MAC、MTU、速率/双工与 MTU 来自
//! `/sys/class/net`；网关来自 `/proc/net/route` 与 `/proc/net/ipv6_route`；
//! DNS 来自 `/etc/resolv.conf`；持久化配置读取 `/etc/ovonas/network.json`。
//! 所有解析函数都是纯函数，可用 fixture 测试。

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use nix::ifaddrs::getifaddrs;
use nix::net::if_::InterfaceFlags;
use ovonas_common::rpc::{
    InterfaceAddress, NetworkConfig, NetworkDnsConfig, NetworkGateway, NetworkInfo,
    NetworkInterface, NetworkInterfaceConfig,
};

use crate::network_config::{NetworkSettings, load_state, pending_change};

/// 采集网络快照（使用默认路径）。
pub fn collect() -> NetworkInfo {
    collect_with(&NetworkSettings::default())
}

/// 采集网络快照并附加当前配置/待确认变更。
pub fn collect_with(settings: &NetworkSettings) -> NetworkInfo {
    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|text| text.trim().to_owned())
        .unwrap_or_else(|_| "unknown".to_owned());

    let interfaces = collect_interfaces();
    let routes = std::fs::read_to_string("/proc/net/route")
        .map(|text| parse_proc_net_routes(&text))
        .unwrap_or_default();
    let routes6 = std::fs::read_to_string("/proc/net/ipv6_route")
        .map(|text| parse_proc_ipv6_routes(&text))
        .unwrap_or_default();
    let mut gateways = routes.clone();
    gateways.extend(routes6);
    gateways.sort_by(|left, right| {
        left.metric
            .cmp(&right.metric)
            .then_with(|| left.interface.cmp(&right.interface))
            .then_with(|| left.gateway.cmp(&right.gateway))
    });

    let (default_gateway, gateway_interface) = routes.first().map_or((None, None), |route| {
        (Some(route.gateway.clone()), Some(route.interface.clone()))
    });

    let resolv = std::fs::read_to_string("/etc/resolv.conf")
        .map(|text| parse_resolv_conf(&text))
        .unwrap_or_default();

    let config = load_state(settings).unwrap_or_else(|| detect_config(&interfaces));
    let pending = pending_change(settings);
    let dns_encryption = config.dns.encryption.clone();
    NetworkInfo {
        hostname,
        interfaces,
        default_gateway,
        gateway_interface,
        dns_servers: resolv.nameservers,
        search_domains: resolv.search,
        gateways,
        dns_over_tls: dns_encryption == "dot",
        dns_encryption,
        performance_mode: config.performance_mode.clone(),
        config,
        pending_change: pending,
    }
}

/// 未找到 `network.json` 时，按当前运行状态生成一份可编辑的初始配置。
///
/// 初始不写静态网关：保留 DHCP/RA 下发的默认路由，避免首次应用 MTU 等改动时
/// 意外替换当前默认网关；界面仍会展示实时探测到的网关。
fn detect_config(interfaces: &[NetworkInterface]) -> NetworkConfig {
    let config_interfaces: Vec<NetworkInterfaceConfig> = interfaces
        .iter()
        .filter(|iface| !iface.loopback)
        .map(|iface| {
            let has_v6 = iface
                .addresses
                .iter()
                .any(|addr| addr.family == "ipv6" && !addr.address.starts_with("fe80:"));
            NetworkInterfaceConfig {
                name: iface.name.clone(),
                mtu: iface.mtu.unwrap_or(1500),
                ipv4_mode: "dhcp".to_owned(),
                ipv4_addresses: Vec::new(),
                ipv6_mode: if has_v6 || iface.up {
                    "dhcp"
                } else {
                    "disabled"
                }
                .to_owned(),
                ipv6_addresses: Vec::new(),
            }
        })
        .collect();
    NetworkConfig {
        interfaces: config_interfaces,
        gateways: Vec::new(),
        dns: NetworkDnsConfig::default(),
        performance_mode: "balanced".to_owned(),
    }
}

/// 采集物理/虚拟接口（不含地址过滤，loopback 也保留用于展示）。
pub(crate) fn collect_interfaces() -> Vec<NetworkInterface> {
    let mut interfaces: BTreeMap<String, NetworkInterface> = BTreeMap::new();

    let Ok(addresses) = getifaddrs() else {
        return Vec::new();
    };

    for entry in addresses {
        let name = entry.interface_name.clone();
        let iface = interfaces
            .entry(name.clone())
            .or_insert_with(|| NetworkInterface {
                name: name.clone(),
                mac: read_mac(&name),
                up: false,
                loopback: false,
                addresses: Vec::new(),
                mtu: read_u32(&format!("/sys/class/net/{name}/mtu")),
                speed_mbps: read_speed(&name),
                duplex: read_duplex(&name),
                oper_state: read_trim(&format!("/sys/class/net/{name}/operstate"))
                    .unwrap_or_else(|| "unknown".to_owned()),
                carrier: read_carrier(&name),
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
            let item = InterfaceAddress {
                address: ip.to_string(),
                prefix_len: netmask
                    .and_then(|mask| mask.as_sockaddr_in().map(|mask| u32::from(mask.ip())))
                    .map_or(32, |mask| mask.count_ones().try_into().unwrap_or(32)),
                family: "ipv4".to_owned(),
            };
            if !iface.addresses.contains(&item) {
                iface.addresses.push(item);
            }
        } else if let Some(sockaddr) = address.as_sockaddr_in6() {
            let ip = sockaddr.ip();
            if ip.is_unspecified() {
                continue;
            }
            let item = InterfaceAddress {
                address: ip.to_string(),
                prefix_len: netmask
                    .and_then(|mask| mask.as_sockaddr_in6().map(|mask| u128::from(mask.ip())))
                    .map_or(128, |mask| mask.count_ones().try_into().unwrap_or(128)),
                family: "ipv6".to_owned(),
            };
            if !iface.addresses.contains(&item) {
                iface.addresses.push(item);
            }
        }
    }

    interfaces.into_values().collect()
}

fn read_trim(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

fn read_u32(path: &str) -> Option<u32> {
    read_trim(path)?.parse::<u32>().ok()
}

/// 速率来自 sysfs；虚拟网卡通常返回 `-1`，此时不展示虚假速率。
fn read_speed(interface: &str) -> Option<u32> {
    let raw = read_trim(&format!("/sys/class/net/{interface}/speed"))?;
    let value = raw.parse::<i64>().ok()?;
    u32::try_from(value).ok().filter(|value| *value > 0)
}

fn read_duplex(interface: &str) -> Option<String> {
    let value = read_trim(&format!("/sys/class/net/{interface}/duplex"))?;
    if value == "full" || value == "half" {
        Some(value)
    } else {
        None
    }
}

fn read_carrier(interface: &str) -> Option<bool> {
    match read_trim(&format!("/sys/class/net/{interface}/carrier"))?.as_str() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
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

/// 解析 `/proc/net/route`，返回全部默认路由（按 metric 升序）。
#[must_use]
pub fn parse_proc_net_routes(text: &str) -> Vec<NetworkGateway> {
    let mut routes = Vec::new();

    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            continue;
        }
        let interface = fields[0];
        let destination = fields[1];
        let gateway = fields[2];
        let flags = u64::from_str_radix(fields[3], 16).unwrap_or(0);
        let metric = fields[6].parse::<u32>().unwrap_or(u32::MAX);
        let mask = fields[7];

        // RTF_UP (0x1) + RTF_GATEWAY (0x2)
        if destination != "00000000" || mask != "00000000" || flags & 0x3 != 0x3 {
            continue;
        }
        let Some(gateway) = hex_to_ipv4(gateway) else {
            continue;
        };
        routes.push(NetworkGateway {
            interface: interface.to_owned(),
            family: "ipv4".to_owned(),
            gateway: gateway.to_string(),
            metric,
        });
    }
    routes.sort_by(|left, right| {
        left.metric
            .cmp(&right.metric)
            .then_with(|| left.interface.cmp(&right.interface))
    });
    routes
}

/// 解析 `/proc/net/route`，返回 metric 最小的默认路由（兼容旧测试）。
#[must_use]
pub fn parse_proc_net_route(text: &str) -> Option<DefaultRoute> {
    parse_proc_net_routes(text)
        .into_iter()
        .next()
        .map(|route| DefaultRoute {
            interface: route.interface,
            gateway: route.gateway,
        })
}

/// 解析 `/proc/net/ipv6_route` 的默认路由。
#[must_use]
pub fn parse_proc_ipv6_routes(text: &str) -> Vec<NetworkGateway> {
    let mut routes = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        // 格式：dest(32hex) plen(2hex) src(32hex) plen(2hex) next_hop(32hex) metric(8hex) ref use flags iface
        let destination = fields[0];
        let prefix = fields[1];
        let next_hop = fields[4];
        if destination != "00000000000000000000000000000000"
            || prefix != "00"
            || next_hop == "00000000000000000000000000000000"
        {
            continue;
        }
        let Some(gateway) = hex_to_ipv6(next_hop) else {
            continue;
        };
        let metric = u32::from_str_radix(fields[5], 16).unwrap_or(1024);
        routes.push(NetworkGateway {
            interface: fields[9].to_owned(),
            family: "ipv6".to_owned(),
            gateway: gateway.to_string(),
            metric,
        });
    }
    routes.sort_by(|left, right| {
        left.metric
            .cmp(&right.metric)
            .then_with(|| left.interface.cmp(&right.interface))
    });
    routes
}

fn hex_to_ipv6(value: &str) -> Option<Ipv6Addr> {
    if value.len() != 32 || !value.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (index, chunk) in value.as_bytes().chunks_exact(2).enumerate() {
        let text = std::str::from_utf8(chunk).ok()?;
        bytes[index] = u8::from_str_radix(text, 16).ok()?;
    }
    Some(Ipv6Addr::from(bytes))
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
    fn parses_multiple_gateways_with_metrics() {
        let text = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
                    eth0\t00000000\t0101A8C0\t0003\t0\t0\t200\t00000000\n\
                    eth1\t00000000\t0101A8C1\t0003\t0\t0\t100\t00000000\n";
        let routes = parse_proc_net_routes(text);
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].interface, "eth1");
        assert_eq!(routes[0].metric, 100);
        assert_eq!(routes[1].interface, "eth0");
        assert_eq!(routes[1].gateway, "192.168.1.1");
    }

    #[test]
    fn parses_ipv6_default_routes() {
        let text = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000002 00000400 00000001 00000000 00000003 eth0\n";
        let routes = parse_proc_ipv6_routes(text);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].gateway, "fe80::2");
        assert_eq!(routes[0].family, "ipv6");
        assert_eq!(routes[0].metric, 1024);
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
