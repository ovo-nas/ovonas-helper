//! systemd 服务状态（只读）。
//!
//! 只查询编译期白名单内的单元，且命令形如：
//! `systemctl show -p LoadState,ActiveState,SubState,UnitFileState,Description -- <unit>`。
//! 不接受调用方传入的任意单元名，也不执行 `start/stop/enable` 等写操作，
//! 因此即使 Helper 以 root 运行，这里也没有可被利用的执行面。

use std::process::Command;

use ovonas_common::rpc::{ServiceStatus, ServiceStatusList};

/// 允许查询的单元。第一项是展示名，第二项是 systemd 单元名。
pub const ALLOWED_UNITS: &[(&str, &str)] = &[
    ("ovonas-core", "ovonas-core.service"),
    ("ovonas-helper.socket", "ovonas-helper.socket"),
    ("ovonas-helper", "ovonas-helper.service"),
    ("smbd", "smbd.service"),
    ("nfs-server", "nfs-server.service"),
    ("systemd-networkd", "systemd-networkd.service"),
    ("systemd-resolved", "systemd-resolved.service"),
];

/// `systemctl show` 请求的属性（固定，不接受外部输入）。
const SHOW_PROPERTIES: &str = "Description,LoadState,ActiveState,SubState,UnitFileState";

/// 把调用方给的名字归一化到白名单里的展示名。
#[must_use]
pub fn canonical_unit(name: &str) -> Option<&'static str> {
    let name = name.trim();
    ALLOWED_UNITS
        .iter()
        .find(|(display, unit)| {
            *display == name
                || *unit == name
                || unit
                    .strip_suffix(".service")
                    .is_some_and(|base| base == name)
        })
        .map(|(display, _)| *display)
}

/// 单元名 → systemd 单元名。
fn unit_name(display: &str) -> &'static str {
    ALLOWED_UNITS
        .iter()
        .find(|(candidate, _)| *candidate == display)
        .map_or("ovonas-core.service", |(_, unit)| *unit)
}

/// 查询服务状态。
///
/// `requested` 中的未知名字会被忽略；`None` 表示查询整个白名单。
#[must_use]
pub fn collect(requested: Option<&[String]>) -> ServiceStatusList {
    let units: Vec<&'static str> = match requested {
        Some(names) if !names.is_empty() => {
            let mut selected: Vec<&'static str> = Vec::new();
            for name in names {
                if let Some(display) = canonical_unit(name)
                    && !selected.contains(&display)
                {
                    selected.push(display);
                }
            }
            selected
        }
        _ => ALLOWED_UNITS.iter().map(|(display, _)| *display).collect(),
    };

    ServiceStatusList {
        services: units.into_iter().map(query).collect(),
    }
}

fn query(display: &'static str) -> ServiceStatus {
    let unit = unit_name(display);
    let output = Command::new("systemctl")
        .args(["show", "-p", SHOW_PROPERTIES, "--", unit])
        .output();

    match output {
        Ok(output) if output.status.success() => {
            parse_show(display, &String::from_utf8_lossy(&output.stdout))
        }
        Ok(output) => {
            tracing::warn!(unit, status = ?output.status.code(), "systemctl show 返回非零退出码");
            parse_show(display, &String::from_utf8_lossy(&output.stdout))
        }
        Err(error) => {
            tracing::warn!(unit, %error, "无法执行 systemctl show");
            ServiceStatus {
                unit: display.to_owned(),
                description: None,
                load_state: "unknown".to_owned(),
                active_state: "unknown".to_owned(),
                sub_state: None,
                unit_file_state: None,
                present: false,
            }
        }
    }
}

/// 解析 `systemctl show` 的 `Key=Value` 输出。
#[must_use]
pub fn parse_show(unit: &str, text: &str) -> ServiceStatus {
    let mut description = None;
    let mut load_state = None;
    let mut active_state = None;
    let mut sub_state = None;
    let mut unit_file_state = None;

    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        let value = (!value.is_empty()).then(|| value.to_owned());
        match key {
            "Description" => description = value,
            "LoadState" => load_state = value,
            "ActiveState" => active_state = value,
            "SubState" => sub_state = value,
            "UnitFileState" => unit_file_state = value,
            _ => {}
        }
    }

    let load_state = load_state.unwrap_or_else(|| "unknown".to_owned());
    ServiceStatus {
        unit: unit.to_owned(),
        description,
        present: load_state != "not-found",
        load_state,
        active_state: active_state.unwrap_or_else(|| "unknown".to_owned()),
        sub_state,
        unit_file_state,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SMB: &str = include_str!("../tests/fixtures/systemctl_show_smbd.txt");
    const MISSING: &str = include_str!("../tests/fixtures/systemctl_show_missing.txt");

    #[test]
    fn parses_active_unit() {
        let status = parse_show("smbd", SMB);
        assert_eq!(status.unit, "smbd");
        assert_eq!(status.description.as_deref(), Some("Samba SMB Daemon"));
        assert_eq!(status.load_state, "loaded");
        assert_eq!(status.active_state, "active");
        assert_eq!(status.sub_state.as_deref(), Some("running"));
        assert_eq!(status.unit_file_state.as_deref(), Some("enabled"));
        assert!(status.present);
    }

    #[test]
    fn parses_missing_unit() {
        let status = parse_show("smbd", MISSING);
        assert_eq!(status.load_state, "not-found");
        assert_eq!(status.active_state, "inactive");
        assert!(!status.present);
        assert!(status.unit_file_state.is_none());
    }

    #[test]
    fn whitelist_normalizes_names() {
        assert_eq!(canonical_unit("smbd"), Some("smbd"));
        assert_eq!(canonical_unit("smbd.service"), Some("smbd"));
        assert_eq!(canonical_unit("ovonas-core"), Some("ovonas-core"));
        assert_eq!(canonical_unit("nfs-server.service"), Some("nfs-server"));
        assert_eq!(canonical_unit("sshd"), None);
        assert_eq!(canonical_unit("../../etc/passwd"), None);
    }

    #[test]
    fn unknown_requested_units_are_ignored() {
        let requested = vec!["sshd".to_owned(), "smbd".to_owned()];
        let list = collect(Some(&requested));
        assert_eq!(list.services.len(), 1);
        assert_eq!(list.services[0].unit, "smbd");
    }
}
