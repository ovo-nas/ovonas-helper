//! 系统信息采集：只读 `/proc`、`/etc/os-release` 与 `/proc/self`，不执行外部命令。
//!
//! 这些信息同时用于 `/api/v1/system/info` 与 Helper 的 `GetSystemInfo`。

use std::os::unix::fs::MetadataExt;

use ovonas_common::rpc::SystemInfo;

/// 采集系统信息。任何单项读取失败都降级为空值，不影响整体返回。
pub fn collect() -> SystemInfo {
    let os_release = read_os_release();

    SystemInfo {
        hostname: read_trim("/proc/sys/kernel/hostname").unwrap_or_else(|| "unknown".to_owned()),
        os_name: os_release.name.unwrap_or_else(|| "Linux".to_owned()),
        os_version: os_release.version.unwrap_or_else(|| "unknown".to_owned()),
        kernel: read_trim("/proc/sys/kernel/osrelease").unwrap_or_else(|| "unknown".to_owned()),
        arch: std::env::consts::ARCH.to_owned(),
        cpu_count: std::thread::available_parallelism()
            .map(|value| value.get())
            .unwrap_or(1)
            .try_into()
            .unwrap_or(u32::MAX),
        memory_total_kib: meminfo("MemTotal"),
        memory_available_kib: meminfo("MemAvailable"),
        uptime_secs: uptime_secs(),
        load_average: load_average(),
        ovonas_version: ovonas_common::VERSION.to_owned(),
        helper_privileged: euid() == 0,
    }
}

fn read_trim(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

struct OsRelease {
    name: Option<String>,
    version: Option<String>,
}

fn read_os_release() -> OsRelease {
    let text = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let mut name = None;
    let mut version = None;

    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim_matches('"').to_owned();
        match key {
            "PRETTY_NAME" | "NAME" => name = Some(value),
            "VERSION" | "VERSION_ID" => version = Some(value),
            _ => {}
        }
    }

    OsRelease { name, version }
}

fn meminfo(key: &str) -> u64 {
    let Ok(text) = std::fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            let rest = rest.trim_start_matches(':').trim();
            return rest
                .split_whitespace()
                .next()
                .and_then(|value| value.parse().ok())
                .unwrap_or(0);
        }
    }
    0
}

fn uptime_secs() -> u64 {
    read_trim("/proc/uptime")
        .and_then(|text| text.split_whitespace().next().map(ToOwned::to_owned))
        .and_then(|value| value.parse::<f64>().ok())
        .map_or(0, |value| value as u64)
}

fn load_average() -> [f64; 3] {
    let mut load = [0.0_f64; 3];
    if let Some(text) = read_trim("/proc/loadavg") {
        for (slot, value) in load.iter_mut().zip(text.split_whitespace()) {
            *slot = value.parse().unwrap_or(0.0);
        }
    }
    load
}

/// `/proc/self` 的所有者 uid 即当前进程的 euid（避免引入 `unsafe` 的 `geteuid`）。
fn euid() -> u32 {
    std::fs::metadata("/proc/self")
        .map(|meta| meta.uid())
        .unwrap_or(u32::MAX)
}
