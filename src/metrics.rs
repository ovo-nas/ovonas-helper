//! 系统指标采集（只读 `/proc`）。
//!
//! 解析函数全部是纯函数，便于用固定 fixture 做单元测试；只有 [`collect`] 会碰真实文件。
//! CPU 使用率需要两次 `/proc/stat` 采样，窗口由调用方给出并夹在 50..=1000ms，
//! 避免 Core 传一个巨大值把 Helper 请求挂住。

use std::time::Duration;

use chrono::Utc;
use ovonas_common::rpc::{
    CpuMetrics, DiskStats, MemoryMetrics, NetworkCounters, SwapMetrics, SystemMetrics,
};

/// 默认采样窗口。
const DEFAULT_SAMPLE_MILLIS: u64 = 200;
/// 采样窗口下限（太短会让噪声主导结果）。
const MIN_SAMPLE_MILLIS: u64 = 50;
/// 采样窗口上限（RPC 超时通常在 10 秒，这里保持宽裕）。
const MAX_SAMPLE_MILLIS: u64 = 1_000;

/// 采集一次指标快照。
pub fn collect(sample_millis: Option<u64>) -> SystemMetrics {
    let window = sample_millis
        .unwrap_or(DEFAULT_SAMPLE_MILLIS)
        .clamp(MIN_SAMPLE_MILLIS, MAX_SAMPLE_MILLIS);

    let first = read_trim("/proc/stat").and_then(|text| parse_proc_stat(&text));
    if window > 0 && first.is_some() {
        std::thread::sleep(Duration::from_millis(window));
    }
    let second = read_trim("/proc/stat").and_then(|text| parse_proc_stat(&text));

    let cpu = cpu_metrics(first, second);
    let memory = read_trim("/proc/meminfo")
        .map(|text| memory_metrics(&text))
        .unwrap_or_else(|| memory_metrics(""));
    let swap = read_trim("/proc/meminfo")
        .map(|text| swap_metrics(&text))
        .unwrap_or_else(|| swap_metrics(""));

    SystemMetrics {
        sampled_at: Utc::now(),
        uptime_secs: read_trim("/proc/uptime")
            .and_then(|text| text.split_whitespace().next()?.parse::<f64>().ok())
            .map_or(0, |value| value as u64),
        load_average: read_trim("/proc/loadavg")
            .map(|text| parse_load_average(&text))
            .unwrap_or([0.0; 3]),
        cpu,
        memory,
        swap,
        network: read_trim("/proc/net/dev")
            .map(|text| parse_proc_net_dev(&text))
            .unwrap_or_default(),
        disks: read_trim("/proc/diskstats")
            .map(|text| parse_diskstats(&text))
            .unwrap_or_default()
            .into_iter()
            .filter(|disk| is_whole_disk(&disk.device))
            .collect(),
    }
}

fn read_trim(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

/// `/proc/stat` 里第一行 `cpu` 的累计计数。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuTimes {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
}

impl CpuTimes {
    /// 总时间（不含 guest：guest 已计入 user/nice，重复相加会虚增分母）。
    #[must_use]
    pub fn total(self) -> u64 {
        self.user
            .saturating_add(self.nice)
            .saturating_add(self.system)
            .saturating_add(self.idle)
            .saturating_add(self.iowait)
            .saturating_add(self.irq)
            .saturating_add(self.softirq)
            .saturating_add(self.steal)
    }

    /// 空闲时间（idle + iowait）。
    #[must_use]
    pub fn idle_total(self) -> u64 {
        self.idle.saturating_add(self.iowait)
    }
}

/// 解析 `/proc/stat` 的聚合 `cpu` 行。
#[must_use]
pub fn parse_proc_stat(text: &str) -> Option<CpuTimes> {
    let line = text.lines().find(|line| line.starts_with("cpu "))?;
    let mut fields = line.split_whitespace();
    // 跳过 `cpu` 标签。
    fields.next()?;
    let mut values = [0_u64; 8];
    for (slot, raw) in values.iter_mut().zip(fields) {
        *slot = raw.parse().unwrap_or(0);
    }
    Some(CpuTimes {
        user: values[0],
        nice: values[1],
        system: values[2],
        idle: values[3],
        iowait: values[4],
        irq: values[5],
        softirq: values[6],
        steal: values[7],
    })
}

/// 根据两次采样计算使用率；任一次缺失或分母为 0 时返回 0。
#[must_use]
pub fn cpu_metrics(first: Option<CpuTimes>, second: Option<CpuTimes>) -> CpuMetrics {
    let cores = std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(1)
        .try_into()
        .unwrap_or(u32::MAX);

    let (Some(first), Some(second)) = (first, second) else {
        return CpuMetrics {
            cores,
            usage_percent: 0.0,
            user_percent: 0.0,
            system_percent: 0.0,
            iowait_percent: 0.0,
        };
    };

    let delta = |later: u64, earlier: u64| later.saturating_sub(earlier) as f64;
    let total = delta(second.total(), first.total());
    if total <= 0.0 {
        return CpuMetrics {
            cores,
            usage_percent: 0.0,
            user_percent: 0.0,
            system_percent: 0.0,
            iowait_percent: 0.0,
        };
    }

    let idle = delta(second.idle_total(), first.idle_total());
    let user = delta(
        second.user.saturating_add(second.nice),
        first.user.saturating_add(first.nice),
    );
    let system = delta(
        second
            .system
            .saturating_add(second.irq)
            .saturating_add(second.softirq),
        first
            .system
            .saturating_add(first.irq)
            .saturating_add(first.softirq),
    );
    let iowait = delta(second.iowait, first.iowait);

    let percent = |value: f64| round1((value / total * 100.0).clamp(0.0, 100.0));
    CpuMetrics {
        cores,
        usage_percent: percent(total - idle),
        user_percent: percent(user),
        system_percent: percent(system),
        iowait_percent: percent(iowait),
    }
}

/// 解析 `/proc/meminfo` 的键值（单位 KiB）。
#[must_use]
pub fn meminfo_value(text: &str, key: &str) -> Option<u64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            let rest = rest.trim_start_matches(':').trim();
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

/// 内存使用率；`MemAvailable` 缺失时退回 `MemFree`。
#[must_use]
pub fn memory_metrics(text: &str) -> MemoryMetrics {
    let total = meminfo_value(text, "MemTotal").unwrap_or(0);
    let available = meminfo_value(text, "MemAvailable")
        .or_else(|| meminfo_value(text, "MemFree"))
        .unwrap_or(0);
    let used = total.saturating_sub(available);
    let used_percent = if total == 0 {
        0.0
    } else {
        round1(used as f64 / total as f64 * 100.0)
    };
    MemoryMetrics {
        total_kib: total,
        available_kib: available.min(total),
        used_kib: used,
        used_percent,
    }
}

/// Swap 使用量。
#[must_use]
pub fn swap_metrics(text: &str) -> SwapMetrics {
    let total = meminfo_value(text, "SwapTotal").unwrap_or(0);
    let free = meminfo_value(text, "SwapFree").unwrap_or(0).min(total);
    SwapMetrics {
        total_kib: total,
        free_kib: free,
        used_kib: total.saturating_sub(free),
    }
}

/// 解析 `/proc/loadavg` 的前三个字段。
#[must_use]
pub fn parse_load_average(text: &str) -> [f64; 3] {
    let mut load = [0.0_f64; 3];
    for (slot, value) in load.iter_mut().zip(text.split_whitespace()) {
        *slot = value.parse().unwrap_or(0.0);
    }
    load
}

/// 解析 `/proc/net/dev`（跳过两行表头）。
#[must_use]
pub fn parse_proc_net_dev(text: &str) -> Vec<NetworkCounters> {
    let mut result = Vec::new();
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        let fields: Vec<u64> = rest
            .split_whitespace()
            .map(|value| value.parse().unwrap_or(0))
            .collect();
        if fields.len() < 16 {
            continue;
        }
        result.push(NetworkCounters {
            interface: name.to_owned(),
            rx_bytes: fields[0],
            rx_packets: fields[1],
            rx_errors: fields[2],
            tx_bytes: fields[8],
            tx_packets: fields[9],
            tx_errors: fields[10],
        });
    }
    result
}

/// 解析 `/proc/diskstats`。字段位置见 `Documentation/admin-guide/iostats.rst`。
#[must_use]
pub fn parse_diskstats(text: &str) -> Vec<DiskStats> {
    let mut result = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 14 {
            continue;
        }
        // major minor name reads reads_merged sectors_read time_reading
        // writes writes_merged sectors_written time_writing io_in_progress ...
        result.push(DiskStats {
            device: fields[2].to_owned(),
            reads_completed: fields[3].parse().unwrap_or(0),
            read_sectors: fields[5].parse().unwrap_or(0),
            writes_completed: fields[7].parse().unwrap_or(0),
            write_sectors: fields[9].parse().unwrap_or(0),
            io_in_progress: fields[11].parse().unwrap_or(0),
        });
    }
    result
}

/// 只保留整盘设备：`/sys/block/<name>` 存在即认为是整盘。
///
/// `/proc/diskstats` 同时包含分区（如 `sda1`、`nvme0n1p1`），前端展示每块盘的
/// 累计 I/O 时不应把分区重复计算。无法判断时保守地排除。
#[must_use]
pub fn is_whole_disk(name: &str) -> bool {
    std::path::Path::new("/sys/block").join(name).is_dir()
}

fn round1(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROC_STAT: &str = include_str!("../tests/fixtures/proc_stat.txt");
    const MEMINFO: &str = include_str!("../tests/fixtures/meminfo.txt");
    const NET_DEV: &str = include_str!("../tests/fixtures/proc_net_dev.txt");
    const DISKSTATS: &str = include_str!("../tests/fixtures/diskstats.txt");

    #[test]
    fn parses_proc_stat_aggregate_line() {
        let times = parse_proc_stat(PROC_STAT).expect("应解析 cpu 行");
        assert_eq!(times.user, 1000);
        assert_eq!(times.system, 300);
        assert_eq!(times.idle, 8000);
        assert_eq!(times.iowait, 100);
        // 1000 + 0 + 300 + 8000 + 100 + 50 + 20 + 0
        assert_eq!(times.total(), 9470);
        assert_eq!(times.idle_total(), 8100);
    }

    #[test]
    fn computes_cpu_usage_from_two_samples() {
        let first = CpuTimes {
            user: 100,
            system: 100,
            idle: 800,
            ..CpuTimes::default()
        };
        let second = CpuTimes {
            user: 200,
            system: 150,
            idle: 850,
            ..CpuTimes::default()
        };
        let metrics = cpu_metrics(Some(first), Some(second));
        // 总增量 200，空闲增量 50 → 使用率 75%。
        assert!((metrics.usage_percent - 75.0).abs() < f64::EPSILON);
        assert!((metrics.user_percent - 50.0).abs() < f64::EPSILON);
        assert!((metrics.system_percent - 25.0).abs() < f64::EPSILON);
        assert!((metrics.iowait_percent - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn missing_sample_reports_zero_not_nan() {
        let metrics = cpu_metrics(None, None);
        assert_eq!(metrics.usage_percent, 0.0);
        assert!(metrics.cores >= 1);

        // 两次采样完全相同（分母为 0）也不能出现 NaN。
        let same = CpuTimes {
            user: 1,
            idle: 1,
            ..CpuTimes::default()
        };
        assert_eq!(cpu_metrics(Some(same), Some(same)).usage_percent, 0.0);
    }

    #[test]
    fn parses_memory_and_swap() {
        let memory = memory_metrics(MEMINFO);
        assert_eq!(memory.total_kib, 16_000_000);
        assert_eq!(memory.available_kib, 6_000_000);
        assert_eq!(memory.used_kib, 10_000_000);
        assert!((memory.used_percent - 62.5).abs() < f64::EPSILON);

        let swap = swap_metrics(MEMINFO);
        assert_eq!(swap.total_kib, 2_000_000);
        assert_eq!(swap.free_kib, 1_500_000);
        assert_eq!(swap.used_kib, 500_000);
    }

    #[test]
    fn parses_network_counters() {
        let counters = parse_proc_net_dev(NET_DEV);
        assert_eq!(counters.len(), 2);
        let eth0 = &counters[0];
        assert_eq!(eth0.interface, "eth0");
        assert_eq!(eth0.rx_bytes, 123_456);
        assert_eq!(eth0.tx_bytes, 654_321);
        assert_eq!(eth0.rx_packets, 1_000);
        assert_eq!(eth0.tx_errors, 2);
        let lo = &counters[1];
        assert_eq!(lo.interface, "lo");
    }

    #[test]
    fn parses_diskstats_and_keeps_partitions_out_of_collect() {
        let disks = parse_diskstats(DISKSTATS);
        assert_eq!(disks.len(), 2);
        assert_eq!(disks[0].device, "sda");
        assert_eq!(disks[0].reads_completed, 1_500);
        assert_eq!(disks[0].write_sectors, 900_000);
        assert_eq!(disks[0].io_in_progress, 1);
        assert_eq!(disks[1].device, "nvme0n1");
        assert_eq!(disks[1].writes_completed, 42);
    }

    #[test]
    fn load_average_parses_and_tolerates_short_input() {
        assert_eq!(
            parse_load_average("0.50 0.25 0.10 1/100 123"),
            [0.5, 0.25, 0.1]
        );
        assert_eq!(parse_load_average(""), [0.0; 3]);
    }
}
