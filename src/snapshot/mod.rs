use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::config::PrivacyMode;
use crate::core::model::{
    AccessRequirement, Availability, Confidence, DataPoint, DataSource, DiskMetrics, LogBundle,
    Provenance, SoftwareMetrics, StorageConsumersSummary, SystemInfo,
};
use crate::logs::LogQuery;
use crate::providers::Collector;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SnapshotLevel {
    Light,
    Full,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMetadata {
    pub id: String,
    pub created_at: DateTime<Utc>,
    pub reason: Option<String>,
    pub tags: Vec<String>,
    pub rgs_version: String,
    pub privacy_mode: PrivacyMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageInfo {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotData {
    pub system_info: DataPoint<SystemInfo>,
    pub disks: DataPoint<DiskMetrics>,
    #[serde(default)]
    pub storage_consumers: Option<DataPoint<StorageConsumersSummary>>,
    pub packages: DataPoint<Vec<PackageInfo>>,
    #[serde(default)]
    pub software: Option<DataPoint<SoftwareMetrics>>,
    pub logs: DataPoint<LogBundle>,
    pub captured_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub metadata: SnapshotMetadata,
    pub level: SnapshotLevel,
    pub data: SnapshotData,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotDiff {
    pub kernel_change: Option<(String, String)>,
    pub added_packages: Vec<PackageInfo>,
    pub removed_packages: Vec<PackageInfo>,
    pub package_changes: Vec<PackageVersionChange>,
    pub fs_changes: Vec<String>,
    pub storage_changes: Vec<String>,
    pub hardware_changes: Vec<String>,
    pub driver_changes: Vec<String>,
    pub config_changes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageVersionChange {
    pub name: String,
    pub from: String,
    pub to: String,
    pub direction: PackageChangeDirection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PackageChangeDirection {
    Upgrade,
    Downgrade,
    Unknown,
}

pub struct SnapshotStore {
    dir: PathBuf,
}

impl SnapshotStore {
    pub fn new() -> Self {
        Self { dir: snapshot_dir() }
    }

    pub fn list(&self) -> Result<Vec<SnapshotMetadata>> {
        if !self.dir.exists() {
            return Ok(Vec::new());
        }
        let mut items = Vec::new();
        for entry in fs::read_dir(&self.dir).context("read snapshot dir")? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let content = fs::read_to_string(&path).context("read snapshot file")?;
            let snapshot: Snapshot = serde_json::from_str(&content).context("parse snapshot")?;
            items.push(snapshot.metadata);
        }
        items.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(items)
    }

    pub fn load(&self, id: &str) -> Result<Snapshot> {
        let path = self.dir.join(format!("{id}.json"));
        let content = fs::read_to_string(&path).context("read snapshot")?;
        let snapshot: Snapshot = serde_json::from_str(&content).context("parse snapshot")?;
        Ok(snapshot)
    }

    pub fn save(&self, snapshot: &Snapshot) -> Result<PathBuf> {
        fs::create_dir_all(&self.dir).context("create snapshot dir")?;
        let path = self.dir.join(format!("{}.json", snapshot.metadata.id));
        let payload = serde_json::to_string_pretty(snapshot).context("serialize snapshot")?;
        fs::write(&path, payload).context("write snapshot")?;
        Ok(path)
    }
}

pub fn create_snapshot(
    collector: &mut Collector,
    level: SnapshotLevel,
    tag: Option<String>,
    reason: Option<String>,
    privacy_mode: PrivacyMode,
) -> Result<Snapshot> {
    let mut query = LogQuery::default();
    query.limit = match level {
        SnapshotLevel::Light => 100,
        SnapshotLevel::Full => 500,
    };

    let system_snapshot = collector.collect(&query);
    let packages = collect_packages();

    let id = build_snapshot_id(tag.as_deref());
    let metadata = SnapshotMetadata {
        id,
        created_at: Utc::now(),
        reason,
        tags: tag.into_iter().collect(),
        rgs_version: env!("CARGO_PKG_VERSION").to_string(),
        privacy_mode,
    };

    Ok(Snapshot {
        metadata,
        level,
        data: SnapshotData {
            system_info: system_snapshot.system_info,
            disks: system_snapshot.disks,
            storage_consumers: Some(system_snapshot.storage_consumers),
            packages,
            software: Some(system_snapshot.software),
            logs: system_snapshot.logs,
            captured_at: system_snapshot.captured_at,
        },
    })
}

pub fn diff_snapshots(a: &Snapshot, b: &Snapshot) -> SnapshotDiff {
    let kernel_change = match (
        a.data.system_info.value.as_ref().and_then(|i| i.kernel_version.clone()),
        b.data.system_info.value.as_ref().and_then(|i| i.kernel_version.clone()),
    ) {
        (Some(old), Some(new)) if old != new => Some((old, new)),
        _ => None,
    };

    let mut added_packages = Vec::new();
    let mut removed_packages = Vec::new();
    let mut package_changes = Vec::new();

    let a_pkgs = a.data.packages.value.as_ref().cloned().unwrap_or_default();
    let b_pkgs = b.data.packages.value.as_ref().cloned().unwrap_or_default();

    for pkg in &b_pkgs {
        if !a_pkgs.iter().any(|p| p.name == pkg.name && p.version == pkg.version) {
            added_packages.push(pkg.clone());
        }
    }
    for pkg in &a_pkgs {
        if !b_pkgs.iter().any(|p| p.name == pkg.name && p.version == pkg.version) {
            removed_packages.push(pkg.clone());
        }
    }

    let mut a_by_name = std::collections::HashMap::new();
    let mut b_by_name = std::collections::HashMap::new();
    for pkg in &a_pkgs {
        a_by_name.insert(pkg.name.clone(), pkg.version.clone());
    }
    for pkg in &b_pkgs {
        b_by_name.insert(pkg.name.clone(), pkg.version.clone());
    }
    for (name, old) in a_by_name.iter() {
        if let Some(new) = b_by_name.get(name) {
            if old != new {
                let direction = match compare_versions(old, new) {
                    Some(std::cmp::Ordering::Less) => PackageChangeDirection::Upgrade,
                    Some(std::cmp::Ordering::Greater) => PackageChangeDirection::Downgrade,
                    _ => PackageChangeDirection::Unknown,
                };
                package_changes.push(PackageVersionChange {
                    name: name.clone(),
                    from: old.clone(),
                    to: new.clone(),
                    direction,
                });
            }
        }
    }

    let mut fs_changes = Vec::new();
    let a_fs = a.data.disks.value.as_ref().map(|d| &d.filesystems);
    let b_fs = b.data.disks.value.as_ref().map(|d| &d.filesystems);
    if let (Some(a_fs), Some(b_fs)) = (a_fs, b_fs) {
        for fs in b_fs {
            if let Some(prev) = a_fs.iter().find(|item| item.mount == fs.mount) {
                let delta = fs.used_percent - prev.used_percent;
                if delta.abs() >= 5.0 {
                    fs_changes.push(format!(
                        "{}: {:.1}% -> {:.1}%",
                        fs.mount, prev.used_percent, fs.used_percent
                    ));
                }
            } else {
                fs_changes.push(format!("{}: added", fs.mount));
            }
        }
        for fs in a_fs {
            if !b_fs.iter().any(|item| item.mount == fs.mount) {
                fs_changes.push(format!("{}: removed", fs.mount));
            }
        }
    }

    let mut storage_changes = Vec::new();
    let a_consumers = a.data.storage_consumers.as_ref().and_then(|d| d.value.as_ref());
    let b_consumers = b.data.storage_consumers.as_ref().and_then(|d| d.value.as_ref());
    if let (Some(a_consumers), Some(b_consumers)) = (a_consumers, b_consumers) {
        let journal_delta = diff_optional_bytes(
            a_consumers.logs_journal.total_bytes,
            b_consumers.logs_journal.total_bytes,
        );
        if let Some(change) = journal_delta {
            storage_changes.push(format!("journal: {change}"));
        }
        let varlog_delta = diff_optional_bytes(
            a_consumers.logs_var.total_bytes,
            b_consumers.logs_var.total_bytes,
        );
        if let Some(change) = varlog_delta {
            storage_changes.push(format!("/var/log: {change}"));
        }
        for runtime in &b_consumers.containers.runtimes_detected {
            let prev = a_consumers
                .containers
                .runtimes_detected
                .iter()
                .find(|item| item.data_root_path == runtime.data_root_path)
                .and_then(|item| item.bytes);
            let change = if prev.is_some() {
                diff_optional_bytes(prev, runtime.bytes)
            } else {
                diff_optional_bytes(Some(0), runtime.bytes)
            };
            if let Some(change) = change {
                storage_changes.push(format!("{}: {change}", runtime.data_root_path));
            }
        }
    }

    let mut hardware_changes = Vec::new();
    if let (Some(a_info), Some(b_info)) =
        (a.data.system_info.value.as_ref(), b.data.system_info.value.as_ref())
    {
        if a_info.arch != b_info.arch {
            hardware_changes.push(format!(
                "arch: {:?} -> {:?}",
                a_info.arch, b_info.arch
            ));
        }
    }

    let mut driver_changes = Vec::new();
    let mut config_changes = Vec::new();
    if let (Some(a_sw), Some(b_sw)) = (&a.data.software, &b.data.software) {
        if let (Some(a_sw), Some(b_sw)) = (a_sw.value.as_ref(), b_sw.value.as_ref()) {
            driver_changes.extend(compare_driver_sets("GPU", &a_sw.kernel.gpu, &b_sw.kernel.gpu));
            driver_changes.extend(compare_driver_sets(
                "Rede",
                &a_sw.kernel.network,
                &b_sw.kernel.network,
            ));
            driver_changes.extend(compare_driver_sets(
                "Storage",
                &a_sw.kernel.storage,
                &b_sw.kernel.storage,
            ));

            config_changes.extend(compare_config(
                "hostname",
                &a_sw.config.hostname,
                &b_sw.config.hostname,
            ));
            config_changes.extend(compare_config(
                "timezone",
                &a_sw.config.timezone,
                &b_sw.config.timezone,
            ));
            config_changes.extend(compare_config(
                "locale",
                &a_sw.config.locale,
                &b_sw.config.locale,
            ));
            config_changes.extend(compare_config(
                "display",
                &a_sw.config.display_backend,
                &b_sw.config.display_backend,
            ));
            config_changes.extend(compare_config_bool(
                "cgroup_v2",
                a_sw.config.cgroup_v2,
                b_sw.config.cgroup_v2,
            ));
        }
    }

    SnapshotDiff {
        kernel_change,
        added_packages,
        removed_packages,
        package_changes,
        fs_changes,
        storage_changes,
        hardware_changes,
        driver_changes,
        config_changes,
    }
}

fn diff_optional_bytes(prev: Option<u64>, current: Option<u64>) -> Option<String> {
    let (prev, current) = match (prev, current) {
        (Some(prev), Some(current)) => (prev, current),
        _ => return None,
    };
    if prev == current {
        return None;
    }
    let delta = current as i128 - prev as i128;
    let pct = if prev == 0 {
        None
    } else {
        Some((delta as f64 / prev as f64) * 100.0)
    };
    let sign = if delta >= 0 { "+" } else { "-" };
    let abs = delta.unsigned_abs().min(u64::MAX as u128) as u64;
    let mut label = format!("{sign}{}", format_bytes_compact(abs));
    if let Some(pct) = pct {
        label.push_str(&format!(" ({pct:.1}%)"));
    }
    Some(label)
}

fn format_bytes_compact(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * KB;
    const GB: f64 = 1024.0 * MB;
    const TB: f64 = 1024.0 * GB;

    let value = bytes as f64;
    if value >= TB {
        format!("{:.1}TB", value / TB)
    } else if value >= GB {
        format!("{:.1}GB", value / GB)
    } else if value >= MB {
        format!("{:.1}MB", value / MB)
    } else if value >= KB {
        format!("{:.1}KB", value / KB)
    } else {
        format!("{bytes}B")
    }
}

fn compare_versions(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    let a_parts = split_version(a);
    let b_parts = split_version(b);
    for (a_part, b_part) in a_parts.iter().zip(b_parts.iter()) {
        let ordering = match (a_part, b_part) {
            (VersionPart::Num(a_num), VersionPart::Num(b_num)) => a_num.cmp(b_num),
            (VersionPart::Str(a_str), VersionPart::Str(b_str)) => a_str.cmp(b_str),
            (VersionPart::Num(_), VersionPart::Str(_)) => std::cmp::Ordering::Greater,
            (VersionPart::Str(_), VersionPart::Num(_)) => std::cmp::Ordering::Less,
        };
        if ordering != std::cmp::Ordering::Equal {
            return Some(ordering);
        }
    }
    Some(a_parts.len().cmp(&b_parts.len()))
}

#[derive(Debug)]
enum VersionPart {
    Num(u64),
    Str(String),
}

fn split_version(version: &str) -> Vec<VersionPart> {
    let mut parts = Vec::new();
    let mut buf = String::new();
    let mut is_num = None;

    for ch in version.chars() {
        let ch_is_num = ch.is_ascii_digit();
        match is_num {
            Some(current) if current == ch_is_num => buf.push(ch),
            Some(current) => {
                parts.push(build_part(&buf, current));
                buf.clear();
                buf.push(ch);
                is_num = Some(ch_is_num);
            }
            None => {
                buf.push(ch);
                is_num = Some(ch_is_num);
            }
        }
    }
    if let Some(current) = is_num {
        parts.push(build_part(&buf, current));
    }
    parts
}

fn build_part(buf: &str, numeric: bool) -> VersionPart {
    if numeric {
        VersionPart::Num(buf.parse::<u64>().unwrap_or(0))
    } else {
        VersionPart::Str(buf.to_string())
    }
}

fn compare_driver_sets(
    label: &str,
    a: &[crate::core::model::DriverEntry],
    b: &[crate::core::model::DriverEntry],
) -> Vec<String> {
    let mut changes = Vec::new();
    let mut a_map = std::collections::HashMap::new();
    let mut b_map = std::collections::HashMap::new();
    for entry in a {
        a_map.insert(entry.device.clone(), entry.driver.clone());
    }
    for entry in b {
        b_map.insert(entry.device.clone(), entry.driver.clone());
    }
    for device in a_map.keys().chain(b_map.keys()) {
        let a_driver = a_map.get(device).and_then(|v| v.clone());
        let b_driver = b_map.get(device).and_then(|v| v.clone());
        if a_driver != b_driver {
            changes.push(format!(
                "{label} {device}: {:?} -> {:?}",
                a_driver, b_driver
            ));
        }
    }
    changes
}

fn compare_config(label: &str, a: &Option<String>, b: &Option<String>) -> Vec<String> {
    if a == b {
        return Vec::new();
    }
    vec![format!("{label}: {:?} -> {:?}", a, b)]
}

fn compare_config_bool(label: &str, a: Option<bool>, b: Option<bool>) -> Vec<String> {
    if a == b {
        return Vec::new();
    }
    vec![format!("{label}: {:?} -> {:?}", a, b)]
}

fn build_snapshot_id(tag: Option<&str>) -> String {
    let timestamp = Utc::now().format("%Y%m%d_%H%M%S").to_string();
    if let Some(tag) = tag {
        format!("{timestamp}_{tag}")
    } else {
        timestamp
    }
}

fn snapshot_dir() -> PathBuf {
    let data_home = std::env::var("XDG_DATA_HOME")
        .ok()
        .map(PathBuf::from)
        .or_else(|| std::env::var("HOME").ok().map(|home| PathBuf::from(home).join(".local/share")))
        .unwrap_or_else(|| PathBuf::from("./snapshots"));
    data_home.join("rgs").join("snapshots")
}

fn collect_packages() -> DataPoint<Vec<PackageInfo>> {
    if let Some(pkgs) = collect_dpkg_packages().or_else(collect_pacman_packages) {
        return DataPoint::available(
            pkgs,
            Provenance {
                source: DataSource::Unknown,
                collected_at: Utc::now(),
                required: AccessRequirement::unprivileged(),
                confidence: Confidence::Low,
            },
        );
    }

    DataPoint {
        value: None,
        availability: Availability::Unavailable {
            reason: "package backend not detected".to_string(),
        },
        provenance: Provenance {
            source: DataSource::Unknown,
            collected_at: Utc::now(),
            required: AccessRequirement::unprivileged(),
            confidence: Confidence::Low,
        },
        missing_fields: Vec::new(),
    }
}

fn collect_dpkg_packages() -> Option<Vec<PackageInfo>> {
    let path = Path::new("/var/lib/dpkg/status");
    let content = fs::read_to_string(path).ok()?;
    let mut packages = Vec::new();
    let mut name = None;
    let mut version = None;
    for line in content.lines() {
        if line.starts_with("Package: ") {
            name = Some(line.trim_start_matches("Package: ").to_string());
        } else if line.starts_with("Version: ") {
            version = Some(line.trim_start_matches("Version: ").to_string());
        } else if line.is_empty() {
            if let (Some(pkg), Some(ver)) = (name.take(), version.take()) {
                packages.push(PackageInfo { name: pkg, version: ver });
            }
        }
    }
    if let (Some(pkg), Some(ver)) = (name.take(), version.take()) {
        packages.push(PackageInfo { name: pkg, version: ver });
    }
    if packages.is_empty() {
        None
    } else {
        Some(packages)
    }
}

fn collect_pacman_packages() -> Option<Vec<PackageInfo>> {
    let base = Path::new("/var/lib/pacman/local");
    if !base.exists() {
        return None;
    }
    let mut packages = Vec::new();
    let entries = fs::read_dir(base).ok()?;
    for entry in entries.flatten() {
        let desc = entry.path().join("desc");
        let content = match fs::read_to_string(desc) {
            Ok(content) => content,
            Err(_) => continue,
        };
        let mut lines = content.lines();
        let mut name = None;
        let mut version = None;
        while let Some(line) = lines.next() {
            if line == "%NAME%" {
                name = lines.next().map(|s| s.to_string());
            } else if line == "%VERSION%" {
                version = lines.next().map(|s| s.to_string());
            }
        }
        if let (Some(name), Some(version)) = (name, version) {
            packages.push(PackageInfo { name, version });
        }
    }
    if packages.is_empty() {
        None
    } else {
        Some(packages)
    }
}
