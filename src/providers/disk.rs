use std::fs;
use std::path::Path;

use chrono::Utc;
use sysinfo::Disks;

use crate::core::model::{
    AccessRequirement, Confidence, DataPoint, DataSource, DiskMetrics, DiskUsage, Provenance,
    StorageKind,
};
use crate::core::privilege::PrivilegeContext;

pub fn collect_disks(disks: &Disks, _privilege: &PrivilegeContext) -> DataPoint<DiskMetrics> {
    let disks = disks
        .list()
        .iter()
        .map(|disk| {
            let total = disk.total_space();
            let available = disk.available_space();
            let used = total.saturating_sub(available);
            let used_percent = if total == 0 {
                0.0
            } else {
                (used as f32 / total as f32) * 100.0
            };
            let device = disk.name().to_string_lossy().to_string();
            let base = device_base_name(&device);
            let storage_kind = detect_storage_kind(&base);
            let is_crypt = detect_crypt(&base);
            DiskUsage {
                device,
                mount: disk.mount_point().to_string_lossy().to_string(),
                fs_type: Some(disk.file_system().to_string_lossy().to_string()),
                total_bytes: total,
                available_bytes: available,
                used_percent,
                storage_kind,
                is_crypt,
            }
        })
        .collect::<Vec<_>>();

    DataPoint::available(
        DiskMetrics { filesystems: disks },
        Provenance {
            source: DataSource::Sysinfo,
            collected_at: Utc::now(),
            required: AccessRequirement::unprivileged(),
            confidence: Confidence::Medium,
        },
    )
}

fn detect_storage_kind(base: &str) -> Option<StorageKind> {
    if base.starts_with("nvme") {
        return Some(StorageKind::Nvme);
    }
    match read_rotational(base) {
        Some(0) => Some(StorageKind::Ssd),
        Some(1) => Some(StorageKind::Hdd),
        _ => None,
    }
}

fn read_rotational(base: &str) -> Option<u8> {
    let path = Path::new("/sys/class/block")
        .join(base)
        .join("queue/rotational");
    let raw = fs::read_to_string(path).ok()?;
    match raw.trim() {
        "0" => Some(0),
        "1" => Some(1),
        _ => None,
    }
}

fn detect_crypt(base: &str) -> Option<bool> {
    let path = Path::new("/sys/class/block").join(base).join("dm/uuid");
    let raw = fs::read_to_string(path).ok()?;
    Some(raw.to_lowercase().contains("crypt"))
}

fn device_base_name(device: &str) -> String {
    let name = Path::new(device)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| device.to_string());

    if name.starts_with("nvme") || name.starts_with("mmcblk") {
        if let Some(pos) = name.rfind('p') {
            if name[pos + 1..].chars().all(|c| c.is_ascii_digit()) {
                return name[..pos].to_string();
            }
        }
        return name;
    }

    let trimmed = name.trim_end_matches(|c: char| c.is_ascii_digit());
    if trimmed.is_empty() {
        name
    } else {
        trimmed.to_string()
    }
}
