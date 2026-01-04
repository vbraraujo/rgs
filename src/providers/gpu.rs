use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use chrono::Utc;

use crate::core::model::{
    AccessRequirement, Confidence, DataPoint, DataSource, GpuDevice, GpuMetrics, MissingField,
    MissingReason, Provenance,
};
use crate::core::privilege::PrivilegeContext;

pub fn collect_gpu(_privilege: &PrivilegeContext) -> DataPoint<GpuMetrics> {
    let mut missing_fields = Vec::new();
    let base = Path::new("/sys/class/drm");
    let provenance = Provenance {
        source: DataSource::Sysfs,
        collected_at: Utc::now(),
        required: AccessRequirement::unprivileged(),
        confidence: Confidence::Low,
    };

    if !base.exists() {
        return DataPoint::unavailable("sysfs drm indisponivel", provenance);
    }

    let render_nodes = read_render_nodes(base, &mut missing_fields);
    let mut gpus = Vec::new();
    let mut primary_id = None;
    let mut accel_active = false;

    let entries = match fs::read_dir(base) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            missing_fields.push(MissingField {
                name: "GPU drm".to_string(),
                reason: MissingReason::Permission,
                requirement: AccessRequirement::root_only(),
                backend: Some("sysfs:drm".to_string()),
            });
            return DataPoint::with_missing(
                GpuMetrics {
                    gpus: Vec::new(),
                    primary: None,
                    acceleration_active: None,
                },
                provenance,
                missing_fields,
                "permissao insuficiente",
            );
        }
        Err(_) => return DataPoint::unavailable("falha ao ler sysfs drm", provenance),
    };

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !is_card_node(&name) {
            continue;
        }
        let path = entry.path();
        let device_path = path.join("device");
        let pci_id = pci_id_from_device(&device_path).unwrap_or_else(|| name.clone());
        let vendor_id = read_sysfs_value(
            &device_path.join("vendor"),
            &mut missing_fields,
            "GPU vendor",
        );
        let device_id = read_sysfs_value(
            &device_path.join("device"),
            &mut missing_fields,
            "GPU device",
        );
        let driver = read_driver_name(&device_path.join("driver"));
        let is_primary = read_sysfs_value(
            &device_path.join("boot_vga"),
            &mut missing_fields,
            "GPU primary",
        )
        .map(|v| v == "1")
        .unwrap_or(false);
        if is_primary && primary_id.is_none() {
            primary_id = Some(pci_id.clone());
        }

        let mut drm_nodes = Vec::new();
        let card_node = format!("/dev/dri/{name}");
        if Path::new(&card_node).exists() {
            drm_nodes.push(card_node);
        }
        let device_canon = device_path.canonicalize().ok();
        if let Some(device_canon) = device_canon {
            for render in &render_nodes {
                if render.0 == device_canon {
                    drm_nodes.push(format!("/dev/dri/{}", render.1));
                }
            }
        }
        if drm_nodes.iter().any(|node| node.contains("render")) {
            accel_active = true;
        }

        let name = build_gpu_name(vendor_id.as_deref(), device_id.as_deref());
        gpus.push(GpuDevice {
            id: pci_id,
            name,
            vendor_id: vendor_id.as_deref().map(normalize_hex),
            device_id: device_id.as_deref().map(normalize_hex),
            driver,
            drm_nodes,
            is_primary,
        });
    }

    if primary_id.is_none() {
        primary_id = gpus.first().map(|gpu| gpu.id.clone());
    }

    let confidence = if gpus.is_empty() {
        Confidence::Low
    } else {
        Confidence::Medium
    };
    let provenance = Provenance {
        confidence,
        ..provenance
    };

    let metrics = GpuMetrics {
        gpus,
        primary: primary_id,
        acceleration_active: if render_nodes.is_empty() { None } else { Some(accel_active) },
    };
    if missing_fields.is_empty() {
        DataPoint::available(metrics, provenance)
    } else {
        DataPoint::with_missing(metrics, provenance, missing_fields, "campos indisponiveis")
    }
}

fn is_card_node(name: &str) -> bool {
    if !name.starts_with("card") {
        return false;
    }
    let suffix = &name[4..];
    !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit())
}

fn pci_id_from_device(path: &Path) -> Option<String> {
    let target = fs::canonicalize(path).ok()?;
    target.file_name().map(|name| name.to_string_lossy().to_string())
}

fn read_sysfs_value(
    path: &Path,
    missing_fields: &mut Vec<MissingField>,
    field: &str,
) -> Option<String> {
    match fs::read_to_string(path) {
        Ok(value) => Some(value.trim().to_string()),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            missing_fields.push(MissingField {
                name: field.to_string(),
                reason: MissingReason::Permission,
                requirement: AccessRequirement::root_only(),
                backend: Some("sysfs:drm".to_string()),
            });
            None
        }
        Err(_) => None,
    }
}

fn read_driver_name(path: &Path) -> Option<String> {
    let link = fs::read_link(path).ok()?;
    link.file_name()
        .map(|name| name.to_string_lossy().to_string())
}

fn build_gpu_name(vendor_id: Option<&str>, device_id: Option<&str>) -> Option<String> {
    let vendor = vendor_id.and_then(vendor_name).map(|s| s.to_string());
    match (vendor, device_id) {
        (Some(vendor), Some(device)) => Some(format!("{vendor} {}", normalize_hex(device))),
        (Some(vendor), None) => Some(vendor),
        (None, Some(device)) => Some(normalize_hex(device)),
        (None, None) => None,
    }
}

fn vendor_name(vendor_id: &str) -> Option<&'static str> {
    match vendor_id.trim() {
        "0x8086" => Some("Intel"),
        "0x10de" => Some("NVIDIA"),
        "0x1002" | "0x1022" => Some("AMD"),
        _ => None,
    }
}

fn normalize_hex(value: &str) -> String {
    value.trim().trim_start_matches("0x").to_string()
}

fn read_render_nodes(base: &Path, missing_fields: &mut Vec<MissingField>) -> Vec<(PathBuf, String)> {
    let mut nodes = Vec::new();
    let entries = match fs::read_dir(base) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            missing_fields.push(MissingField {
                name: "GPU render nodes".to_string(),
                reason: MissingReason::Permission,
                requirement: AccessRequirement::root_only(),
                backend: Some("sysfs:drm".to_string()),
            });
            return nodes;
        }
        Err(_) => return nodes,
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("renderD") {
            continue;
        }
        let path = entry.path();
        let device_path = path.join("device");
        if let Ok(target) = device_path.canonicalize() {
            nodes.push((target, name));
        }
    }
    nodes
}
