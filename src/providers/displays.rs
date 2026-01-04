use std::fs;
use std::io;
use std::path::Path;

use chrono::Utc;

use crate::core::model::{
    AccessRequirement, Confidence, ConnectorStatus, DataPoint, DataSource, DisplayConnector,
    DisplayMetrics, DisplayMode, MissingField, MissingReason, Provenance,
};
use crate::core::privilege::PrivilegeContext;

pub fn collect_displays(_privilege: &PrivilegeContext) -> DataPoint<DisplayMetrics> {
    let base = Path::new("/sys/class/drm");
    let mut missing_fields = Vec::new();
    let provenance = Provenance {
        source: DataSource::Sysfs,
        collected_at: Utc::now(),
        required: AccessRequirement::unprivileged(),
        confidence: Confidence::Low,
    };

    if !base.exists() {
        return DataPoint::unavailable("sysfs drm indisponivel", provenance);
    }

    let entries = match fs::read_dir(base) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            missing_fields.push(MissingField {
                name: "Displays drm".to_string(),
                reason: MissingReason::Permission,
                requirement: AccessRequirement::root_only(),
                backend: Some("sysfs:drm".to_string()),
            });
            return DataPoint::with_missing(
                DisplayMetrics { connectors: Vec::new() },
                provenance,
                missing_fields,
                "permissao insuficiente",
            );
        }
        Err(_) => return DataPoint::unavailable("falha ao ler sysfs drm", provenance),
    };

    let primary_card = detect_primary_card(base, &mut missing_fields);
    let mut connectors = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.contains('-') || name.starts_with("renderD") {
            continue;
        }
        let path = entry.path();
        let status = read_sysfs_value(&path.join("status"), &mut missing_fields, "Display status")
            .as_deref()
            .map(parse_status)
            .unwrap_or(ConnectorStatus::Unknown);
        let modes = read_modes(&path.join("modes"), &mut missing_fields);
        let current_mode = read_sysfs_value(&path.join("mode"), &mut missing_fields, "Display mode")
            .and_then(|mode| parse_display_mode(&mode));
        let edid_name = read_edid_name(&path.join("edid"), &mut missing_fields);
        let is_primary = if status == ConnectorStatus::Connected {
            primary_card
                .as_deref()
                .map(|card| name.starts_with(card))
        } else {
            None
        };

        connectors.push(DisplayConnector {
            name,
            status,
            edid_name,
            current_mode,
            modes,
            is_primary,
        });
    }

    let confidence = if connectors.is_empty() {
        Confidence::Low
    } else {
        Confidence::Medium
    };
    let provenance = Provenance { confidence, ..provenance };

    let metrics = DisplayMetrics { connectors };
    if missing_fields.is_empty() {
        DataPoint::available(metrics, provenance)
    } else {
        DataPoint::with_missing(metrics, provenance, missing_fields, "campos indisponiveis")
    }
}

fn detect_primary_card(base: &Path, missing_fields: &mut Vec<MissingField>) -> Option<String> {
    let entries = fs::read_dir(base).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("card") || name.contains('-') {
            continue;
        }
        let path = entry.path().join("device").join("boot_vga");
        if let Some(value) = read_sysfs_value(&path, missing_fields, "Display primary") {
            if value == "1" {
                return Some(name);
            }
        }
    }
    None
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

fn parse_status(value: &str) -> ConnectorStatus {
    match value {
        "connected" => ConnectorStatus::Connected,
        "disconnected" => ConnectorStatus::Disconnected,
        _ => ConnectorStatus::Unknown,
    }
}

fn parse_display_mode(value: &str) -> Option<DisplayMode> {
    let value = value.trim();
    let (res, refresh) = if let Some((res, hz)) = value.split_once('@') {
        (res, hz.parse::<f32>().ok())
    } else {
        (value, None)
    };
    let (width, height) = res.split_once('x')?;
    Some(DisplayMode {
        width: width.parse().ok()?,
        height: height.parse().ok()?,
        refresh_hz: refresh,
    })
}

fn read_modes(path: &Path, missing_fields: &mut Vec<MissingField>) -> Vec<DisplayMode> {
    let mut modes = Vec::new();
    let content = match fs::read_to_string(path) {
        Ok(value) => value,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            missing_fields.push(MissingField {
                name: "Display modes".to_string(),
                reason: MissingReason::Permission,
                requirement: AccessRequirement::root_only(),
                backend: Some("sysfs:drm".to_string()),
            });
            return modes;
        }
        Err(_) => return modes,
    };
    for line in content.lines() {
        if let Some(mode) = parse_display_mode(line) {
            modes.push(mode);
        }
    }
    modes
}

fn read_edid_name(path: &Path, missing_fields: &mut Vec<MissingField>) -> Option<String> {
    let bytes = match fs::read(path) {
        Ok(value) => value,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            missing_fields.push(MissingField {
                name: "Display EDID".to_string(),
                reason: MissingReason::Permission,
                requirement: AccessRequirement::root_only(),
                backend: Some("sysfs:drm".to_string()),
            });
            return None;
        }
        Err(_) => return None,
    };
    parse_edid_name(&bytes)
}

fn parse_edid_name(edid: &[u8]) -> Option<String> {
    if edid.len() < 128 {
        return None;
    }
    for offset in (54..126).step_by(18) {
        if edid.get(offset..offset + 4) == Some(&[0x00, 0x00, 0x00, 0xFC]) {
            let name_bytes = &edid[offset + 5..offset + 18];
            let mut name = String::new();
            for &byte in name_bytes {
                if byte == 0x0A {
                    break;
                }
                if byte.is_ascii() && byte != 0x00 {
                    name.push(byte as char);
                }
            }
            let trimmed = name.trim().to_string();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}
