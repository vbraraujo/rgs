use std::fs;
use std::io;
use std::path::Path;

use chrono::Utc;

use crate::core::model::{
    AccessRequirement, BluetoothController, BluetoothDevice, BluetoothMetrics, Confidence, DataPoint,
    DataSource, MissingField, MissingReason, Provenance,
};
use crate::core::privilege::PrivilegeContext;

pub fn collect_bluetooth(_privilege: &PrivilegeContext) -> DataPoint<BluetoothMetrics> {
    let base = Path::new("/sys/class/bluetooth");
    let mut missing_fields = Vec::new();
    let provenance = Provenance {
        source: DataSource::Sysfs,
        collected_at: Utc::now(),
        required: AccessRequirement::unprivileged(),
        confidence: Confidence::Low,
    };

    if !base.exists() {
        return DataPoint::unavailable("bluetooth nao disponivel", provenance);
    }

    let entries = match fs::read_dir(base) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            missing_fields.push(MissingField {
                name: "Bluetooth controllers".to_string(),
                reason: MissingReason::Permission,
                requirement: AccessRequirement::root_only(),
                backend: Some("sysfs:bluetooth".to_string()),
            });
            return DataPoint::with_missing(
                BluetoothMetrics {
                    controllers: Vec::new(),
                    devices: Vec::new(),
                },
                provenance,
                missing_fields,
                "permissao insuficiente",
            );
        }
        Err(_) => return DataPoint::unavailable("falha ao ler sysfs bluetooth", provenance),
    };

    let blocked = read_rfkill_bluetooth(&mut missing_fields);
    let mut controllers = Vec::new();
    let mut devices = Vec::new();

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("hci") {
            continue;
        }
        let path = entry.path();
        let address = read_sysfs_value(&path.join("address"), &mut missing_fields, "BT address");
        let controller_name =
            read_sysfs_value(&path.join("name"), &mut missing_fields, "BT name");
        let display_name = controller_name.unwrap_or_else(|| name.clone());
        let powered = read_sysfs_value(&path.join("powered"), &mut missing_fields, "BT powered")
            .and_then(|value| match value.as_str() {
                "1" => Some(true),
                "0" => Some(false),
                _ => None,
            });
        let driver = read_driver_name(&path.join("device").join("driver"));

        controllers.push(BluetoothController {
            name: display_name,
            address,
            powered,
            blocked,
            driver,
        });

        if let Ok(child_entries) = fs::read_dir(&path) {
            for child in child_entries.flatten() {
                let child_name = child.file_name().to_string_lossy().to_string();
                if !child_name.starts_with("dev_") {
                    continue;
                }
                let device_path = child.path();
                let address = child_name
                    .trim_start_matches("dev_")
                    .replace('_', ":");
                let dev_name = read_sysfs_value(
                    &device_path.join("name"),
                    &mut missing_fields,
                    "BT device name",
                );
                let connected = read_sysfs_value(
                    &device_path.join("connected"),
                    &mut missing_fields,
                    "BT connected",
                )
                .and_then(|value| match value.as_str() {
                    "1" => Some(true),
                    "0" => Some(false),
                    _ => None,
                });
                let paired = read_sysfs_value(
                    &device_path.join("paired"),
                    &mut missing_fields,
                    "BT paired",
                )
                .and_then(|value| match value.as_str() {
                    "1" => Some(true),
                    "0" => Some(false),
                    _ => None,
                });

                devices.push(BluetoothDevice {
                    address,
                    name: dev_name,
                    connected,
                    paired,
                });
            }
        }
    }

    let confidence = if controllers.is_empty() {
        Confidence::Low
    } else {
        Confidence::Medium
    };
    let provenance = Provenance { confidence, ..provenance };
    let metrics = BluetoothMetrics { controllers, devices };
    if missing_fields.is_empty() {
        DataPoint::available(metrics, provenance)
    } else {
        DataPoint::with_missing(metrics, provenance, missing_fields, "campos indisponiveis")
    }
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
                backend: Some("sysfs:bluetooth".to_string()),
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

fn read_rfkill_bluetooth(missing_fields: &mut Vec<MissingField>) -> Option<bool> {
    let base = Path::new("/sys/class/rfkill");
    if !base.exists() {
        return None;
    }
    let entries = fs::read_dir(base).ok()?;
    let mut blocked = None;
    for entry in entries.flatten() {
        let path = entry.path();
        let rtype = read_sysfs_value(&path.join("type"), missing_fields, "rfkill type");
        if rtype.as_deref() != Some("bluetooth") {
            continue;
        }
        let soft = read_sysfs_value(&path.join("soft"), missing_fields, "rfkill soft")
            .and_then(|value| value.parse::<u8>().ok())
            .unwrap_or(0)
            > 0;
        let hard = read_sysfs_value(&path.join("hard"), missing_fields, "rfkill hard")
            .and_then(|value| value.parse::<u8>().ok())
            .unwrap_or(0)
            > 0;
        blocked = Some(soft || hard);
    }
    blocked
}
