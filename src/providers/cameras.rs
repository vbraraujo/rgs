use std::fs;
use std::io;
use std::path::Path;

use chrono::Utc;

use crate::core::model::{
    AccessRequirement, CameraDevice, CameraMetrics, Confidence, DataPoint, DataSource, MissingField,
    MissingReason, Provenance,
};
use crate::core::privilege::PrivilegeContext;

pub fn collect_cameras(_privilege: &PrivilegeContext) -> DataPoint<CameraMetrics> {
    let base = Path::new("/sys/class/video4linux");
    let mut missing_fields = Vec::new();
    let provenance = Provenance {
        source: DataSource::Sysfs,
        collected_at: Utc::now(),
        required: AccessRequirement::unprivileged(),
        confidence: Confidence::Low,
    };

    if !base.exists() {
        return DataPoint::unavailable("v4l2 indisponivel", provenance);
    }

    let entries = match fs::read_dir(base) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            missing_fields.push(MissingField {
                name: "Cameras v4l2".to_string(),
                reason: MissingReason::Permission,
                requirement: AccessRequirement::root_only(),
                backend: Some("sysfs:video4linux".to_string()),
            });
            return DataPoint::with_missing(
                CameraMetrics { cameras: Vec::new() },
                provenance,
                missing_fields,
                "permissao insuficiente",
            );
        }
        Err(_) => return DataPoint::unavailable("falha ao ler sysfs v4l2", provenance),
    };

    let mut cameras = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("video") {
            continue;
        }
        let path = entry.path();
        let label =
            read_sysfs_value(&path.join("name"), &mut missing_fields, "Camera name");
        let dev_path = format!("/dev/{name}");
        let driver = read_driver_name(&path.join("device").join("driver"));
        let (vendor_id, product_id) =
            find_usb_ids(&path.join("device"), &mut missing_fields);

        cameras.push(CameraDevice {
            name: label.unwrap_or_else(|| name.clone()),
            path: dev_path,
            driver,
            vendor_id,
            product_id,
        });
    }

    let confidence = if cameras.is_empty() {
        Confidence::Low
    } else {
        Confidence::Medium
    };
    if !cameras.is_empty() {
        missing_fields.push(MissingField {
            name: "Camera resolucoes/capacidades".to_string(),
            reason: MissingReason::NotAvailable,
            requirement: AccessRequirement::unprivileged(),
            backend: Some("v4l2".to_string()),
        });
    }
    let provenance = Provenance { confidence, ..provenance };
    let metrics = CameraMetrics { cameras };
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
                backend: Some("sysfs:video4linux".to_string()),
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

fn find_usb_ids(
    path: &Path,
    missing_fields: &mut Vec<MissingField>,
) -> (Option<String>, Option<String>) {
    let mut current = path.to_path_buf();
    for _ in 0..6 {
        if current.join("idVendor").exists() {
            let vendor =
                read_sysfs_value(&current.join("idVendor"), missing_fields, "Camera vendor");
            let product =
                read_sysfs_value(&current.join("idProduct"), missing_fields, "Camera product");
            return (vendor, product);
        }
        let Some(parent) = current.parent().map(Path::to_path_buf) else {
            break;
        };
        current = parent;
    }
    (None, None)
}
