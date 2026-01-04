use std::fs;
use std::io;
use std::path::Path;

use chrono::Utc;

use crate::core::model::{
    AccessRequirement, Confidence, DataPoint, DataSource, MissingField, MissingReason, Provenance,
    SerialMetrics, SerialPort, SerialPortKind,
};
use crate::core::privilege::PrivilegeContext;

pub fn collect_serial_ports(_privilege: &PrivilegeContext) -> DataPoint<SerialMetrics> {
    let mut missing_fields = Vec::new();
    let provenance = Provenance {
        source: DataSource::Sysfs,
        collected_at: Utc::now(),
        required: AccessRequirement::unprivileged(),
        confidence: Confidence::Low,
    };

    let entries = match fs::read_dir("/dev") {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            missing_fields.push(MissingField {
                name: "Serial ports".to_string(),
                reason: MissingReason::Permission,
                requirement: AccessRequirement::root_only(),
                backend: Some("devfs".to_string()),
            });
            return DataPoint::with_missing(
                SerialMetrics { ports: Vec::new() },
                provenance,
                missing_fields,
                "permissao insuficiente",
            );
        }
        Err(_) => return DataPoint::unavailable("falha ao ler /dev", provenance),
    };

    let mut ports = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !(name.starts_with("ttyS")
            || name.starts_with("ttyUSB")
            || name.starts_with("ttyACM"))
        {
            continue;
        }
        let path = format!("/dev/{name}");
        let kind = if name.starts_with("ttyS") {
            SerialPortKind::Onboard
        } else if name.starts_with("ttyUSB") {
            SerialPortKind::UsbSerial
        } else if name.starts_with("ttyACM") {
            SerialPortKind::UsbAcm
        } else {
            SerialPortKind::Unknown
        };

        let (vendor_id, product_id, driver) =
            read_usb_info_for_tty(&name, &mut missing_fields);

        ports.push(SerialPort {
            name,
            path,
            kind,
            vendor_id,
            product_id,
            driver,
        });
    }

    let confidence = if ports.is_empty() {
        Confidence::Low
    } else {
        Confidence::Medium
    };
    let provenance = Provenance { confidence, ..provenance };
    let metrics = SerialMetrics { ports };
    if missing_fields.is_empty() {
        DataPoint::available(metrics, provenance)
    } else {
        DataPoint::with_missing(metrics, provenance, missing_fields, "campos indisponiveis")
    }
}

fn read_usb_info_for_tty(
    tty: &str,
    missing_fields: &mut Vec<MissingField>,
) -> (Option<String>, Option<String>, Option<String>) {
    let sysfs = Path::new("/sys/class/tty").join(tty).join("device");
    if !sysfs.exists() {
        return (None, None, None);
    }
    let driver = read_driver_name(&sysfs.join("driver"));
    let mut current = sysfs.clone();
    for _ in 0..6 {
        if current.join("idVendor").exists() {
            let vendor = read_sysfs_value(&current.join("idVendor"), missing_fields, "Serial vendor");
            let product = read_sysfs_value(&current.join("idProduct"), missing_fields, "Serial product");
            return (vendor, product, driver);
        }
        let Some(parent) = current.parent().map(Path::to_path_buf) else {
            break;
        };
        current = parent;
    }
    (None, None, driver)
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
                backend: Some("sysfs:tty".to_string()),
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
