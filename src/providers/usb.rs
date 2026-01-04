use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use chrono::Utc;

use crate::core::model::{
    AccessRequirement, Confidence, DataPoint, DataSource, MissingField, MissingReason, Provenance,
    UsbDevice, UsbInterface, UsbMetrics, UsbPower,
};
use crate::core::privilege::PrivilegeContext;

pub fn collect_usb(_privilege: &PrivilegeContext) -> DataPoint<UsbMetrics> {
    let base = Path::new("/sys/bus/usb/devices");
    let mut missing_fields = Vec::new();
    let provenance = Provenance {
        source: DataSource::Sysfs,
        collected_at: Utc::now(),
        required: AccessRequirement::unprivileged(),
        confidence: Confidence::Low,
    };

    if !base.exists() {
        return DataPoint::unavailable("usb sysfs indisponivel", provenance);
    }

    let entries = match fs::read_dir(base) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            missing_fields.push(MissingField {
                name: "USB devices".to_string(),
                reason: MissingReason::Permission,
                requirement: AccessRequirement::root_only(),
                backend: Some("sysfs:usb".to_string()),
            });
            return DataPoint::with_missing(
                UsbMetrics { devices: Vec::new() },
                provenance,
                missing_fields,
                "permissao insuficiente",
            );
        }
        Err(_) => return DataPoint::unavailable("falha ao ler sysfs usb", provenance),
    };

    let mut devices = Vec::new();
    let mut interface_map = HashMap::new();
    let mut device_paths = Vec::new();

    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name.contains(':') {
            interface_map.insert(name, path);
        } else {
            device_paths.push(path);
        }
    }

    for path in device_paths {
        if !path.join("idVendor").exists() {
            continue;
        }
        let id = path
            .file_name()
            .map(|value| value.to_string_lossy().to_string())
            .unwrap_or_else(|| "usb".to_string());
        let vendor_id = read_sysfs_value(&path.join("idVendor"), &mut missing_fields, "USB vendor");
        let product_id =
            read_sysfs_value(&path.join("idProduct"), &mut missing_fields, "USB product");
        let manufacturer =
            read_sysfs_value(&path.join("manufacturer"), &mut missing_fields, "USB manufacturer");
        let product = read_sysfs_value(&path.join("product"), &mut missing_fields, "USB product");
        let bus = read_sysfs_value(&path.join("busnum"), &mut missing_fields, "USB bus")
            .and_then(|value| value.parse::<u8>().ok());
        let address = read_sysfs_value(&path.join("devnum"), &mut missing_fields, "USB address")
            .and_then(|value| value.parse::<u8>().ok());
        let speed_mbps = read_sysfs_value(&path.join("speed"), &mut missing_fields, "USB speed")
            .and_then(|value| value.parse::<f32>().ok());
        let class_code = read_sysfs_value(&path.join("bDeviceClass"), &mut missing_fields, "USB class");
        let mut class = class_code
            .as_deref()
            .and_then(parse_hex_u8)
            .and_then(|code| usb_class_name(code).map(|name| name.to_string()));
        let driver = read_driver_name(&path.join("driver"));

        let interfaces = read_interfaces(&id, &interface_map, &mut missing_fields);
        if class.is_none() {
            class = interfaces
                .iter()
                .find_map(|iface| iface.class.clone());
        }

        let power = read_power(&path.join("power"), &mut missing_fields);

        devices.push(UsbDevice {
            id,
            bus,
            address,
            vendor_id,
            product_id,
            manufacturer,
            product,
            speed_mbps,
            class,
            driver,
            path: path.to_str().map(|value| value.to_string()),
            interfaces,
            power,
        });
    }

    let confidence = if devices.is_empty() {
        Confidence::Low
    } else {
        Confidence::Medium
    };
    let provenance = Provenance { confidence, ..provenance };
    let metrics = UsbMetrics { devices };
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
                backend: Some("sysfs:usb".to_string()),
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

fn parse_hex_u8(value: &str) -> Option<u8> {
    u8::from_str_radix(value.trim().trim_start_matches("0x"), 16).ok()
}

fn usb_class_name(code: u8) -> Option<&'static str> {
    match code {
        0x01 => Some("audio"),
        0x02 => Some("comm"),
        0x03 => Some("hid"),
        0x05 => Some("physical"),
        0x06 => Some("image"),
        0x07 => Some("printer"),
        0x08 => Some("storage"),
        0x09 => Some("hub"),
        0x0a => Some("cdc-data"),
        0x0b => Some("smartcard"),
        0x0d => Some("security"),
        0x0e => Some("video"),
        0x0f => Some("healthcare"),
        0x10 => Some("av"),
        0x11 => Some("billboard"),
        0x12 => Some("usb-c"),
        _ => None,
    }
}

fn read_interfaces(
    device_id: &str,
    interface_map: &HashMap<String, PathBuf>,
    missing_fields: &mut Vec<MissingField>,
) -> Vec<UsbInterface> {
    let mut interfaces = Vec::new();
    let prefix = format!("{device_id}:");
    for (name, path) in interface_map.iter() {
        if !name.starts_with(&prefix) {
            continue;
        }
        let number = read_sysfs_value(
            &path.join("bInterfaceNumber"),
            missing_fields,
            "USB interface number",
        )
        .and_then(|value| value.parse::<u8>().ok());
        let class = read_sysfs_value(
            &path.join("bInterfaceClass"),
            missing_fields,
            "USB interface class",
        )
        .as_deref()
        .and_then(parse_hex_u8)
        .and_then(|code| usb_class_name(code).map(|name| name.to_string()));
        let description = read_sysfs_value(&path.join("interface"), missing_fields, "USB interface");
        let driver = read_driver_name(&path.join("driver"));
        interfaces.push(UsbInterface {
            number,
            class,
            driver,
            description,
        });
    }
    interfaces
}

fn read_power(path: &Path, missing_fields: &mut Vec<MissingField>) -> Option<UsbPower> {
    if !path.exists() {
        return None;
    }
    let control = read_sysfs_value(&path.join("control"), missing_fields, "USB power control");
    let runtime_status =
        read_sysfs_value(&path.join("runtime_status"), missing_fields, "USB power status");
    let autosuspend_delay_ms = read_sysfs_value(
        &path.join("autosuspend_delay_ms"),
        missing_fields,
        "USB autosuspend",
    )
    .and_then(|value| value.parse::<i32>().ok());
    if control.is_none() && runtime_status.is_none() && autosuspend_delay_ms.is_none() {
        return None;
    }
    Some(UsbPower {
        control,
        runtime_status,
        autosuspend_delay_ms,
    })
}
