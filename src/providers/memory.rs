use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;

use chrono::Utc;
use sysinfo::System;

use crate::core::model::{
    AccessRequirement, Confidence, DataPoint, DataSource, MemoryMetrics, MemoryModule, MemoryModules,
    MissingField, MissingReason, Provenance,
};
use crate::core::privilege::PrivilegeContext;

pub fn collect_memory(system: &System, privilege: &PrivilegeContext) -> DataPoint<MemoryMetrics> {
    let (mut metrics, source, confidence) = if let Some(metrics) = read_meminfo() {
        (metrics, DataSource::Procfs, Confidence::High)
    } else {
        let total = system.total_memory();
        let available = system.available_memory();
        let used = total.saturating_sub(available);
        (
            MemoryMetrics {
                total_bytes: Some(total),
                available_bytes: Some(available),
                used_bytes: Some(used),
                buffers_bytes: None,
                cached_bytes: None,
                swap_total_bytes: Some(system.total_swap()),
                swap_used_bytes: Some(system.used_swap()),
                modules: None,
            },
            DataSource::Sysinfo,
            Confidence::Medium,
        )
    };

    let (modules, missing_fields) = collect_memory_modules(privilege);
    metrics.modules = modules;

    let provenance = Provenance {
        source,
        collected_at: Utc::now(),
        required: AccessRequirement::unprivileged(),
        confidence,
    };

    if missing_fields.is_empty() {
        DataPoint::available(metrics, provenance)
    } else {
        DataPoint::with_missing(
            metrics,
            provenance,
            missing_fields,
            "campos indisponiveis",
        )
    }
}

fn read_meminfo() -> Option<MemoryMetrics> {
    let content = fs::read_to_string("/proc/meminfo").ok()?;
    let mut values: HashMap<&str, u64> = HashMap::new();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(value) = parts.next() else {
            continue;
        };
        if let Ok(value) = value.parse::<u64>() {
            values.insert(key.trim_end_matches(':'), value);
        }
    }

    let total_bytes = values.get("MemTotal").map(|kb| kb * 1024);
    let available_bytes = values.get("MemAvailable").map(|kb| kb * 1024);
    let used_bytes = match (total_bytes, available_bytes) {
        (Some(total), Some(available)) => Some(total.saturating_sub(available)),
        _ => None,
    };
    let buffers_bytes = values.get("Buffers").map(|kb| kb * 1024);
    let cached_bytes = values.get("Cached").map(|kb| kb * 1024);
    let swap_total_bytes = values.get("SwapTotal").map(|kb| kb * 1024);
    let swap_free_bytes = values.get("SwapFree").map(|kb| kb * 1024);
    let swap_used_bytes = match (swap_total_bytes, swap_free_bytes) {
        (Some(total), Some(free)) => Some(total.saturating_sub(free)),
        _ => None,
    };

    Some(MemoryMetrics {
        total_bytes,
        available_bytes,
        used_bytes,
        buffers_bytes,
        cached_bytes,
        swap_total_bytes,
        swap_used_bytes,
        modules: None,
    })
}

fn collect_memory_modules(privilege: &PrivilegeContext) -> (Option<MemoryModules>, Vec<MissingField>) {
    let mut missing_fields = Vec::new();

    match read_sysfs_dmi_modules() {
        Ok(Some(modules)) => return (Some(modules), Vec::new()),
        Ok(None) => {}
        Err(err) => {
            if err.kind() == io::ErrorKind::PermissionDenied {
                missing_fields.push(missing_permission(
                    "Slots/modulos de memoria",
                    "sysfs:dmi",
                ));
            }
        }
    }

    if privilege.is_root {
        match read_dmidecode_modules() {
            Ok(Some(modules)) => return (Some(modules), Vec::new()),
            Ok(None) => {
                missing_fields.push(missing_not_supported(
                    "Slots/modulos de memoria",
                    "dmidecode",
                ));
            }
            Err(err) => {
                missing_fields.push(MissingField {
                    name: "Slots/modulos de memoria".to_string(),
                    reason: MissingReason::NotAvailable,
                    requirement: AccessRequirement::root_only(),
                    backend: Some(format!("dmidecode ({err})")),
                });
            }
        }
    } else {
        let already_marked = missing_fields
            .iter()
            .any(|field| field.name == "Slots/modulos de memoria");
        if !already_marked {
            missing_fields.push(missing_permission(
                "Slots/modulos de memoria",
                "dmidecode",
            ));
        }
    }

    (None, missing_fields)
}

fn read_sysfs_dmi_modules() -> Result<Option<MemoryModules>, io::Error> {
    let base = Path::new("/sys/firmware/dmi/entries");
    if !base.exists() {
        return Ok(None);
    }

    let mut modules = Vec::new();
    for entry in fs::read_dir(base)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let file_name = file_name.to_string_lossy();
        if !file_name.starts_with("17-") {
            continue;
        }
        let raw_path = entry.path().join("raw");
        let raw = fs::read(&raw_path)?;
        if raw.len() < 4 {
            continue;
        }
        let len = raw[1] as usize;
        if raw[0] != 17 || len < 4 || raw.len() < len {
            continue;
        }
        let strings = parse_smbios_strings(&raw, len);
        let module = MemoryModule {
            locator: smbios_string(&strings, raw.get(0x10).copied().unwrap_or(0)),
            size_bytes: parse_smbios_size(&raw, len),
            speed_mhz: parse_smbios_speed(&raw, len),
            manufacturer: smbios_string(&strings, raw.get(0x17).copied().unwrap_or(0)),
            part_number: smbios_string(&strings, raw.get(0x1a).copied().unwrap_or(0)),
        };
        modules.push(module);
    }

    if modules.is_empty() {
        return Ok(None);
    }

    let slots_total = Some(modules.len());
    let slots_filled = Some(modules.iter().filter(|m| m.size_bytes.unwrap_or(0) > 0).count());
    Ok(Some(MemoryModules {
        slots_total,
        slots_filled,
        modules,
        source: Some("sysfs:dmi".to_string()),
    }))
}

fn read_dmidecode_modules() -> Result<Option<MemoryModules>, io::Error> {
    let output = Command::new("dmidecode")
        .args(["-t", "memory"])
        .output()?;
    if !output.status.success() {
        return Ok(None);
    }
    let content = String::from_utf8_lossy(&output.stdout);
    let mut modules = Vec::new();
    let mut current: Option<MemoryModule> = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed == "Memory Device" {
            if let Some(module) = current.take() {
                modules.push(module);
            }
            current = Some(MemoryModule {
                locator: None,
                size_bytes: None,
                speed_mhz: None,
                manufacturer: None,
                part_number: None,
            });
            continue;
        }
        let Some(module) = current.as_mut() else {
            continue;
        };

        if let Some(value) = trimmed.strip_prefix("Locator:") {
            let value = value.trim();
            if !value.is_empty() && !value.eq_ignore_ascii_case("not specified") {
                module.locator = Some(value.to_string());
            }
        } else if let Some(value) = trimmed.strip_prefix("Size:") {
            let value = value.trim();
            if value.contains("No Module") || value.contains("Not Installed") {
                module.size_bytes = None;
            } else if let Some(size_bytes) = parse_dmidecode_size(value) {
                module.size_bytes = Some(size_bytes);
            }
        } else if let Some(value) = trimmed.strip_prefix("Speed:") {
            module.speed_mhz = parse_dmidecode_speed(value.trim());
        } else if let Some(value) = trimmed.strip_prefix("Manufacturer:") {
            let value = value.trim();
            if !value.is_empty() && !value.eq_ignore_ascii_case("not specified") {
                module.manufacturer = Some(value.to_string());
            }
        } else if let Some(value) = trimmed.strip_prefix("Part Number:") {
            let value = value.trim();
            if !value.is_empty() && !value.eq_ignore_ascii_case("not specified") {
                module.part_number = Some(value.trim_end().to_string());
            }
        }
    }

    if let Some(module) = current.take() {
        modules.push(module);
    }

    if modules.is_empty() {
        return Ok(None);
    }

    let slots_total = Some(modules.len());
    let slots_filled = Some(modules.iter().filter(|m| m.size_bytes.unwrap_or(0) > 0).count());
    Ok(Some(MemoryModules {
        slots_total,
        slots_filled,
        modules,
        source: Some("dmidecode".to_string()),
    }))
}

fn parse_smbios_strings(raw: &[u8], start: usize) -> Vec<String> {
    let mut strings = Vec::new();
    let mut current = Vec::new();
    let mut idx = start;
    while idx < raw.len() {
        let byte = raw[idx];
        if byte == 0 {
            if idx + 1 < raw.len() && raw[idx + 1] == 0 {
                if !current.is_empty() {
                    strings.push(String::from_utf8_lossy(&current).trim().to_string());
                }
                break;
            }
            strings.push(String::from_utf8_lossy(&current).trim().to_string());
            current.clear();
        } else {
            current.push(byte);
        }
        idx += 1;
    }
    strings
}

fn smbios_string(strings: &[String], index: u8) -> Option<String> {
    if index == 0 {
        return None;
    }
    strings.get(index as usize - 1).cloned().and_then(|s| {
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    })
}

fn parse_smbios_size(raw: &[u8], len: usize) -> Option<u64> {
    let size = read_u16(raw, 0x0c)?;
    if size == 0 || size == 0xffff {
        return None;
    }
    if size == 0x7fff {
        if len >= 0x20 {
            let extended = read_u32(raw, 0x1c)? as u64;
            if extended > 0 {
                return Some(extended * 1024 * 1024);
            }
        }
        return None;
    }
    if size & 0x8000 != 0 {
        let kb = (size & 0x7fff) as u64;
        return Some(kb * 1024);
    }
    Some(size as u64 * 1024 * 1024)
}

fn parse_smbios_speed(raw: &[u8], len: usize) -> Option<u32> {
    if len < 0x17 {
        return None;
    }
    let speed = read_u16(raw, 0x15)?;
    if speed == 0 || speed == 0xffff {
        None
    } else {
        Some(speed as u32)
    }
}

fn read_u16(raw: &[u8], offset: usize) -> Option<u16> {
    if raw.len() < offset + 2 {
        return None;
    }
    Some(u16::from_le_bytes([raw[offset], raw[offset + 1]]))
}

fn read_u32(raw: &[u8], offset: usize) -> Option<u32> {
    if raw.len() < offset + 4 {
        return None;
    }
    Some(u32::from_le_bytes([
        raw[offset],
        raw[offset + 1],
        raw[offset + 2],
        raw[offset + 3],
    ]))
}

fn parse_dmidecode_size(value: &str) -> Option<u64> {
    let mut parts = value.split_whitespace();
    let size = parts.next()?.parse::<f64>().ok()?;
    let unit = parts.next().unwrap_or("MB");
    let bytes = match unit {
        "KB" => size * 1024.0,
        "MB" => size * 1024.0 * 1024.0,
        "GB" => size * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some(bytes as u64)
}

fn parse_dmidecode_speed(value: &str) -> Option<u32> {
    let mut parts = value.split_whitespace();
    let speed = parts.next()?.parse::<u32>().ok()?;
    Some(speed)
}

fn missing_permission(name: &str, backend: &str) -> MissingField {
    MissingField {
        name: name.to_string(),
        reason: MissingReason::Permission,
        requirement: AccessRequirement::root_only(),
        backend: Some(backend.to_string()),
    }
}

fn missing_not_supported(name: &str, backend: &str) -> MissingField {
    MissingField {
        name: name.to_string(),
        reason: MissingReason::NotSupported,
        requirement: AccessRequirement::unprivileged(),
        backend: Some(backend.to_string()),
    }
}
