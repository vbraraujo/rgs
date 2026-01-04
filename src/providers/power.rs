use std::fs;
use std::io;
use std::path::Path;

use chrono::Utc;

use crate::core::model::{
    AccessRequirement, Availability, BatteryDetails, BatteryState, Confidence, DataPoint, DataSource,
    MissingField, MissingReason, PowerStatus, PowerSummary, Provenance,
};
use crate::core::privilege::PrivilegeContext;

pub fn collect_power(_privilege: &PrivilegeContext) -> DataPoint<PowerStatus> {
    let base = Path::new("/sys/class/power_supply");
    let mut missing_fields = Vec::new();
    let mut permission_issue = false;

    let provenance = Provenance {
        source: DataSource::Sysfs,
        collected_at: Utc::now(),
        required: AccessRequirement::unprivileged(),
        confidence: Confidence::Low,
    };

    if !base.exists() {
        return DataPoint {
            value: None,
            availability: Availability::Unavailable {
                reason: "power_supply sysfs nao presente".to_string(),
            },
            provenance,
            missing_fields,
        };
    }

    let mut batteries = Vec::new();
    let mut ac_online: Option<bool> = None;
    let mut summary_state: Option<BatteryState> = None;
    let mut summary_percent: Option<f32> = None;
    let mut summary_power_w: Option<f32> = None;

    let entries = match fs::read_dir(base) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return DataPoint {
                value: None,
                availability: Availability::Unavailable {
                    reason: "permissao negada para power_supply".to_string(),
                },
                provenance,
                missing_fields: vec![MissingField {
                    name: "Energia/Bateria".to_string(),
                    reason: MissingReason::Permission,
                    requirement: AccessRequirement::root_only(),
                    backend: Some("sysfs:power_supply".to_string()),
                }],
            };
        }
        Err(_) => {
            return DataPoint {
                value: None,
                availability: Availability::Unavailable {
                    reason: "falha ao ler power_supply".to_string(),
                },
                provenance,
                missing_fields,
            };
        }
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let kind = read_string(&path.join("type"), &mut permission_issue)
            .unwrap_or_default()
            .to_lowercase();
        if kind == "battery" {
            let name = entry.file_name().to_string_lossy().to_string();
            let status = read_string(&path.join("status"), &mut permission_issue)
                .and_then(parse_battery_state);
            let capacity_percent = read_f32(&path.join("capacity"), &mut permission_issue);
            let energy_full = read_energy_value(&path, "energy_full", "charge_full", &mut permission_issue);
            let energy_full_design =
                read_energy_value(&path, "energy_full_design", "charge_full_design", &mut permission_issue);
            let health_percent = match (energy_full, energy_full_design) {
                (Some(full), Some(design)) if design > 0 => Some((full as f32 / design as f32) * 100.0),
                _ => None,
            };
            let power_now_w = read_power_now_w(&path, &mut permission_issue);
            let voltage_now_v = read_voltage_now_v(&path, &mut permission_issue);
            let cycle_count = read_u32(&path.join("cycle_count"), &mut permission_issue);

            if summary_state.is_none() {
                summary_state = status.clone();
            }
            if summary_percent.is_none() {
                summary_percent = capacity_percent;
            }
            if summary_power_w.is_none() {
                summary_power_w = power_now_w;
            }

            batteries.push(BatteryDetails {
                name,
                status,
                capacity_percent,
                energy_full,
                energy_full_design,
                health_percent,
                power_now_w,
                voltage_now_v,
                cycle_count,
                source: Some("sysfs:power_supply".to_string()),
            });
        } else if kind == "mains" || kind == "ac" || kind == "usb" {
            if let Some(online) = read_string(&path.join("online"), &mut permission_issue) {
                let online = online.trim() == "1";
                ac_online = Some(ac_online.unwrap_or(false) || online);
            }
        }
    }

    if permission_issue {
        missing_fields.push(MissingField {
            name: "Detalhes de energia".to_string(),
            reason: MissingReason::Permission,
            requirement: AccessRequirement::root_only(),
            backend: Some("sysfs:power_supply".to_string()),
        });
    }

    if batteries.is_empty() && ac_online.is_none() {
        return DataPoint {
            value: None,
            availability: Availability::Unavailable {
                reason: "nenhum status de energia disponivel".to_string(),
            },
            provenance,
            missing_fields,
        };
    }

    let summary = PowerSummary {
        ac_online,
        battery_present: !batteries.is_empty(),
        state: summary_state,
        battery_percent: summary_percent,
        power_now_w: summary_power_w,
    };

    let status = PowerStatus { summary, batteries };
    if missing_fields.is_empty() {
        DataPoint::available(status, provenance)
    } else {
        DataPoint::with_missing(status, provenance, missing_fields, "campos indisponiveis")
    }
}

fn read_string(path: &Path, permission_issue: &mut bool) -> Option<String> {
    match fs::read_to_string(path) {
        Ok(value) => Some(value.trim().to_string()),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            *permission_issue = true;
            None
        }
        Err(_) => None,
    }
}

fn read_f32(path: &Path, permission_issue: &mut bool) -> Option<f32> {
    read_string(path, permission_issue)
        .and_then(|value| value.parse::<f32>().ok())
}

fn read_u32(path: &Path, permission_issue: &mut bool) -> Option<u32> {
    read_string(path, permission_issue)
        .and_then(|value| value.parse::<u32>().ok())
}

fn read_u64(path: &Path, permission_issue: &mut bool) -> Option<u64> {
    read_string(path, permission_issue)
        .and_then(|value| value.parse::<u64>().ok())
}

fn read_energy_value(
    base: &Path,
    primary: &str,
    fallback: &str,
    permission_issue: &mut bool,
) -> Option<u64> {
    read_u64(&base.join(primary), permission_issue)
        .or_else(|| read_u64(&base.join(fallback), permission_issue))
}

fn read_power_now_w(base: &Path, permission_issue: &mut bool) -> Option<f32> {
    if let Some(power) = read_u64(&base.join("power_now"), permission_issue) {
        return Some(power as f32 / 1_000_000.0);
    }
    let current = read_u64(&base.join("current_now"), permission_issue)?;
    let voltage = read_u64(&base.join("voltage_now"), permission_issue)?;
    Some((current as f64 * voltage as f64 / 1_000_000_000_000.0) as f32)
}

fn read_voltage_now_v(base: &Path, permission_issue: &mut bool) -> Option<f32> {
    read_u64(&base.join("voltage_now"), permission_issue).map(|v| v as f32 / 1_000_000.0)
}

fn parse_battery_state(raw: String) -> Option<BatteryState> {
    let value = raw.trim().to_lowercase();
    if value.contains("charging") {
        Some(BatteryState::Charging)
    } else if value.contains("discharging") {
        Some(BatteryState::Discharging)
    } else if value.contains("full") {
        Some(BatteryState::Full)
    } else if value.is_empty() {
        None
    } else {
        Some(BatteryState::Unknown)
    }
}
