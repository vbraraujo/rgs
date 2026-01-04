use std::fs;
use std::io;
use std::path::Path;

use chrono::Utc;

use crate::core::model::{
    AccessRequirement, Availability, Confidence, DataPoint, DataSource, MissingField, MissingReason,
    Provenance, SensorKind, SensorMetrics, SensorReading, SensorSummary, SensorUnit,
};
use crate::core::privilege::PrivilegeContext;

pub fn collect_sensors(_privilege: &PrivilegeContext) -> DataPoint<SensorMetrics> {
    let mut readings = Vec::new();
    let mut missing_fields = Vec::new();
    let mut permission_issue = false;

    let base = Path::new("/sys/class/hwmon");
    let hwmon_present = base.exists();
    if hwmon_present {
        match fs::read_dir(base) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if let Ok(mut sensors) = read_hwmon(&path, &mut permission_issue) {
                        readings.append(&mut sensors);
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                permission_issue = true;
            }
            Err(_) => {}
        }
    }

    if readings.is_empty() {
        let mut thermal_readings = read_thermal_zones(&mut permission_issue);
        readings.append(&mut thermal_readings);
    }

    if permission_issue {
        missing_fields.push(MissingField {
            name: "Sensores hwmon".to_string(),
            reason: MissingReason::Permission,
            requirement: AccessRequirement::root_only(),
            backend: Some("sysfs:hwmon".to_string()),
        });
    } else if !hwmon_present {
        missing_fields.push(MissingField {
            name: "Sensores hwmon".to_string(),
            reason: MissingReason::NotSupported,
            requirement: AccessRequirement::unprivileged(),
            backend: Some("sysfs:hwmon".to_string()),
        });
    }

    let confidence = if readings.is_empty() {
        Confidence::Low
    } else if readings.iter().any(|r| r.chip.is_some()) {
        Confidence::Medium
    } else {
        Confidence::Low
    };

    let provenance = Provenance {
        source: DataSource::Sysfs,
        collected_at: Utc::now(),
        required: AccessRequirement::unprivileged(),
        confidence,
    };

    if readings.is_empty() {
        return DataPoint {
            value: None,
            availability: Availability::Unavailable {
                reason: "nenhum sensor encontrado".to_string(),
            },
            provenance,
            missing_fields,
        };
    }

    let summary = build_summary(&readings);
    let metrics = SensorMetrics { readings, summary };
    if missing_fields.is_empty() {
        DataPoint::available(metrics, provenance)
    } else {
        DataPoint::with_missing(metrics, provenance, missing_fields, "campos indisponiveis")
    }
}

fn read_hwmon(path: &Path, permission_issue: &mut bool) -> Result<Vec<SensorReading>, io::Error> {
    let chip = fs::read_to_string(path.join("name"))
        .ok()
        .map(|s| s.trim().to_string());
    let mut readings = Vec::new();

    let entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            *permission_issue = true;
            return Ok(readings);
        }
        Err(err) => return Err(err),
    };

    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let file_name = file_name.to_string_lossy();
        if let Some((index, kind)) = parse_hwmon_kind(&file_name) {
            let input_path = path.join(file_name.as_ref());
            let raw = match read_value(&input_path, permission_issue) {
                Some(value) => value,
                None => continue,
            };
            if kind == SensorKind::Temperature {
                let temp_c = normalize_temp(raw);
                let label = read_label(path, "temp", index)
                    .or_else(|| chip.clone())
                    .unwrap_or_else(|| format!("temp{index}"));
                let high = read_limit(path, "temp", index, "max", permission_issue);
                let crit = read_limit(path, "temp", index, "crit", permission_issue);
                readings.push(SensorReading {
                    kind,
                    label,
                    value: temp_c,
                    unit: SensorUnit::Celsius,
                    high,
                    crit,
                    chip: chip.clone(),
                });
            } else if kind == SensorKind::Fan {
                let rpm = raw;
                let label = read_label(path, "fan", index)
                    .or_else(|| chip.clone())
                    .unwrap_or_else(|| format!("fan{index}"));
                readings.push(SensorReading {
                    kind,
                    label,
                    value: rpm,
                    unit: SensorUnit::Rpm,
                    high: None,
                    crit: None,
                    chip: chip.clone(),
                });
            }
        }
    }

    Ok(readings)
}

fn parse_hwmon_kind(name: &str) -> Option<(usize, SensorKind)> {
    if let Some(index) = name.strip_prefix("temp") {
        if let Some(index) = index.strip_suffix("_input") {
            return index.parse::<usize>().ok().map(|idx| (idx, SensorKind::Temperature));
        }
    }
    if let Some(index) = name.strip_prefix("fan") {
        if let Some(index) = index.strip_suffix("_input") {
            return index.parse::<usize>().ok().map(|idx| (idx, SensorKind::Fan));
        }
    }
    None
}

fn read_label(path: &Path, prefix: &str, index: usize) -> Option<String> {
    let label_path = path.join(format!("{prefix}{index}_label"));
    fs::read_to_string(label_path).ok().map(|s| s.trim().to_string())
}

fn read_limit(
    path: &Path,
    prefix: &str,
    index: usize,
    suffix: &str,
    permission_issue: &mut bool,
) -> Option<f32> {
    let limit_path = path.join(format!("{prefix}{index}_{suffix}"));
    read_value(&limit_path, permission_issue).map(normalize_temp)
}

fn read_value(path: &Path, permission_issue: &mut bool) -> Option<f32> {
    match fs::read_to_string(path) {
        Ok(value) => value.trim().parse::<f32>().ok(),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            *permission_issue = true;
            None
        }
        Err(_) => None,
    }
}

fn normalize_temp(raw: f32) -> f32 {
    if raw > 1000.0 {
        raw / 1000.0
    } else {
        raw
    }
}

fn read_thermal_zones(permission_issue: &mut bool) -> Vec<SensorReading> {
    let mut readings = Vec::new();
    let base = Path::new("/sys/class/thermal");
    if !base.exists() {
        return readings;
    }
    let entries = match fs::read_dir(base) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            *permission_issue = true;
            return readings;
        }
        Err(_) => return readings,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path
            .file_name()
            .map(|n| n.to_string_lossy().starts_with("thermal_zone"))
            .unwrap_or(false)
        {
            continue;
        }
        let temp_path = path.join("temp");
        let label_path = path.join("type");
        let raw = match read_value(&temp_path, permission_issue) {
            Some(value) => value,
            None => continue,
        };
        let temp_c = normalize_temp(raw);
        let label = fs::read_to_string(label_path)
            .ok()
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| "thermal".to_string());
        readings.push(SensorReading {
            kind: SensorKind::Temperature,
            label,
            value: temp_c,
            unit: SensorUnit::Celsius,
            high: None,
            crit: None,
            chip: Some("thermal_zone".to_string()),
        });
    }
    readings
}

fn build_summary(readings: &[SensorReading]) -> Option<SensorSummary> {
    let temps = readings
        .iter()
        .filter(|r| r.kind == SensorKind::Temperature)
        .collect::<Vec<_>>();
    if temps.is_empty() {
        return None;
    }

    let mut primary = temps.iter().find(|r| {
        let label = r.label.to_lowercase();
        label.contains("package") || label.contains("cpu")
    });

    if primary.is_none() {
        primary = temps
            .iter()
            .max_by(|a, b| a.value.partial_cmp(&b.value).unwrap_or(std::cmp::Ordering::Equal));
    }

    primary.map(|sensor| SensorSummary {
        label: sensor.label.clone(),
        temp_c: sensor.value,
        high: sensor.high,
        crit: sensor.crit,
        total: readings.len(),
    })
}
