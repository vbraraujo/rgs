use std::cmp::Ordering;
use std::fs;
use std::io;
use std::path::Path;

use chrono::Utc;
use sysinfo::System;

use crate::core::model::{
    AccessRequirement, Confidence, CpuMetrics, DataPoint, DataSource, MissingField, MissingReason,
    ProcessInfo, Provenance,
};
use crate::core::privilege::PrivilegeContext;

pub fn collect_cpu(system: &System, _privilege: &PrivilegeContext) -> DataPoint<CpuMetrics> {
    let usage_percent = system.global_cpu_info().cpu_usage();
    let top_process = system
        .processes()
        .values()
        .max_by(|a, b| a.cpu_usage().partial_cmp(&b.cpu_usage()).unwrap_or(Ordering::Equal))
        .map(|proc| ProcessInfo {
            pid: proc.pid().as_u32() as i32,
            name: proc.name().to_string(),
            cpu_percent: proc.cpu_usage(),
        });

    let load_avg = read_loadavg().or_else(|| {
        let avg = System::load_average();
        Some((avg.one as f32, avg.five as f32, avg.fifteen as f32))
    });

    let mut missing_fields = Vec::new();
    let frequency_mhz = read_cpu_freq(&mut missing_fields);
    let governor = read_cpu_governor(&mut missing_fields);

    let metrics = CpuMetrics {
        usage_percent: Some(usage_percent),
        load_avg,
        top_process,
        frequency_mhz,
        governor,
    };

    let provenance = Provenance {
        source: DataSource::Sysinfo,
        collected_at: Utc::now(),
        required: AccessRequirement::unprivileged(),
        confidence: Confidence::Medium,
    };

    if missing_fields.is_empty() {
        DataPoint::available(metrics, provenance)
    } else {
        DataPoint::with_missing(metrics, provenance, missing_fields, "campos indisponiveis")
    }
}

fn read_loadavg() -> Option<(f32, f32, f32)> {
    let content = fs::read_to_string("/proc/loadavg").ok()?;
    let mut parts = content.split_whitespace();
    let one = parts.next()?.parse::<f32>().ok()?;
    let five = parts.next()?.parse::<f32>().ok()?;
    let fifteen = parts.next()?.parse::<f32>().ok()?;
    Some((one, five, fifteen))
}

fn read_cpu_freq(missing_fields: &mut Vec<MissingField>) -> Option<u64> {
    let base = Path::new("/sys/devices/system/cpu/cpu0/cpufreq");
    let paths = [base.join("scaling_cur_freq"), base.join("cpuinfo_cur_freq")];
    for path in paths {
        if let Some(value) = read_sysfs_value(&path, missing_fields, "CPU freq (scaling)") {
            if let Ok(khz) = value.parse::<u64>() {
                return Some(khz / 1000);
            }
        }
    }
    None
}

fn read_cpu_governor(missing_fields: &mut Vec<MissingField>) -> Option<String> {
    let path = Path::new("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor");
    read_sysfs_value(path, missing_fields, "CPU governor")
}

fn read_sysfs_value(
    path: &Path,
    missing_fields: &mut Vec<MissingField>,
    name: &str,
) -> Option<String> {
    match fs::read_to_string(path) {
        Ok(value) => Some(value.trim().to_string()),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            missing_fields.push(MissingField {
                name: name.to_string(),
                reason: MissingReason::Permission,
                requirement: AccessRequirement::root_only(),
                backend: Some("sysfs:cpufreq".to_string()),
            });
            None
        }
        Err(_) => None,
    }
}
