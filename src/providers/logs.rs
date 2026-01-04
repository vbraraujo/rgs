use std::fs;
use std::process::Command;

use chrono::Utc;

use crate::core::model::{
    AccessRequirement, Availability, Confidence, DataPoint, DataSource, LogBundle, LogEntry,
    Provenance,
};
use crate::core::privilege::PrivilegeContext;
use crate::logs::LogQuery;

const LOG_FILES: [&str; 4] = [
    "/var/log/kern.log",
    "/var/log/syslog",
    "/var/log/messages",
    "/var/log/dmesg",
];

pub fn collect_logs(query: &LogQuery, privilege: &PrivilegeContext) -> DataPoint<LogBundle> {
    if let Some(bundle) = collect_journalctl(query) {
        return bundle;
    }

    let provenance = Provenance {
        source: DataSource::LogFile,
        collected_at: Utc::now(),
        required: AccessRequirement {
            requires_root: false,
            required_groups: Vec::new(),
            required_caps: Vec::new(),
        },
        confidence: Confidence::Low,
    };

    let mut chosen = None;
    for path in LOG_FILES {
        if let Ok(content) = fs::read_to_string(path) {
            chosen = Some((path.to_string(), content));
            break;
        }
    }

    let (source_path, content) = match chosen {
        Some(value) => value,
        None => {
            let reason = if privilege.is_root {
                "no readable log files found"
            } else {
                "no readable log files found (may require root)"
            };
            return DataPoint {
                value: None,
                availability: Availability::Unavailable {
                    reason: reason.to_string(),
                },
                provenance,
                missing_fields: Vec::new(),
            };
        }
    };

    let mut entries = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    let start = lines.len().saturating_sub(query.limit);
    for line in &lines[start..] {
        if !query.keywords.is_empty()
            && !query
                .keywords
                .iter()
                .any(|kw| line.to_lowercase().contains(&kw.to_lowercase()))
        {
            continue;
        }
        entries.push(LogEntry {
            timestamp: None,
            message: line.to_string(),
        });
    }

    let filters = if query.keywords.is_empty() {
        vec![format!("source={source_path}")]
    } else {
        vec![
            format!("source={source_path}"),
            format!("keywords={}", query.keywords.join(",")),
        ]
    };

    DataPoint::available(
        LogBundle {
            source: DataSource::LogFile,
            filters,
            time_range: query.since.map(|since| (since, Utc::now())),
            entries,
        },
        provenance,
    )
}

fn collect_journalctl(query: &LogQuery) -> Option<DataPoint<LogBundle>> {
    let mut cmd = Command::new("journalctl");
    cmd.arg("-k")
        .arg("--no-pager")
        .arg("--output=short-iso")
        .arg("-n")
        .arg(query.limit.to_string());
    if let Some(since) = query.since {
        cmd.arg("--since").arg(since.to_rfc3339());
    }

    let output = match cmd.output() {
        Ok(output) => output,
        Err(_) => return None,
    };

    if !output.status.success() {
        return None;
    }

    let content = String::from_utf8_lossy(&output.stdout);
    let mut entries = Vec::new();
    for line in content.lines() {
        if !query.keywords.is_empty()
            && !query
                .keywords
                .iter()
                .any(|kw| line.to_lowercase().contains(&kw.to_lowercase()))
        {
            continue;
        }
        entries.push(LogEntry {
            timestamp: None,
            message: line.to_string(),
        });
    }

    Some(DataPoint::available(
        LogBundle {
            source: DataSource::Journal,
            filters: vec!["journalctl".to_string()],
            time_range: query.since.map(|since| (since, Utc::now())),
            entries,
        },
        Provenance {
            source: DataSource::Journal,
            collected_at: Utc::now(),
            required: AccessRequirement {
                requires_root: false,
                required_groups: vec!["systemd-journal".to_string()],
                required_caps: Vec::new(),
            },
            confidence: Confidence::Low,
        },
    ))
}
