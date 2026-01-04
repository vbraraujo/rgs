use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use chrono::{DateTime, Utc};
use regex::Regex;

use crate::config::PrivacyMode;
use crate::core::model::{AccessRequirement, AnalysisProblem, SystemSnapshot};
use crate::core::privilege::PrivilegeContext;
use crate::logs::{
    intents_for_alert, intents_for_problem, intents_for_subsystem, LogAvailability, LogBackend,
    LogContent, LogDescriptor, LogFilters, LogIntent, LogKind, LogProvenance, LogScope,
    LogSensitivity, LogSource, Subsystem,
};

const LOG_LINE_LIMIT: usize = 2000;
const LOG_FETCH_LIMIT: usize = 4000;
const DEFAULT_LOG_FILES: [&str; 4] = [
    "/var/log/kern.log",
    "/var/log/syslog",
    "/var/log/messages",
    "/var/log/dmesg",
];

pub struct LogResolver {
    privilege: PrivilegeContext,
    cache: HashMap<String, CachedLog>,
    backends: BackendAvailability,
}

#[derive(Debug, Clone)]
struct CachedLog {
    lines: Vec<String>,
    truncated: bool,
    collected_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct BackendAvailability {
    journalctl: bool,
    dmesg: bool,
    log_files: Vec<String>,
}

impl LogResolver {
    pub fn new(privilege: PrivilegeContext) -> Self {
        let backends = BackendAvailability {
            journalctl: command_available("journalctl"),
            dmesg: command_available("dmesg"),
            log_files: DEFAULT_LOG_FILES
                .iter()
                .filter(|path| Path::new(path).exists())
                .map(|path| (*path).to_string())
                .collect(),
        };
        Self {
            privilege,
            cache: HashMap::new(),
            backends,
        }
    }

    pub fn descriptors_for_subsystem(
        &mut self,
        subsystem: Subsystem,
        snapshot: &SystemSnapshot,
    ) -> Vec<LogDescriptor> {
        let intents = intents_for_subsystem(subsystem, snapshot);
        self.build_descriptors(intents)
    }

    pub fn descriptors_for_alert(
        &mut self,
        alert: &crate::core::model::Alert,
        snapshot: &SystemSnapshot,
    ) -> Vec<LogDescriptor> {
        let intents = intents_for_alert(alert, snapshot);
        self.build_descriptors(intents)
    }

    pub fn descriptors_for_problem(
        &mut self,
        problem: &AnalysisProblem,
        snapshot: &SystemSnapshot,
    ) -> Vec<LogDescriptor> {
        let intents = intents_for_problem(problem, snapshot);
        self.build_descriptors(intents)
    }

    pub fn descriptors_for_problem_with_window(
        &mut self,
        problem: &AnalysisProblem,
        snapshot: &SystemSnapshot,
        time_window: chrono::Duration,
    ) -> Vec<LogDescriptor> {
        let mut intents = intents_for_problem(problem, snapshot);
        for intent in &mut intents {
            intent.time_window = time_window;
        }
        self.build_descriptors(intents)
    }

    pub fn content_for_descriptor(
        &mut self,
        descriptor: &LogDescriptor,
        snapshot: &SystemSnapshot,
        privacy: PrivacyMode,
    ) -> LogContent {
        match descriptor.availability {
            LogAvailability::Available => {}
            LogAvailability::Restricted { .. } => {
                return LogContent {
                    content: "Log restrito: requer privilegios".to_string(),
                    truncated: false,
                    provenance: LogProvenance {
                        source: descriptor.source.clone(),
                        filters: descriptor.filters_applied.clone(),
                        time_range: descriptor.time_range,
                        redacted: false,
                    },
                };
            }
            LogAvailability::NotSupported { .. } => {
                return LogContent {
                    content: "Log nao suportado neste sistema".to_string(),
                    truncated: false,
                    provenance: LogProvenance {
                        source: descriptor.source.clone(),
                        filters: descriptor.filters_applied.clone(),
                        time_range: descriptor.time_range,
                        redacted: false,
                    },
                };
            }
        }

        let cache_key = cache_key(descriptor, descriptor.time_range);
        let cached = self.cache.get(&cache_key).cloned();
        let (lines, truncated, _collected_at) = if let Some(entry) = cached {
            (entry.lines, entry.truncated, entry.collected_at)
        } else {
            let result = self.fetch_lines(descriptor, LOG_LINE_LIMIT);
            self.cache.insert(
                cache_key,
                CachedLog {
                    lines: result.lines.clone(),
                    truncated: result.truncated,
                    collected_at: result.collected_at,
                },
            );
            (result.lines, result.truncated, result.collected_at)
        };

        let mut content = lines.join("\n");
        let redacted = apply_privacy(&mut content, snapshot, privacy, descriptor.intent.sensitivity);

        LogContent {
            content,
            truncated,
            provenance: LogProvenance {
                source: descriptor.source.clone(),
                filters: descriptor.filters_applied.clone(),
                time_range: descriptor.time_range,
                redacted,
            },
        }
    }

    fn build_descriptors(&mut self, intents: Vec<LogIntent>) -> Vec<LogDescriptor> {
        let now = Utc::now();
        let mut descriptors = Vec::new();
        for intent in intents {
            let source = resolve_source(&self.backends, &intent);
            let time_range = Some((now - intent.time_window, now));
            let (availability, summary) = match source.as_ref() {
                Some(source) => self.build_summary(source, &intent, time_range),
                None => (
                    LogAvailability::NotSupported {
                        reason: "backend indisponivel".to_string(),
                    },
                    "backend indisponivel".to_string(),
                ),
            };

            let Some(source) = source else {
                descriptors.push(LogDescriptor {
                    title: title_for_intent(&intent),
                    kind: LogKind::GeneralFiltered,
                    source: LogSource {
                        backend: LogBackend::ProviderSpecific("none".to_string()),
                        requirement: AccessRequirement::unprivileged(),
                        backend_name: "n/a".to_string(),
                        meta: Vec::new(),
                    },
                    summary,
                    time_range,
                    filters_applied: intent.filters.clone(),
                    availability,
                    intent,
                });
                continue;
            };

            let kind = if intent.scope == LogScope::SpecificItem && intent.filters.unit.is_some() {
                LogKind::Specific
            } else {
                LogKind::GeneralFiltered
            };
            descriptors.push(LogDescriptor {
                title: title_for_intent(&intent),
                kind,
                source,
                summary,
                time_range,
                filters_applied: intent.filters.clone(),
                availability,
                intent,
            });
        }

        descriptors
    }

    fn build_summary(
        &mut self,
        source: &LogSource,
        intent: &LogIntent,
        time_range: Option<(DateTime<Utc>, DateTime<Utc>)>,
    ) -> (LogAvailability, String) {
        if is_restricted(&self.privilege, &source.requirement) {
            return (
                LogAvailability::Restricted {
                    requirement: source.requirement.clone(),
                },
                "requer privilegios".to_string(),
            );
        }

        let descriptor = LogDescriptor {
            title: title_for_intent(intent),
            kind: if intent.scope == LogScope::SpecificItem && intent.filters.unit.is_some() {
                LogKind::Specific
            } else {
                LogKind::GeneralFiltered
            },
            source: source.clone(),
            summary: String::new(),
            time_range,
            filters_applied: intent.filters.clone(),
            availability: LogAvailability::Available,
            intent: intent.clone(),
        };
        let cache_key = cache_key(&descriptor, time_range);
        let cached = self.cache.get(&cache_key).cloned();
        let result = if let Some(entry) = cached {
            FetchResult {
                lines: entry.lines,
                truncated: entry.truncated,
                collected_at: entry.collected_at,
            }
        } else {
            let result = self.fetch_lines(&descriptor, LOG_LINE_LIMIT);
            self.cache.insert(
                cache_key,
                CachedLog {
                    lines: result.lines.clone(),
                    truncated: result.truncated,
                    collected_at: result.collected_at,
                },
            );
            result
        };

        let count = result.lines.len();
        let summary = if count == 0 {
            "sem ocorrencias".to_string()
        } else if result.truncated {
            format!("{count}+ linhas (truncado)")
        } else {
            format!("{count} linhas")
        };
        (LogAvailability::Available, summary)
    }

    fn fetch_lines(&self, descriptor: &LogDescriptor, limit: usize) -> FetchResult {
        let collected_at = Utc::now();
        let mut lines = match &descriptor.source.backend {
            LogBackend::Journal => fetch_journal(descriptor, LOG_FETCH_LIMIT),
            LogBackend::Dmesg => fetch_dmesg(),
            LogBackend::File(path) => fetch_file(path),
            LogBackend::Command(cmd) => fetch_command(cmd),
            LogBackend::ProviderSpecific(_) => Vec::new(),
        };

        if descriptor.kind == LogKind::GeneralFiltered {
            lines = apply_filters(lines, &descriptor.filters_applied);
        }

        if lines.len() > limit {
            lines.truncate(limit);
            return FetchResult {
                lines,
                truncated: true,
                collected_at,
            };
        }

        FetchResult {
            lines,
            truncated: false,
            collected_at,
        }
    }
}

#[derive(Debug, Clone)]
struct FetchResult {
    lines: Vec<String>,
    truncated: bool,
    collected_at: DateTime<Utc>,
}

fn resolve_source(backends: &BackendAvailability, intent: &LogIntent) -> Option<LogSource> {
    if let Some(unit) = intent.filters.unit.as_ref() {
        if backends.journalctl {
            return Some(LogSource {
                backend: LogBackend::Journal,
                requirement: AccessRequirement {
                    requires_root: false,
                    required_groups: vec!["systemd-journal".to_string()],
                    required_caps: Vec::new(),
                },
                backend_name: format!("journalctl -u {unit}"),
                meta: vec![("unit".to_string(), unit.clone())],
            });
        }
        return None;
    }

    if backends.journalctl {
        return Some(LogSource {
            backend: LogBackend::Journal,
            requirement: AccessRequirement {
                requires_root: false,
                required_groups: vec!["systemd-journal".to_string()],
                required_caps: Vec::new(),
            },
            backend_name: if intent.filters.kernel_only {
                "journalctl -k".to_string()
            } else {
                "journalctl".to_string()
            },
            meta: Vec::new(),
        });
    }

    if backends.dmesg {
        return Some(LogSource {
            backend: LogBackend::Dmesg,
            requirement: AccessRequirement::unprivileged(),
            backend_name: "dmesg".to_string(),
            meta: Vec::new(),
        });
    }

    if let Some(path) = backends.log_files.first() {
        return Some(LogSource {
            backend: LogBackend::File(path.clone()),
            requirement: AccessRequirement::unprivileged(),
            backend_name: path.clone(),
            meta: Vec::new(),
        });
    }

    None
}

fn title_for_intent(intent: &LogIntent) -> String {
    let subsystem = match intent.subsystem {
        Subsystem::Cpu => "CPU",
        Subsystem::Memory => "Memoria",
        Subsystem::Disk => "Discos/FS",
        Subsystem::Network => "Rede",
        Subsystem::Sensors => "Sensores",
        Subsystem::Power => "Energia",
        Subsystem::Gpu => "GPU/Video",
        Subsystem::Displays => "Monitores",
        Subsystem::AudioOutput => "Audio saida",
        Subsystem::AudioInput => "Microfones",
        Subsystem::Bluetooth => "Bluetooth",
        Subsystem::Usb => "USB",
        Subsystem::Serial => "Portas",
        Subsystem::Cameras => "Cameras",
        Subsystem::Kernel => "Kernel/Drivers",
        Subsystem::Services => "Servicos",
        Subsystem::Packages => "Pacotes",
        Subsystem::Config => "Configuracao",
        Subsystem::Sandbox => "Sandboxes",
    };
    if let Some(unit) = intent.filters.unit.as_ref() {
        format!("{subsystem} (unit {unit})")
    } else if intent.scope == LogScope::SpecificItem {
        format!("{subsystem} (especifico)")
    } else {
        format!("{subsystem} (kernel)")
    }
}

fn apply_filters(lines: Vec<String>, filters: &LogFilters) -> Vec<String> {
    if filters.keywords.is_empty() && filters.devices.is_empty() {
        return lines;
    }
    let keywords = filters
        .keywords
        .iter()
        .map(|kw| kw.to_lowercase())
        .collect::<Vec<_>>();
    let devices = filters
        .devices
        .iter()
        .map(|dev| dev.to_lowercase())
        .collect::<Vec<_>>();

    lines
        .into_iter()
        .filter(|line| {
            let lower = line.to_lowercase();
            let keyword_hit = keywords.iter().any(|kw| lower.contains(kw));
            let device_hit = devices.iter().any(|dev| lower.contains(dev));
            keyword_hit || device_hit
        })
        .collect()
}

fn fetch_journal(descriptor: &LogDescriptor, limit: usize) -> Vec<String> {
    let mut cmd = Command::new("journalctl");
    cmd.arg("--no-pager")
        .arg("--output=short-iso")
        .arg("-n")
        .arg(limit.to_string());
    if let Some((start, _)) = descriptor.time_range {
        cmd.arg("--since").arg(start.to_rfc3339());
    }
    if descriptor.filters_applied.kernel_only {
        cmd.arg("-k");
    }
    if let Some(unit) = descriptor.filters_applied.unit.as_ref() {
        cmd.arg("-u").arg(unit);
    }
    let output = match cmd.output() {
        Ok(output) => output,
        Err(_) => return Vec::new(),
    };
    if !output.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| line.to_string())
        .collect()
}

fn fetch_dmesg() -> Vec<String> {
    let output = Command::new("dmesg").arg("--ctime").output();
    let output = match output {
        Ok(output) if output.status.success() => output,
        _ => match Command::new("dmesg").arg("-T").output() {
            Ok(output) if output.status.success() => output,
            _ => return Vec::new(),
        },
    };
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| line.to_string())
        .collect()
}

fn fetch_file(path: &str) -> Vec<String> {
    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(_) => return Vec::new(),
    };
    let lines = content.lines().collect::<Vec<_>>();
    let start = lines.len().saturating_sub(LOG_FETCH_LIMIT);
    lines[start..]
        .iter()
        .map(|line| line.to_string())
        .collect()
}

fn fetch_command(command: &str) -> Vec<String> {
    let output = match Command::new(command).output() {
        Ok(output) => output,
        Err(_) => return Vec::new(),
    };
    if !output.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| line.to_string())
        .collect()
}

fn is_restricted(privilege: &PrivilegeContext, requirement: &AccessRequirement) -> bool {
    if requirement.requires_root && !privilege.is_root {
        return true;
    }
    if !requirement.required_groups.is_empty() && !privilege.is_root {
        return true;
    }
    if !requirement.required_caps.is_empty() && !privilege.is_root {
        return true;
    }
    false
}

fn cache_key(descriptor: &LogDescriptor, time_range: Option<(DateTime<Utc>, DateTime<Utc>)>) -> String {
    let (start_bucket, end_bucket) = time_range
        .map(|(start, end)| (start.timestamp() / 60, end.timestamp() / 60))
        .unwrap_or((0, 0));
    format!(
        "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{}|{}",
        descriptor.source.backend,
        descriptor.intent.subsystem,
        descriptor.intent.scope,
        descriptor.filters_applied.keywords,
        descriptor.filters_applied.devices,
        descriptor.filters_applied.unit,
        start_bucket,
        end_bucket
    )
}

fn command_available(name: &str) -> bool {
    let path = std::env::var_os("PATH").unwrap_or_default();
    for path in std::env::split_paths(&path) {
        let candidate = path.join(name);
        if candidate.exists() {
            return true;
        }
    }
    false
}

fn apply_privacy(
    content: &mut String,
    snapshot: &SystemSnapshot,
    privacy: PrivacyMode,
    sensitivity: LogSensitivity,
) -> bool {
    if privacy == PrivacyMode::Off {
        return false;
    }
    let strict = privacy == PrivacyMode::Strict || matches!(sensitivity, LogSensitivity::PotentiallySensitive);
    if let Some(info) = snapshot.system_info.value.as_ref() {
        if let Some(hostname) = &info.hostname {
            *content = content.replace(hostname, "<redacted-host>");
        }
        if strict {
            if let Some(username) = &info.username {
                *content = content.replace(username, "<redacted-user>");
            }
        }
    }

    let ipv4 = Regex::new(r"\b(\d{1,3}\.){3}\d{1,3}\b").unwrap();
    *content = ipv4.replace_all(content, "<redacted-ip>").to_string();

    if strict {
        let ssid = Regex::new(r"(?i)(ssid\s*[:=]\s*)([^\s,;]+)").unwrap();
        *content = ssid.replace_all(content, "$1<redacted-ssid>").to_string();
        let home = Regex::new(r"/home/[^\s/]+\b").unwrap();
        *content = home.replace_all(content, "/home/<redacted>").to_string();
        let users = Regex::new(r"/Users/[^\s/]+\b").unwrap();
        *content = users.replace_all(content, "/Users/<redacted>").to_string();
    }

    true
}
