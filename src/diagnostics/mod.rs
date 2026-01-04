use chrono::Utc;

pub mod analysis;

use crate::core::history::MetricWindow;
use crate::core::model::{
    Alert, CpuMetrics, DiskMetrics, Evidence, LogBundle, MemoryMetrics, NetworkMetrics, SensorMetrics,
    Severity, SystemSnapshot,
};

const CPU_CRITICAL: f32 = 90.0;
const CPU_SUSTAINED_SAMPLES: usize = 3;

const DISK_WARN: f32 = 90.0;
const DISK_CRITICAL: f32 = 95.0;

const TEMP_WARN: f32 = 80.0;
const TEMP_CRITICAL: f32 = 85.0;

pub struct DiagnosticEngine {
    cpu_window: MetricWindow,
    mem_window: MetricWindow,
}

impl DiagnosticEngine {
    pub fn new() -> Self {
        Self {
            cpu_window: MetricWindow::new(5),
            mem_window: MetricWindow::new(5),
        }
    }

    pub fn run(&mut self, snapshot: &SystemSnapshot) -> Vec<Alert> {
        let mut alerts = Vec::new();

        if let Some(cpu) = snapshot.cpu.value.as_ref() {
            alerts.extend(self.check_cpu(cpu));
        }

        if let Some(memory) = snapshot.memory.value.as_ref() {
            alerts.extend(self.check_memory(memory));
        }

        if let Some(disks) = snapshot.disks.value.as_ref() {
            alerts.extend(self.check_disks(disks));
        }

        if let Some(sensors) = snapshot.sensors.value.as_ref() {
            alerts.extend(self.check_temperature(sensors));
        }

        if let Some(logs) = snapshot.logs.value.as_ref() {
            alerts.extend(self.check_logs(logs));
        }

        if let Some(network) = snapshot.network.value.as_ref() {
            alerts.extend(self.check_network(network));
        }

        alerts.sort_by(|a, b| b.severity.cmp(&a.severity));
        alerts
    }

    fn check_cpu(&mut self, cpu: &CpuMetrics) -> Vec<Alert> {
        let mut alerts = Vec::new();
        if let Some(usage) = cpu.usage_percent {
            self.cpu_window.push(usage);
            let sustained = self
                .cpu_window
                .is_sustained_above(CPU_CRITICAL, CPU_SUSTAINED_SAMPLES);
            if usage >= CPU_CRITICAL || sustained {
                let severity = if sustained {
                    Severity::Critical
                } else {
                    Severity::Warning
                };
                let top_process = cpu
                    .top_process
                    .as_ref()
                    .map(|p| format!("{} (pid {}, {:.1}%)", p.name, p.pid, p.cpu_percent))
                    .unwrap_or_else(|| "unknown".to_string());
                alerts.push(Alert {
                    id: "cpu_high".to_string(),
                    severity,
                    title: "CPU alto".to_string(),
                    description: "Uso de CPU acima do limiar esperado.".to_string(),
                    evidence: vec![
                        Evidence {
                            label: "CPU usage".to_string(),
                            value: format!("{usage:.1}%"),
                            trend: if sustained {
                                Some("sustained".to_string())
                            } else {
                                None
                            },
                        },
                        Evidence {
                            label: "Top process".to_string(),
                            value: top_process,
                            trend: None,
                        },
                    ],
                    hypotheses: vec![
                        "Processo com loop intenso ou carga inesperada".to_string(),
                        "Burst temporario de workload".to_string(),
                    ],
                    recommendations: vec![
                        "Inspecionar processo dominante (top/htop)".to_string(),
                        "Verificar jobs agendados e workloads recentes".to_string(),
                        "Logs a coletar: journalctl -k, /var/log/syslog".to_string(),
                    ],
                    logs: Vec::new(),
                    detected_at: Utc::now(),
                });
            }
        }
        alerts
    }

    fn check_memory(&mut self, memory: &MemoryMetrics) -> Vec<Alert> {
        let mut alerts = Vec::new();
        let total = memory.total_bytes.unwrap_or(0) as f32;
        let available = memory.available_bytes.unwrap_or(0) as f32;
        let swap_total = memory.swap_total_bytes.unwrap_or(0) as f32;
        let swap_used = memory.swap_used_bytes.unwrap_or(0) as f32;

        if total > 0.0 {
            let available_pct = (available / total) * 100.0;
            self.mem_window.push(available_pct);
            let swap_pct = if swap_total > 0.0 { (swap_used / swap_total) * 100.0 } else { 0.0 };
            if swap_pct > 20.0 || available_pct < 10.0 {
                let severity = if swap_pct > 50.0 || available_pct < 5.0 {
                    Severity::Critical
                } else {
                    Severity::Warning
                };
                alerts.push(Alert {
                    id: "memory_pressure".to_string(),
                    severity,
                    title: "Pressao de memoria".to_string(),
                    description: "Swap em uso ou memoria disponivel baixa.".to_string(),
                    evidence: vec![
                        Evidence {
                            label: "Memoria disponivel".to_string(),
                            value: format!("{available_pct:.1}%"),
                            trend: None,
                        },
                        Evidence {
                            label: "Swap usado".to_string(),
                            value: format!("{swap_pct:.1}%"),
                            trend: None,
                        },
                    ],
                    hypotheses: vec![
                        "Aplicacoes consumindo memoria acima do esperado".to_string(),
                        "Cache do sistema consumindo memoria".to_string(),
                    ],
                    recommendations: vec![
                        "Verificar processos com alto RSS".to_string(),
                        "Avaliar tuning de swap e caches".to_string(),
                        "Logs a coletar: /var/log/syslog, journalctl".to_string(),
                    ],
                    logs: Vec::new(),
                    detected_at: Utc::now(),
                });
            }
        }

        alerts
    }

    fn check_disks(&self, disks: &DiskMetrics) -> Vec<Alert> {
        let mut alerts = Vec::new();
        for fs in &disks.filesystems {
            if fs.used_percent >= DISK_WARN {
                let severity = if fs.used_percent >= DISK_CRITICAL {
                    Severity::Critical
                } else {
                    Severity::Warning
                };
                alerts.push(Alert {
                    id: format!("disk_full:{}", fs.mount),
                    severity,
                    title: "Disco quase cheio".to_string(),
                    description: format!("O filesystem {} esta acima do limite.", fs.mount),
                    evidence: vec![Evidence {
                        label: "Uso de disco".to_string(),
                        value: format!("{:.1}%", fs.used_percent),
                        trend: None,
                    }],
                    hypotheses: vec![
                        "Crescimento de logs ou cache".to_string(),
                        "Arquivos grandes recentes".to_string(),
                    ],
                    recommendations: vec![
                        "Executar limpeza de logs ou caches".to_string(),
                        "Identificar diretorios com alto uso".to_string(),
                        "Logs a coletar: journalctl -k, /var/log/syslog".to_string(),
                    ],
                    logs: Vec::new(),
                    detected_at: Utc::now(),
                });
            }
        }
        alerts
    }

    fn check_temperature(&self, sensors: &SensorMetrics) -> Vec<Alert> {
        let mut alerts = Vec::new();
        let max_temp = sensors
            .readings
            .iter()
            .filter(|r| r.kind == crate::core::model::SensorKind::Temperature)
            .map(|r| r.value)
            .reduce(|a, b| a.max(b));
        if let Some(temp) = max_temp {
            if temp >= TEMP_WARN {
                let severity = if temp >= TEMP_CRITICAL {
                    Severity::Critical
                } else {
                    Severity::Warning
                };
                alerts.push(Alert {
                    id: "temperature_high".to_string(),
                    severity,
                    title: "Temperatura alta".to_string(),
                    description: "Sensores indicam temperatura elevada.".to_string(),
                    evidence: vec![Evidence {
                        label: "Max temp".to_string(),
                        value: format!("{temp:.1}C"),
                        trend: None,
                    }],
                    hypotheses: vec![
                        "Ventoinhas com baixo desempenho".to_string(),
                        "Carga sustentada de CPU/GPU".to_string(),
                    ],
                    recommendations: vec![
                        "Verificar fluxo de ar e poeira".to_string(),
                        "Reduzir carga ou verificar limites termicos".to_string(),
                        "Logs a coletar: journalctl -k, /var/log/syslog".to_string(),
                    ],
                    logs: Vec::new(),
                    detected_at: Utc::now(),
                });
            }
        }
        alerts
    }

    fn check_logs(&self, logs: &LogBundle) -> Vec<Alert> {
        let keywords = ["error", "fail", "i/o", "ext4", "xfs", "nvme", "ata", "panic"];
        let mut matched = Vec::new();
        for entry in &logs.entries {
            let line = entry.message.to_lowercase();
            if keywords.iter().any(|kw| line.contains(kw)) {
                matched.push(entry.message.clone());
            }
        }
        if matched.is_empty() {
            return Vec::new();
        }
        vec![Alert {
            id: "kernel_logs".to_string(),
            severity: Severity::Warning,
            title: "Erros em logs do kernel".to_string(),
            description: "Mensagens relevantes foram encontradas nos logs recentes.".to_string(),
            evidence: vec![Evidence {
                label: "Linhas encontradas".to_string(),
                value: format!("{}", matched.len()),
                trend: None,
            }],
            hypotheses: vec![
                "Erros transientes de hardware ou drivers".to_string(),
                "Falhas de filesystem ou I/O".to_string(),
            ],
            recommendations: vec![
                "Inspecionar logs completos para contexto".to_string(),
                "Verificar health de disco e drivers".to_string(),
                "Logs a coletar: journalctl -k, /var/log/kern.log".to_string(),
            ],
            logs: vec![LogBundle {
                source: logs.source.clone(),
                filters: logs.filters.clone(),
                time_range: logs.time_range.clone(),
                entries: logs
                    .entries
                    .iter()
                    .filter(|entry| keywords.iter().any(|kw| entry.message.to_lowercase().contains(kw)))
                    .cloned()
                    .collect(),
            }],
            detected_at: Utc::now(),
        }]
    }

    fn check_network(&self, network: &NetworkMetrics) -> Vec<Alert> {
        if network.interfaces.is_empty() {
            return vec![Alert {
                id: "network_none".to_string(),
                severity: Severity::Info,
                title: "Sem interfaces de rede".to_string(),
                description: "Nenhuma interface de rede foi detectada.".to_string(),
                evidence: Vec::new(),
                hypotheses: vec!["Ambiente isolado ou restrito".to_string()],
                recommendations: vec![
                    "Verificar se o sistema tem interfaces ativas".to_string(),
                    "Logs a coletar: journalctl -k, /var/log/syslog".to_string(),
                ],
                logs: Vec::new(),
                detected_at: Utc::now(),
            }];
        }
        Vec::new()
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut idx = 0;
    while value >= 1024.0 && idx < UNITS.len() - 1 {
        value /= 1024.0;
        idx += 1;
    }
    format!("{value:.1} {}", UNITS[idx])
}
