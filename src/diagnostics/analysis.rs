use chrono::Utc;

use crate::core::model::{
    AnalysisProblem, Alert, Confidence, Evidence, ProblemCategory, Severity, SoftwareMetrics,
    SystemSnapshot,
};
use crate::snapshot::{PackageChangeDirection, Snapshot, SnapshotDiff};

const SERVICE_RESTART_THRESHOLD: u32 = 3;

pub fn build_analysis_problems(
    snapshot: &SystemSnapshot,
    alerts: &[Alert],
    last_snapshot: Option<&Snapshot>,
    snapshot_diff: Option<&SnapshotDiff>,
) -> Vec<AnalysisProblem> {
    let mut problems = Vec::new();

    for alert in alerts {
        problems.push(problem_from_alert(alert));
    }

    if let Some(software) = snapshot.software.value.as_ref() {
        problems.extend(check_kernel_changes(snapshot, software, last_snapshot));
        problems.extend(check_driver_issues(software));
        problems.extend(check_service_issues(software));
        problems.extend(check_package_changes(software, snapshot_diff));
        problems.extend(check_config_changes(software, last_snapshot));
        problems.extend(check_sandbox_issues(software));
    }

    problems.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| confidence_rank(&b.confidence).cmp(&confidence_rank(&a.confidence)))
    });
    problems
}

fn problem_from_alert(alert: &Alert) -> AnalysisProblem {
    let classification = match alert.id.as_str() {
        "cpu_high" | "memory_pressure" | "temperature_high" => ProblemCategory::Hardware,
        id if id.starts_with("disk_full:") => ProblemCategory::Hardware,
        "network_none" => ProblemCategory::Network,
        "kernel_logs" => ProblemCategory::DriverKernel,
        _ => ProblemCategory::Indeterminate,
    };
    let confidence = if alert.evidence.is_empty() {
        Confidence::Medium
    } else {
        Confidence::High
    };

    AnalysisProblem {
        id: alert.id.clone(),
        severity: alert.severity.clone(),
        title: alert.title.clone(),
        description: alert.description.clone(),
        classification,
        confidence,
        evidence: alert.evidence.clone(),
        hypotheses: alert.hypotheses.clone(),
        recommendations: alert.recommendations.clone(),
        logs: alert.logs.clone(),
        detected_at: alert.detected_at,
        related_unit: None,
        log_keywords: Vec::new(),
    }
}

fn check_kernel_changes(
    snapshot: &SystemSnapshot,
    software: &SoftwareMetrics,
    last_snapshot: Option<&Snapshot>,
) -> Vec<AnalysisProblem> {
    let mut problems = Vec::new();
    let current_kernel = software.kernel.kernel_version.clone();
    let last_kernel = last_snapshot
        .and_then(|snap| snap.data.system_info.value.as_ref())
        .and_then(|info| info.kernel_version.clone());

    if let (Some(current), Some(previous)) = (current_kernel, last_kernel) {
        if current != previous {
            problems.push(AnalysisProblem {
                id: "kernel_changed".to_string(),
                severity: Severity::Warning,
                title: "Kernel mudou desde o ultimo snapshot".to_string(),
                description: "O kernel em execucao e diferente do ultimo snapshot salvo.".to_string(),
                classification: ProblemCategory::DriverKernel,
                confidence: Confidence::Medium,
                evidence: vec![
                    Evidence {
                        label: "Kernel atual".to_string(),
                        value: current,
                        trend: None,
                    },
                    Evidence {
                        label: "Kernel anterior".to_string(),
                        value: previous,
                        trend: None,
                    },
                ],
                hypotheses: vec![
                    "Atualizacao recente de kernel".to_string(),
                    "Reboot para versao diferente do kernel".to_string(),
                ],
                recommendations: vec![
                    "Confirmar se a mudanca coincide com o inicio do problema".to_string(),
                    "Comparar logs entre boots".to_string(),
                ],
                logs: Vec::new(),
                detected_at: Utc::now(),
                related_unit: None,
                log_keywords: vec!["kernel".to_string(), "boot".to_string()],
            });
        }
    }

    if let Some(logs) = snapshot.logs.value.as_ref() {
        let module_errors = logs
            .entries
            .iter()
            .filter_map(|entry| {
                let line = entry.message.to_lowercase();
                if line.contains("module")
                    && (line.contains("failed") || line.contains("unknown symbol"))
                {
                    Some(entry.message.clone())
                } else if line.contains("module verification failed") {
                    Some(entry.message.clone())
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        if !module_errors.is_empty() {
            problems.push(AnalysisProblem {
                id: "module_load_error".to_string(),
                severity: Severity::Warning,
                title: "Erros ao carregar modulos".to_string(),
                description: "Logs indicam falha na carga de modulos do kernel.".to_string(),
                classification: ProblemCategory::DriverKernel,
                confidence: Confidence::Medium,
                evidence: vec![Evidence {
                    label: "Ocorrencias".to_string(),
                    value: module_errors.len().to_string(),
                    trend: None,
                }],
                hypotheses: vec![
                    "Modulo corrompido ou incompatibilidade".to_string(),
                    "Atualizacao parcial de drivers".to_string(),
                ],
                recommendations: vec![
                    "Revisar logs detalhados de kernel".to_string(),
                    "Reinstalar pacote do driver".to_string(),
                ],
                logs: Vec::new(),
                detected_at: Utc::now(),
                related_unit: None,
                log_keywords: vec!["module".to_string(), "failed".to_string()],
            });
        }
    }

    problems
}

fn check_driver_issues(software: &SoftwareMetrics) -> Vec<AnalysisProblem> {
    let mut problems = Vec::new();
    for entry in software
        .kernel
        .gpu
        .iter()
        .chain(software.kernel.network.iter())
        .chain(software.kernel.storage.iter())
    {
        if entry.driver.is_none() {
            problems.push(AnalysisProblem {
                id: format!("driver_missing:{}", entry.device),
                severity: Severity::Warning,
                title: "Driver ausente".to_string(),
                description: "Nenhum driver foi detectado para o dispositivo.".to_string(),
                classification: ProblemCategory::DriverKernel,
                confidence: Confidence::Medium,
                evidence: vec![Evidence {
                    label: "Dispositivo".to_string(),
                    value: entry.device.clone(),
                    trend: None,
                }],
                hypotheses: vec![
                    "Driver nao instalado".to_string(),
                    "Hardware desabilitado ou restrito".to_string(),
                ],
                recommendations: vec![
                    "Verificar modulos carregados".to_string(),
                    "Instalar driver recomendado".to_string(),
                ],
                logs: Vec::new(),
                detected_at: Utc::now(),
                related_unit: None,
                log_keywords: vec!["driver".to_string(), "module".to_string()],
            });
        } else if let Some(driver) = entry.driver.as_deref() {
            if is_fallback_driver(driver) {
                problems.push(AnalysisProblem {
                    id: format!("driver_fallback:{}", entry.device),
                    severity: Severity::Warning,
                    title: "Driver generico em uso".to_string(),
                    description: "Driver generico detectado; pode limitar performance.".to_string(),
                    classification: ProblemCategory::DriverKernel,
                    confidence: Confidence::Medium,
                    evidence: vec![
                        Evidence {
                            label: "Dispositivo".to_string(),
                            value: entry.device.clone(),
                            trend: None,
                        },
                        Evidence {
                            label: "Driver".to_string(),
                            value: driver.to_string(),
                            trend: None,
                        },
                    ],
                    hypotheses: vec![
                        "Driver proprietario nao instalado".to_string(),
                        "Fallback automatico".to_string(),
                    ],
                    recommendations: vec![
                        "Revisar driver ideal para o hardware".to_string(),
                        "Checar logs do kernel para fallback".to_string(),
                    ],
                    logs: Vec::new(),
                    detected_at: Utc::now(),
                    related_unit: None,
                    log_keywords: vec![driver.to_string()],
                });
            }
        }
    }
    problems
}

fn is_fallback_driver(driver: &str) -> bool {
    matches!(
        driver,
        "vesa" | "fbdev" | "simpledrm" | "nouveau" | "llvmpipe"
    )
}

fn check_service_issues(software: &SoftwareMetrics) -> Vec<AnalysisProblem> {
    let mut problems = Vec::new();
    for service in &software.services {
        if let Some(state) = service.active_state.as_deref() {
            if state == "failed" {
                problems.push(AnalysisProblem {
                    id: format!("service_failed:{}", service.name),
                    severity: Severity::Critical,
                    title: "Servico falhou".to_string(),
                    description: format!("O servico {} esta em falha.", service.display_name),
                    classification: ProblemCategory::Service,
                    confidence: Confidence::High,
                    evidence: vec![
                        Evidence {
                            label: "Servico".to_string(),
                            value: service.display_name.clone(),
                            trend: None,
                        },
                        Evidence {
                            label: "Estado".to_string(),
                            value: state.to_string(),
                            trend: None,
                        },
                    ],
                    hypotheses: vec![
                        "Falha de configuracao".to_string(),
                        "Dependencias nao satisfeitas".to_string(),
                    ],
                    recommendations: vec![
                        "Abrir logs do servico".to_string(),
                        "Reiniciar e observar erros".to_string(),
                    ],
                    logs: Vec::new(),
                    detected_at: Utc::now(),
                    related_unit: Some(service.name.clone()),
                    log_keywords: Vec::new(),
                });
            } else if state == "not-found" {
                problems.push(AnalysisProblem {
                    id: format!("service_missing:{}", service.name),
                    severity: Severity::Warning,
                    title: "Servico ausente".to_string(),
                    description: format!("Servico {} nao foi encontrado.", service.display_name),
                    classification: ProblemCategory::Service,
                    confidence: Confidence::Medium,
                    evidence: vec![Evidence {
                        label: "Servico".to_string(),
                        value: service.display_name.clone(),
                        trend: None,
                    }],
                    hypotheses: vec![
                        "Pacote nao instalado".to_string(),
                        "Servico removido".to_string(),
                    ],
                    recommendations: vec![
                        "Verificar se o pacote esta instalado".to_string(),
                        "Reinstalar servico se necessario".to_string(),
                    ],
                    logs: Vec::new(),
                    detected_at: Utc::now(),
                    related_unit: Some(service.name.clone()),
                    log_keywords: Vec::new(),
                });
            }
        }

        if let Some(restarts) = service.restarts {
            if restarts >= SERVICE_RESTART_THRESHOLD {
                problems.push(AnalysisProblem {
                    id: format!("service_restarts:{}", service.name),
                    severity: Severity::Warning,
                    title: "Servico reiniciando com frequencia".to_string(),
                    description: format!(
                        "Servico {} reiniciou {} vezes.",
                        service.display_name, restarts
                    ),
                    classification: ProblemCategory::Service,
                    confidence: Confidence::Medium,
                    evidence: vec![Evidence {
                        label: "Reinicios".to_string(),
                        value: restarts.to_string(),
                        trend: None,
                    }],
                    hypotheses: vec![
                        "Erro intermitente".to_string(),
                        "Dependencia instavel".to_string(),
                    ],
                    recommendations: vec![
                        "Inspecionar logs do servico".to_string(),
                        "Avaliar configuracao recente".to_string(),
                    ],
                    logs: Vec::new(),
                    detected_at: Utc::now(),
                    related_unit: Some(service.name.clone()),
                    log_keywords: Vec::new(),
                });
            }
        }
    }
    problems
}

fn check_package_changes(
    software: &SoftwareMetrics,
    snapshot_diff: Option<&SnapshotDiff>,
) -> Vec<AnalysisProblem> {
    let mut problems = Vec::new();
    let Some(diff) = snapshot_diff else {
        return problems;
    };
    let changes = diff.package_changes.clone();

    if !changes.is_empty() {
        let mut downgrade_count = 0usize;
        let mut upgrade_count = 0usize;
        for change in &changes {
            match change.direction {
                PackageChangeDirection::Downgrade => downgrade_count += 1,
                PackageChangeDirection::Upgrade => upgrade_count += 1,
                PackageChangeDirection::Unknown => {}
            }
        }
        if downgrade_count > 0 {
            problems.push(AnalysisProblem {
                id: "package_downgrade".to_string(),
                severity: Severity::Warning,
                title: "Downgrade de pacotes".to_string(),
                description: "Um ou mais pacotes sofreram downgrade.".to_string(),
                classification: ProblemCategory::SoftwareUpdate,
                confidence: Confidence::Medium,
                evidence: vec![Evidence {
                    label: "Downgrades".to_string(),
                    value: downgrade_count.to_string(),
                    trend: None,
                }],
                hypotheses: vec![
                    "Rollback manual".to_string(),
                    "Dependencia conflitando".to_string(),
                ],
                recommendations: vec![
                    "Rever historico de atualizacoes".to_string(),
                    "Validar compatibilidade das versoes".to_string(),
                ],
                logs: Vec::new(),
                detected_at: Utc::now(),
                related_unit: None,
                log_keywords: vec!["upgrade".to_string(), "downgrade".to_string()],
            });
        } else if upgrade_count > 0 {
            problems.push(AnalysisProblem {
                id: "package_upgrade".to_string(),
                severity: Severity::Info,
                title: "Atualizacoes recentes".to_string(),
                description: "Pacotes foram atualizados recentemente.".to_string(),
                classification: ProblemCategory::SoftwareUpdate,
                confidence: Confidence::Low,
                evidence: vec![Evidence {
                    label: "Upgrades".to_string(),
                    value: upgrade_count.to_string(),
                    trend: None,
                }],
                hypotheses: vec!["Atualizacao planejada".to_string()],
                recommendations: vec![
                    "Checar se o problema surgiu apos update".to_string(),
                ],
                logs: Vec::new(),
                detected_at: Utc::now(),
                related_unit: None,
                log_keywords: vec!["upgrade".to_string(), "update".to_string()],
            });
        }
    }

    if !diff.added_packages.is_empty() || !diff.removed_packages.is_empty() {
        problems.push(AnalysisProblem {
            id: "package_delta".to_string(),
            severity: Severity::Info,
            title: "Mudancas recentes de pacotes".to_string(),
            description: "Pacotes foram adicionados ou removidos desde o ultimo snapshot.".to_string(),
            classification: ProblemCategory::SoftwareUpdate,
            confidence: Confidence::Low,
            evidence: vec![
                Evidence {
                    label: "Adicionados".to_string(),
                    value: diff.added_packages.len().to_string(),
                    trend: None,
                },
                Evidence {
                    label: "Removidos".to_string(),
                    value: diff.removed_packages.len().to_string(),
                    trend: None,
                },
            ],
            hypotheses: vec!["Mudanca recente de software".to_string()],
            recommendations: vec!["Comparar com inicio do problema".to_string()],
            logs: Vec::new(),
            detected_at: Utc::now(),
            related_unit: None,
            log_keywords: vec!["install".to_string(), "upgrade".to_string()],
        });
    }

    if let Some(pending) = software.packages.pending_updates {
        if pending > 0 {
            problems.push(AnalysisProblem {
                id: "pending_updates".to_string(),
                severity: Severity::Info,
                title: "Atualizacoes pendentes".to_string(),
                description: "Ha atualizacoes pendentes no sistema.".to_string(),
                classification: ProblemCategory::SoftwareUpdate,
                confidence: Confidence::Low,
                evidence: vec![Evidence {
                    label: "Pendentes".to_string(),
                    value: pending.to_string(),
                    trend: None,
                }],
                hypotheses: vec!["Updates aguardando aplicacao".to_string()],
                recommendations: vec!["Planejar atualizacao".to_string()],
                logs: Vec::new(),
                detected_at: Utc::now(),
                related_unit: None,
                log_keywords: Vec::new(),
            });
        }
    }

    problems
}

fn confidence_rank(confidence: &Confidence) -> u8 {
    match confidence {
        Confidence::High => 3,
        Confidence::Medium => 2,
        Confidence::Low => 1,
    }
}

fn check_config_changes(
    software: &SoftwareMetrics,
    last_snapshot: Option<&Snapshot>,
) -> Vec<AnalysisProblem> {
    let mut problems = Vec::new();
    let current = &software.config;
    let Some(last_snapshot) = last_snapshot else {
        if let Some(problem) = config_incomplete_problem(current) {
            problems.push(problem);
        }
        return problems;
    };
    let Some(last_sw) = last_snapshot.data.software.as_ref() else {
        if let Some(problem) = config_incomplete_problem(current) {
            problems.push(problem);
        }
        return problems;
    };
    let Some(last_sw) = last_sw.value.as_ref() else {
        if let Some(problem) = config_incomplete_problem(current) {
            problems.push(problem);
        }
        return problems;
    };

    let previous = &last_sw.config;

    let mut changes = Vec::new();
    if current.hostname != previous.hostname {
        changes.push("hostname".to_string());
    }
    if current.timezone != previous.timezone {
        changes.push("timezone".to_string());
    }
    if current.locale != previous.locale {
        changes.push("locale".to_string());
    }
    if current.display_backend != previous.display_backend {
        changes.push("display".to_string());
    }
    if current.cgroup_v2 != previous.cgroup_v2 {
        changes.push("cgroup_v2".to_string());
    }

    if !changes.is_empty() {
        problems.push(AnalysisProblem {
            id: "config_changed".to_string(),
            severity: Severity::Info,
            title: "Configuracao alterada".to_string(),
            description: "Parametros do sistema mudaram desde o ultimo snapshot.".to_string(),
            classification: ProblemCategory::Configuration,
            confidence: Confidence::Low,
            evidence: vec![Evidence {
                label: "Campos".to_string(),
                value: changes.join(", "),
                trend: None,
            }],
            hypotheses: vec!["Mudanca manual".to_string(), "Atualizacao".to_string()],
            recommendations: vec![
                "Revisar configuracoes alteradas".to_string(),
                "Confirmar se houve mudanca planejada".to_string(),
            ],
            logs: Vec::new(),
            detected_at: Utc::now(),
            related_unit: None,
            log_keywords: Vec::new(),
        });
    }

    if let Some(problem) = config_incomplete_problem(current) {
        problems.push(problem);
    }

    problems
}

fn config_incomplete_problem(config: &crate::core::model::SystemConfig) -> Option<AnalysisProblem> {
    let mut missing = Vec::new();
    if config.hostname.is_none() {
        missing.push("hostname");
    }
    if config.timezone.is_none() {
        missing.push("timezone");
    }
    if config.locale.is_none() {
        missing.push("locale");
    }
    if config.display_backend.is_none() {
        missing.push("display");
    }
    if config.cgroup_v2.is_none() {
        missing.push("cgroup");
    }
    if missing.is_empty() {
        return None;
    }
    Some(AnalysisProblem {
        id: "config_incomplete".to_string(),
        severity: Severity::Info,
        title: "Configuracao incompleta".to_string(),
        description: "Alguns campos de configuracao nao foram detectados.".to_string(),
        classification: ProblemCategory::Configuration,
        confidence: Confidence::Low,
        evidence: vec![Evidence {
            label: "Campos ausentes".to_string(),
            value: missing.join(", "),
            trend: None,
        }],
        hypotheses: vec!["Permissao insuficiente ou backend ausente".to_string()],
        recommendations: vec!["Executar rgs com privilegios".to_string()],
        logs: Vec::new(),
        detected_at: Utc::now(),
        related_unit: None,
        log_keywords: Vec::new(),
    })
}

fn check_sandbox_issues(software: &SoftwareMetrics) -> Vec<AnalysisProblem> {
    let mut problems = Vec::new();
    let active = software
        .sandboxes
        .flatpak
        .active
        .unwrap_or(0)
        + software.sandboxes.snap.active.unwrap_or(0)
        + software.sandboxes.containers.active.unwrap_or(0);
    if active > 0 {
        problems.push(AnalysisProblem {
            id: "sandbox_active".to_string(),
            severity: Severity::Info,
            title: "Aplicacoes em sandbox".to_string(),
            description: "Apps ou containers ativos podem restringir permissao de hardware.".to_string(),
            classification: ProblemCategory::SoftwareUpdate,
            confidence: Confidence::Low,
            evidence: vec![Evidence {
                label: "Ativos".to_string(),
                value: active.to_string(),
                trend: None,
            }],
            hypotheses: vec!["Sandbox com isolamento".to_string()],
            recommendations: vec![
                "Verificar permissao do app".to_string(),
                "Executar teste fora do sandbox".to_string(),
            ],
            logs: Vec::new(),
            detected_at: Utc::now(),
            related_unit: None,
            log_keywords: Vec::new(),
        });
    }
    problems
}
