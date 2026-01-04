use regex::Regex;

use crate::config::PrivacyMode;
use crate::core::model::{Alert, AnalysisProblem, LogBundle, ProblemCategory, Severity, SystemSnapshot};
use crate::diagnostics::format_bytes;

pub struct PromptOptions {
    pub full: bool,
    pub privacy_mode: PrivacyMode,
}

pub fn build_prompt(snapshot: &SystemSnapshot, alert: &Alert, options: &PromptOptions) -> String {
    let mut sections = Vec::new();
    sections.push(section_system_context(snapshot));
    sections.push(section_problem(alert));
    sections.push(section_evidence(alert));
    sections.push(section_logs(alert, options.full));
    sections.push(section_hypotheses(alert));
    sections.push(section_questions());
    let prompt = sections.join("\n\n");
    apply_privacy(prompt, snapshot, options.privacy_mode)
}

pub fn build_problem_prompt(
    snapshot: &SystemSnapshot,
    problem: &AnalysisProblem,
    options: &PromptOptions,
) -> String {
    let mut sections = Vec::new();
    sections.push(section_system_context(snapshot));
    sections.push(section_analysis_problem(problem));
    sections.push(section_evidence_list(&problem.evidence));
    sections.push(section_logs_list(problem.logs.as_slice(), options.full));
    sections.push(section_hypotheses_list(&problem.hypotheses));
    sections.push(section_questions());
    let prompt = sections.join("\n\n");
    apply_privacy(prompt, snapshot, options.privacy_mode)
}

fn section_system_context(snapshot: &SystemSnapshot) -> String {
    let mut lines = Vec::new();
    if let Some(info) = snapshot.system_info.value.as_ref() {
        if let Some(distro) = &info.distro {
            lines.push(format!("Distro: {distro}"));
        }
        if let Some(kernel) = &info.kernel_version {
            lines.push(format!("Kernel: {kernel}"));
        }
        if let Some(arch) = &info.arch {
            lines.push(format!("Arquitetura: {arch}"));
        }
        if let Some(hostname) = &info.hostname {
            lines.push(format!("Hostname: {hostname}"));
        }
        if let Some(uptime) = info.uptime_seconds {
            lines.push(format!("Uptime: {}s", uptime));
        }
    }

    if let Some(cpu) = snapshot.cpu.value.as_ref() {
        if let Some(usage) = cpu.usage_percent {
            lines.push(format!("CPU usage: {usage:.1}%"));
        }
        if let Some(load) = cpu.load_avg {
            lines.push(format!("Load avg: {:.2} {:.2} {:.2}", load.0, load.1, load.2));
        }
    }

    if let Some(memory) = snapshot.memory.value.as_ref() {
        if let (Some(total), Some(available)) = (memory.total_bytes, memory.available_bytes) {
            lines.push(format!(
                "Memoria: {} total, {} disponivel",
                format_bytes(total),
                format_bytes(available)
            ));
        }
        if let (Some(swap_total), Some(swap_used)) = (memory.swap_total_bytes, memory.swap_used_bytes) {
            lines.push(format!(
                "Swap: {} usado / {} total",
                format_bytes(swap_used),
                format_bytes(swap_total)
            ));
        }
    }

    format!("1) Contexto do sistema\n{}", lines.join("\n"))
}

fn section_problem(alert: &Alert) -> String {
    format!(
        "2) Problema detectado\nTitulo: {}\nSeveridade: {:?}\n{}",
        alert.title, alert.severity, alert.description
    )
}

fn section_analysis_problem(problem: &AnalysisProblem) -> String {
    format!(
        "2) Problema detectado\nTitulo: {}\nSeveridade: {:?}\nClassificacao: {}\nConfianca: {:?}\n{}",
        problem.title,
        problem.severity,
        problem_category_label(&problem.classification),
        problem.confidence,
        problem.description
    )
}

fn section_evidence(alert: &Alert) -> String {
    section_evidence_list(&alert.evidence)
}

fn section_evidence_list(evidence_list: &[crate::core::model::Evidence]) -> String {
    if evidence_list.is_empty() {
        return "3) Evidencias\nNenhuma evidencia detalhada.".to_string();
    }
    let mut lines = Vec::new();
    for evidence in evidence_list {
        if let Some(trend) = &evidence.trend {
            lines.push(format!("{}: {} ({})", evidence.label, evidence.value, trend));
        } else {
            lines.push(format!("{}: {}", evidence.label, evidence.value));
        }
    }
    format!("3) Evidencias\n{}", lines.join("\n"))
}

fn section_logs(alert: &Alert, full: bool) -> String {
    section_logs_list(alert.logs.as_slice(), full)
}

fn section_logs_list(logs: &[LogBundle], full: bool) -> String {
    if logs.is_empty() {
        return "4) Logs relevantes\nSem logs associados.".to_string();
    }
    let mut blocks = Vec::new();
    for bundle in logs {
        blocks.push(format_log_bundle(bundle, full));
    }
    format!("4) Logs relevantes\n{}", blocks.join("\n"))
}

fn format_log_bundle(bundle: &LogBundle, full: bool) -> String {
    let header = format!(
        "Fonte: {:?}\nFiltros: {}\nIntervalo: {}",
        bundle.source,
        bundle.filters.join(", "),
        bundle
            .time_range
            .as_ref()
            .map(|(start, end)| format!("{start} - {end}"))
            .unwrap_or_else(|| "n/a".to_string())
    );
    let max_lines = if full { 200 } else { 40 };
    let entries = bundle
        .entries
        .iter()
        .take(max_lines)
        .map(|entry| entry.message.clone())
        .collect::<Vec<_>>();
    format!("{header}\n{}", entries.join("\n"))
}

fn section_hypotheses(alert: &Alert) -> String {
    section_hypotheses_list(&alert.hypotheses)
}

fn section_hypotheses_list(items: &[String]) -> String {
    if items.is_empty() {
        return "5) Hipoteses e incertezas\nSem hipoteses listadas.".to_string();
    }
    let lines = items
        .iter()
        .map(|hypothesis| format!("- {hypothesis}"))
        .collect::<Vec<_>>();
    format!("5) Hipoteses e incertezas\n{}", lines.join("\n"))
}

fn section_questions() -> String {
    [
        "6) Perguntas a IA",
        "- Quais sao as causas provaveis?",
        "- Quais testes podem confirmar as hipoteses?",
        "- Existe risco imediato?",
        "- Quais acoes corretivas sao recomendadas?",
    ]
    .join("\n")
}

fn apply_privacy(prompt: String, snapshot: &SystemSnapshot, mode: PrivacyMode) -> String {
    match mode {
        PrivacyMode::Off => prompt,
        PrivacyMode::Balanced | PrivacyMode::Strict => {
            let mut output = prompt;
            if let Some(info) = snapshot.system_info.value.as_ref() {
                if let Some(hostname) = &info.hostname {
                    output = output.replace(hostname, "<redacted-host>");
                }
                if mode == PrivacyMode::Strict {
                    if let Some(username) = &info.username {
                        output = output.replace(username, "<redacted-user>");
                    }
                }
            }
            output = redact_ipv4(output);
            output
        }
    }
}

fn redact_ipv4(input: String) -> String {
    let re = Regex::new(r"\b(\d{1,3}\.){3}\d{1,3}\b").unwrap();
    re.replace_all(&input, "<redacted-ip>").to_string()
}

pub fn severity_label(severity: &Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Warning => "warning",
        Severity::Critical => "critical",
    }
}

fn problem_category_label(category: &ProblemCategory) -> &'static str {
    match category {
        ProblemCategory::Hardware => "Hardware",
        ProblemCategory::DriverKernel => "Driver/Kernel",
        ProblemCategory::Service => "Servico",
        ProblemCategory::SoftwareUpdate => "Software/Atualizacao",
        ProblemCategory::Configuration => "Configuracao",
        ProblemCategory::Network => "Rede",
        ProblemCategory::Power => "Energia",
        ProblemCategory::Indeterminate => "Indeterminado",
    }
}
