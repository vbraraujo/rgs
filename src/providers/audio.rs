use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;

use chrono::Utc;

use crate::core::model::{
    AccessRequirement, AudioDevice, AudioInputMetrics, AudioOutputMetrics, Confidence, DataPoint,
    DataSource, MissingField, MissingReason, Provenance,
};
use crate::core::privilege::PrivilegeContext;

pub fn collect_audio_output(privilege: &PrivilegeContext) -> DataPoint<AudioOutputMetrics> {
    collect_audio_devices(privilege, true)
}

pub fn collect_audio_input(privilege: &PrivilegeContext) -> DataPoint<AudioInputMetrics> {
    collect_audio_devices(privilege, false)
}

fn collect_audio_devices<T>(privilege: &PrivilegeContext, output: bool) -> DataPoint<T>
where
    T: FromAudioMetrics,
{
    let mut missing_fields = Vec::new();
    let provenance = Provenance {
        source: DataSource::Procfs,
        collected_at: Utc::now(),
        required: AccessRequirement::unprivileged(),
        confidence: Confidence::Low,
    };

    let pcm_path = Path::new("/proc/asound/pcm");
    if !pcm_path.exists() {
        return DataPoint::unavailable("ALSA nao disponivel", provenance);
    }

    let cards = read_asound_cards(&mut missing_fields);
    let content = match fs::read_to_string(pcm_path) {
        Ok(value) => value,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            missing_fields.push(MissingField {
                name: "ALSA devices".to_string(),
                reason: MissingReason::Permission,
                requirement: audio_group_requirement(privilege),
                backend: Some("procfs:asound".to_string()),
            });
            return DataPoint::with_missing(
                T::empty(),
                provenance,
                missing_fields,
                "permissao insuficiente",
            );
        }
        Err(_) => return DataPoint::unavailable("falha ao ler /proc/asound/pcm", provenance),
    };

    let mut devices = Vec::new();
    for line in content.lines() {
        if let Some(device) = parse_pcm_line(line, &cards, output) {
            devices.push(device);
        }
    }

    let backend = detect_audio_backend(privilege.uid);
    if backend.is_none() {
        missing_fields.push(MissingField {
            name: "Audio backend".to_string(),
            reason: MissingReason::NotAvailable,
            requirement: AccessRequirement::unprivileged(),
            backend: Some("runtime".to_string()),
        });
    }

    if !devices.is_empty() {
        missing_fields.push(MissingField {
            name: "Volume/mute".to_string(),
            reason: MissingReason::NotAvailable,
            requirement: AccessRequirement::unprivileged(),
            backend: Some("alsa".to_string()),
        });
    }

    let default = if devices.len() == 1 {
        Some(devices[0].id.clone())
    } else {
        None
    };
    if default.is_none() && !devices.is_empty() {
        missing_fields.push(MissingField {
            name: if output { "Output default" } else { "Input default" }.to_string(),
            reason: MissingReason::NotAvailable,
            requirement: AccessRequirement::unprivileged(),
            backend: Some("alsa".to_string()),
        });
    }

    let confidence = if devices.is_empty() {
        Confidence::Low
    } else {
        Confidence::Medium
    };
    let provenance = Provenance { confidence, ..provenance };
    let metrics = T::build(backend, devices, default);
    if missing_fields.is_empty() {
        DataPoint::available(metrics, provenance)
    } else {
        DataPoint::with_missing(metrics, provenance, missing_fields, "campos indisponiveis")
    }
}

fn audio_group_requirement(privilege: &PrivilegeContext) -> AccessRequirement {
    if privilege.is_root {
        AccessRequirement::root_only()
    } else {
        AccessRequirement {
            requires_root: false,
            required_groups: vec!["audio".to_string()],
            required_caps: Vec::new(),
        }
    }
}

fn read_asound_cards(missing_fields: &mut Vec<MissingField>) -> HashMap<String, String> {
    let mut cards = HashMap::new();
    let content = match fs::read_to_string("/proc/asound/cards") {
        Ok(value) => value,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            missing_fields.push(MissingField {
                name: "ALSA cards".to_string(),
                reason: MissingReason::Permission,
                requirement: AccessRequirement::root_only(),
                backend: Some("procfs:asound".to_string()),
            });
            return cards;
        }
        Err(_) => return cards,
    };

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, '[');
        let index_part = parts.next().unwrap_or("").trim();
        let index = index_part
            .split_whitespace()
            .next()
            .and_then(|idx| idx.parse::<u8>().ok())
            .map(|idx| idx.to_string());
        let Some(index) = index else {
            continue;
        };
        let Some(rest) = parts.next() else {
            continue;
        };
        let mut rest_parts = rest.splitn(2, ']');
        let short = rest_parts.next().unwrap_or("").trim();
        let desc = rest_parts
            .next()
            .map(|value| value.trim().trim_start_matches(':').trim())
            .unwrap_or("");
        let name = if desc.is_empty() {
            short.to_string()
        } else {
            format!("{short} ({desc})")
        };
        cards.insert(index, name);
    }

    cards
}

fn parse_pcm_line(
    line: &str,
    cards: &HashMap<String, String>,
    output: bool,
) -> Option<AudioDevice> {
    let parts = line.split(':').map(|part| part.trim()).collect::<Vec<_>>();
    if parts.len() < 3 {
        return None;
    }
    let id_part = parts[0];
    let name_part = parts[1];
    let caps = parts[2..].join(":").to_lowercase();
    let has_playback = caps.contains("playback");
    let has_capture = caps.contains("capture");
    if output && !has_playback {
        return None;
    }
    if !output && !has_capture {
        return None;
    }

    let mut id_split = id_part.split('-');
    let card_idx = id_split.next()?.trim().parse::<u8>().ok()?;
    let dev_idx = id_split.next()?.trim().parse::<u8>().ok()?;
    let card_key = card_idx.to_string();
    let card_label = cards.get(&card_key).cloned();
    let id = format!("card{card_idx}:device{dev_idx}");
    let device = Some(dev_idx.to_string());
    let name = if let Some(card_label) = &card_label {
        format!("{name_part} ({card_label})")
    } else {
        name_part.to_string()
    };

    Some(AudioDevice {
        id,
        name,
        card: card_label,
        device,
        volume_percent: None,
        muted: None,
    })
}

fn detect_audio_backend(uid: u32) -> Option<String> {
    let runtime = format!("/run/user/{uid}");
    if Path::new(&format!("{runtime}/pipewire-0")).exists() {
        return Some("PipeWire".to_string());
    }
    if Path::new(&format!("{runtime}/pulse/native")).exists() {
        return Some("PulseAudio".to_string());
    }
    if Path::new("/proc/asound").exists() {
        return Some("ALSA".to_string());
    }
    None
}

trait FromAudioMetrics: Sized {
    fn empty() -> Self;
    fn build(backend: Option<String>, devices: Vec<AudioDevice>, default: Option<String>) -> Self;
}

impl FromAudioMetrics for AudioOutputMetrics {
    fn empty() -> Self {
        Self {
            backend: None,
            outputs: Vec::new(),
            default_output: None,
        }
    }

    fn build(backend: Option<String>, devices: Vec<AudioDevice>, default: Option<String>) -> Self {
        Self {
            backend,
            outputs: devices,
            default_output: default,
        }
    }
}

impl FromAudioMetrics for AudioInputMetrics {
    fn empty() -> Self {
        Self {
            backend: None,
            inputs: Vec::new(),
            default_input: None,
        }
    }

    fn build(backend: Option<String>, devices: Vec<AudioDevice>, default: Option<String>) -> Self {
        Self {
            backend,
            inputs: devices,
            default_input: default,
        }
    }
}
