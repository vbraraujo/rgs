use chrono::{DateTime, Duration, Utc};

use crate::core::model::{
    AccessRequirement, Alert, AnalysisProblem, LogBundle, ProblemCategory, SystemSnapshot,
};

#[derive(Debug, Clone)]
pub struct LogQuery {
    pub since: Option<DateTime<Utc>>,
    pub keywords: Vec<String>,
    pub limit: usize,
}

impl Default for LogQuery {
    fn default() -> Self {
        Self {
            since: None,
            keywords: Vec::new(),
            limit: 200,
        }
    }
}

pub trait LogProvider {
    fn collect(&self, query: &LogQuery) -> LogBundle;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subsystem {
    Cpu,
    Memory,
    Disk,
    Network,
    Sensors,
    Power,
    Gpu,
    Displays,
    AudioOutput,
    AudioInput,
    Bluetooth,
    Usb,
    Serial,
    Cameras,
    Kernel,
    Services,
    Packages,
    Config,
    Sandbox,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogScope {
    SpecificItem,
    General,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogSensitivity {
    Normal,
    PotentiallySensitive,
}

#[derive(Debug, Clone)]
pub struct LogFilters {
    pub keywords: Vec<String>,
    pub devices: Vec<String>,
    pub unit: Option<String>,
    pub kernel_only: bool,
}

impl LogFilters {
    pub fn empty() -> Self {
        Self {
            keywords: Vec::new(),
            devices: Vec::new(),
            unit: None,
            kernel_only: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LogIntent {
    pub scope: LogScope,
    pub subsystem: Subsystem,
    pub time_window: Duration,
    pub filters: LogFilters,
    pub sensitivity: LogSensitivity,
}

#[derive(Debug, Clone)]
pub enum LogBackend {
    Journal,
    Dmesg,
    File(String),
    Command(String),
    ProviderSpecific(String),
}

#[derive(Debug, Clone)]
pub struct LogSource {
    pub backend: LogBackend,
    pub requirement: AccessRequirement,
    pub backend_name: String,
    pub meta: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogKind {
    Specific,
    GeneralFiltered,
}

#[derive(Debug, Clone)]
pub enum LogAvailability {
    Available,
    Restricted { requirement: AccessRequirement },
    NotSupported { reason: String },
}

#[derive(Debug, Clone)]
pub struct LogDescriptor {
    pub title: String,
    pub kind: LogKind,
    pub source: LogSource,
    pub summary: String,
    pub time_range: Option<(DateTime<Utc>, DateTime<Utc>)>,
    pub filters_applied: LogFilters,
    pub availability: LogAvailability,
    pub intent: LogIntent,
}

#[derive(Debug, Clone)]
pub struct LogProvenance {
    pub source: LogSource,
    pub filters: LogFilters,
    pub time_range: Option<(DateTime<Utc>, DateTime<Utc>)>,
    pub redacted: bool,
}

#[derive(Debug, Clone)]
pub struct LogContent {
    pub content: String,
    pub truncated: bool,
    pub provenance: LogProvenance,
}

pub fn default_time_window() -> Duration {
    Duration::minutes(30)
}

pub fn intents_for_subsystem(subsystem: Subsystem, snapshot: &SystemSnapshot) -> Vec<LogIntent> {
    let mut intents = Vec::new();
    let time_window = default_time_window();
    match subsystem {
        Subsystem::Disk => {
            intents.push(LogIntent {
                scope: LogScope::General,
                subsystem,
                time_window,
                filters: LogFilters {
                    keywords: vec![
                        "I/O error".to_string(),
                        "EXT4-fs".to_string(),
                        "BTRFS".to_string(),
                        "XFS".to_string(),
                        "buffer I/O".to_string(),
                        "blk_update_request".to_string(),
                        "nvme".to_string(),
                        "ata".to_string(),
                        "smart".to_string(),
                    ],
                    devices: disk_device_matchers(snapshot),
                    unit: None,
                    kernel_only: true,
                },
                sensitivity: LogSensitivity::Normal,
            });
        }
        Subsystem::Network => {
            intents.push(LogIntent {
                scope: LogScope::General,
                subsystem,
                time_window,
                filters: LogFilters {
                    keywords: vec![
                        "link is".to_string(),
                        "disconnect".to_string(),
                        "deauth".to_string(),
                        "DHCP".to_string(),
                        "wpa".to_string(),
                        "firmware".to_string(),
                        "iwlwifi".to_string(),
                    ],
                    devices: network_device_matchers(snapshot),
                    unit: None,
                    kernel_only: true,
                },
                sensitivity: LogSensitivity::PotentiallySensitive,
            });
            intents.push(LogIntent {
                scope: LogScope::SpecificItem,
                subsystem,
                time_window,
                filters: LogFilters {
                    keywords: Vec::new(),
                    devices: Vec::new(),
                    unit: Some("NetworkManager".to_string()),
                    kernel_only: false,
                },
                sensitivity: LogSensitivity::PotentiallySensitive,
            });
            intents.push(LogIntent {
                scope: LogScope::SpecificItem,
                subsystem,
                time_window,
                filters: LogFilters {
                    keywords: Vec::new(),
                    devices: Vec::new(),
                    unit: Some("wpa_supplicant".to_string()),
                    kernel_only: false,
                },
                sensitivity: LogSensitivity::PotentiallySensitive,
            });
        }
        Subsystem::Power => {
            intents.push(LogIntent {
                scope: LogScope::General,
                subsystem,
                time_window,
                filters: LogFilters {
                    keywords: vec![
                        "battery".to_string(),
                        "ACPI".to_string(),
                        "power_supply".to_string(),
                        "charging".to_string(),
                        "discharging".to_string(),
                    ],
                    devices: power_device_matchers(snapshot),
                    unit: None,
                    kernel_only: true,
                },
                sensitivity: LogSensitivity::PotentiallySensitive,
            });
            intents.push(LogIntent {
                scope: LogScope::SpecificItem,
                subsystem,
                time_window,
                filters: LogFilters {
                    keywords: Vec::new(),
                    devices: Vec::new(),
                    unit: Some("upower".to_string()),
                    kernel_only: false,
                },
                sensitivity: LogSensitivity::PotentiallySensitive,
            });
        }
        Subsystem::Sensors => {
            intents.push(LogIntent {
                scope: LogScope::General,
                subsystem,
                time_window,
                filters: LogFilters {
                    keywords: vec![
                        "thermal".to_string(),
                        "throttle".to_string(),
                        "overheat".to_string(),
                        "ACPI".to_string(),
                        "critical temperature".to_string(),
                    ],
                    devices: Vec::new(),
                    unit: None,
                    kernel_only: true,
                },
                sensitivity: LogSensitivity::Normal,
            });
        }
        Subsystem::Cpu => {
            intents.push(LogIntent {
                scope: LogScope::General,
                subsystem,
                time_window,
                filters: LogFilters {
                    keywords: vec![
                        "throttle".to_string(),
                        "microcode".to_string(),
                        "soft lockup".to_string(),
                        "watchdog".to_string(),
                        "CPU stalls".to_string(),
                    ],
                    devices: Vec::new(),
                    unit: None,
                    kernel_only: true,
                },
                sensitivity: LogSensitivity::Normal,
            });
        }
        Subsystem::Memory => {
            intents.push(LogIntent {
                scope: LogScope::General,
                subsystem,
                time_window,
                filters: LogFilters {
                    keywords: vec![
                        "OOM".to_string(),
                        "Out of memory".to_string(),
                        "killed process".to_string(),
                        "oom_reaper".to_string(),
                    ],
                    devices: Vec::new(),
                    unit: None,
                    kernel_only: true,
                },
                sensitivity: LogSensitivity::Normal,
            });
        }
        Subsystem::Gpu => {
            intents.push(LogIntent {
                scope: LogScope::General,
                subsystem,
                time_window,
                filters: LogFilters {
                    keywords: vec![
                        "drm".to_string(),
                        "i915".to_string(),
                        "amdgpu".to_string(),
                        "nouveau".to_string(),
                        "nvidia".to_string(),
                    ],
                    devices: gpu_device_matchers(snapshot),
                    unit: None,
                    kernel_only: true,
                },
                sensitivity: LogSensitivity::Normal,
            });
        }
        Subsystem::Displays => {
            intents.push(LogIntent {
                scope: LogScope::General,
                subsystem,
                time_window,
                filters: LogFilters {
                    keywords: vec![
                        "EDID".to_string(),
                        "drm".to_string(),
                        "connector".to_string(),
                        "HDMI".to_string(),
                        "DP".to_string(),
                    ],
                    devices: display_device_matchers(snapshot),
                    unit: None,
                    kernel_only: true,
                },
                sensitivity: LogSensitivity::Normal,
            });
        }
        Subsystem::AudioOutput | Subsystem::AudioInput => {
            intents.push(LogIntent {
                scope: LogScope::General,
                subsystem,
                time_window,
                filters: LogFilters {
                    keywords: vec![
                        "snd".to_string(),
                        "hda".to_string(),
                        "usb-audio".to_string(),
                        "pipewire".to_string(),
                        "pulseaudio".to_string(),
                    ],
                    devices: audio_device_matchers(snapshot, subsystem),
                    unit: None,
                    kernel_only: false,
                },
                sensitivity: LogSensitivity::Normal,
            });
        }
        Subsystem::Bluetooth => {
            intents.push(LogIntent {
                scope: LogScope::General,
                subsystem,
                time_window,
                filters: LogFilters {
                    keywords: vec![
                        "bluetooth".to_string(),
                        "hci".to_string(),
                        "bluez".to_string(),
                    ],
                    devices: bluetooth_device_matchers(snapshot),
                    unit: None,
                    kernel_only: true,
                },
                sensitivity: LogSensitivity::Normal,
            });
            intents.push(LogIntent {
                scope: LogScope::SpecificItem,
                subsystem,
                time_window,
                filters: LogFilters {
                    keywords: Vec::new(),
                    devices: Vec::new(),
                    unit: Some("bluetooth".to_string()),
                    kernel_only: false,
                },
                sensitivity: LogSensitivity::Normal,
            });
        }
        Subsystem::Usb => {
            intents.push(LogIntent {
                scope: LogScope::General,
                subsystem,
                time_window,
                filters: LogFilters {
                    keywords: vec![
                        "usb".to_string(),
                        "xhci".to_string(),
                        "device descriptor".to_string(),
                        "reset".to_string(),
                    ],
                    devices: usb_device_matchers(snapshot),
                    unit: None,
                    kernel_only: true,
                },
                sensitivity: LogSensitivity::Normal,
            });
        }
        Subsystem::Serial => {
            intents.push(LogIntent {
                scope: LogScope::General,
                subsystem,
                time_window,
                filters: LogFilters {
                    keywords: vec![
                        "ttyUSB".to_string(),
                        "cdc_acm".to_string(),
                        "pl2303".to_string(),
                        "ftdi_sio".to_string(),
                    ],
                    devices: serial_device_matchers(snapshot),
                    unit: None,
                    kernel_only: true,
                },
                sensitivity: LogSensitivity::Normal,
            });
        }
        Subsystem::Cameras => {
            intents.push(LogIntent {
                scope: LogScope::General,
                subsystem,
                time_window,
                filters: LogFilters {
                    keywords: vec![
                        "uvcvideo".to_string(),
                        "video4linux".to_string(),
                        "v4l2".to_string(),
                    ],
                    devices: camera_device_matchers(snapshot),
                    unit: None,
                    kernel_only: true,
                },
                sensitivity: LogSensitivity::Normal,
            });
        }
        Subsystem::Kernel => {
            intents.push(LogIntent {
                scope: LogScope::General,
                subsystem,
                time_window,
                filters: LogFilters {
                    keywords: vec![
                        "kernel".to_string(),
                        "boot".to_string(),
                        "module".to_string(),
                        "firmware".to_string(),
                        "microcode".to_string(),
                    ],
                    devices: Vec::new(),
                    unit: None,
                    kernel_only: true,
                },
                sensitivity: LogSensitivity::Normal,
            });
        }
        Subsystem::Services => {
            intents.push(LogIntent {
                scope: LogScope::General,
                subsystem,
                time_window,
                filters: LogFilters {
                    keywords: vec![
                        "systemd".to_string(),
                        "failed".to_string(),
                        "restart".to_string(),
                    ],
                    devices: Vec::new(),
                    unit: None,
                    kernel_only: false,
                },
                sensitivity: LogSensitivity::Normal,
            });
        }
        Subsystem::Packages => {
            intents.push(LogIntent {
                scope: LogScope::General,
                subsystem,
                time_window,
                filters: LogFilters {
                    keywords: vec![
                        "upgrade".to_string(),
                        "install".to_string(),
                        "apt".to_string(),
                        "dnf".to_string(),
                        "pacman".to_string(),
                    ],
                    devices: Vec::new(),
                    unit: None,
                    kernel_only: false,
                },
                sensitivity: LogSensitivity::Normal,
            });
        }
        Subsystem::Config => {
            intents.push(LogIntent {
                scope: LogScope::General,
                subsystem,
                time_window,
                filters: LogFilters {
                    keywords: vec![
                        "locale".to_string(),
                        "timezone".to_string(),
                        "cgroup".to_string(),
                    ],
                    devices: Vec::new(),
                    unit: None,
                    kernel_only: false,
                },
                sensitivity: LogSensitivity::Normal,
            });
        }
        Subsystem::Sandbox => {
            intents.push(LogIntent {
                scope: LogScope::General,
                subsystem,
                time_window,
                filters: LogFilters {
                    keywords: vec![
                        "flatpak".to_string(),
                        "snap".to_string(),
                        "container".to_string(),
                        "podman".to_string(),
                        "docker".to_string(),
                    ],
                    devices: Vec::new(),
                    unit: None,
                    kernel_only: false,
                },
                sensitivity: LogSensitivity::Normal,
            });
        }
    }
    intents
}

pub fn intents_for_alert(alert: &Alert, snapshot: &SystemSnapshot) -> Vec<LogIntent> {
    let subsystem = match alert.id.as_str() {
        "cpu_high" => Some(Subsystem::Cpu),
        "memory_pressure" => Some(Subsystem::Memory),
        id if id.starts_with("disk_full:") => Some(Subsystem::Disk),
        "network_none" => Some(Subsystem::Network),
        "temperature_high" => Some(Subsystem::Sensors),
        "kernel_logs" => Some(Subsystem::Kernel),
        _ => None,
    };
    if let Some(subsystem) = subsystem {
        intents_for_subsystem(subsystem, snapshot)
    } else {
        Vec::new()
    }
}

pub fn intents_for_problem(problem: &AnalysisProblem, snapshot: &SystemSnapshot) -> Vec<LogIntent> {
    let base = match problem.classification {
        ProblemCategory::Hardware => intents_for_problem_id(&problem.id, snapshot),
        ProblemCategory::DriverKernel => intents_for_subsystem(Subsystem::Kernel, snapshot),
        ProblemCategory::Service => {
            let mut intents = intents_for_subsystem(Subsystem::Services, snapshot);
            if let Some(unit) = problem.related_unit.as_ref() {
                intents.push(LogIntent {
                    scope: LogScope::SpecificItem,
                    subsystem: Subsystem::Services,
                    time_window: default_time_window(),
                    filters: LogFilters {
                        keywords: problem.log_keywords.clone(),
                        devices: Vec::new(),
                        unit: Some(unit.clone()),
                        kernel_only: false,
                    },
                    sensitivity: LogSensitivity::Normal,
                });
            }
            intents
        }
        ProblemCategory::SoftwareUpdate => intents_for_subsystem(Subsystem::Packages, snapshot),
        ProblemCategory::Configuration => intents_for_subsystem(Subsystem::Config, snapshot),
        ProblemCategory::Network => intents_for_subsystem(Subsystem::Network, snapshot),
        ProblemCategory::Power => intents_for_subsystem(Subsystem::Power, snapshot),
        ProblemCategory::Indeterminate => Vec::new(),
    };

    if problem.log_keywords.is_empty() {
        return base;
    }

    let mut intents = base;
    intents.push(LogIntent {
        scope: LogScope::General,
        subsystem: Subsystem::Kernel,
        time_window: default_time_window(),
        filters: LogFilters {
            keywords: problem.log_keywords.clone(),
            devices: Vec::new(),
            unit: problem.related_unit.clone(),
            kernel_only: matches!(problem.classification, ProblemCategory::DriverKernel),
        },
        sensitivity: LogSensitivity::Normal,
    });
    intents
}

fn intents_for_problem_id(problem_id: &str, snapshot: &SystemSnapshot) -> Vec<LogIntent> {
    match problem_id {
        "cpu_high" => intents_for_subsystem(Subsystem::Cpu, snapshot),
        "memory_pressure" => intents_for_subsystem(Subsystem::Memory, snapshot),
        id if id.starts_with("disk_full:") => intents_for_subsystem(Subsystem::Disk, snapshot),
        "network_none" => intents_for_subsystem(Subsystem::Network, snapshot),
        "temperature_high" => intents_for_subsystem(Subsystem::Sensors, snapshot),
        "kernel_logs" => intents_for_subsystem(Subsystem::Kernel, snapshot),
        _ => Vec::new(),
    }
}

fn disk_device_matchers(snapshot: &SystemSnapshot) -> Vec<String> {
    let Some(disks) = snapshot.disks.value.as_ref() else {
        return Vec::new();
    };
    let mut devices = Vec::new();
    for fs in &disks.filesystems {
        let base = fs
            .device
            .split('/')
            .last()
            .unwrap_or(&fs.device)
            .to_string();
        devices.push(base);
        if !fs.mount.is_empty() {
            devices.push(fs.mount.clone());
        }
    }
    devices.sort();
    devices.dedup();
    devices
}

fn network_device_matchers(snapshot: &SystemSnapshot) -> Vec<String> {
    let Some(network) = snapshot.network.value.as_ref() else {
        return Vec::new();
    };
    let mut devices = Vec::new();
    if let Some(active) = &network.active_interface {
        devices.push(active.clone());
    }
    for iface in &network.interfaces {
        devices.push(iface.name.clone());
    }
    devices.sort();
    devices.dedup();
    devices
}

fn power_device_matchers(snapshot: &SystemSnapshot) -> Vec<String> {
    let Some(power) = snapshot.power.value.as_ref() else {
        return Vec::new();
    };
    battery_names(&power.batteries)
}

fn gpu_device_matchers(snapshot: &SystemSnapshot) -> Vec<String> {
    let Some(gpu) = snapshot.gpu.value.as_ref() else {
        return Vec::new();
    };
    let mut devices = Vec::new();
    for entry in &gpu.gpus {
        devices.push(entry.id.clone());
        if let Some(driver) = &entry.driver {
            devices.push(driver.clone());
        }
    }
    devices.sort();
    devices.dedup();
    devices
}

fn display_device_matchers(snapshot: &SystemSnapshot) -> Vec<String> {
    let Some(displays) = snapshot.displays.value.as_ref() else {
        return Vec::new();
    };
    let mut devices = Vec::new();
    for connector in &displays.connectors {
        devices.push(connector.name.clone());
        if let Some(name) = &connector.edid_name {
            devices.push(name.clone());
        }
    }
    devices.sort();
    devices.dedup();
    devices
}

fn audio_device_matchers(snapshot: &SystemSnapshot, subsystem: Subsystem) -> Vec<String> {
    let mut devices = Vec::new();
    match subsystem {
        Subsystem::AudioOutput => {
            if let Some(audio) = snapshot.audio_output.value.as_ref() {
                for output in &audio.outputs {
                    devices.push(output.id.clone());
                    devices.push(output.name.clone());
                }
            }
        }
        Subsystem::AudioInput => {
            if let Some(audio) = snapshot.audio_input.value.as_ref() {
                for input in &audio.inputs {
                    devices.push(input.id.clone());
                    devices.push(input.name.clone());
                }
            }
        }
        _ => {}
    }
    devices.sort();
    devices.dedup();
    devices
}

fn bluetooth_device_matchers(snapshot: &SystemSnapshot) -> Vec<String> {
    let Some(bluetooth) = snapshot.bluetooth.value.as_ref() else {
        return Vec::new();
    };
    let mut devices = Vec::new();
    for controller in &bluetooth.controllers {
        devices.push(controller.name.clone());
        if let Some(address) = &controller.address {
            devices.push(address.clone());
        }
    }
    for device in &bluetooth.devices {
        devices.push(device.address.clone());
        if let Some(name) = &device.name {
            devices.push(name.clone());
        }
    }
    devices.sort();
    devices.dedup();
    devices
}

fn usb_device_matchers(snapshot: &SystemSnapshot) -> Vec<String> {
    let Some(usb) = snapshot.usb.value.as_ref() else {
        return Vec::new();
    };
    let mut devices = Vec::new();
    for device in &usb.devices {
        devices.push(device.id.clone());
        if let (Some(vendor), Some(product)) = (&device.vendor_id, &device.product_id) {
            devices.push(format!("{vendor}:{product}"));
        }
        if let Some(product) = &device.product {
            devices.push(product.clone());
        }
    }
    devices.sort();
    devices.dedup();
    devices
}

fn serial_device_matchers(snapshot: &SystemSnapshot) -> Vec<String> {
    let Some(serial) = snapshot.serial_ports.value.as_ref() else {
        return Vec::new();
    };
    let mut devices = serial
        .ports
        .iter()
        .map(|port| port.name.clone())
        .collect::<Vec<_>>();
    devices.sort();
    devices.dedup();
    devices
}

fn camera_device_matchers(snapshot: &SystemSnapshot) -> Vec<String> {
    let Some(cameras) = snapshot.cameras.value.as_ref() else {
        return Vec::new();
    };
    let mut devices = Vec::new();
    for camera in &cameras.cameras {
        devices.push(camera.name.clone());
        devices.push(camera.path.clone());
    }
    devices.sort();
    devices.dedup();
    devices
}

fn battery_names(batteries: &[crate::core::model::BatteryDetails]) -> Vec<String> {
    let mut names = batteries.iter().map(|b| b.name.clone()).collect::<Vec<_>>();
    if names.is_empty() {
        names.extend(vec!["BAT".to_string(), "AC".to_string()]);
    }
    names.sort();
    names.dedup();
    names
}
