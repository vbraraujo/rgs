use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataPoint<T> {
    pub value: Option<T>,
    pub availability: Availability,
    pub provenance: Provenance,
    pub missing_fields: Vec<MissingField>,
}

impl<T> DataPoint<T> {
    pub fn available(value: T, provenance: Provenance) -> Self {
        Self {
            value: Some(value),
            availability: Availability::Available,
            provenance,
            missing_fields: Vec::new(),
        }
    }

    pub fn with_missing(
        value: T,
        provenance: Provenance,
        missing_fields: Vec<MissingField>,
        reason: impl Into<String>,
    ) -> Self {
        let availability = if missing_fields.is_empty() {
            Availability::Available
        } else {
            Availability::Partial {
                reason: reason.into(),
            }
        };
        Self {
            value: Some(value),
            availability,
            provenance,
            missing_fields,
        }
    }

    pub fn unavailable(reason: impl Into<String>, provenance: Provenance) -> Self {
        Self {
            value: None,
            availability: Availability::Unavailable {
                reason: reason.into(),
            },
            provenance,
            missing_fields: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Availability {
    Available,
    Partial { reason: String },
    Unavailable { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MissingReason {
    Permission,
    NotSupported,
    NotAvailable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissingField {
    pub name: String,
    pub reason: MissingReason,
    pub requirement: AccessRequirement,
    pub backend: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Provenance {
    pub source: DataSource,
    pub collected_at: DateTime<Utc>,
    pub required: AccessRequirement,
    pub confidence: Confidence,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessRequirement {
    pub requires_root: bool,
    pub required_groups: Vec<String>,
    pub required_caps: Vec<String>,
}

impl AccessRequirement {
    pub fn unprivileged() -> Self {
        Self {
            requires_root: false,
            required_groups: Vec::new(),
            required_caps: Vec::new(),
        }
    }

    pub fn root_only() -> Self {
        Self {
            requires_root: true,
            required_groups: Vec::new(),
            required_caps: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Confidence {
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DataSource {
    Procfs,
    Sysfs,
    Sysinfo,
    Filesystem,
    LogFile,
    Journal,
    KernelRingBuffer,
    Command(String),
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemSnapshot {
    pub captured_at: DateTime<Utc>,
    pub system_info: DataPoint<SystemInfo>,
    pub software: DataPoint<SoftwareMetrics>,
    pub cpu: DataPoint<CpuMetrics>,
    pub memory: DataPoint<MemoryMetrics>,
    pub disks: DataPoint<DiskMetrics>,
    pub storage_consumers: DataPoint<StorageConsumersSummary>,
    pub network: DataPoint<NetworkMetrics>,
    pub sensors: DataPoint<SensorMetrics>,
    pub power: DataPoint<PowerStatus>,
    pub gpu: DataPoint<GpuMetrics>,
    pub displays: DataPoint<DisplayMetrics>,
    pub audio_output: DataPoint<AudioOutputMetrics>,
    pub audio_input: DataPoint<AudioInputMetrics>,
    pub bluetooth: DataPoint<BluetoothMetrics>,
    pub usb: DataPoint<UsbMetrics>,
    pub serial_ports: DataPoint<SerialMetrics>,
    pub cameras: DataPoint<CameraMetrics>,
    pub logs: DataPoint<LogBundle>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemInfo {
    pub hostname: Option<String>,
    pub kernel_version: Option<String>,
    pub distro: Option<String>,
    pub arch: Option<String>,
    pub uptime_seconds: Option<u64>,
    pub username: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SoftwareMetrics {
    pub kernel: KernelDrivers,
    pub services: Vec<ServiceStatus>,
    pub packages: PackageStatus,
    pub sandboxes: SandboxStatus,
    pub config: SystemConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelDrivers {
    pub kernel_version: Option<String>,
    pub boot_params: Option<String>,
    pub microcode: Option<String>,
    pub modules_total: Option<usize>,
    pub gpu: Vec<DriverEntry>,
    pub network: Vec<DriverEntry>,
    pub storage: Vec<DriverEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverEntry {
    pub device: String,
    pub driver: Option<String>,
    pub module_loaded: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub name: String,
    pub display_name: String,
    pub active_state: Option<String>,
    pub sub_state: Option<String>,
    pub uptime_seconds: Option<u64>,
    pub restarts: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageStatus {
    pub total_installed: Option<usize>,
    pub pending_updates: Option<usize>,
    pub backend: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxStatus {
    pub flatpak: SandboxInfo,
    pub snap: SandboxInfo,
    pub containers: SandboxInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxInfo {
    pub available: bool,
    pub installed: Option<usize>,
    pub active: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemConfig {
    pub hostname: Option<String>,
    pub timezone: Option<String>,
    pub locale: Option<String>,
    pub display_backend: Option<String>,
    pub cgroup_v2: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpuMetrics {
    pub usage_percent: Option<f32>,
    pub load_avg: Option<(f32, f32, f32)>,
    pub top_process: Option<ProcessInfo>,
    pub frequency_mhz: Option<u64>,
    pub governor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: i32,
    pub name: String,
    pub cpu_percent: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryMetrics {
    pub total_bytes: Option<u64>,
    pub available_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub buffers_bytes: Option<u64>,
    pub cached_bytes: Option<u64>,
    pub swap_total_bytes: Option<u64>,
    pub swap_used_bytes: Option<u64>,
    pub modules: Option<MemoryModules>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryModules {
    pub slots_total: Option<usize>,
    pub slots_filled: Option<usize>,
    pub modules: Vec<MemoryModule>,
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryModule {
    pub locator: Option<String>,
    pub size_bytes: Option<u64>,
    pub speed_mhz: Option<u32>,
    pub manufacturer: Option<String>,
    pub part_number: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskMetrics {
    pub filesystems: Vec<DiskUsage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskUsage {
    pub device: String,
    pub mount: String,
    pub fs_type: Option<String>,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_percent: f32,
    pub storage_kind: Option<StorageKind>,
    pub is_crypt: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum StorageKind {
    Hdd,
    Ssd,
    Nvme,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ConsumerAvailability {
    Available,
    Restricted,
    NotSupported,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConsumersSummary {
    pub logs_journal: JournalStorageSummary,
    pub logs_var: VarLogSummary,
    pub containers: ContainerStorageSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalStorageSummary {
    pub present: bool,
    pub persistent_bytes: Option<u64>,
    pub volatile_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub limits: Option<JournalLimits>,
    pub availability: ConsumerAvailability,
    pub pending: bool,
    pub provenance: Provenance,
    pub missing_fields: Vec<MissingField>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalLimits {
    pub system_max_bytes: Option<u64>,
    pub runtime_max_bytes: Option<u64>,
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VarLogSummary {
    pub path: String,
    pub total_bytes: Option<u64>,
    pub top_files: Vec<StorageConsumerFile>,
    pub availability: ConsumerAvailability,
    pub pending: bool,
    pub provenance: Provenance,
    pub missing_fields: Vec<MissingField>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConsumerFile {
    pub name: String,
    pub bytes: u64,
    pub mtime: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerStorageSummary {
    pub runtimes_detected: Vec<ContainerRuntimeUsage>,
    pub availability: ConsumerAvailability,
    pub provenance: Provenance,
    pub missing_fields: Vec<MissingField>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerRuntimeUsage {
    pub runtime_name: String,
    pub data_root_path: String,
    pub bytes: Option<u64>,
    pub availability: ConsumerAvailability,
    pub pending: bool,
    pub provenance: Provenance,
    pub missing_fields: Vec<MissingField>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkMetrics {
    pub interfaces: Vec<NetworkInterface>,
    pub active_interface: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInterface {
    pub name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub is_up: bool,
    pub ip_addresses: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SensorMetrics {
    pub readings: Vec<SensorReading>,
    pub summary: Option<SensorSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SensorSummary {
    pub label: String,
    pub temp_c: f32,
    pub high: Option<f32>,
    pub crit: Option<f32>,
    pub total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SensorReading {
    pub kind: SensorKind,
    pub label: String,
    pub value: f32,
    pub unit: SensorUnit,
    pub high: Option<f32>,
    pub crit: Option<f32>,
    pub chip: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SensorKind {
    Temperature,
    Fan,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SensorUnit {
    Celsius,
    Rpm,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowerStatus {
    pub summary: PowerSummary,
    pub batteries: Vec<BatteryDetails>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowerSummary {
    pub ac_online: Option<bool>,
    pub battery_present: bool,
    pub state: Option<BatteryState>,
    pub battery_percent: Option<f32>,
    pub power_now_w: Option<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum BatteryState {
    Charging,
    Discharging,
    Full,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatteryDetails {
    pub name: String,
    pub status: Option<BatteryState>,
    pub capacity_percent: Option<f32>,
    pub energy_full: Option<u64>,
    pub energy_full_design: Option<u64>,
    pub health_percent: Option<f32>,
    pub power_now_w: Option<f32>,
    pub voltage_now_v: Option<f32>,
    pub cycle_count: Option<u32>,
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuMetrics {
    pub gpus: Vec<GpuDevice>,
    pub primary: Option<String>,
    pub acceleration_active: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuDevice {
    pub id: String,
    pub name: Option<String>,
    pub vendor_id: Option<String>,
    pub device_id: Option<String>,
    pub driver: Option<String>,
    pub drm_nodes: Vec<String>,
    pub is_primary: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplayMetrics {
    pub connectors: Vec<DisplayConnector>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ConnectorStatus {
    Connected,
    Disconnected,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplayMode {
    pub width: u32,
    pub height: u32,
    pub refresh_hz: Option<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplayConnector {
    pub name: String,
    pub status: ConnectorStatus,
    pub edid_name: Option<String>,
    pub current_mode: Option<DisplayMode>,
    pub modes: Vec<DisplayMode>,
    pub is_primary: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AudioOutputMetrics {
    pub backend: Option<String>,
    pub outputs: Vec<AudioDevice>,
    pub default_output: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AudioInputMetrics {
    pub backend: Option<String>,
    pub inputs: Vec<AudioDevice>,
    pub default_input: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AudioDevice {
    pub id: String,
    pub name: String,
    pub card: Option<String>,
    pub device: Option<String>,
    pub volume_percent: Option<u8>,
    pub muted: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BluetoothMetrics {
    pub controllers: Vec<BluetoothController>,
    pub devices: Vec<BluetoothDevice>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BluetoothController {
    pub name: String,
    pub address: Option<String>,
    pub powered: Option<bool>,
    pub blocked: Option<bool>,
    pub driver: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BluetoothDevice {
    pub address: String,
    pub name: Option<String>,
    pub connected: Option<bool>,
    pub paired: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsbMetrics {
    pub devices: Vec<UsbDevice>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsbDevice {
    pub id: String,
    pub bus: Option<u8>,
    pub address: Option<u8>,
    pub vendor_id: Option<String>,
    pub product_id: Option<String>,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub speed_mbps: Option<f32>,
    pub class: Option<String>,
    pub driver: Option<String>,
    pub path: Option<String>,
    pub interfaces: Vec<UsbInterface>,
    pub power: Option<UsbPower>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsbInterface {
    pub number: Option<u8>,
    pub class: Option<String>,
    pub driver: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsbPower {
    pub control: Option<String>,
    pub runtime_status: Option<String>,
    pub autosuspend_delay_ms: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerialMetrics {
    pub ports: Vec<SerialPort>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SerialPortKind {
    Onboard,
    UsbSerial,
    UsbAcm,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerialPort {
    pub name: String,
    pub path: String,
    pub kind: SerialPortKind,
    pub vendor_id: Option<String>,
    pub product_id: Option<String>,
    pub driver: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CameraMetrics {
    pub cameras: Vec<CameraDevice>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CameraDevice {
    pub name: String,
    pub path: String,
    pub driver: Option<String>,
    pub vendor_id: Option<String>,
    pub product_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogBundle {
    pub source: DataSource,
    pub filters: Vec<String>,
    pub time_range: Option<(DateTime<Utc>, DateTime<Utc>)>,
    pub entries: Vec<LogEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: Option<DateTime<Utc>>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub id: String,
    pub severity: Severity,
    pub title: String,
    pub description: String,
    pub evidence: Vec<Evidence>,
    pub hypotheses: Vec<String>,
    pub recommendations: Vec<String>,
    pub logs: Vec<LogBundle>,
    pub detected_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisProblem {
    pub id: String,
    pub severity: Severity,
    pub title: String,
    pub description: String,
    pub classification: ProblemCategory,
    pub confidence: Confidence,
    pub evidence: Vec<Evidence>,
    pub hypotheses: Vec<String>,
    pub recommendations: Vec<String>,
    pub logs: Vec<LogBundle>,
    pub detected_at: DateTime<Utc>,
    pub related_unit: Option<String>,
    pub log_keywords: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ProblemCategory {
    Hardware,
    DriverKernel,
    Service,
    SoftwareUpdate,
    Configuration,
    Network,
    Power,
    Indeterminate,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub label: String,
    pub value: String,
    pub trend: Option<String>,
}
