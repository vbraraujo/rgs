use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use chrono::Utc;
use sysinfo::System;

use crate::core::model::{
    AccessRequirement, Confidence, DataPoint, DataSource, DriverEntry, KernelDrivers, MissingField,
    MissingReason, PackageStatus, Provenance, SandboxInfo, SandboxStatus, ServiceStatus,
    SoftwareMetrics, SystemConfig,
};
use crate::core::privilege::PrivilegeContext;

const PACKAGE_REFRESH: Duration = Duration::from_secs(300);
const SANDBOX_REFRESH: Duration = Duration::from_secs(120);

#[derive(Debug, Default)]
pub struct SoftwareCache {
    package_status: Option<PackageStatus>,
    package_missing: Vec<MissingField>,
    package_checked: Option<Instant>,
    sandbox_status: Option<SandboxStatus>,
    sandbox_missing: Vec<MissingField>,
    sandbox_checked: Option<Instant>,
}

pub fn collect_software(
    system: &System,
    _privilege: &PrivilegeContext,
    cache: &mut SoftwareCache,
) -> DataPoint<SoftwareMetrics> {
    let mut missing_fields = Vec::new();

    let kernel = collect_kernel(system, &mut missing_fields);
    let services = collect_services(system, &mut missing_fields);
    let packages = collect_packages(cache, &mut missing_fields);
    let sandboxes = collect_sandboxes(cache, &mut missing_fields);
    let config = collect_config(system, &mut missing_fields);

    let metrics = SoftwareMetrics {
        kernel,
        services,
        packages,
        sandboxes,
        config,
    };

    let provenance = Provenance {
        source: DataSource::Unknown,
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

fn collect_kernel(_system: &System, missing_fields: &mut Vec<MissingField>) -> KernelDrivers {
    let kernel_version = System::kernel_version();
    let boot_params = read_boot_params(missing_fields);
    let microcode = read_microcode(missing_fields);

    let (modules, modules_total) = read_modules(missing_fields);

    KernelDrivers {
        kernel_version,
        boot_params,
        microcode,
        modules_total,
        gpu: collect_gpu_drivers(&modules, missing_fields),
        network: collect_network_drivers(&modules, missing_fields),
        storage: collect_storage_drivers(&modules, missing_fields),
    }
}

fn collect_services(_system: &System, missing_fields: &mut Vec<MissingField>) -> Vec<ServiceStatus> {
    if !command_available("systemctl") {
        missing_fields.push(MissingField {
            name: "servicos".to_string(),
            reason: MissingReason::NotSupported,
            requirement: AccessRequirement::unprivileged(),
            backend: Some("systemctl".to_string()),
        });
        return Vec::new();
    }

    let uptime_seconds = Some(System::uptime());
    let mut services = Vec::new();
    for (unit, label) in critical_service_units() {
        let status = query_service_status(unit, label, uptime_seconds, missing_fields);
        services.push(status);
    }
    services
}

fn critical_service_units() -> Vec<(&'static str, &'static str)> {
    vec![
        ("NetworkManager.service", "NetworkManager"),
        ("systemd-networkd.service", "systemd-networkd"),
        ("systemd-resolved.service", "systemd-resolved"),
        ("bluetooth.service", "bluetoothd"),
        ("pipewire.service", "pipewire"),
        ("pipewire-pulse.service", "pipewire-pulse"),
        ("pulseaudio.service", "pulseaudio"),
        ("gdm.service", "gdm"),
        ("sddm.service", "sddm"),
        ("lightdm.service", "lightdm"),
    ]
}

fn query_service_status(
    unit: &str,
    label: &str,
    uptime_seconds: Option<u64>,
    missing_fields: &mut Vec<MissingField>,
) -> ServiceStatus {
    let output = Command::new("systemctl")
        .arg("show")
        .arg(unit)
        .arg("--property=LoadState,ActiveState,SubState,NRestarts,ActiveEnterTimestampMonotonic")
        .output();

    let mut active_state = None;
    let mut sub_state = None;
    let mut restarts = None;
    let mut uptime = None;

    match output {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let map = parse_kv(&stdout);
            if map
                .get("LoadState")
                .map(|v| v == "not-found")
                .unwrap_or(false)
            {
                active_state = Some("not-found".to_string());
            } else {
                active_state = map.get("ActiveState").cloned();
                sub_state = map.get("SubState").cloned();
            }
            restarts = map
                .get("NRestarts")
                .and_then(|value| value.parse::<u32>().ok());
            uptime = map
                .get("ActiveEnterTimestampMonotonic")
                .and_then(|value| value.parse::<u64>().ok())
                .and_then(|micros| uptime_from_monotonic(micros, uptime_seconds));
            if !output.status.success() && active_state.is_none() {
                missing_fields.push(MissingField {
                    name: format!("servico:{unit}"),
                    reason: MissingReason::NotAvailable,
                    requirement: AccessRequirement::unprivileged(),
                    backend: Some("systemctl".to_string()),
                });
            }
        }
        Err(err) => {
            let reason = if err.kind() == io::ErrorKind::PermissionDenied {
                MissingReason::Permission
            } else {
                MissingReason::NotAvailable
            };
            missing_fields.push(MissingField {
                name: format!("servico:{unit}"),
                reason,
                requirement: AccessRequirement::root_only(),
                backend: Some("systemctl".to_string()),
            });
        }
    }

    ServiceStatus {
        name: unit.to_string(),
        display_name: label.to_string(),
        active_state,
        sub_state,
        uptime_seconds: uptime,
        restarts,
    }
}

fn uptime_from_monotonic(micros: u64, uptime_seconds: Option<u64>) -> Option<u64> {
    let uptime_seconds = uptime_seconds?;
    let service_seconds = micros / 1_000_000;
    if service_seconds > uptime_seconds {
        None
    } else {
        Some(uptime_seconds.saturating_sub(service_seconds))
    }
}

fn collect_packages(cache: &mut SoftwareCache, missing_fields: &mut Vec<MissingField>) -> PackageStatus {
    let now = Instant::now();
    if let (Some(status), Some(checked)) = (&cache.package_status, cache.package_checked) {
        if now.duration_since(checked) < PACKAGE_REFRESH {
            missing_fields.extend(cache.package_missing.clone());
            return status.clone();
        }
    }

    let mut local_missing = Vec::new();
    let status = collect_packages_now(&mut local_missing);
    cache.package_status = Some(status.clone());
    cache.package_checked = Some(now);
    cache.package_missing = local_missing.clone();
    missing_fields.extend(local_missing);
    status
}

fn collect_packages_now(missing_fields: &mut Vec<MissingField>) -> PackageStatus {
    if let Some(count) = count_dpkg_packages(missing_fields) {
        let updates = detect_apt_updates(missing_fields);
        return PackageStatus {
            total_installed: Some(count),
            pending_updates: updates,
            backend: Some("dpkg".to_string()),
        };
    }

    if let Some(count) = count_pacman_packages(missing_fields) {
        return PackageStatus {
            total_installed: Some(count),
            pending_updates: None,
            backend: Some("pacman".to_string()),
        };
    }

    PackageStatus {
        total_installed: None,
        pending_updates: None,
        backend: None,
    }
}

fn count_dpkg_packages(missing_fields: &mut Vec<MissingField>) -> Option<usize> {
    let path = Path::new("/var/lib/dpkg/status");
    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            missing_fields.push(MissingField {
                name: "pacotes".to_string(),
                reason: MissingReason::Permission,
                requirement: AccessRequirement::root_only(),
                backend: Some("dpkg".to_string()),
            });
            return None;
        }
        Err(_) => return None,
    };

    let count = content
        .lines()
        .filter(|line| line.starts_with("Package: "))
        .count();
    if count == 0 {
        None
    } else {
        Some(count)
    }
}

fn count_pacman_packages(missing_fields: &mut Vec<MissingField>) -> Option<usize> {
    let base = Path::new("/var/lib/pacman/local");
    if !base.exists() {
        return None;
    }
    let entries = match fs::read_dir(base) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            missing_fields.push(MissingField {
                name: "pacotes".to_string(),
                reason: MissingReason::Permission,
                requirement: AccessRequirement::root_only(),
                backend: Some("pacman".to_string()),
            });
            return None;
        }
        Err(_) => return None,
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        if entry.path().is_dir() {
            count += 1;
        }
    }
    if count == 0 {
        None
    } else {
        Some(count)
    }
}

fn detect_apt_updates(missing_fields: &mut Vec<MissingField>) -> Option<usize> {
    if !command_available("apt") {
        return None;
    }
    let output = Command::new("apt")
        .arg("list")
        .arg("--upgradable")
        .output();
    let output = match output {
        Ok(output) => output,
        Err(err) => {
            if err.kind() == io::ErrorKind::PermissionDenied {
                missing_fields.push(MissingField {
                    name: "atualizacoes".to_string(),
                    reason: MissingReason::Permission,
                    requirement: AccessRequirement::root_only(),
                    backend: Some("apt".to_string()),
                });
            }
            return None;
        }
    };
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let count = stdout
        .lines()
        .filter(|line| line.contains("[upgradable"))
        .count();
    Some(count)
}

fn collect_sandboxes(cache: &mut SoftwareCache, missing_fields: &mut Vec<MissingField>) -> SandboxStatus {
    let now = Instant::now();
    if let (Some(status), Some(checked)) = (&cache.sandbox_status, cache.sandbox_checked) {
        if now.duration_since(checked) < SANDBOX_REFRESH {
            missing_fields.extend(cache.sandbox_missing.clone());
            return status.clone();
        }
    }

    let mut local_missing = Vec::new();
    let status = SandboxStatus {
        flatpak: detect_flatpak(&mut local_missing),
        snap: detect_snap(&mut local_missing),
        containers: detect_containers(&mut local_missing),
    };

    cache.sandbox_status = Some(status.clone());
    cache.sandbox_checked = Some(now);
    cache.sandbox_missing = local_missing.clone();
    missing_fields.extend(local_missing);
    status
}

fn detect_flatpak(missing_fields: &mut Vec<MissingField>) -> SandboxInfo {
    let system_path = Path::new("/var/lib/flatpak/app");
    let user_path = home_path().map(|home| home.join(".local/share/flatpak/app"));
    let mut installed = 0usize;

    if system_path.exists() {
        installed += count_dir_entries(system_path, missing_fields, "flatpak").unwrap_or(0);
    }
    if let Some(user_path) = user_path.as_ref() {
        if user_path.exists() {
            installed += count_dir_entries(user_path, missing_fields, "flatpak").unwrap_or(0);
        }
    }

    let available = installed > 0 || command_available("flatpak");
    let active = if available && command_available("flatpak") {
        count_flatpak_active(missing_fields)
    } else {
        None
    };

    SandboxInfo {
        available,
        installed: if available { Some(installed) } else { None },
        active,
    }
}

fn count_flatpak_active(missing_fields: &mut Vec<MissingField>) -> Option<usize> {
    let output = Command::new("flatpak").arg("ps").output();
    let output = match output {
        Ok(output) => output,
        Err(err) => {
            if err.kind() == io::ErrorKind::PermissionDenied {
                missing_fields.push(MissingField {
                    name: "flatpak".to_string(),
                    reason: MissingReason::Permission,
                    requirement: AccessRequirement::root_only(),
                    backend: Some("flatpak".to_string()),
                });
            }
            return None;
        }
    };
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let count = stdout.lines().skip(1).filter(|line| !line.trim().is_empty()).count();
    Some(count)
}

fn detect_snap(missing_fields: &mut Vec<MissingField>) -> SandboxInfo {
    let snaps_path = Path::new("/var/lib/snapd/snaps");
    let mut installed = None;
    if snaps_path.exists() {
        installed = count_dir_entries(snaps_path, missing_fields, "snap");
    }
    let available = installed.unwrap_or(0) > 0 || command_available("snap");

    SandboxInfo {
        available,
        installed,
        active: None,
    }
}

fn detect_containers(missing_fields: &mut Vec<MissingField>) -> SandboxInfo {
    let docker = command_available("docker");
    let podman = command_available("podman");
    let available = docker || podman;

    let active = if docker {
        let mut cmd = Command::new("docker");
        cmd.arg("ps").arg("-q");
        count_command_lines(cmd, missing_fields, "docker")
    } else if podman {
        let mut cmd = Command::new("podman");
        cmd.arg("ps").arg("-q");
        count_command_lines(cmd, missing_fields, "podman")
    } else {
        None
    };

    SandboxInfo {
        available,
        installed: None,
        active,
    }
}

fn collect_config(_system: &System, missing_fields: &mut Vec<MissingField>) -> SystemConfig {
    let hostname = System::host_name();
    let timezone = read_timezone(missing_fields);
    let locale = read_locale(missing_fields);
    let display_backend = detect_display_backend();
    let cgroup_v2 = detect_cgroup_v2();

    SystemConfig {
        hostname,
        timezone,
        locale,
        display_backend,
        cgroup_v2,
    }
}

fn read_boot_params(missing_fields: &mut Vec<MissingField>) -> Option<String> {
    match fs::read_to_string("/proc/cmdline") {
        Ok(content) => Some(content.trim().to_string()),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            missing_fields.push(MissingField {
                name: "boot_params".to_string(),
                reason: MissingReason::Permission,
                requirement: AccessRequirement::root_only(),
                backend: Some("/proc/cmdline".to_string()),
            });
            None
        }
        Err(_) => None,
    }
}

fn read_microcode(missing_fields: &mut Vec<MissingField>) -> Option<String> {
    let sysfs_path = Path::new("/sys/devices/system/cpu/microcode/version");
    if let Ok(content) = fs::read_to_string(sysfs_path) {
        let value = content.trim();
        if !value.is_empty() {
            return Some(value.to_string());
        }
    }

    match fs::read_to_string("/proc/cpuinfo") {
        Ok(content) => content
            .lines()
            .find_map(|line| line.strip_prefix("microcode"))
            .and_then(|line| line.split(':').nth(1))
            .map(|value| value.trim().to_string()),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            missing_fields.push(MissingField {
                name: "microcode".to_string(),
                reason: MissingReason::Permission,
                requirement: AccessRequirement::root_only(),
                backend: Some("/proc/cpuinfo".to_string()),
            });
            None
        }
        Err(_) => None,
    }
}

fn read_modules(missing_fields: &mut Vec<MissingField>) -> (HashSet<String>, Option<usize>) {
    match fs::read_to_string("/proc/modules") {
        Ok(content) => {
            let mut modules = HashSet::new();
            for line in content.lines() {
                if let Some(name) = line.split_whitespace().next() {
                    modules.insert(name.to_string());
                }
            }
            let total = modules.len();
            (modules, Some(total))
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            missing_fields.push(MissingField {
                name: "modulos".to_string(),
                reason: MissingReason::Permission,
                requirement: AccessRequirement::root_only(),
                backend: Some("/proc/modules".to_string()),
            });
            (HashSet::new(), None)
        }
        Err(_) => (HashSet::new(), None),
    }
}

fn collect_gpu_drivers(modules: &HashSet<String>, missing_fields: &mut Vec<MissingField>) -> Vec<DriverEntry> {
    let base = Path::new("/sys/class/drm");
    if !base.exists() {
        return Vec::new();
    }
    let entries = match fs::read_dir(base) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            missing_fields.push(MissingField {
                name: "drivers_gpu".to_string(),
                reason: MissingReason::Permission,
                requirement: AccessRequirement::root_only(),
                backend: Some("sysfs:drm".to_string()),
            });
            return Vec::new();
        }
        Err(_) => return Vec::new(),
    };

    let mut drivers = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !is_card_node(&name) {
            continue;
        }
        let device_path = entry.path().join("device");
        let driver = read_driver_name(&device_path.join("driver"));
        let module_loaded = driver
            .as_ref()
            .and_then(|driver| module_loaded(driver, modules));
        drivers.push(DriverEntry {
            device: name,
            driver,
            module_loaded,
        });
    }
    drivers
}

fn collect_network_drivers(
    modules: &HashSet<String>,
    missing_fields: &mut Vec<MissingField>,
) -> Vec<DriverEntry> {
    let base = Path::new("/sys/class/net");
    let entries = match fs::read_dir(base) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            missing_fields.push(MissingField {
                name: "drivers_rede".to_string(),
                reason: MissingReason::Permission,
                requirement: AccessRequirement::root_only(),
                backend: Some("sysfs:net".to_string()),
            });
            return Vec::new();
        }
        Err(_) => return Vec::new(),
    };

    let mut drivers = Vec::new();
    for entry in entries.flatten() {
        let iface = entry.file_name().to_string_lossy().to_string();
        if iface == "lo" {
            continue;
        }
        let driver = read_driver_name(&entry.path().join("device/driver"));
        let module_loaded = driver
            .as_ref()
            .and_then(|driver| module_loaded(driver, modules));
        drivers.push(DriverEntry {
            device: iface,
            driver,
            module_loaded,
        });
    }
    drivers
}

fn collect_storage_drivers(
    modules: &HashSet<String>,
    missing_fields: &mut Vec<MissingField>,
) -> Vec<DriverEntry> {
    let base = Path::new("/sys/block");
    let entries = match fs::read_dir(base) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            missing_fields.push(MissingField {
                name: "drivers_storage".to_string(),
                reason: MissingReason::Permission,
                requirement: AccessRequirement::root_only(),
                backend: Some("sysfs:block".to_string()),
            });
            return Vec::new();
        }
        Err(_) => return Vec::new(),
    };

    let mut drivers = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if is_virtual_block(&name) {
            continue;
        }
        let driver = read_driver_name(&entry.path().join("device/driver"));
        let module_loaded = driver
            .as_ref()
            .and_then(|driver| module_loaded(driver, modules));
        drivers.push(DriverEntry {
            device: name,
            driver,
            module_loaded,
        });
    }
    drivers
}

fn is_virtual_block(name: &str) -> bool {
    name.starts_with("loop") || name.starts_with("ram") || name.starts_with("zram")
}

fn module_loaded(driver: &str, modules: &HashSet<String>) -> Option<bool> {
    if modules.is_empty() {
        None
    } else {
        Some(modules.contains(driver))
    }
}

fn read_driver_name(path: &Path) -> Option<String> {
    let link = fs::read_link(path).ok()?;
    link.file_name()
        .map(|name| name.to_string_lossy().to_string())
}

fn is_card_node(name: &str) -> bool {
    if !name.starts_with("card") {
        return false;
    }
    let suffix = &name[4..];
    !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit())
}

fn read_timezone(missing_fields: &mut Vec<MissingField>) -> Option<String> {
    if let Ok(content) = fs::read_to_string("/etc/timezone") {
        let value = content.trim();
        if !value.is_empty() {
            return Some(value.to_string());
        }
    }

    if let Ok(path) = fs::read_link("/etc/localtime") {
        let zoneinfo = Path::new("/usr/share/zoneinfo");
        if let Ok(stripped) = path.strip_prefix(zoneinfo) {
            return Some(stripped.to_string_lossy().to_string());
        }
    }

    if command_available("timedatectl") {
        let output = Command::new("timedatectl")
            .arg("show")
            .arg("-p")
            .arg("Timezone")
            .output();
        if let Ok(output) = output {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if let Some(value) = stdout.lines().find_map(|line| line.strip_prefix("Timezone=")) {
                let value = value.trim();
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
    }

    if let Err(err) = fs::metadata("/etc/timezone") {
        if err.kind() == io::ErrorKind::PermissionDenied {
            missing_fields.push(MissingField {
                name: "timezone".to_string(),
                reason: MissingReason::Permission,
                requirement: AccessRequirement::root_only(),
                backend: Some("/etc/timezone".to_string()),
            });
        }
    }

    None
}

fn read_locale(missing_fields: &mut Vec<MissingField>) -> Option<String> {
    if let Ok(value) = std::env::var("LANG") {
        if !value.trim().is_empty() {
            return Some(value);
        }
    }

    let path = Path::new("/etc/locale.conf");
    match fs::read_to_string(path) {
        Ok(content) => {
            for line in content.lines() {
                if let Some(value) = line.strip_prefix("LANG=") {
                    let value = value.trim().trim_matches('"');
                    if !value.is_empty() {
                        return Some(value.to_string());
                    }
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            missing_fields.push(MissingField {
                name: "locale".to_string(),
                reason: MissingReason::Permission,
                requirement: AccessRequirement::root_only(),
                backend: Some("/etc/locale.conf".to_string()),
            });
        }
        Err(_) => {}
    }

    None
}

fn detect_display_backend() -> Option<String> {
    if let Ok(value) = std::env::var("XDG_SESSION_TYPE") {
        return Some(value);
    }
    if std::env::var("WAYLAND_DISPLAY").is_ok() {
        return Some("wayland".to_string());
    }
    if std::env::var("DISPLAY").is_ok() {
        return Some("xorg".to_string());
    }
    None
}

fn detect_cgroup_v2() -> Option<bool> {
    let v2 = Path::new("/sys/fs/cgroup/cgroup.controllers");
    if v2.exists() {
        return Some(true);
    }
    let cgroup = Path::new("/sys/fs/cgroup");
    if cgroup.exists() {
        return Some(false);
    }
    None
}

fn command_available(command: &str) -> bool {
    let path = std::env::var_os("PATH").unwrap_or_default();
    for path in std::env::split_paths(&path) {
        let candidate = path.join(command);
        if candidate.exists() {
            return true;
        }
    }
    false
}

fn parse_kv(input: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for line in input.lines() {
        if let Some((key, value)) = line.split_once('=') {
            map.insert(key.to_string(), value.to_string());
        }
    }
    map
}

fn home_path() -> Option<PathBuf> {
    std::env::var("HOME").ok().map(PathBuf::from)
}

fn count_dir_entries(
    path: &Path,
    missing_fields: &mut Vec<MissingField>,
    backend: &str,
) -> Option<usize> {
    let entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            missing_fields.push(MissingField {
                name: format!("sandbox:{backend}"),
                reason: MissingReason::Permission,
                requirement: AccessRequirement::root_only(),
                backend: Some(backend.to_string()),
            });
            return None;
        }
        Err(_) => return None,
    };

    let mut count = 0usize;
    for entry in entries.flatten() {
        if entry.path().is_dir() {
            count += 1;
        }
    }
    Some(count)
}

fn count_command_lines(
    mut command: Command,
    missing_fields: &mut Vec<MissingField>,
    backend: &str,
) -> Option<usize> {
    let output = command.output();
    let output = match output {
        Ok(output) => output,
        Err(err) => {
            if err.kind() == io::ErrorKind::PermissionDenied {
                missing_fields.push(MissingField {
                    name: format!("containers:{backend}"),
                    reason: MissingReason::Permission,
                    requirement: AccessRequirement::root_only(),
                    backend: Some(backend.to_string()),
                });
            }
            return None;
        }
    };
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let count = stdout.lines().filter(|line| !line.trim().is_empty()).count();
    Some(count)
}
