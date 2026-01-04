use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};

use crate::core::model::{
    AccessRequirement, Confidence, ConsumerAvailability, ContainerRuntimeUsage,
    ContainerStorageSummary, DataPoint, DataSource, JournalStorageSummary,
    MissingField, MissingReason, Provenance, StorageConsumerFile, StorageConsumersSummary,
    VarLogSummary,
};
use crate::core::privilege::PrivilegeContext;

const SIZE_CACHE_TTL: Duration = Duration::from_secs(120);
const VAR_LOG_CACHE_TTL: Duration = Duration::from_secs(180);
const SCAN_ENTRY_LIMIT: usize = 50_000;
const TOP_FILES_LIMIT: usize = 15;

#[derive(Default)]
pub struct StorageConsumersProvider {
    size_cache: SizeCache,
    var_log_cache: VarLogCache,
}

impl StorageConsumersProvider {
    pub fn collect(&mut self, _privilege: &PrivilegeContext) -> DataPoint<StorageConsumersSummary> {
        let collected_at = Utc::now();
        let provenance = Provenance {
            source: DataSource::Filesystem,
            collected_at,
            required: AccessRequirement::unprivileged(),
            confidence: Confidence::Low,
        };

        let journal = self.collect_journal(collected_at);
        let var_log = self.collect_var_log(collected_at);
        let containers = self.collect_containers(collected_at);

        let mut missing_fields = Vec::new();
        missing_fields.extend(journal.missing_fields.clone());
        missing_fields.extend(var_log.missing_fields.clone());
        missing_fields.extend(containers.missing_fields.clone());

        let summary = StorageConsumersSummary {
            logs_journal: journal,
            logs_var: var_log,
            containers,
        };

        if missing_fields.is_empty() {
            DataPoint::available(summary, provenance)
        } else {
            DataPoint::with_missing(summary, provenance, missing_fields, "campos indisponiveis")
        }
    }

    fn collect_journal(&mut self, collected_at: DateTime<Utc>) -> JournalStorageSummary {
        let persistent_path = Path::new("/var/log/journal");
        let volatile_path = Path::new("/run/log/journal");
        let provenance = Provenance {
            source: DataSource::Journal,
            collected_at,
            required: AccessRequirement::unprivileged(),
            confidence: Confidence::Low,
        };

        let persistent = self.measure_dir_cached(
            persistent_path,
            "fs:journal:persistent",
            SizeCacheKind::Journal,
        );
        let volatile =
            self.measure_dir_cached(volatile_path, "fs:journal:volatile", SizeCacheKind::Journal);

        let present = persistent.present || volatile.present;
        let mut missing_fields = Vec::new();
        missing_fields.extend(persistent.missing_fields.clone());
        missing_fields.extend(volatile.missing_fields.clone());

        let availability = if !present {
            ConsumerAvailability::NotSupported
        } else if persistent.availability == ConsumerAvailability::Restricted
            || volatile.availability == ConsumerAvailability::Restricted
        {
            ConsumerAvailability::Restricted
        } else {
            ConsumerAvailability::Available
        };

        let total_bytes = match (persistent.bytes, volatile.bytes) {
            (Some(persist), Some(vol)) => Some(persist.saturating_add(vol)),
            (Some(persist), None) => Some(persist),
            (None, Some(vol)) => Some(vol),
            _ => None,
        };
        let pending = persistent.pending || volatile.pending;

        JournalStorageSummary {
            present,
            persistent_bytes: persistent.bytes,
            volatile_bytes: volatile.bytes,
            total_bytes,
            limits: None,
            availability,
            pending,
            provenance,
            missing_fields,
        }
    }

    fn collect_var_log(&mut self, collected_at: DateTime<Utc>) -> VarLogSummary {
        let path = Path::new("/var/log");
        let provenance = Provenance {
            source: DataSource::LogFile,
            collected_at,
            required: AccessRequirement::unprivileged(),
            confidence: Confidence::Low,
        };
        let measurement = self.measure_var_log(path, "fs:var-log");

        VarLogSummary {
            path: path.to_string_lossy().to_string(),
            total_bytes: measurement.total_bytes,
            top_files: measurement.top_files,
            availability: measurement.availability,
            pending: measurement.pending,
            provenance,
            missing_fields: measurement.missing_fields,
        }
    }

    fn collect_containers(&mut self, collected_at: DateTime<Utc>) -> ContainerStorageSummary {
        let provenance = Provenance {
            source: DataSource::Filesystem,
            collected_at,
            required: AccessRequirement::unprivileged(),
            confidence: Confidence::Low,
        };

        let mut runtimes = Vec::new();
        let mut missing_fields = Vec::new();

        let candidates = container_candidates();
        for candidate in candidates {
            let measurement =
                self.measure_dir_cached(&candidate.path, &candidate.backend, SizeCacheKind::Container);
            if !measurement.present {
                continue;
            }
            missing_fields.extend(measurement.missing_fields.clone());
            runtimes.push(ContainerRuntimeUsage {
                runtime_name: candidate.name.to_string(),
                data_root_path: candidate.path.to_string_lossy().to_string(),
                bytes: measurement.bytes,
                availability: measurement.availability,
                pending: measurement.pending,
                provenance: provenance.clone(),
                missing_fields: measurement.missing_fields,
            });
        }

        let availability = if runtimes.is_empty() {
            ConsumerAvailability::NotSupported
        } else if runtimes
            .iter()
            .all(|runtime| runtime.availability == ConsumerAvailability::Restricted)
        {
            ConsumerAvailability::Restricted
        } else {
            ConsumerAvailability::Available
        };

        ContainerStorageSummary {
            runtimes_detected: runtimes,
            availability,
            provenance,
            missing_fields,
        }
    }

    fn measure_dir_cached(
        &mut self,
        path: &Path,
        backend: &str,
        kind: SizeCacheKind,
    ) -> SizeMeasurement {
        let metadata = match fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                return SizeMeasurement::restricted(path, backend);
            }
            Err(_) => {
                return SizeMeasurement::not_supported();
            }
        };

        if !metadata.is_dir() {
            return SizeMeasurement::not_supported();
        }

        if let Err(err) = fs::read_dir(path) {
            if err.kind() == io::ErrorKind::PermissionDenied {
                return SizeMeasurement::restricted(path, backend);
            }
            return SizeMeasurement::not_supported();
        }

        let result = match kind {
            SizeCacheKind::Journal => self.size_cache.get_or_spawn(path, backend),
            SizeCacheKind::Container => self.size_cache.get_or_spawn(path, backend),
        };

        let availability = if result.missing_fields.is_empty() {
            ConsumerAvailability::Available
        } else {
            ConsumerAvailability::Restricted
        };

        SizeMeasurement {
            present: true,
            bytes: result.bytes,
            pending: result.pending,
            availability,
            missing_fields: result.missing_fields,
        }
    }

    fn measure_var_log(&mut self, path: &Path, backend: &str) -> VarLogMeasurement {
        let metadata = match fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                return VarLogMeasurement::restricted(path, backend);
            }
            Err(_) => {
                return VarLogMeasurement::not_supported();
            }
        };

        if !metadata.is_dir() {
            return VarLogMeasurement::not_supported();
        }

        if let Err(err) = fs::read_dir(path) {
            if err.kind() == io::ErrorKind::PermissionDenied {
                return VarLogMeasurement::restricted(path, backend);
            }
            return VarLogMeasurement::not_supported();
        }

        let result = self
            .var_log_cache
            .get_or_spawn(path, backend.to_string());

        let availability = if result.missing_fields.is_empty() {
            ConsumerAvailability::Available
        } else {
            ConsumerAvailability::Restricted
        };

        VarLogMeasurement {
            total_bytes: result.total_bytes,
            top_files: result.top_files,
            pending: result.pending,
            availability,
            missing_fields: result.missing_fields,
        }
    }
}

#[derive(Clone)]
struct ContainerCandidate {
    name: &'static str,
    path: PathBuf,
    backend: String,
}

fn container_candidates() -> Vec<ContainerCandidate> {
    let mut candidates = vec![
        ContainerCandidate {
            name: "docker",
            path: PathBuf::from("/var/lib/docker"),
            backend: "fs:docker".to_string(),
        },
        ContainerCandidate {
            name: "containerd",
            path: PathBuf::from("/var/lib/containerd"),
            backend: "fs:containerd".to_string(),
        },
        ContainerCandidate {
            name: "podman",
            path: PathBuf::from("/var/lib/containers"),
            backend: "fs:podman".to_string(),
        },
    ];

    if let Ok(home) = std::env::var("HOME") {
        let path = Path::new(&home).join(".local/share/containers");
        candidates.push(ContainerCandidate {
            name: "podman(user)",
            path,
            backend: "fs:podman-user".to_string(),
        });
    }

    candidates
}

struct SizeCache {
    entries: HashMap<String, SizeCacheEntry>,
}

impl Default for SizeCache {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }
}

impl SizeCache {
    fn get_or_spawn(&mut self, path: &Path, backend: &str) -> SizeCacheResult {
        let key = path.to_string_lossy().to_string();
        let now = Instant::now();

        if let Some(entry) = self.entries.get_mut(&key) {
            entry.refresh_from_receiver();
            let stale = entry
                .last_updated
                .map(|ts| now.duration_since(ts) > SIZE_CACHE_TTL)
                .unwrap_or(true);
            if !entry.pending && stale {
                entry.spawn_task(path.to_path_buf(), backend.to_string());
            }
            return SizeCacheResult {
                bytes: entry.bytes,
                pending: entry.pending,
                missing_fields: entry.missing_fields.clone(),
            };
        }

        let mut entry = SizeCacheEntry::new();
        entry.spawn_task(path.to_path_buf(), backend.to_string());
        let pending = entry.pending;
        self.entries.insert(key, entry);
        SizeCacheResult {
            bytes: None,
            pending,
            missing_fields: Vec::new(),
        }
    }
}

struct SizeCacheEntry {
    bytes: Option<u64>,
    missing_fields: Vec<MissingField>,
    last_updated: Option<Instant>,
    pending: bool,
    receiver: Option<mpsc::Receiver<SizeScanResult>>,
}

impl SizeCacheEntry {
    fn new() -> Self {
        Self {
            bytes: None,
            missing_fields: Vec::new(),
            last_updated: None,
            pending: false,
            receiver: None,
        }
    }

    fn spawn_task(&mut self, path: PathBuf, backend: String) {
        let (sender, receiver) = mpsc::channel();
        self.pending = true;
        self.receiver = Some(receiver);
        std::thread::spawn(move || {
            let result = scan_dir_size(&path, &backend);
            let _ = sender.send(result);
        });
    }

    fn refresh_from_receiver(&mut self) {
        let Some(receiver) = self.receiver.as_mut() else {
            return;
        };
        match receiver.try_recv() {
            Ok(result) => {
                self.bytes = result.bytes;
                self.missing_fields = result.missing_fields;
                self.pending = false;
                self.last_updated = Some(Instant::now());
                self.receiver = None;
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.pending = false;
                self.receiver = None;
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
    }
}

struct SizeCacheResult {
    bytes: Option<u64>,
    pending: bool,
    missing_fields: Vec<MissingField>,
}

struct SizeScanResult {
    bytes: Option<u64>,
    missing_fields: Vec<MissingField>,
}

fn scan_dir_size(path: &Path, backend: &str) -> SizeScanResult {
    let mut missing_fields = Vec::new();
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    let mut visited = 0usize;

    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) => {
                if err.kind() == io::ErrorKind::PermissionDenied {
                    missing_fields.push(missing_field_for_path(&dir, backend));
                }
                continue;
            }
        };

        for entry in entries.flatten() {
            if visited >= SCAN_ENTRY_LIMIT {
                return SizeScanResult {
                    bytes: Some(total),
                    missing_fields,
                };
            }
            visited += 1;
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(err) => {
                    if err.kind() == io::ErrorKind::PermissionDenied {
                        missing_fields.push(missing_field_for_path(&path, backend));
                    }
                    continue;
                }
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
                continue;
            }
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }

    SizeScanResult {
        bytes: Some(total),
        missing_fields,
    }
}

struct VarLogCache {
    entries: HashMap<String, VarLogCacheEntry>,
}

impl Default for VarLogCache {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }
}

impl VarLogCache {
    fn get_or_spawn(&mut self, path: &Path, backend: String) -> VarLogCacheResult {
        let key = path.to_string_lossy().to_string();
        let now = Instant::now();

        if let Some(entry) = self.entries.get_mut(&key) {
            entry.refresh_from_receiver();
            let stale = entry
                .last_updated
                .map(|ts| now.duration_since(ts) > VAR_LOG_CACHE_TTL)
                .unwrap_or(true);
            if !entry.pending && stale {
                entry.spawn_task(path.to_path_buf(), backend);
            }
            if let Some(result) = entry.result.clone() {
                return VarLogCacheResult {
                    total_bytes: result.total_bytes,
                    top_files: result.top_files,
                    pending: entry.pending,
                    missing_fields: result.missing_fields,
                };
            }
            return VarLogCacheResult {
                total_bytes: None,
                top_files: Vec::new(),
                pending: entry.pending,
                missing_fields: Vec::new(),
            };
        }

        let mut entry = VarLogCacheEntry::new();
        entry.spawn_task(path.to_path_buf(), backend);
        let pending = entry.pending;
        self.entries.insert(key, entry);
        VarLogCacheResult {
            total_bytes: None,
            top_files: Vec::new(),
            pending,
            missing_fields: Vec::new(),
        }
    }
}

#[derive(Clone)]
struct VarLogScanResult {
    total_bytes: Option<u64>,
    top_files: Vec<StorageConsumerFile>,
    missing_fields: Vec<MissingField>,
}

struct VarLogCacheEntry {
    result: Option<VarLogScanResult>,
    last_updated: Option<Instant>,
    pending: bool,
    receiver: Option<mpsc::Receiver<VarLogScanResult>>,
}

impl VarLogCacheEntry {
    fn new() -> Self {
        Self {
            result: None,
            last_updated: None,
            pending: false,
            receiver: None,
        }
    }

    fn spawn_task(&mut self, path: PathBuf, backend: String) {
        let (sender, receiver) = mpsc::channel();
        self.pending = true;
        self.receiver = Some(receiver);
        std::thread::spawn(move || {
            let result = scan_var_log(&path, &backend);
            let _ = sender.send(result);
        });
    }

    fn refresh_from_receiver(&mut self) {
        let Some(receiver) = self.receiver.as_mut() else {
            return;
        };
        match receiver.try_recv() {
            Ok(result) => {
                self.result = Some(result);
                self.pending = false;
                self.last_updated = Some(Instant::now());
                self.receiver = None;
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.pending = false;
                self.receiver = None;
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
    }
}

struct VarLogCacheResult {
    total_bytes: Option<u64>,
    top_files: Vec<StorageConsumerFile>,
    pending: bool,
    missing_fields: Vec<MissingField>,
}

fn scan_var_log(path: &Path, backend: &str) -> VarLogScanResult {
    let mut missing_fields = Vec::new();
    let mut total = 0u64;
    let mut files = Vec::new();
    let mut stack = vec![path.to_path_buf()];
    let mut visited = 0usize;
    let mut hit_limit = false;

    while let Some(dir) = stack.pop() {
        if hit_limit {
            break;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) => {
                if err.kind() == io::ErrorKind::PermissionDenied {
                    missing_fields.push(missing_field_for_path(&dir, backend));
                }
                continue;
            }
        };

        for entry in entries.flatten() {
            if visited >= SCAN_ENTRY_LIMIT {
                hit_limit = true;
                break;
            }
            visited += 1;
            let entry_path = entry.path();
            let meta = match fs::symlink_metadata(&entry_path) {
                Ok(meta) => meta,
                Err(err) => {
                    if err.kind() == io::ErrorKind::PermissionDenied {
                        missing_fields.push(missing_field_for_path(&entry_path, backend));
                    }
                    continue;
                }
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(entry_path);
                continue;
            }
            if meta.is_file() {
                let size = meta.len();
                total = total.saturating_add(size);
                let name = entry_path
                    .strip_prefix(path)
                    .unwrap_or(&entry_path)
                    .to_string_lossy()
                    .to_string();
                let mtime = meta
                    .modified()
                    .ok()
                    .map(|time| DateTime::<Utc>::from(time));
                files.push(StorageConsumerFile {
                    name,
                    bytes: size,
                    mtime,
                });
            }
        }
    }

    files.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    files.truncate(TOP_FILES_LIMIT);

    VarLogScanResult {
        total_bytes: Some(total),
        top_files: files,
        missing_fields,
    }
}

struct SizeMeasurement {
    present: bool,
    bytes: Option<u64>,
    pending: bool,
    availability: ConsumerAvailability,
    missing_fields: Vec<MissingField>,
}

impl SizeMeasurement {
    fn not_supported() -> Self {
        Self {
            present: false,
            bytes: None,
            pending: false,
            availability: ConsumerAvailability::NotSupported,
            missing_fields: Vec::new(),
        }
    }

    fn restricted(path: &Path, backend: &str) -> Self {
        Self {
            present: true,
            bytes: None,
            pending: false,
            availability: ConsumerAvailability::Restricted,
            missing_fields: vec![missing_field_for_path(path, backend)],
        }
    }
}

struct VarLogMeasurement {
    total_bytes: Option<u64>,
    top_files: Vec<StorageConsumerFile>,
    pending: bool,
    availability: ConsumerAvailability,
    missing_fields: Vec<MissingField>,
}

impl VarLogMeasurement {
    fn not_supported() -> Self {
        Self {
            total_bytes: None,
            top_files: Vec::new(),
            pending: false,
            availability: ConsumerAvailability::NotSupported,
            missing_fields: Vec::new(),
        }
    }

    fn restricted(path: &Path, backend: &str) -> Self {
        Self {
            total_bytes: None,
            top_files: Vec::new(),
            pending: false,
            availability: ConsumerAvailability::Restricted,
            missing_fields: vec![missing_field_for_path(path, backend)],
        }
    }
}

fn missing_field_for_path(path: &Path, backend: &str) -> MissingField {
    MissingField {
        name: path.to_string_lossy().to_string(),
        reason: MissingReason::Permission,
        requirement: AccessRequirement::root_only(),
        backend: Some(backend.to_string()),
    }
}

enum SizeCacheKind {
    Journal,
    Container,
}
