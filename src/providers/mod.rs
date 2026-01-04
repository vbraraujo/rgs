pub mod cpu;
pub mod disk;
pub mod storage_consumers;
pub mod displays;
pub mod gpu;
pub mod log_intents;
pub mod logs;
pub mod audio;
pub mod bluetooth;
pub mod memory;
pub mod network;
pub mod power;
pub mod cameras;
pub mod serial;
pub mod usb;
pub mod sensors;
pub mod system;
pub mod software;

use chrono::Utc;
use sysinfo::{Disks, Networks, System};

use crate::core::model::SystemSnapshot;
use crate::core::privilege::PrivilegeContext;
use crate::logs::LogQuery;

pub struct Collector {
    sysinfo: System,
    networks: Networks,
    disks: Disks,
    privilege: PrivilegeContext,
    software_cache: software::SoftwareCache,
    storage_consumers: storage_consumers::StorageConsumersProvider,
}

impl Collector {
    pub fn new(privilege: PrivilegeContext) -> Self {
        let mut sysinfo = System::new_all();
        sysinfo.refresh_all();
        let networks = Networks::new_with_refreshed_list();
        let disks = Disks::new_with_refreshed_list();
        Self {
            sysinfo,
            networks,
            disks,
            privilege,
            software_cache: software::SoftwareCache::default(),
            storage_consumers: storage_consumers::StorageConsumersProvider::default(),
        }
    }

    pub fn collect(&mut self, query: &LogQuery) -> SystemSnapshot {
        self.sysinfo.refresh_cpu();
        self.sysinfo.refresh_memory();
        self.sysinfo.refresh_processes();
        self.networks.refresh_list();
        self.networks.refresh();
        self.disks.refresh_list();
        self.disks.refresh();

        SystemSnapshot {
            captured_at: Utc::now(),
            system_info: system::collect_system_info(&self.sysinfo, &self.privilege),
            software: software::collect_software(
                &self.sysinfo,
                &self.privilege,
                &mut self.software_cache,
            ),
            cpu: cpu::collect_cpu(&self.sysinfo, &self.privilege),
            memory: memory::collect_memory(&self.sysinfo, &self.privilege),
            disks: disk::collect_disks(&self.disks, &self.privilege),
            storage_consumers: self
                .storage_consumers
                .collect(&self.privilege),
            network: network::collect_network(&self.networks, &self.privilege),
            sensors: sensors::collect_sensors(&self.privilege),
            power: power::collect_power(&self.privilege),
            gpu: gpu::collect_gpu(&self.privilege),
            displays: displays::collect_displays(&self.privilege),
            audio_output: audio::collect_audio_output(&self.privilege),
            audio_input: audio::collect_audio_input(&self.privilege),
            bluetooth: bluetooth::collect_bluetooth(&self.privilege),
            usb: usb::collect_usb(&self.privilege),
            serial_ports: serial::collect_serial_ports(&self.privilege),
            cameras: cameras::collect_cameras(&self.privilege),
            logs: logs::collect_logs(query, &self.privilege),
        }
    }

    pub fn privilege(&self) -> &PrivilegeContext {
        &self.privilege
    }
}
