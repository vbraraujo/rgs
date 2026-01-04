use chrono::Utc;
use sysinfo::System;

use crate::core::model::{
    AccessRequirement, Confidence, DataPoint, DataSource, Provenance, SystemInfo,
};
use crate::core::privilege::PrivilegeContext;

pub fn collect_system_info(_system: &System, privilege: &PrivilegeContext) -> DataPoint<SystemInfo> {
    let info = SystemInfo {
        hostname: System::host_name(),
        kernel_version: System::kernel_version(),
        distro: System::long_os_version(),
        arch: Some(std::env::consts::ARCH.to_string()),
        uptime_seconds: Some(System::uptime()),
        username: privilege.username.clone(),
    };

    DataPoint::available(
        info,
        Provenance {
            source: DataSource::Sysinfo,
            collected_at: Utc::now(),
            required: AccessRequirement::unprivileged(),
            confidence: Confidence::High,
        },
    )
}
