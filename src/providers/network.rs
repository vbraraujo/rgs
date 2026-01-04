use std::collections::HashMap;
use std::fs;
use std::path::Path;

use chrono::Utc;
use nix::ifaddrs::getifaddrs;
use sysinfo::Networks;

use crate::core::model::{
    AccessRequirement, Confidence, DataPoint, DataSource, NetworkInterface, NetworkMetrics,
    Provenance,
};
use crate::core::privilege::PrivilegeContext;

pub fn collect_network(networks: &Networks, _privilege: &PrivilegeContext) -> DataPoint<NetworkMetrics> {
    let addresses = collect_interface_addresses();
    let mut interfaces = Vec::new();
    let mut active_candidate: Option<(String, u64)> = None;
    let mut fallback_candidate: Option<(String, u64)> = None;

    for (name, data) in networks.iter() {
        let rx = data.received();
        let tx = data.transmitted();
        let total = rx.saturating_add(tx);
        let is_up = read_operstate(name).unwrap_or_else(|| total > 0);
        let ip_addresses = addresses.get(name).cloned().unwrap_or_default();
        interfaces.push(NetworkInterface {
            name: name.to_string(),
            rx_bytes: rx,
            tx_bytes: tx,
            is_up,
            ip_addresses,
        });
        if name != "lo" {
            if is_up {
                if let Some((_, best_total)) = &active_candidate {
                    if total > *best_total {
                        active_candidate = Some((name.to_string(), total));
                    }
                } else {
                    active_candidate = Some((name.to_string(), total));
                }
            }
            if fallback_candidate
                .as_ref()
                .map(|(_, best_total)| total > *best_total)
                .unwrap_or(true)
            {
                fallback_candidate = Some((name.to_string(), total));
            }
        }
    }

    let active_interface = active_candidate
        .or(fallback_candidate)
        .map(|(name, _)| name);

    DataPoint::available(
        NetworkMetrics {
            interfaces,
            active_interface,
        },
        Provenance {
            source: DataSource::Sysinfo,
            collected_at: Utc::now(),
            required: AccessRequirement::unprivileged(),
            confidence: Confidence::Low,
        },
    )
}

fn read_operstate(interface: &str) -> Option<bool> {
    let path = Path::new("/sys/class/net").join(interface).join("operstate");
    let content = fs::read_to_string(path).ok()?;
    let state = content.trim();
    Some(state == "up")
}

fn collect_interface_addresses() -> HashMap<String, Vec<String>> {
    let mut map = HashMap::new();
    let Ok(addrs) = getifaddrs() else {
        return map;
    };
    for iface in addrs {
        let name = iface.interface_name;
        let Some(address) = iface.address else {
            continue;
        };
        let ip = if let Some(addr) = address.as_sockaddr_in() {
            Some(addr.ip().to_string())
        } else if let Some(addr) = address.as_sockaddr_in6() {
            Some(addr.ip().to_string())
        } else {
            None
        };
        if let Some(ip) = ip {
            map.entry(name).or_insert_with(Vec::new).push(ip);
        }
    }
    map
}
