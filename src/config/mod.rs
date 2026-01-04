use std::time::Duration;

use clap::ValueEnum;
use humantime::parse_duration;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, ValueEnum, PartialEq, Eq)]
pub enum PrivacyMode {
    Strict,
    Balanced,
    Off,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub refresh_interval: Duration,
    pub privacy_mode: PrivacyMode,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            refresh_interval: Duration::from_secs(5),
            privacy_mode: PrivacyMode::Strict,
        }
    }
}

impl Config {
    pub fn set_refresh_from_str(&mut self, value: &str) -> Result<(), String> {
        let value = value.trim();
        let duration = parse_duration(value)
            .map_err(|_| format!("invalid refresh interval: {value}"))?;
        self.refresh_interval = duration;
        Ok(())
    }
}
