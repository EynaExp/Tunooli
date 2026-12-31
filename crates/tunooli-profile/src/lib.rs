//! Profile-driven wire shaping configuration.
//!
//! A profile describes how the tunnel looks on the outside (carrier, TLS
//! parameters, HTTP path, decoy content) and how its traffic is shaped
//! (padding buckets, idle heartbeat jitter, pacing).

use rand::Rng;
use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

pub const MIN_PADDING_BUCKET: usize = 64;
pub const MAX_FRAME_LEN: usize = u16::MAX as usize;

#[derive(Debug, Error)]
pub enum ProfileError {
    #[error("failed to read profile: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse profile TOML: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid profile: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CarrierKind {
    Webtransport,
    WsH2,
    Doh,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileMeta {
    pub name: String,
    pub carrier: CarrierKind,
    pub sni: String,
    #[serde(default)]
    pub alpn: Vec<String>,
    pub path: String,
    #[serde(default)]
    pub tls: TlsConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TlsConfig {
    #[serde(default)]
    pub ech: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShapeConfig {
    pub padding_bucket: usize,
    pub idle_ping_ms: [u64; 2],
    #[serde(default)]
    pub rate_limit_kbps: Option<u64>,
    #[serde(default)]
    pub chaff: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecoyConfig {
    pub status: u16,
    pub content_type: String,
    pub body_file: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub profile: ProfileMeta,
    pub shape: ShapeConfig,
    pub decoy: DecoyConfig,
}

impl Profile {
    pub fn from_toml(input: &str) -> Result<Self, ProfileError> {
        let parsed: Self = toml::from_str(input)?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self, ProfileError> {
        let raw = std::fs::read_to_string(path)?;
        Self::from_toml(&raw)
    }

    pub fn validate(&self) -> Result<(), ProfileError> {
        let invalid = |msg: String| ProfileError::Invalid(msg);
        if self.profile.name.trim().is_empty() {
            return Err(invalid("profile.name must not be empty".into()));
        }
        if self.profile.sni.trim().is_empty() {
            return Err(invalid("profile.sni must not be empty".into()));
        }
        if !self.profile.path.starts_with('/') {
            return Err(invalid("profile.path must start with '/'".into()));
        }
        let bucket = self.shape.padding_bucket;
        if bucket < MIN_PADDING_BUCKET || !bucket.is_power_of_two() {
            return Err(invalid(format!(
                "shape.padding_bucket must be a power of two >= {MIN_PADDING_BUCKET}"
            )));
        }
        let [low, high] = self.shape.idle_ping_ms;
        if low == 0 || low > high {
            return Err(invalid(
                "shape.idle_ping_ms must be [min, max] with min > 0".into(),
            ));
        }
        if !(100..=599).contains(&self.decoy.status) {
            return Err(invalid("decoy.status must be a valid HTTP status".into()));
        }
        Ok(())
    }

    /// Total frame length (including framing overhead) for a plaintext of `len`
    /// after padding to the configured bucket.
    pub fn padded_frame_len(
        &self,
        plaintext_len: usize,
        overhead: usize,
    ) -> Result<usize, ProfileError> {
        let minimum = plaintext_len.saturating_add(overhead);
        if minimum > MAX_FRAME_LEN {
            return Err(ProfileError::Invalid(format!(
                "frame of {minimum} bytes exceeds maximum {MAX_FRAME_LEN}"
            )));
        }
        let bucket = self.shape.padding_bucket;
        let padded = minimum.div_ceil(bucket).saturating_mul(bucket);
        if padded > MAX_FRAME_LEN {
            return Err(ProfileError::Invalid(format!(
                "padded frame of {padded} bytes exceeds maximum {MAX_FRAME_LEN}"
            )));
        }
        Ok(padded)
    }

    /// Sample the next idle heartbeat interval in milliseconds.
    pub fn sample_idle_ping_ms(&self) -> u64 {
        let [low, high] = self.shape.idle_ping_ms;
        rand::rng().random_range(low..=high)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
[profile]
name = "h3-cdn"
carrier = "webtransport"
sni = "assets.example-cdn.net"
alpn = ["h3"]
path = "/v2/assets/chunk"

[shape]
padding_bucket = 256
idle_ping_ms = [4000, 9000]
rate_limit_kbps = 120

[decoy]
status = 200
content_type = "text/html"
body_file = "decoy/index.html"
"#;

    #[test]
    fn loads_and_validates_sample() {
        let profile = Profile::from_toml(SAMPLE).expect("sample profile");
        assert_eq!(profile.profile.name, "h3-cdn");
        assert_eq!(profile.profile.carrier, CarrierKind::Webtransport);
        assert_eq!(profile.shape.padding_bucket, 256);
        let ping = profile.sample_idle_ping_ms();
        assert!((4000..=9000).contains(&ping));
    }

    #[test]
    fn rejects_invalid_bucket() {
        let bad = SAMPLE.replace("padding_bucket = 256", "padding_bucket = 100");
        assert!(Profile::from_toml(&bad).is_err());
    }

    #[test]
    fn rejects_invalid_ping_range() {
        let bad = SAMPLE.replace("idle_ping_ms = [4000, 9000]", "idle_ping_ms = [9000, 4000]");
        assert!(Profile::from_toml(&bad).is_err());
    }

    #[test]
    fn padding_snaps_up_to_bucket() {
        let profile = Profile::from_toml(SAMPLE).expect("sample profile");
        // overhead = 2 length + 8 seq + 16 tag = 26
        assert_eq!(profile.padded_frame_len(10, 26).expect("len"), 256);
        assert_eq!(profile.padded_frame_len(230, 26).expect("len"), 256);
        assert_eq!(profile.padded_frame_len(231, 26).expect("len"), 512);
    }

    #[test]
    fn rejects_oversized_frame() {
        let profile = Profile::from_toml(SAMPLE).expect("sample profile");
        assert!(profile.padded_frame_len(u16::MAX as usize, 26).is_err());
    }
}
