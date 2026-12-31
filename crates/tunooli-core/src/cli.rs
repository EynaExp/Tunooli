//! Shared CLI helpers for the proxy and agent binaries.

use std::path::Path;
use tunooli_profile::{CarrierKind, Profile, ProfileError};
use tunooli_proto::Psk;
use x25519_dalek::PublicKey;

pub const DEFAULT_PROFILE: &str = include_str!("../../../profiles/h3-cdn.toml");
pub const DEFAULT_DECOY: &[u8] = include_bytes!("../../../decoy/index.html");

pub fn parse_psk(input: &str) -> Result<Psk, String> {
    let bytes = hex::decode(input.trim()).map_err(|err| format!("invalid hex PSK: {err}"))?;
    let len = bytes.len();
    let psk: Psk = bytes
        .try_into()
        .map_err(|_| format!("PSK must be 32 bytes (64 hex chars), got {len}"))?;
    Ok(psk)
}

pub fn random_psk() -> Psk {
    let mut psk = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut psk);
    psk
}

pub fn parse_pin(input: &str) -> Result<PublicKey, String> {
    let bytes = hex::decode(input.trim()).map_err(|err| format!("invalid hex pin: {err}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "server pin must be 32 bytes (64 hex chars)".to_string())?;
    Ok(PublicKey::from(arr))
}

pub fn load_profile(path: Option<&Path>, carrier: Option<&str>) -> Result<Profile, ProfileError> {
    let mut profile = match path {
        Some(path) => Profile::load(path)?,
        None => Profile::from_toml(DEFAULT_PROFILE)?,
    };
    if let Some(carrier) = carrier {
        profile.profile.carrier = parse_carrier(carrier)?;
    }
    profile.validate()?;
    Ok(profile)
}

pub fn parse_carrier(name: &str) -> Result<CarrierKind, ProfileError> {
    match name.to_ascii_lowercase().as_str() {
        "h3" | "webtransport" | "quic" => Ok(CarrierKind::Webtransport),
        "ws" | "websocket" | "ws-h2" => Ok(CarrierKind::WsH2),
        "doh" => Ok(CarrierKind::Doh),
        _ => Err(ProfileError::Invalid(format!(
            "unknown carrier '{name}' (use h3 or ws)"
        ))),
    }
}
