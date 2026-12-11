//! spike-kanal — Fase 0 NEO x AI Windows.
//!
//! Port Rust kanal protokol Muse dari implementasi Android
//! (NEO x AI v1.47.26): Noise_XX_25519_AESGCM_SHA256 (snow),
//! Protobuf HTTP-over-Noise, bidang kendali HTTPS muse.ai,
//! streaming NDJSON, Sentinel approvals, dan kuota RSC.
//!
//! Crate ini dipakai sebagai library oleh kerangka Tauri
//! (`../src-tauri`) dan sebagai CLI uji (`spike-kanal`).

pub mod channel;
pub mod collector;
pub mod gateway;
pub mod neox;
pub mod noise;
pub mod noise_manual;
pub mod pb;
pub mod sentinel;

/// Versi spike (untuk ditampilkan UI/CLI).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Ringkasan kesiapan kanal untuk shell Tauri.
pub fn kanal_status() -> String {
    format!(
        "spike-kanal v{VERSION} · pola {} · gateway {}",
        noise::PATTERN,
        gateway::DEFAULT_WS
    )
}
