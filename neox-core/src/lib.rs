//! neox-core — inti NEO x AI Windows Fase 1.
//!
//! Modul: akun & katalog layanan, preset API/CLI Agent, kebijakan
//! jaringan, klien chat OpenAI-compatible streaming, ekstraksi teks
//! lampiran, vault terenkripsi (DPAPI di Windows), info sistem,
//! kuota token, impor/ekspor `.neox`, dan i18n ID/EN/AR/JA.

pub mod accounts;
pub mod chat;
pub mod docs;
pub mod i18n;
pub mod neox_import;
pub mod netpolicy;
pub mod presets;
pub mod quota;
pub mod sysinfo;
pub mod vault;

/// Versi crate (untuk ditampilkan UI).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Versi aplikasi NEO x AI yang ditulis ke amplop `.neox` saat ekspor.
pub const APP_VERSION: &str = "1.47.26";
