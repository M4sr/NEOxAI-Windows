//! Lapisan adaptor tipis ke crate `neox-core` (Fase 1).
//!
//! SELURUH referensi ke `neox_core::` tinggal di berkas ini. Commands
//! dan UI hanya berbicara lewat DTO di bawah, jadi bila API inti
//! berubah, cukup sesuaikan berkas ini.
//!
//! API neox-core yang dipakai (terverifikasi dari sumbernya):
//! - `vault::{Vault::open(dir), Vault::load/save, VaultData}` —
//!   Settings { language ("auto"|kode), theme, extra }.
//! - `accounts::{Account::new_web/new_api, AccountKind, SERVICES,
//!   service_by_id}` — kunci API disimpan lewat
//!   `VaultData::save_api_key` (vault terenkripsi).
//! - `presets::{API_PRESETS, CLI_PRESETS}` (27 API + 5 CLI Agent).
//! - `netpolicy::validate_base -> ValidatedBase { url }`.
//! - `chat::{fetch_models, send_chat_streaming}` (SSE OpenAI-compatible).
//! - `docs::extract_text_from_path`.
//! - `sysinfo::sample() -> SysSample` (byte + persen).
//! - `quota::UsageBook::{record, merge_server_quota, display_tokens_today}`.
//! - `i18n::{detect_lang, t(Lang, key)}`.
//! - `neox_import` — impor/ekspor `.neox` (fungsi diisolasi di bawah).

use serde::{Deserialize, Serialize};
use std::path::Path;

pub use neox_core::quota::ServerQuota;
pub use neox_core::vault::{Vault, VaultData};

use neox_core::accounts::{service_by_id, AccountKind, SERVICES};
use neox_core::presets::{API_PRESETS, CLI_PRESETS};

// ---------- DTO untuk UI ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountDto {
    pub id: String,
    pub name: String,
    pub service_id: String,
    pub service_name: String,
    /// "muse" | "web" | "api" | "cli"
    pub kind: String,
    pub glyph: String,
    pub color: String,
    pub base_url: String,
    pub model: String,
    pub favorite: bool,
    /// "siap" | "belum_login" | "galat"
    pub status: String,
    pub tokens_used: i64,
    pub tokens_limit: i64,
    pub tokens_remaining: i64,
    pub percent_used: i64,
    pub has_cookie: bool,
    pub has_key: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceDto {
    pub id: String,
    pub name: String,
    pub glyph: String,
    pub color: String,
    pub login_url: String,
    /// "muse" | "web"
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresetDto {
    pub id: String,
    pub name: String,
    pub base_url: String,
    pub glyph: String,
    pub color: String,
    /// "api" | "cli"
    pub kind: String,
    pub default_model: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingsDto {
    pub theme: String,
    pub lang: String,
    pub auto_approve: bool,
}

impl Default for SettingsDto {
    fn default() -> Self {
        SettingsDto {
            theme: "light".to_string(),
            lang: detect_lang(),
            auto_approve: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateDto {
    pub accounts: Vec<AccountDto>,
    pub services: Vec<ServiceDto>,
    pub presets: Vec<PresetDto>,
    pub settings: SettingsDto,
    pub version: String,
    pub approval_log: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SysDto {
    pub ram_used_mb: f64,
    pub ram_total_mb: f64,
    pub ram_percent: f64,
    pub cpu_percent: f64,
    pub app_ram_mb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessageDto {
    pub role: String,
    pub content: String,
}

pub struct ChatOutcomeDto {
    pub text: String,
    pub usage_prompt: i64,
    pub usage_completion: i64,
    pub estimated: bool,
}

/// Rincian akun untuk commands (tidak dikirim ke UI apa adanya:
/// cookie & kunci tidak pernah meninggalkan proses Rust).
pub struct AccountDetail {
    pub kind: String,
    pub service_id: String,
    pub name: String,
    pub cookie: String,
    pub base_url: String,
    pub api_key: String,
    pub model: String,
}

// ---------- glyph & warna merek ----------

fn glyph_of(service_id: &str) -> &'static str {
    match service_id {
        "muse" => "N",
        "chatgpt" => "✳",
        "claude" => "✺",
        "gemini" => "✦",
        "deepseek" => "◉",
        "grok" => "✕",
        "perplexity" => "⬡",
        "copilot" => "◍",
        "poe" => "◈",
        "huggingface" => "☺",
        "openrouter" => "⬢",
        "groq" => "⚡",
        "together" => "⬣",
        "mistral" => "▲",
        "cohere" => "◆",
        "fireworks" => "✷",
        "siliconflow" => "⬟",
        "minimax" => "◐",
        "moonshot" | "kimi" => "☾",
        "zhipu" => "◆",
        "qwen" => "◐",
        "doubao" => "⬤",
        "telegram" => "➤",
        "whatsapp" => "✆",
        "instagram" => "◎",
        "facebook" => "f",
        "tiktok" => "♪",
        "youtube" => "▶",
        _ => "✦",
    }
}

fn color_of(service_id: &str) -> String {
    // Muse memakai ungu identitas NEO x AI (logo heksagon-N).
    if service_id == "muse" {
        return "#7C5DFA".to_string();
    }
    service_by_id(service_id)
        .map(|s| s.color_hex.to_string())
        .unwrap_or_else(|| "#7C5DFA".to_string())
}

fn kind_dto(kind: AccountKind, service_id: &str) -> &'static str {
    match kind {
        AccountKind::WebSession if service_id == "muse" => "muse",
        AccountKind::WebSession => "web",
        AccountKind::ApiKey => "api",
        AccountKind::CliAgent => "cli",
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Tanggal hari ini `yyyy-MM-dd`. Fase 1 memakai batas hari UTC
/// (Rust std tidak menyediakan zona waktu perangkat); catatan
/// per-hari tetap konsisten antar-sesi.
fn today() -> String {
    neox_core::quota::date_string(now_ms(), 0)
}

// ---------- vault & pengaturan ----------

pub fn open_vault(dir: &Path) -> (Vault, VaultData) {
    let vault = Vault::open(dir).unwrap_or_else(|_| {
        // Folder data gagal dibuat: pakai folder sementara supaya
        // aplikasi tetap hidup; kegagalan simpan dilaporkan nanti.
        Vault::open(std::env::temp_dir().join("neoxai-windows"))
            .expect("vault sementara tidak bisa dibuka")
    });
    let data = vault.load().unwrap_or_default();
    (vault, data)
}

pub fn vault_save(vault: &Vault, data: &VaultData) -> Result<(), String> {
    vault
        .save(data)
        .map_err(|e| format!("Gagal menyimpan data akun: {e}"))
}

pub fn settings_of(data: &VaultData) -> SettingsDto {
    let lang = if data.settings.language.is_empty() || data.settings.language == "auto" {
        detect_lang()
    } else {
        data.settings.language.clone()
    };
    SettingsDto {
        theme: if data.settings.theme == "dark" {
            "dark".to_string()
        } else {
            "light".to_string()
        },
        lang,
        auto_approve: data
            .settings
            .extra
            .get("auto_approve")
            .map(|v| v != "false")
            .unwrap_or(true),
    }
}

pub fn settings_apply(data: &mut VaultData, settings: &SettingsDto) {
    data.settings.theme = settings.theme.clone();
    data.settings.language = settings.lang.clone();
    data.settings.extra.insert(
        "auto_approve".to_string(),
        if settings.auto_approve { "true" } else { "false" }.to_string(),
    );
}

// ---------- katalog & preset ----------

pub fn services(data: &VaultData) -> Vec<ServiceDto> {
    let mut out: Vec<ServiceDto> = SERVICES
        .iter()
        .map(|s| ServiceDto {
            id: s.id.to_string(),
            name: s.name.to_string(),
            glyph: glyph_of(s.id).to_string(),
            color: color_of(s.id),
            login_url: s.login_url.to_string(),
            kind: if s.id == "muse" { "muse" } else { "web" }.to_string(),
        })
        .collect();
    for c in &data.custom_services {
        out.push(ServiceDto {
            id: c.id.clone(),
            name: c.name.clone(),
            glyph: "✦".to_string(),
            color: "#7C5DFA".to_string(),
            login_url: c.url.clone(),
            kind: "web".to_string(),
        });
    }
    out
}

pub fn presets() -> Vec<PresetDto> {
    let map = |p: &neox_core::presets::ApiPreset, kind: &str| PresetDto {
        id: p.id.to_string(),
        name: p.name.to_string(),
        base_url: p.base_url.to_string(),
        glyph: if kind == "cli" { "⌘" } else { glyph_of(p.id) }.to_string(),
        color: color_of(p.id),
        kind: kind.to_string(),
        default_model: p.model_hint.to_string(),
        note: if p.key_url.is_empty() {
            String::new()
        } else {
            format!("Ambil kunci API: {}", p.key_url)
        },
    };
    API_PRESETS
        .iter()
        .map(|p| map(p, "api"))
        .chain(CLI_PRESETS.iter().map(|p| map(p, "cli")))
        .collect()
}

// ---------- akun ----------

pub fn accounts(data: &VaultData) -> Vec<AccountDto> {
    let today = today();
    data.accounts
        .iter()
        .map(|a| {
            let server = data.usage.server.get(&a.id);
            let percent = a
                .quota_percent
                .map(|p| p.round() as i64)
                .or_else(|| {
                    data.usage
                        .remaining_percent(&a.id)
                        .map(|r| (100.0 - r).round() as i64)
                })
                .unwrap_or(-1);
            let status = if a.last_status.starts_with("error") {
                "galat"
            } else if a.is_ready() {
                "siap"
            } else {
                "belum_login"
            };
            AccountDto {
                id: a.id.clone(),
                name: a.name.clone(),
                service_id: a.service_id.clone(),
                service_name: service_by_id(&a.service_id)
                    .map(|s| s.name.to_string())
                    .unwrap_or_else(|| a.service_id.clone()),
                kind: kind_dto(a.kind, &a.service_id).to_string(),
                glyph: glyph_of(&a.service_id).to_string(),
                color: color_of(&a.service_id),
                base_url: a.api_base.clone(),
                model: a.model.clone(),
                favorite: a.favorite,
                status: status.to_string(),
                tokens_used: data.usage.display_tokens_today(&a.id, &today) as i64,
                tokens_limit: server
                    .and_then(|q| q.limit_tokens)
                    .map(|v| v as i64)
                    .unwrap_or(-1),
                tokens_remaining: server
                    .and_then(|q| q.remaining_tokens)
                    .map(|v| v as i64)
                    .unwrap_or(-1),
                percent_used: percent,
                has_cookie: a
                    .cookie_header
                    .as_deref()
                    .map(|c| !c.trim().is_empty())
                    .unwrap_or(false),
                has_key: data.saved_api_key(&a.id).is_some(),
            }
        })
        .collect()
}

pub fn account_detail(data: &VaultData, account_id: &str) -> Option<AccountDetail> {
    let a = data.account(account_id)?;
    Some(AccountDetail {
        kind: kind_dto(a.kind, &a.service_id).to_string(),
        service_id: a.service_id.clone(),
        name: a.name.clone(),
        cookie: a.cookie_header.clone().unwrap_or_default(),
        base_url: a.api_base.clone(),
        api_key: data.saved_api_key(&a.id).unwrap_or("").to_string(),
        model: a.model.clone(),
    })
}

pub fn account_add_web(
    data: &mut VaultData,
    name: &str,
    service_id: &str,
) -> Result<AccountDto, String> {
    let number = data
        .accounts
        .iter()
        .filter(|a| a.service_id == service_id && a.kind == AccountKind::WebSession)
        .map(|a| a.number)
        .max()
        .unwrap_or(0)
        + 1;
    let mut account = neox_core::accounts::Account::new_web(service_id, number);
    if !name.trim().is_empty() {
        account.name = name.trim().to_string();
    }
    account.updated_at_ms = now_ms();
    let id = account.id.clone();
    data.accounts.push(account);
    accounts(data)
        .into_iter()
        .find(|a| a.id == id)
        .ok_or_else(|| "Akun baru tidak ditemukan sesudah disimpan".to_string())
}

pub fn account_add_api(
    data: &mut VaultData,
    name: &str,
    service_id: &str,
    kind: &str,
    base_url: &str,
    api_key: &str,
    model: &str,
) -> Result<AccountDto, String> {
    let kind_enum = if kind == "cli" {
        AccountKind::CliAgent
    } else {
        AccountKind::ApiKey
    };
    let mut account =
        neox_core::accounts::Account::new_api(name, service_id, kind_enum, base_url);
    account.model = model.to_string();
    account.updated_at_ms = now_ms();
    let id = account.id.clone();
    data.accounts.push(account);
    if !api_key.trim().is_empty() {
        data.save_api_key(&id, api_key.trim());
    }
    accounts(data)
        .into_iter()
        .find(|a| a.id == id)
        .ok_or_else(|| "Akun baru tidak ditemukan sesudah disimpan".to_string())
}

pub fn account_remove(data: &mut VaultData, account_id: &str) -> Result<(), String> {
    let before = data.accounts.len();
    data.accounts.retain(|a| a.id != account_id);
    if data.accounts.len() == before {
        return Err("Akun tidak ditemukan".to_string());
    }
    data.remove_api_key(account_id);
    Ok(())
}

fn account_mut<'a>(
    data: &'a mut VaultData,
    account_id: &str,
) -> Result<&'a mut neox_core::accounts::Account, String> {
    data.accounts
        .iter_mut()
        .find(|a| a.id == account_id)
        .ok_or_else(|| "Akun tidak ditemukan".to_string())
}

pub fn account_set_cookie(
    data: &mut VaultData,
    account_id: &str,
    cookie: &str,
) -> Result<(), String> {
    let a = account_mut(data, account_id)?;
    a.cookie_header = Some(cookie.to_string());
    a.last_status = "siap".to_string();
    a.updated_at_ms = now_ms();
    Ok(())
}

pub fn account_set_favorite(
    data: &mut VaultData,
    account_id: &str,
    favorite: bool,
) -> Result<(), String> {
    let a = account_mut(data, account_id)?;
    a.favorite = favorite;
    Ok(())
}

pub fn account_set_status(data: &mut VaultData, account_id: &str, status: &str) {
    if let Ok(a) = account_mut(data, account_id) {
        a.last_status = status.to_string();
    }
}

pub fn account_apply_usage(
    data: &mut VaultData,
    account_id: &str,
    prompt: i64,
    completion: i64,
    estimated: bool,
) {
    let p = prompt.max(0) as u64;
    let c = completion.max(0) as u64;
    if p == 0 && c == 0 {
        return;
    }
    let today = today();
    data.usage.record(account_id, &today, p, c, p + c, estimated);
    let used_today = data.usage.tokens_today(account_id, &today);
    if let Ok(a) = account_mut(data, account_id) {
        a.tokens_used_today = used_today;
    }
}

pub fn account_set_server_quota(data: &mut VaultData, account_id: &str, quota: ServerQuota) {
    let percent = quota.percent_used;
    let resets = quota.resets_at_ms;
    data.usage.merge_server_quota(account_id, quota);
    if let Ok(a) = account_mut(data, account_id) {
        if percent.is_some() {
            a.quota_percent = percent;
        }
        if resets > 0 {
            a.quota_reset_ms = resets;
        }
    }
}

// ---------- jaringan / chat / dokumen / sistem ----------

pub fn validate_base(base: &str) -> Result<String, String> {
    neox_core::netpolicy::validate_base(base)
        .map(|v| v.url)
        .map_err(|e| format!("Alamat server tidak sah: {}", e.0))
}

pub fn fetch_models(base: &str, key: &str) -> Result<Vec<String>, String> {
    neox_core::chat::fetch_models(base, key)
        .map_err(|e| format!("Gagal mengambil daftar model: {e}"))
}

pub fn stream_chat(
    base: &str,
    key: &str,
    model: &str,
    messages: &[ChatMessageDto],
    on_delta: &mut dyn FnMut(&str),
) -> Result<ChatOutcomeDto, String> {
    let core_msgs: Vec<neox_core::chat::ChatMessage> = messages
        .iter()
        .map(|m| neox_core::chat::ChatMessage {
            role: m.role.clone(),
            content: m.content.clone(),
        })
        .collect();
    let out = neox_core::chat::send_chat_streaming(base, key, model, &core_msgs, on_delta)
        .map_err(|e| format!("Chat gagal: {e}"))?;
    Ok(ChatOutcomeDto {
        text: out.text,
        usage_prompt: out.prompt_tokens as i64,
        usage_completion: out.completion_tokens as i64,
        estimated: !out.usage_from_server,
    })
}

pub fn extract_doc(path: &Path) -> Result<String, String> {
    neox_core::docs::extract_text_from_path(path)
        .map_err(|e| format!("Gagal membaca dokumen: {e}"))
}

pub fn sys_sample() -> SysDto {
    let s = neox_core::sysinfo::sample();
    SysDto {
        ram_used_mb: s.ram_used as f64 / 1_048_576.0,
        ram_total_mb: s.ram_total as f64 / 1_048_576.0,
        ram_percent: s.ram_percent as f64,
        cpu_percent: s.cpu_percent as f64,
        app_ram_mb: s.app_ram_mb as f64,
    }
}

// ---------- impor/ekspor .neox & i18n ----------

/// Impor berkas `.neox` ke data aktif (inti menggabung tanpa
/// menghapus akun lokal). Mengembalikan ringkasan hasil gabung.
pub fn import_neox(
    data: &mut VaultData,
    path: &Path,
    password: &str,
) -> Result<String, String> {
    let envelope = std::fs::read_to_string(path)
        .map_err(|e| format!("Berkas .neox tidak bisa dibaca: {e}"))?;
    let report = neox_core::neox_import::import_neox(
        &envelope,
        password,
        data,
        neox_core::neox_import::ImportOptions::default(),
    )
    .map_err(|e| format!("Impor .neox gagal: {e}"))?;
    Ok(format!(
        "Impor selesai: {} akun ditambah, {} diperbarui, {} cookie diterapkan. Total {} akun sekarang.",
        report.accounts_added + report.providers_added,
        report.accounts_updated + report.providers_updated,
        report.cookies_applied,
        data.accounts.len()
    ))
}

pub fn export_neox(data: &VaultData, path: &Path, password: &str) -> Result<(), String> {
    let envelope = neox_core::neox_import::export_neox(data, password, true)
        .map_err(|e| format!("Ekspor .neox gagal: {e}"))?;
    std::fs::write(path, envelope)
        .map_err(|e| format!("Berkas ekspor tidak bisa ditulis: {e}"))
}

pub fn detect_lang() -> String {
    neox_core::i18n::detect_lang().code().to_string()
}

#[allow(dead_code)] // dipakai pesan backend terjemahan berikutnya
pub fn t(lang: &str, key: &str) -> String {
    neox_core::i18n::t(neox_core::i18n::Lang::from_code(lang), key).to_string()
}
