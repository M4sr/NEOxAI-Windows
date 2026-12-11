//! Model akun dan katalog layanan NEO x AI.
//!
//! Tiga jenis akun mengikuti Android: sesi web (cookie WebView),
//! kunci API (penyedia OpenAI-compatible), dan CLI Agent (gateway
//! lokal di PC/VPS pengguna). Kunci API tidak disimpan permanen
//! kecuali pengguna memilih "simpan": model hanya memegang
//! `api_key_ref` (rujukan ke `VaultData.saved_api_keys`) dan bendera
//! `save_api_key`; nilai kunci hidup terenkripsi di dalam vault.

use serde::{Deserialize, Serialize};

/// Jenis akun.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountKind {
    /// Sesi web layanan (cookie tersimpan, dibuka di WebView2).
    WebSession,
    /// Penyedia API OpenAI-compatible dengan kunci API.
    ApiKey,
    /// Gateway CLI Agent lokal (OpenCode, Ollama, dsb.).
    CliAgent,
}

impl Default for AccountKind {
    fn default() -> Self {
        AccountKind::WebSession
    }
}

/// Satu akun NEO x AI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Account {
    /// ID stabil. Akun web dari Android memakai `"<layanan>:<nomor>"`
    /// (sama dengan accountKey Android); akun API memakai id provider.
    pub id: String,
    pub name: String,
    /// Id layanan katalog ([`SERVICES`]) atau id layanan kustom.
    pub service_id: String,
    pub kind: AccountKind,
    /// Header cookie sesi web (`"nama=nilai; ..."`), bila sudah login.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie_header: Option<String>,
    /// Base URL API (kosong untuk akun sesi web).
    #[serde(default)]
    pub api_base: String,
    /// Rujukan kunci tersimpan di vault ("" = kunci tidak disimpan).
    #[serde(default)]
    pub api_key_ref: String,
    /// Pengguna memilih menyimpan kunci API di vault terenkripsi.
    #[serde(default)]
    pub save_api_key: bool,
    /// Model terpilih (akun API/CLI Agent).
    #[serde(default)]
    pub model: String,
    /// Persen kuota server yang sudah terpakai (0–100), `None` bila
    /// belum ada bacaan server. Mengikuti `musePercentUsed` Android.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_percent: Option<f32>,
    /// Waktu reset kuota (epoch ms), 0 bila tidak diketahui.
    #[serde(default)]
    pub quota_reset_ms: i64,
    /// Token tercatat hari ini (akumulasi lokal / server).
    #[serde(default)]
    pub tokens_used_today: u64,
    /// Status terakhir ("siap", "error: ...", dsb.), "" bila belum diuji.
    #[serde(default)]
    pub last_status: String,
    #[serde(default)]
    pub favorite: bool,
    /// Nomor akun dalam layanan (gaya Android), 0 untuk akun API.
    #[serde(default)]
    pub number: u32,
    /// Profil proxy khusus akun ini ("" = tidak ada), gaya Android.
    #[serde(default)]
    pub proxy_profile_id: String,
    /// Terakhir diubah (epoch ms).
    #[serde(default)]
    pub updated_at_ms: i64,
}

impl Account {
    /// Akun sesi web baru dengan id gaya Android `"<layanan>:<nomor>"`.
    pub fn new_web(service_id: &str, number: u32) -> Self {
        let service_name = service_by_id(service_id).map(|s| s.name).unwrap_or(service_id);
        Account {
            id: format!("{service_id}:{number}"),
            name: format!("{number} {service_name}"),
            service_id: service_id.to_string(),
            kind: AccountKind::WebSession,
            cookie_header: None,
            api_base: String::new(),
            api_key_ref: String::new(),
            save_api_key: false,
            model: String::new(),
            quota_percent: None,
            quota_reset_ms: 0,
            tokens_used_today: 0,
            last_status: String::new(),
            favorite: false,
            number,
            proxy_profile_id: String::new(),
            updated_at_ms: 0,
        }
    }

    /// Akun API/CLI Agent baru dengan id acak.
    pub fn new_api(name: &str, service_id: &str, kind: AccountKind, api_base: &str) -> Self {
        Account {
            id: uuid::Uuid::new_v4().to_string(),
            name: name.to_string(),
            service_id: service_id.to_string(),
            kind,
            cookie_header: None,
            api_base: api_base.to_string(),
            api_key_ref: String::new(),
            save_api_key: false,
            model: String::new(),
            quota_percent: None,
            quota_reset_ms: 0,
            tokens_used_today: 0,
            last_status: String::new(),
            favorite: false,
            number: 0,
            proxy_profile_id: String::new(),
            updated_at_ms: 0,
        }
    }

    /// Akun siap dipakai: sesi web punya cookie, API punya base URL.
    pub fn is_ready(&self) -> bool {
        match self.kind {
            AccountKind::WebSession => self
                .cookie_header
                .as_deref()
                .map(|c| !c.trim().is_empty())
                .unwrap_or(false),
            AccountKind::ApiKey | AccountKind::CliAgent => !self.api_base.trim().is_empty(),
        }
    }

    /// Persen kuota tersisa menurut server (100 − terpakai).
    pub fn quota_remaining_percent(&self) -> Option<f32> {
        self.quota_percent.map(|used| (100.0 - used).clamp(0.0, 100.0))
    }
}

/// Layanan dalam katalog bawaan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Service {
    pub id: &'static str,
    pub name: &'static str,
    /// URL halaman masuk/daftar resmi layanan.
    pub login_url: &'static str,
    /// Warna merek (hex `#RRGGBB`).
    pub color_hex: &'static str,
    /// "ai" atau "social".
    pub category: &'static str,
}

/// Layanan kustom buatan pengguna.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomService {
    /// Id stabil (gaya Android: kunci layanan kustom).
    pub id: String,
    pub name: String,
    pub url: String,
    /// URL ikon resmi layanan ("" bila tidak ada).
    #[serde(default)]
    pub icon_url: String,
}

impl CustomService {
    pub fn new(name: &str, url: &str, icon_url: &str) -> Self {
        let slug: String = name
            .to_lowercase()
            .chars()
            .map(|c| if c.is_alphanumeric() { c } else { '-' })
            .collect();
        let slug = slug.trim_matches('-').to_string();
        CustomService {
            id: format!("custom:{slug}"),
            name: name.to_string(),
            url: url.to_string(),
            icon_url: icon_url.to_string(),
        }
    }
}

/// Katalog 29 layanan bawaan. URL & warna layanan yang juga ada di
/// Android mengikuti `AiService.java` (colorA); sisanya memakai
/// alamat resmi dan warna merek penyedia.
pub const SERVICES: &[Service] = &[
    Service { id: "muse", name: "Muse AI", login_url: "https://muse.ai", color_hex: "#2563EB", category: "ai" },
    Service { id: "chatgpt", name: "ChatGPT", login_url: "https://chatgpt.com/auth/login", color_hex: "#10A37F", category: "ai" },
    Service { id: "claude", name: "Claude", login_url: "https://claude.ai/login", color_hex: "#D97757", category: "ai" },
    Service { id: "gemini", name: "Gemini", login_url: "https://gemini.google.com", color_hex: "#4285F4", category: "ai" },
    Service { id: "deepseek", name: "DeepSeek", login_url: "https://chat.deepseek.com/sign_up", color_hex: "#4D6BFE", category: "ai" },
    Service { id: "grok", name: "Grok", login_url: "https://grok.com", color_hex: "#1F2937", category: "ai" },
    Service { id: "perplexity", name: "Perplexity", login_url: "https://www.perplexity.ai", color_hex: "#20808D", category: "ai" },
    Service { id: "copilot", name: "Copilot", login_url: "https://copilot.microsoft.com", color_hex: "#7B5CFF", category: "ai" },
    Service { id: "poe", name: "Poe", login_url: "https://poe.com/login", color_hex: "#5D5FEF", category: "ai" },
    Service { id: "huggingface", name: "Hugging Face", login_url: "https://huggingface.co/login", color_hex: "#FFD21E", category: "ai" },
    Service { id: "openrouter", name: "OpenRouter", login_url: "https://openrouter.ai/sign-in", color_hex: "#6467F2", category: "ai" },
    Service { id: "groq", name: "Groq", login_url: "https://console.groq.com/login", color_hex: "#F55036", category: "ai" },
    Service { id: "together", name: "Together AI", login_url: "https://api.together.ai/signin", color_hex: "#0F6FFF", category: "ai" },
    Service { id: "mistral", name: "Mistral AI", login_url: "https://chat.mistral.ai", color_hex: "#FF7000", category: "ai" },
    Service { id: "cohere", name: "Cohere", login_url: "https://dashboard.cohere.com/welcome/login", color_hex: "#FF7759", category: "ai" },
    Service { id: "fireworks", name: "Fireworks AI", login_url: "https://fireworks.ai/login", color_hex: "#6726E0", category: "ai" },
    Service { id: "siliconflow", name: "SiliconFlow", login_url: "https://cloud.siliconflow.com/login", color_hex: "#7B61FF", category: "ai" },
    Service { id: "minimax", name: "MiniMax", login_url: "https://platform.minimax.io/login", color_hex: "#F23F5D", category: "ai" },
    Service { id: "moonshot", name: "Moonshot AI", login_url: "https://platform.moonshot.ai/login", color_hex: "#16191E", category: "ai" },
    Service { id: "zhipu", name: "Zhipu AI", login_url: "https://z.ai/manage-apikey", color_hex: "#3859FF", category: "ai" },
    Service { id: "qwen", name: "Qwen", login_url: "https://chat.qwen.ai/auth", color_hex: "#615CED", category: "ai" },
    Service { id: "doubao", name: "Doubao", login_url: "https://www.doubao.com/chat", color_hex: "#1E6FFF", category: "ai" },
    Service { id: "kimi", name: "Kimi", login_url: "https://www.kimi.com/login", color_hex: "#16191E", category: "ai" },
    Service { id: "telegram", name: "Telegram", login_url: "https://web.telegram.org", color_hex: "#2AABEE", category: "social" },
    Service { id: "whatsapp", name: "WhatsApp", login_url: "https://web.whatsapp.com", color_hex: "#25D366", category: "social" },
    Service { id: "instagram", name: "Instagram", login_url: "https://www.instagram.com/accounts/login/", color_hex: "#EC4899", category: "social" },
    Service { id: "facebook", name: "Facebook", login_url: "https://www.facebook.com/login", color_hex: "#2563EB", category: "social" },
    Service { id: "tiktok", name: "TikTok", login_url: "https://www.tiktok.com/login", color_hex: "#111827", category: "social" },
    Service { id: "youtube", name: "YouTube", login_url: "https://www.youtube.com", color_hex: "#DC2626", category: "social" },
];

/// Cari layanan katalog berdasarkan id.
pub fn service_by_id(id: &str) -> Option<&'static Service> {
    SERVICES.iter().find(|s| s.id == id)
}

/// Host (huruf kecil, tanpa port) dari URL layanan, "" bila tak terbaca.
pub fn service_host(id: &str) -> String {
    match service_by_id(id) {
        Some(s) => crate::netpolicy::host_of(s.login_url).unwrap_or_default(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn katalog_29_layanan_id_unik_dan_url_https() {
        assert_eq!(SERVICES.len(), 29);
        let mut ids: Vec<&str> = SERVICES.iter().map(|s| s.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 29, "id layanan harus unik");
        for s in SERVICES {
            assert!(s.login_url.starts_with("https://"), "{}: {}", s.id, s.login_url);
            assert_eq!(s.color_hex.len(), 7, "{}", s.id);
            assert!(s.color_hex.starts_with('#'));
        }
    }

    #[test]
    fn akun_web_baru_id_gaya_android() {
        let a = Account::new_web("muse", 2);
        assert_eq!(a.id, "muse:2");
        assert_eq!(a.name, "2 Muse AI");
        assert!(!a.is_ready());
        let mut b = a.clone();
        b.cookie_header = Some("sesi=abc".into());
        assert!(b.is_ready());
    }

    #[test]
    fn akun_api_siap_bila_base_terisi() {
        let a = Account::new_api("DeepSeek saya", "deepseek", AccountKind::ApiKey, "https://api.deepseek.com/v1");
        assert!(a.is_ready());
        assert!(!a.save_api_key, "kunci tidak disimpan secara bawaan");
        assert!(a.api_key_ref.is_empty());
    }

    #[test]
    fn kuota_tersisa_dari_persen_terpakai() {
        let mut a = Account::new_web("muse", 1);
        assert_eq!(a.quota_remaining_percent(), None);
        a.quota_percent = Some(25.0);
        assert_eq!(a.quota_remaining_percent(), Some(75.0));
        a.quota_percent = Some(130.0);
        assert_eq!(a.quota_remaining_percent(), Some(0.0));
    }

    #[test]
    fn layanan_kustom_id_slug() {
        let c = CustomService::new("Situs Saya!", "https://contoh.id", "");
        assert_eq!(c.id, "custom:situs-saya");
    }

    #[test]
    fn serialisasi_akun_roundtrip() {
        let a = Account::new_api("Groq", "groq", AccountKind::ApiKey, "https://api.groq.com/openai/v1");
        let json = serde_json::to_string(&a).unwrap();
        let back: Account = serde_json::from_str(&json).unwrap();
        assert_eq!(a, back);
    }
}
