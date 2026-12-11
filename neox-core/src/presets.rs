//! Preset penyedia API untuk wizard Hubungkan API.
//!
//! 27 preset API OpenAI-compatible (21 mengikuti `ApiPresets.java`
//! Android persis — alamat resmi, halaman kunci, awalan kunci,
//! petunjuk model — ditambah 6 penyedia resmi lain) dan 5 preset
//! CLI Agent lokal. Preset hanya mengisi alamat; kunci tidak pernah
//! disimpan di preset.

/// Satu preset penyedia.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiPreset {
    pub id: &'static str,
    pub name: &'static str,
    /// Base URL resmi (OpenAI-compatible kecuali Anthropic/Gemini
    /// yang memakai API aslinya di Android; di Windows keduanya
    /// tetap dicantumkan dengan base resmi).
    pub base_url: &'static str,
    /// Halaman resmi pengambilan kunci API ("" = lokal).
    pub key_url: &'static str,
    /// Model contoh resmi.
    pub model_hint: &'static str,
    /// Awalan kunci khas untuk deteksi otomatis.
    pub key_prefixes: &'static [&'static str],
    /// Preset gateway CLI Agent (dikelompokkan terpisah di wizard).
    pub cli_agent: bool,
    /// Model tetap untuk penyedia tanpa daftar model lewat API.
    pub fixed_models: &'static [&'static str],
}

const fn api(
    id: &'static str,
    name: &'static str,
    base_url: &'static str,
    key_url: &'static str,
    model_hint: &'static str,
    key_prefixes: &'static [&'static str],
) -> ApiPreset {
    ApiPreset { id, name, base_url, key_url, model_hint, key_prefixes, cli_agent: false, fixed_models: &[] }
}

/// 27 preset API publik.
pub const API_PRESETS: &[ApiPreset] = &[
    api("openrouter", "OpenRouter", "https://openrouter.ai/api/v1", "https://openrouter.ai/settings/keys", "deepseek/deepseek-chat", &["sk-or-"]),
    api("deepseek", "DeepSeek", "https://api.deepseek.com/v1", "https://platform.deepseek.com/api_keys", "deepseek-chat", &[]),
    api("groq", "Groq", "https://api.groq.com/openai/v1", "https://console.groq.com/keys", "llama-3.3-70b-versatile", &["gsk_"]),
    api("together", "Together AI", "https://api.together.xyz/v1", "https://api.together.ai/settings/api-keys", "meta-llama/Llama-3.3-70B-Instruct-Turbo", &[]),
    api("mistral", "Mistral", "https://api.mistral.ai/v1", "https://console.mistral.ai/api-keys/", "mistral-large-latest", &[]),
    api("xai", "xAI", "https://api.x.ai/v1", "https://console.x.ai/", "grok-3", &["xai-"]),
    api("openai", "OpenAI", "https://api.openai.com/v1", "https://platform.openai.com/api-keys", "gpt-4o-mini", &[]),
    api("anthropic", "Anthropic Claude", "https://api.anthropic.com", "https://console.anthropic.com/settings/keys", "claude-sonnet-4-5", &["sk-ant-"]),
    api("gemini", "Google Gemini", "https://generativelanguage.googleapis.com", "https://aistudio.google.com/apikey", "gemini-2.0-flash", &["AIza"]),
    api("siliconflow", "SiliconFlow", "https://api.siliconflow.cn/v1", "https://cloud.siliconflow.cn/account/ak", "deepseek-ai/DeepSeek-V3", &[]),
    api("cerebras", "Cerebras", "https://api.cerebras.ai/v1", "https://cloud.cerebras.ai", "gpt-oss-120b", &["csk-"]),
    api("fireworks", "Fireworks AI", "https://api.fireworks.ai/inference/v1", "https://fireworks.ai/account/api-keys", "accounts/fireworks/models/gpt-oss-120b", &["fw_"]),
    api("deepinfra", "DeepInfra", "https://api.deepinfra.com/v1/openai", "https://deepinfra.com/dash/api_keys", "meta-llama/Meta-Llama-3.1-70B-Instruct", &[]),
    api("huggingface", "Hugging Face", "https://router.huggingface.co/v1", "https://huggingface.co/settings/tokens", "openai/gpt-oss-120b", &["hf_"]),
    ApiPreset {
        id: "perplexity", name: "Perplexity", base_url: "https://api.perplexity.ai",
        key_url: "https://console.perplexity.ai", model_hint: "sonar-pro",
        key_prefixes: &["pplx-"], cli_agent: false,
        fixed_models: &["sonar", "sonar-pro", "sonar-reasoning-pro", "sonar-deep-research"],
    },
    api("cohere", "Cohere", "https://api.cohere.ai/compatibility/v1", "https://dashboard.cohere.com/api-keys", "command-a-03-2025", &[]),
    api("kimi", "Kimi (Moonshot)", "https://api.moonshot.ai/v1", "https://platform.moonshot.ai/console/api-keys", "kimi-k2-turbo-preview", &[]),
    api("qwen", "Qwen (DashScope)", "https://dashscope-intl.aliyuncs.com/compatible-mode/v1", "https://modelstudio.console.alibabacloud.com/", "qwen-plus", &[]),
    ApiPreset {
        id: "glm", name: "GLM (Zhipu)", base_url: "https://api.z.ai/api/paas/v4",
        key_url: "https://z.ai/manage-apikey", model_hint: "glm-4.6",
        key_prefixes: &[], cli_agent: false,
        fixed_models: &["glm-4.6", "glm-4.5", "glm-4.5-air", "glm-4-flash"],
    },
    api("minimax", "MiniMax", "https://api.minimax.io/v1", "https://platform.minimax.io/user-center/basic-information/interface-key", "MiniMax-M2.7", &[]),
    api("sambanova", "SambaNova", "https://api.sambanova.ai/v1", "https://cloud.sambanova.ai/apis", "Meta-Llama-3.3-70B-Instruct", &[]),
    api("nvidia", "NVIDIA NIM", "https://integrate.api.nvidia.com/v1", "https://build.nvidia.com/settings/api-keys", "meta/llama-3.3-70b-instruct", &["nvapi-"]),
    api("hyperbolic", "Hyperbolic", "https://api.hyperbolic.xyz/v1", "https://app.hyperbolic.xyz/settings", "meta-llama/Meta-Llama-3.3-70B-Instruct", &[]),
    api("novita", "Novita AI", "https://api.novita.ai/v3/openai", "https://novita.ai/settings/key-management", "meta-llama/llama-3.3-70b-instruct", &[]),
    api("ai21", "AI21 Labs", "https://api.ai21.com/studio/v1", "https://studio.ai21.com/account/api-key", "jamba-large", &[]),
    api("doubao", "Doubao (Ark)", "https://ark.cn-beijing.volces.com/api/v3", "https://console.volcengine.com/ark/region:ark+cn-beijing/apiKey", "doubao-1-5-pro-32k-250115", &[]),
    api("ollama-cloud", "Ollama Cloud", "https://ollama.com/v1", "https://ollama.com/settings/keys", "gpt-oss:120b", &[]),
];

/// 5 preset CLI Agent lokal. Alamat contoh memakai IP LAN contoh
/// 192.168.1.10 — wajib diganti IP PC pengguna (wizard memberi
/// petunjuknya), sama seperti Android.
pub const CLI_PRESETS: &[ApiPreset] = &[
    ApiPreset { id: "opencode", name: "OpenCode Gateway", base_url: "http://192.168.1.10:4096/v1", key_url: "", model_hint: "", key_prefixes: &[], cli_agent: true, fixed_models: &[] },
    ApiPreset { id: "antigravity", name: "Antigravity Gateway", base_url: "http://192.168.1.10:18890/v1", key_url: "", model_hint: "", key_prefixes: &[], cli_agent: true, fixed_models: &[] },
    ApiPreset { id: "cliproxyapi", name: "CLIProxyAPI", base_url: "http://192.168.1.10:8317/v1", key_url: "", model_hint: "", key_prefixes: &[], cli_agent: true, fixed_models: &[] },
    ApiPreset { id: "ollama", name: "Ollama (Lokal)", base_url: "http://192.168.1.10:11434/v1", key_url: "", model_hint: "llama3.1", key_prefixes: &[], cli_agent: true, fixed_models: &[] },
    ApiPreset { id: "lmstudio", name: "LM Studio (Lokal)", base_url: "http://192.168.1.10:1234/v1", key_url: "", model_hint: "", key_prefixes: &[], cli_agent: true, fixed_models: &[] },
];

/// Semua preset (API lalu CLI Agent).
pub fn all_presets() -> impl Iterator<Item = &'static ApiPreset> {
    API_PRESETS.iter().chain(CLI_PRESETS.iter())
}

/// Cari preset berdasarkan id.
pub fn preset_by_id(id: &str) -> Option<&'static ApiPreset> {
    all_presets().find(|p| p.id == id)
}

/// Deteksi preset dari awalan kunci API (wizard mengisi otomatis).
pub fn detect_preset_by_key(api_key: &str) -> Option<&'static ApiPreset> {
    let key = api_key.trim();
    if key.is_empty() {
        return None;
    }
    all_presets().find(|p| p.key_prefixes.iter().any(|pre| key.starts_with(pre)))
}

/// Preset yang cocok dengan base URL tersimpan: awalan base resmi,
/// atau — untuk gateway lokal yang IP-nya diganti pengguna — port
/// khasnya pada host privat (mengikuti `ApiPresets.forProvider`).
pub fn preset_for_base(base_url: &str) -> Option<&'static ApiPreset> {
    let base = base_url.trim().to_lowercase();
    if base.is_empty() {
        return None;
    }
    for p in all_presets() {
        if !p.base_url.is_empty() && base.starts_with(&p.base_url.to_lowercase()) {
            return Some(p);
        }
    }
    if crate::netpolicy::is_local_base(&base) {
        if let Some(port) = port_of(&base) {
            for p in CLI_PRESETS {
                if port_of(p.base_url) == Some(port) {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn port_of(url: &str) -> Option<u16> {
    let s = url.trim().to_lowercase();
    let rest = match s.find("://") {
        Some(i) => &s[i + 3..],
        None => &s,
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    let hostport = match authority.rfind('@') {
        Some(i) => &authority[i + 1..],
        None => authority,
    };
    let port_str = hostport.rsplit(':').next()?;
    if port_str == hostport {
        return None;
    }
    port_str.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jumlah_preset_27_api_dan_5_cli() {
        assert_eq!(API_PRESETS.len(), 27);
        assert_eq!(CLI_PRESETS.len(), 5);
        let mut ids: Vec<&str> = all_presets().map(|p| p.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 32);
    }

    #[test]
    fn preset_api_https_dan_lolos_kebijakan() {
        for p in API_PRESETS {
            assert!(p.base_url.starts_with("https://"), "{}", p.id);
            assert!(crate::netpolicy::validate_base(p.base_url).is_ok(), "{}", p.id);
            assert!(!p.model_hint.is_empty(), "{}", p.id);
            assert!(!p.cli_agent);
        }
        for p in CLI_PRESETS {
            assert!(p.cli_agent);
            assert!(crate::netpolicy::validate_base(p.base_url).is_ok(), "{}", p.id);
        }
    }

    #[test]
    fn deteksi_preset_dari_awalan_kunci() {
        assert_eq!(detect_preset_by_key("sk-or-v1-abc").unwrap().id, "openrouter");
        assert_eq!(detect_preset_by_key("gsk_abc").unwrap().id, "groq");
        assert_eq!(detect_preset_by_key("sk-ant-abc").unwrap().id, "anthropic");
        assert_eq!(detect_preset_by_key("hf_abc").unwrap().id, "huggingface");
        assert!(detect_preset_by_key("kunci-acak").is_none());
        assert!(detect_preset_by_key("").is_none());
    }

    #[test]
    fn preset_dari_base_dan_port_lokal() {
        assert_eq!(preset_for_base("https://api.deepseek.com/v1").unwrap().id, "deepseek");
        assert_eq!(preset_for_base("https://openrouter.ai/api/v1").unwrap().id, "openrouter");
        // IP diganti pengguna: port khas Ollama tetap dikenali.
        assert_eq!(preset_for_base("http://10.0.0.9:11434/v1").unwrap().id, "ollama");
        assert_eq!(preset_for_base("http://100.90.1.1:8317/v1").unwrap().id, "cliproxyapi");
        assert!(preset_for_base("https://server-asing.example/v1").is_none());
    }
}
