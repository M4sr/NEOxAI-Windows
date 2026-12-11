//! Impor/ekspor berkas `.neox` (backup NEO x AI Android).
//!
//! Amplop kriptografi memakai ulang `spike_kanal::neox` (kompatibel
//! byte-per-byte dengan `BackupCrypto.java`). Isi snapshot mengikuti
//! `BackupEngine.java`: kategori → berkas prefs → entri `{t, v}`.
//! Impor bersifat menggabung: akun sama (id, atau nama+layanan)
//! diperbarui, akun lokal tidak pernah dihapus, kunci API lokal
//! dipertahankan bila snapshot tidak membawa kunci.

use std::collections::BTreeMap;
use std::fmt;

use serde_json::{json, Value};
use spike_kanal::neox::{self, NeoxError};

use crate::accounts::{service_by_id, service_host, Account, AccountKind, CustomService};
use crate::quota::{DayUsage, ServerQuota};
use crate::vault::VaultData;

/// Galat impor/ekspor `.neox`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NeoxImportError {
    /// Amplop `.neox` gagal (sandi salah / format asing).
    Envelope(NeoxError),
    /// Snapshot di dalam amplop tidak terbaca.
    BadSnapshot(String),
}

impl fmt::Display for NeoxImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NeoxImportError::Envelope(e) => write!(f, "{e}"),
            NeoxImportError::BadSnapshot(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for NeoxImportError {}

impl From<NeoxError> for NeoxImportError {
    fn from(e: NeoxError) -> Self {
        NeoxImportError::Envelope(e)
    }
}

type Result<T> = std::result::Result<T, NeoxImportError>;

/// Pilihan impor.
#[derive(Debug, Clone, Copy)]
pub struct ImportOptions {
    /// Terima kunci API dari snapshot (bila snapshot membawanya).
    pub include_api_keys: bool,
}

impl Default for ImportOptions {
    fn default() -> Self {
        ImportOptions { include_api_keys: true }
    }
}

/// Laporan hasil gabung impor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergeReport {
    pub accounts_added: usize,
    pub accounts_updated: usize,
    pub providers_added: usize,
    pub providers_updated: usize,
    pub custom_services_added: usize,
    pub cookies_applied: usize,
    pub api_keys_imported: usize,
    pub usage_records: usize,
    /// Akun lokal yang tidak disentuh impor ini.
    pub kept_local: usize,
}

/// Pratinjau amplop `.neox` tanpa kata sandi.
pub fn preview_neox(envelope: &str) -> Result<neox::NeoxMeta> {
    Ok(neox::parse_meta(envelope)?)
}

// ------------------------------------------------------------ pembaca

fn prefs_entry<'a>(snapshot: &'a Value, category: &str, prefs: &str, key: &str) -> Option<&'a Value> {
    snapshot
        .get("categories")?
        .get(category)?
        .get(prefs)?
        .get(key)
}

/// Nilai string dari entri prefs `{t:"s", v:"..."}`.
fn prefs_string(snapshot: &Value, category: &str, prefs: &str, key: &str) -> Option<String> {
    let entry = prefs_entry(snapshot, category, prefs, key)?;
    entry
        .get("v")
        .and_then(Value::as_str)
        .map(|s| s.to_string())
        .or_else(|| entry.as_str().map(|s| s.to_string()))
}

/// Semua entri satu berkas prefs sebagai (kunci, nilai string).
fn prefs_strings(snapshot: &Value, category: &str, prefs: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(obj) = snapshot
        .get("categories")
        .and_then(|c| c.get(category))
        .and_then(|c| c.get(prefs))
        .and_then(Value::as_object)
    {
        for (key, entry) in obj {
            if let Some(v) = entry.get("v").and_then(Value::as_str).or_else(|| entry.as_str()) {
                out.push((key.clone(), v.to_string()));
            }
        }
    }
    out
}

/// Gabung beberapa header cookie menjadi satu (nama sama: terakhir menang).
pub fn merge_cookie_headers(headers: &[String]) -> String {
    let mut order: Vec<String> = Vec::new();
    let mut pairs: BTreeMap<String, String> = BTreeMap::new();
    for header in headers {
        for part in header.split(';') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (name, value) = match part.split_once('=') {
                Some((n, v)) => (n.trim().to_string(), v.trim().to_string()),
                None => (part.to_string(), String::new()),
            };
            if !pairs.contains_key(&name) {
                order.push(name.clone());
            }
            pairs.insert(name, value);
        }
    }
    order
        .iter()
        .map(|n| {
            let v = &pairs[n];
            if v.is_empty() {
                n.clone()
            } else {
                format!("{n}={v}")
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn parse_cookie_key(key: &str) -> Option<(String, String)> {
    let rest = key.strip_prefix("cookies_")?;
    let (account_key, host) = rest.rsplit_once('_')?;
    if account_key.is_empty() || host.is_empty() {
        return None;
    }
    Some((account_key.to_string(), host.to_string()))
}

// --------------------------------------------------------------- impor

/// Impor amplop `.neox` ber-kata sandi ke vault (gabung, tanpa hapus).
pub fn import_neox(
    envelope: &str,
    password: &str,
    vault: &mut VaultData,
    options: ImportOptions,
) -> Result<MergeReport> {
    let plaintext = neox::decrypt_with_password(envelope, password)?;
    import_snapshot_json(&plaintext, vault, options)
}

/// Impor snapshot JSON (sudah terdekripsi) ke vault.
pub fn import_snapshot_json(snapshot_json: &str, vault: &mut VaultData, options: ImportOptions) -> Result<MergeReport> {
    let snapshot: Value = serde_json::from_str(snapshot_json)
        .map_err(|_| NeoxImportError::BadSnapshot("Isi backup tidak terbaca sebagai snapshot NEO x AI.".into()))?;
    if snapshot.get("categories").is_none() {
        return Err(NeoxImportError::BadSnapshot("Isi backup tidak terbaca sebagai snapshot NEO x AI.".into()));
    }
    let created_at = snapshot.get("createdAt").and_then(Value::as_i64).unwrap_or(0);
    let mut report = MergeReport::default();
    let before_ids: Vec<String> = vault.accounts.iter().map(|a| a.id.clone()).collect();
    let mut touched: Vec<String> = Vec::new();

    // --- layanan kustom dulu (akun bisa menunjuk ke sana)
    if let Some(raw) = prefs_string(&snapshot, "accounts", "neoxai_custom_services", "services") {
        if let Ok(arr) = serde_json::from_str::<Value>(&raw) {
            if let Some(items) = arr.as_array() {
                for item in items {
                    let id = item.get("key").and_then(Value::as_str).unwrap_or("").to_string();
                    let name = item.get("name").and_then(Value::as_str).unwrap_or("").to_string();
                    let url = item.get("url").and_then(Value::as_str).unwrap_or("").to_string();
                    if id.is_empty() || name.is_empty() {
                        continue;
                    }
                    let icon_file = item.get("iconFile").and_then(Value::as_str).unwrap_or("");
                    let icon_url = if icon_file.starts_with("http") { icon_file.to_string() } else { String::new() };
                    match vault.custom_services.iter_mut().find(|c| c.id == id) {
                        Some(existing) => {
                            existing.name = name;
                            existing.url = url;
                            if !icon_url.is_empty() {
                                existing.icon_url = icon_url;
                            }
                        }
                        None => {
                            vault.custom_services.push(CustomService { id, name, url, icon_url });
                            report.custom_services_added += 1;
                        }
                    }
                }
            }
        }
    }

    // --- cookie per akun (dikumpulkan sebelum akun dibuat)
    let mut cookies_by_account: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for (key, header) in prefs_strings(&snapshot, "accounts", "neovault_cookies") {
        if let Some((account_key, host)) = parse_cookie_key(&key) {
            if !header.trim().is_empty() {
                cookies_by_account.entry(account_key).or_default().push((host, header));
            }
        }
    }

    // --- akun sesi web (neovault_v1: accts_<layanan>)
    for (key, raw) in prefs_strings(&snapshot, "accounts", "neovault_v1") {
        let service_id = match key.strip_prefix("accts_") {
            Some(s) if !s.is_empty() => s.to_string(),
            _ => continue,
        };
        let arr: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let items = match arr.as_array() {
            Some(a) => a,
            None => continue,
        };
        for item in items {
            let number = item.get("n").and_then(Value::as_u64).unwrap_or(0) as u32;
            if number == 0 {
                continue;
            }
            let custom_name = item.get("name").and_then(Value::as_str).unwrap_or("").trim().to_string();
            let service_name = service_by_id(&service_id).map(|s| s.name).unwrap_or(&service_id).to_string();
            let name = if custom_name.is_empty() {
                format!("{number} {service_name}")
            } else {
                custom_name
            };
            let mut account = Account::new_web(&service_id, number);
            account.name = name;
            account.favorite = item.get("fav").and_then(Value::as_bool).unwrap_or(false);
            account.proxy_profile_id = item.get("proxy").and_then(Value::as_str).unwrap_or("").to_string();
            account.updated_at_ms = created_at;
            // Cookie: utamakan host layanan sendiri, gabung sisanya.
            if let Some(entries) = cookies_by_account.get(&account.id) {
                let svc_host = service_host(&service_id);
                let mut ordered: Vec<String> = Vec::new();
                for (host, header) in entries {
                    if !svc_host.is_empty() && (host == &svc_host || host.ends_with(&format!(".{svc_host}"))) {
                        ordered.insert(0, header.clone());
                    } else {
                        ordered.push(header.clone());
                    }
                }
                let merged = merge_cookie_headers(&ordered);
                if !merged.is_empty() {
                    account.cookie_header = Some(merged);
                    report.cookies_applied += 1;
                }
            }
            let id = account.id.clone();
            if merge_account(vault, account) {
                report.accounts_added += 1;
            } else {
                report.accounts_updated += 1;
            }
            touched.push(id);
        }
    }

    // --- provider API (presets/neoxai_ai_providers)
    if let Some(raw) = prefs_string(&snapshot, "presets", "neoxai_ai_providers", "providers") {
        if let Ok(arr) = serde_json::from_str::<Value>(&raw) {
            if let Some(items) = arr.as_array() {
                for item in items {
                    let id = item.get("id").and_then(Value::as_str).unwrap_or("").to_string();
                    let name = item.get("name").and_then(Value::as_str).unwrap_or("").to_string();
                    let base_url = item.get("baseUrl").and_then(Value::as_str).unwrap_or("").to_string();
                    if id.is_empty() || name.is_empty() {
                        continue;
                    }
                    let preset = crate::presets::preset_for_base(&base_url);
                    let kind = match preset {
                        Some(p) if p.cli_agent => AccountKind::CliAgent,
                        _ => AccountKind::ApiKey,
                    };
                    let service_id = preset.map(|p| p.id.to_string()).unwrap_or_else(|| "custom-api".to_string());
                    let mut account = Account::new_api(&name, &service_id, kind, &base_url);
                    account.id = id.clone();
                    account.model = item.get("defaultModel").and_then(Value::as_str).unwrap_or("").to_string();
                    account.updated_at_ms = created_at;
                    let added = merge_account(vault, account);
                    if added {
                        report.providers_added += 1;
                    } else {
                        report.providers_updated += 1;
                    }
                    touched.push(id.clone());
                    // Kunci: hanya bila snapshot membawanya dan pilihan mengizinkan.
                    let plain_key = item.get("apiKeyPlain").and_then(Value::as_str).unwrap_or("");
                    if options.include_api_keys && !plain_key.is_empty() {
                        vault.save_api_key(&id, plain_key);
                        report.api_keys_imported += 1;
                    }
                }
            }
        }
    }

    // --- pemakaian token + kuota server (settings/neoxai_token_usage)
    for (account_key, raw) in prefs_strings(&snapshot, "settings", "neoxai_token_usage") {
        let rec: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let get_i = |k: &str| rec.get(k).and_then(Value::as_i64).unwrap_or(0);
        let today_tokens = get_i("tdt").max(0) as u64;
        let today_date = rec.get("tdd").and_then(Value::as_str).unwrap_or("").to_string();
        if today_tokens > 0 && !today_date.is_empty() {
            let day = vault
                .usage
                .by_account
                .entry(account_key.clone())
                .or_default()
                .entry(today_date)
                .or_insert(DayUsage::default());
            // Ambil nilai terbesar agar impor ulang tidak menggandakan.
            day.total_tokens = day.total_tokens.max(today_tokens);
            day.requests = day.requests.max(get_i("rq").max(0) as u64);
            if rec.get("ue").and_then(Value::as_bool).unwrap_or(false) {
                day.estimated = true;
            }
        }
        let fetched = get_i("mf");
        if fetched > 0 {
            let percent = get_i("mp");
            let opt_u = |k: &str| {
                let v = get_i(k);
                if v >= 0 { Some(v as u64) } else { None }
            };
            vault.usage.merge_server_quota(&account_key, ServerQuota {
                percent_used: if percent >= 0 { Some(percent as f32) } else { None },
                resets_at_ms: get_i("mr"),
                used_tokens: opt_u("mu"),
                limit_tokens: opt_u("mt"),
                remaining_tokens: opt_u("mn"),
                idle: rec.get("mi").and_then(Value::as_bool).unwrap_or(false),
                fetched_at_ms: fetched,
            });
        }
        if let Some(account) = vault.accounts.iter_mut().find(|a| a.id == account_key) {
            if today_tokens > 0 {
                account.tokens_used_today = today_tokens;
            }
            let percent = get_i("mp");
            if percent >= 0 {
                account.quota_percent = Some(percent as f32);
            }
            if get_i("mr") > 0 {
                account.quota_reset_ms = get_i("mr");
            }
        }
        report.usage_records += 1;
    }

    // --- bahasa
    if let Some(lang) = prefs_string(&snapshot, "settings", "neoxai_lang", "lang") {
        if matches!(lang.as_str(), "id" | "en" | "ar" | "ja") {
            vault.settings.language = lang;
        }
    }

    report.kept_local = before_ids.iter().filter(|id| !touched.contains(id)).count();
    Ok(report)
}

/// Gabung satu akun masuk ke vault. True bila akun baru ditambahkan.
/// Identitas: id sama, atau (service_id + nama) sama.
fn merge_account(vault: &mut VaultData, incoming: Account) -> bool {
    let idx = vault.accounts.iter().position(|a| a.id == incoming.id).or_else(|| {
        vault.accounts.iter().position(|a| {
            a.service_id == incoming.service_id
                && a.kind == incoming.kind
                && a.name.eq_ignore_ascii_case(&incoming.name)
        })
    });
    match idx {
        Some(i) => {
            let existing = &mut vault.accounts[i];
            existing.name = incoming.name;
            existing.favorite = incoming.favorite;
            existing.proxy_profile_id = incoming.proxy_profile_id;
            if incoming.cookie_header.is_some() {
                existing.cookie_header = incoming.cookie_header;
            }
            if !incoming.api_base.is_empty() {
                existing.api_base = incoming.api_base;
            }
            if !incoming.model.is_empty() {
                existing.model = incoming.model;
            }
            if incoming.number > 0 {
                existing.number = incoming.number;
            }
            if incoming.updated_at_ms > 0 {
                existing.updated_at_ms = incoming.updated_at_ms;
            }
            false
        }
        None => {
            vault.accounts.push(incoming);
            true
        }
    }
}

// -------------------------------------------------------------- ekspor

/// Bangun snapshot JSON gaya Android dari vault.
pub fn build_snapshot_json(vault: &VaultData, include_api_keys: bool, created_at_ms: i64) -> String {
    // Akun web per layanan.
    let mut by_service: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut cookie_entries: Vec<(String, Value)> = Vec::new();
    for account in vault.accounts.iter().filter(|a| a.kind == AccountKind::WebSession && a.number > 0) {
        let default_name = format!(
            "{} {}",
            account.number,
            service_by_id(&account.service_id).map(|s| s.name).unwrap_or(&account.service_id)
        );
        let name_value = if account.name == default_name {
            Value::Null
        } else {
            json!(account.name)
        };
        by_service.entry(account.service_id.clone()).or_default().push(json!({
            "n": account.number,
            "name": name_value,
            "fav": account.favorite,
            "proxy": account.proxy_profile_id,
        }));
        if let Some(header) = &account.cookie_header {
            if !header.trim().is_empty() {
                let host = cookie_host_for(vault, account);
                if !host.is_empty() {
                    cookie_entries.push((
                        format!("cookies_{}_{}", account.id, host),
                        json!({ "t": "s", "v": header, "enc": true }),
                    ));
                    cookie_entries.push((
                        format!("savedat_{}", account.id),
                        json!({ "t": "l", "v": account.updated_at_ms }),
                    ));
                }
            }
        }
    }
    let mut v1 = serde_json::Map::new();
    for (service_id, accounts) in by_service {
        v1.insert(format!("accts_{service_id}"), json!({ "t": "s", "v": Value::Array(accounts).to_string() }));
    }
    let mut cookies = serde_json::Map::new();
    for (k, v) in cookie_entries {
        cookies.insert(k, v);
    }

    // Layanan kustom.
    let custom: Vec<Value> = vault
        .custom_services
        .iter()
        .map(|c| json!({
            "key": c.id,
            "name": c.name,
            "url": c.url,
            "category": "ai",
            "iconFile": if c.icon_url.starts_with("http") { c.icon_url.clone() } else { String::new() },
            "iconOfficial": c.icon_url.starts_with("http"),
        }))
        .collect();

    // Provider API.
    let providers: Vec<Value> = vault
        .accounts
        .iter()
        .filter(|a| a.kind != AccountKind::WebSession)
        .map(|a| {
            let mut p = json!({
                "id": a.id,
                "name": a.name,
                "type": "openai",
                "baseUrl": a.api_base,
                "defaultModel": a.model,
                "models": if a.model.is_empty() { json!([]) } else { json!([a.model]) },
            });
            if include_api_keys {
                if let Some(key) = vault.saved_api_key(&a.id) {
                    p["apiKeyPlain"] = json!(key);
                }
            }
            p
        })
        .collect();

    // Pemakaian token.
    let mut usage = serde_json::Map::new();
    for (account_id, days) in &vault.usage.by_account {
        let (latest_date, latest) = days.iter().last().map(|(d, u)| (d.clone(), *u)).unwrap_or_default();
        let prompt: u64 = days.values().map(|d| d.prompt_tokens).sum();
        let completion: u64 = days.values().map(|d| d.completion_tokens).sum();
        let total: u64 = days.values().map(|d| d.total_tokens).sum();
        let requests: u64 = days.values().map(|d| d.requests).sum();
        let estimated = days.values().any(|d| d.estimated);
        let server = vault.usage.server.get(account_id);
        let rec = json!({
            "pt": prompt,
            "ct": completion,
            "tt": total,
            "rq": requests,
            "lr": 0,
            "tdt": latest.total_tokens,
            "tdd": latest_date,
            "ue": estimated,
            "mp": server.and_then(|q| q.percent_used).map(|p| p as i64).unwrap_or(-1),
            "mr": server.map(|q| q.resets_at_ms).unwrap_or(-1),
            "mu": server.and_then(|q| q.used_tokens).map(|v| v as i64).unwrap_or(-1),
            "mt": server.and_then(|q| q.limit_tokens).map(|v| v as i64).unwrap_or(-1),
            "mn": server.and_then(|q| q.remaining_tokens).map(|v| v as i64).unwrap_or(-1),
            "mf": server.map(|q| q.fetched_at_ms).unwrap_or(0),
            "mi": server.map(|q| q.idle).unwrap_or(false),
        });
        usage.insert(account_id.clone(), json!({ "t": "s", "v": rec.to_string() }));
    }

    let mut settings = serde_json::Map::new();
    settings.insert("neoxai_token_usage".into(), Value::Object(usage));
    if vault.settings.language != "auto" {
        settings.insert(
            "neoxai_lang".into(),
            json!({ "lang": { "t": "s", "v": vault.settings.language } }),
        );
    }

    let snapshot = json!({
        "snapshotFormat": 1,
        "createdAt": created_at_ms,
        "appVersion": crate::APP_VERSION,
        "categories": {
            "accounts": {
                "neovault_v1": Value::Object(v1),
                "neovault_cookies": Value::Object(cookies),
                "neoxai_custom_services": {
                    "services": { "t": "s", "v": Value::Array(custom).to_string() }
                }
            },
            "presets": {
                "neoxai_ai_providers": {
                    "providers": { "t": "s", "v": Value::Array(providers).to_string() }
                }
            },
            "settings": Value::Object(settings)
        }
    });
    snapshot.to_string()
}

fn cookie_host_for(vault: &VaultData, account: &Account) -> String {
    let host = service_host(&account.service_id);
    if !host.is_empty() {
        return host;
    }
    vault
        .custom_services
        .iter()
        .find(|c| c.id == account.service_id)
        .and_then(|c| crate::netpolicy::host_of(&c.url))
        .unwrap_or_default()
}

/// Ekspor vault menjadi amplop `.neox` ber-kata sandi.
pub fn export_neox(vault: &VaultData, password: &str, include_api_keys: bool) -> Result<String> {
    let created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let snapshot = build_snapshot_json(vault, include_api_keys, created_at);
    let web_count = vault.accounts.iter().filter(|a| a.kind == AccountKind::WebSession).count();
    let cookie_count = vault
        .accounts
        .iter()
        .filter(|a| a.cookie_header.as_deref().map(|c| !c.trim().is_empty()).unwrap_or(false))
        .count();
    let provider_count = vault.accounts.iter().filter(|a| a.kind != AccountKind::WebSession).count();
    let meta = json!({
        "accounts": web_count,
        "cookies": cookie_count,
        "providers": provider_count,
        "customServices": vault.custom_services.len(),
    });
    Ok(neox::encrypt_with_password(&snapshot, password, &meta, crate::APP_VERSION)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_vault() -> VaultData {
        let mut vault = VaultData::default();
        let mut muse = Account::new_web("muse", 1);
        muse.cookie_header = Some("sesi=abc; tema=gelap".into());
        muse.favorite = true;
        vault.accounts.push(muse);
        let mut api = Account::new_api("DeepSeek", "deepseek", AccountKind::ApiKey, "https://api.deepseek.com/v1");
        api.id = "provider-1".into();
        api.model = "deepseek-chat".into();
        vault.accounts.push(api);
        vault.save_api_key("provider-1", "sk-uji-123");
        vault.custom_services.push(CustomService {
            id: "custom:situs".into(),
            name: "Situs".into(),
            url: "https://situs.contoh".into(),
            icon_url: String::new(),
        });
        vault.settings.language = "id".into();
        vault.usage.record("muse:1", "2026-12-11", 100, 50, 150, false);
        vault
    }

    #[test]
    fn ekspor_impor_roundtrip() {
        let vault = sample_vault();
        let envelope = export_neox(&vault, "sandi-uji", true).unwrap();
        let meta = preview_neox(&envelope).unwrap();
        assert_eq!(meta.counts["accounts"], 1);
        assert_eq!(meta.counts["providers"], 1);

        let mut target = VaultData::default();
        let report = import_neox(&envelope, "sandi-uji", &mut target, ImportOptions::default()).unwrap();
        assert_eq!(report.accounts_added, 1);
        assert_eq!(report.providers_added, 1);
        assert_eq!(report.cookies_applied, 1);
        assert_eq!(report.api_keys_imported, 1);
        assert_eq!(report.custom_services_added, 1);

        let muse = target.account("muse:1").unwrap();
        assert_eq!(muse.cookie_header.as_deref(), Some("sesi=abc; tema=gelap"));
        assert!(muse.favorite);
        let api = target.account("provider-1").unwrap();
        assert_eq!(api.model, "deepseek-chat");
        assert_eq!(target.saved_api_key("provider-1"), Some("sk-uji-123"));
        assert_eq!(target.settings.language, "id");
        assert_eq!(target.usage.tokens_today("muse:1", "2026-12-11"), 150);
    }

    #[test]
    fn impor_tanpa_kunci_mempertahankan_kunci_lokal() {
        let vault = sample_vault();
        let envelope = export_neox(&vault, "sandi", false).unwrap();
        // Target sudah punya provider sama + kunci lokal.
        let mut target = VaultData::default();
        let mut api = Account::new_api("DeepSeek", "deepseek", AccountKind::ApiKey, "https://api.deepseek.com/v1");
        api.id = "provider-1".into();
        target.accounts.push(api);
        target.save_api_key("provider-1", "sk-lokal");
        // Akun lokal lain tidak disentuh.
        target.accounts.push(Account::new_web("chatgpt", 3));

        let report = import_neox(&envelope, "sandi", &mut target, ImportOptions::default()).unwrap();
        assert_eq!(report.providers_updated, 1);
        assert_eq!(report.api_keys_imported, 0);
        assert_eq!(target.saved_api_key("provider-1"), Some("sk-lokal"), "kunci lokal harus dipertahankan");
        assert!(target.account("chatgpt:3").is_some(), "akun lokal tidak boleh dihapus");
        assert_eq!(report.kept_local, 1);
    }

    #[test]
    fn sandi_salah_dan_snapshot_rusak_gagal_bersih() {
        let envelope = export_neox(&sample_vault(), "benar", true).unwrap();
        let mut target = VaultData::default();
        assert!(import_neox(&envelope, "salah", &mut target, ImportOptions::default()).is_err());
        assert!(target.accounts.is_empty(), "impor gagal tidak mengubah vault");
        assert!(matches!(
            import_snapshot_json("{}", &mut target, ImportOptions::default()),
            Err(NeoxImportError::BadSnapshot(_))
        ));
    }

    #[test]
    fn snapshot_gaya_android_terimpor() {
        // Snapshot persis bentuk BackupEngine Android.
        let snapshot = json!({
            "snapshotFormat": 1,
            "createdAt": 1734000000000i64,
            "appVersion": "1.47.26",
            "categories": {
                "accounts": {
                    "neovault_v1": {
                        "accts_muse": { "t": "s", "v": "[{\"n\":1,\"name\":\"Utama\",\"fav\":true,\"proxy\":\"\"},{\"n\":2,\"name\":null,\"fav\":false,\"proxy\":\"\"}]" }
                    },
                    "neovault_cookies": {
                        "cookies_muse:1_muse.ai": { "t": "s", "v": "sesi=xyz", "enc": true },
                        "cookies_muse:1_api.muse.ai": { "t": "s", "v": "token=123", "enc": true }
                    }
                },
                "presets": {
                    "neoxai_ai_providers": {
                        "providers": { "t": "s", "v": "[{\"id\":\"p1\",\"name\":\"Ollama PC\",\"type\":\"openai\",\"baseUrl\":\"http://10.0.0.9:11434/v1\",\"defaultModel\":\"llama3.1\",\"models\":[\"llama3.1\"]}]" }
                    }
                },
                "settings": {
                    "neoxai_token_usage": {
                        "muse:1": { "t": "s", "v": "{\"pt\":100,\"ct\":50,\"tt\":150,\"rq\":3,\"tdt\":150,\"tdd\":\"2026-12-11\",\"mp\":40,\"mr\":1735000000000,\"mu\":400,\"mt\":1000,\"mn\":600,\"mf\":1734000000000}" }
                    },
                    "neoxai_lang": { "lang": { "t": "s", "v": "ja" } }
                }
            }
        });
        let mut target = VaultData::default();
        let report = import_snapshot_json(&snapshot.to_string(), &mut target, ImportOptions::default()).unwrap();
        assert_eq!(report.accounts_added, 2);
        let muse = target.account("muse:1").unwrap();
        assert_eq!(muse.name, "Utama");
        // Cookie host layanan sendiri + subdomain tergabung.
        let header = muse.cookie_header.clone().unwrap();
        assert!(header.contains("sesi=xyz") && header.contains("token=123"), "{header}");
        assert_eq!(muse.quota_percent, Some(40.0));
        assert_eq!(muse.tokens_used_today, 150);
        let ollama = target.account("p1").unwrap();
        assert_eq!(ollama.kind, AccountKind::CliAgent);
        assert_eq!(target.settings.language, "ja");
        assert_eq!(target.usage.remaining_percent("muse:1"), Some(60.0));
    }

    #[test]
    fn gabung_header_cookie_terakhir_menang() {
        let merged = merge_cookie_headers(&[
            "a=1; b=2".to_string(),
            "b=3; c=4".to_string(),
        ]);
        assert_eq!(merged, "a=1; b=3; c=4");
        assert_eq!(merge_cookie_headers(&[]), "");
    }

    #[test]
    fn impor_ulang_tidak_menggandakan() {
        let envelope = export_neox(&sample_vault(), "sandi", true).unwrap();
        let mut target = VaultData::default();
        import_neox(&envelope, "sandi", &mut target, ImportOptions::default()).unwrap();
        let report2 = import_neox(&envelope, "sandi", &mut target, ImportOptions::default()).unwrap();
        assert_eq!(report2.accounts_added, 0);
        assert_eq!(report2.accounts_updated, 1);
        assert_eq!(target.accounts.len(), 2);
        assert_eq!(target.usage.tokens_today("muse:1", "2026-12-11"), 150);
    }
}
