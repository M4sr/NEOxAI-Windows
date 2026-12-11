//! Vault terenkripsi: satu berkas `vault.json.enc` (AES-256-GCM)
//! berisi seluruh data aplikasi.
//!
//! Kunci vault 32 byte: di Windows dibungkus DPAPI
//! (`CryptProtectData`, terikat akun pengguna Windows ini) dan
//! disimpan di dalam amplop; di platform lain disimpan sebagai
//! berkas `vault.key` berizin 0600 di folder data. Berkas rusak
//! gagal bersih tanpa mengubah berkas aslinya.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::accounts::{Account, CustomService};
use crate::quota::UsageBook;

pub const VAULT_MAGIC: &str = "NEOXAI-VAULT";
pub const VAULT_FORMAT: i64 = 1;
pub const VAULT_FILE: &str = "vault.json.enc";
pub const KEY_FILE: &str = "vault.key";

/// Pengaturan aplikasi yang tersimpan di vault.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    /// "auto" (ikuti perangkat) atau kode bahasa id/en/ar/ja.
    #[serde(default = "default_language")]
    pub language: String,
    /// "light" atau "dark".
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default)]
    pub device_name: String,
    /// Pengaturan lain (kunci bebas) agar format tahan penambahan.
    #[serde(default)]
    pub extra: BTreeMap<String, String>,
}

fn default_language() -> String {
    "auto".to_string()
}
fn default_theme() -> String {
    "light".to_string()
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            language: default_language(),
            theme: default_theme(),
            device_name: String::new(),
            extra: BTreeMap::new(),
        }
    }
}

/// Ringkasan satu ruang chat (isi pesan lengkap dikelola lapisan UI).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatSummary {
    pub id: String,
    pub title: String,
    pub account_id: String,
    #[serde(default)]
    pub updated_at_ms: i64,
    #[serde(default)]
    pub message_count: u32,
    #[serde(default)]
    pub last_message_preview: String,
}

/// Seluruh isi vault.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VaultData {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub accounts: Vec<Account>,
    #[serde(default)]
    pub custom_services: Vec<CustomService>,
    #[serde(default)]
    pub settings: Settings,
    #[serde(default)]
    pub chats: Vec<ChatSummary>,
    /// Kunci API yang pengguna pilih untuk disimpan (id akun → kunci).
    /// Akun tanpa pilihan "simpan" tidak punya entri di sini.
    #[serde(default)]
    pub saved_api_keys: BTreeMap<String, String>,
    #[serde(default)]
    pub usage: UsageBook,
}

fn default_version() -> u32 {
    1
}

impl Default for VaultData {
    fn default() -> Self {
        VaultData {
            version: 1,
            accounts: Vec::new(),
            custom_services: Vec::new(),
            settings: Settings::default(),
            chats: Vec::new(),
            saved_api_keys: BTreeMap::new(),
            usage: UsageBook::new(),
        }
    }
}

impl VaultData {
    /// Simpan kunci API untuk akun (pilihan pengguna "simpan"):
    /// kunci masuk vault terenkripsi, akun menunjuk ke sana.
    pub fn save_api_key(&mut self, account_id: &str, api_key: &str) {
        self.saved_api_keys.insert(account_id.to_string(), api_key.to_string());
        if let Some(a) = self.accounts.iter_mut().find(|a| a.id == account_id) {
            a.api_key_ref = account_id.to_string();
            a.save_api_key = true;
        }
    }

    /// Hapus kunci tersimpan akun (kembali ke tidak menyimpan).
    pub fn remove_api_key(&mut self, account_id: &str) {
        self.saved_api_keys.remove(account_id);
        if let Some(a) = self.accounts.iter_mut().find(|a| a.id == account_id) {
            a.api_key_ref = String::new();
            a.save_api_key = false;
        }
    }

    /// Kunci tersimpan untuk akun, bila pengguna memilih menyimpan.
    pub fn saved_api_key(&self, account_id: &str) -> Option<&str> {
        self.saved_api_keys.get(account_id).map(|s| s.as_str())
    }

    /// Akun berdasarkan id.
    pub fn account(&self, id: &str) -> Option<&Account> {
        self.accounts.iter().find(|a| a.id == id)
    }
}

/// Galat vault (pesan manusiawi Bahasa Indonesia).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    /// Berkas vault rusak/tidak terbaca (berkas asli tidak diubah).
    Corrupt(String),
    /// Kunci vault tidak tersedia (berkas kunci hilang / DPAPI gagal).
    KeyUnavailable(String),
    Io(String),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::Corrupt(m) | VaultError::KeyUnavailable(m) | VaultError::Io(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for VaultError {}

type Result<T> = std::result::Result<T, VaultError>;

fn corrupt(msg: &str) -> VaultError {
    VaultError::Corrupt(msg.to_string())
}

fn b64(data: &[u8]) -> String {
    STANDARD.encode(data)
}

fn unb64(s: &str) -> Option<Vec<u8>> {
    STANDARD.decode(s).ok()
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut buf);
    buf
}

/// Enkripsi data vault menjadi teks amplop JSON dengan kunci tertentu.
/// `key_source`: "dpapi" (wrapped_key wajib ada) atau "file".
pub fn encrypt_vault(data: &VaultData, key: &[u8], key_source: &str, wrapped_key: Option<&[u8]>) -> Result<String> {
    if key.len() != 32 {
        return Err(corrupt("Kunci vault tidak valid."));
    }
    let plaintext = serde_json::to_vec(data)
        .map_err(|_| corrupt("Data vault tidak bisa diserialisasi."))?;
    let iv = random_bytes(12);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| corrupt("Kunci vault tidak valid."))?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&iv), plaintext.as_slice())
        .map_err(|_| corrupt("Enkripsi vault gagal."))?;
    let mut env = json!({
        "magic": VAULT_MAGIC,
        "format": VAULT_FORMAT,
        "keySource": key_source,
        "iv": b64(&iv),
        "sha256": sha256_hex(&plaintext),
        "data": b64(&ciphertext),
    });
    if let Some(wrapped) = wrapped_key {
        env["wrappedKey"] = json!(b64(wrapped));
    }
    Ok(env.to_string())
}

/// Dekripsi amplop vault dengan kunci tertentu.
pub fn decrypt_vault(envelope: &str, key: &[u8]) -> Result<VaultData> {
    let env: Value = serde_json::from_str(envelope)
        .map_err(|_| corrupt("Berkas vault tidak terbaca."))?;
    if env.get("magic").and_then(Value::as_str) != Some(VAULT_MAGIC) {
        return Err(corrupt("Berkas bukan vault NEO x AI."));
    }
    let format = env.get("format").and_then(Value::as_i64).unwrap_or(0);
    if !(1..=VAULT_FORMAT).contains(&format) {
        return Err(corrupt("Format vault tidak didukung. Perbarui NEO x AI."));
    }
    let iv = env.get("iv").and_then(Value::as_str).and_then(unb64)
        .ok_or_else(|| corrupt("Berkas vault rusak."))?;
    let data = env.get("data").and_then(Value::as_str).and_then(unb64)
        .ok_or_else(|| corrupt("Berkas vault rusak."))?;
    if iv.len() != 12 || key.len() != 32 {
        return Err(corrupt("Berkas vault rusak."));
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| corrupt("Berkas vault rusak."))?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&iv), data.as_slice())
        .map_err(|_| corrupt("Vault tidak bisa dibuka (kunci tidak cocok atau berkas rusak)."))?;
    let expected = env.get("sha256").and_then(Value::as_str).unwrap_or("");
    if !expected.is_empty() && expected != sha256_hex(&plaintext) {
        return Err(corrupt("Vault tidak bisa dibuka (checksum tidak cocok)."));
    }
    serde_json::from_slice(&plaintext)
        .map_err(|_| corrupt("Isi vault tidak terbaca."))
}

/// Baca sumber kunci + kunci terbungkus dari amplop (tanpa dekripsi).
fn envelope_key_info(envelope: &str) -> Result<(String, Option<Vec<u8>>)> {
    let env: Value = serde_json::from_str(envelope)
        .map_err(|_| corrupt("Berkas vault tidak terbaca."))?;
    let source = env.get("keySource").and_then(Value::as_str).unwrap_or("file").to_string();
    let wrapped = env.get("wrappedKey").and_then(Value::as_str).and_then(unb64);
    Ok((source, wrapped))
}

/// Vault pada satu folder data.
#[derive(Debug, Clone)]
pub struct Vault {
    dir: PathBuf,
}

impl Vault {
    /// Buka vault di folder data (folder dibuat bila belum ada).
    pub fn open(dir: impl AsRef<Path>) -> Result<Vault> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)
            .map_err(|e| VaultError::Io(format!("Folder data tidak bisa dibuat: {e}")))?;
        Ok(Vault { dir })
    }

    pub fn vault_path(&self) -> PathBuf {
        self.dir.join(VAULT_FILE)
    }

    fn key_path(&self) -> PathBuf {
        self.dir.join(KEY_FILE)
    }

    /// Muat isi vault; berkas belum ada → data kosong bawaan.
    pub fn load(&self) -> Result<VaultData> {
        let path = self.vault_path();
        if !path.exists() {
            return Ok(VaultData::default());
        }
        let envelope = std::fs::read_to_string(&path)
            .map_err(|e| VaultError::Io(format!("Berkas vault tidak bisa dibaca: {e}")))?;
        let (source, wrapped) = envelope_key_info(&envelope)?;
        let key = self.obtain_key(&source, wrapped.as_deref(), false)?;
        decrypt_vault(&envelope, &key)
    }

    /// Simpan isi vault (tulis atomik lewat berkas sementara).
    pub fn save(&self, data: &VaultData) -> Result<()> {
        let (source, wrapped, key) = self.key_for_save()?;
        let envelope = encrypt_vault(data, &key, &source, wrapped.as_deref())?;
        let tmp = self.dir.join(format!("{VAULT_FILE}.tmp"));
        std::fs::write(&tmp, envelope)
            .map_err(|e| VaultError::Io(format!("Vault tidak bisa ditulis: {e}")))?;
        std::fs::rename(&tmp, self.vault_path())
            .map_err(|e| VaultError::Io(format!("Vault tidak bisa disimpan: {e}")))?;
        Ok(())
    }

    fn key_for_save(&self) -> Result<(String, Option<Vec<u8>>, Vec<u8>)> {
        #[cfg(windows)]
        {
            // Pakai ulang kunci lama bila amplop DPAPI sudah ada.
            if let Ok(envelope) = std::fs::read_to_string(self.vault_path()) {
                if let Ok((source, Some(wrapped))) = envelope_key_info(&envelope) {
                    if source == "dpapi" {
                        if let Ok(key) = dpapi::unprotect(&wrapped) {
                            return Ok(("dpapi".to_string(), Some(wrapped), key));
                        }
                    }
                }
            }
            let key = random_bytes(32);
            let wrapped = dpapi::protect(&key)?;
            Ok(("dpapi".to_string(), Some(wrapped), key))
        }
        #[cfg(not(windows))]
        {
            let key = self.obtain_key("file", None, true)?;
            Ok(("file".to_string(), None, key))
        }
    }

    fn obtain_key(&self, source: &str, wrapped: Option<&[u8]>, create: bool) -> Result<Vec<u8>> {
        match source {
            "dpapi" => {
                let wrapped = wrapped.ok_or_else(|| {
                    VaultError::KeyUnavailable("Kunci vault terbungkus tidak ada di berkas.".into())
                })?;
                dpapi::unprotect(wrapped)
            }
            _ => {
                let path = self.key_path();
                if path.exists() {
                    let key = std::fs::read(&path).map_err(|e| {
                        VaultError::KeyUnavailable(format!("Berkas kunci vault tidak bisa dibaca: {e}"))
                    })?;
                    if key.len() != 32 {
                        return Err(VaultError::KeyUnavailable(
                            "Berkas kunci vault rusak (panjang tidak 32 byte).".into(),
                        ));
                    }
                    Ok(key)
                } else if create {
                    let key = random_bytes(32);
                    write_key_file(&path, &key)?;
                    Ok(key)
                } else {
                    Err(VaultError::KeyUnavailable(
                        "Berkas kunci vault (vault.key) hilang; vault tidak bisa dibuka.".into(),
                    ))
                }
            }
        }
    }
}

fn write_key_file(path: &Path, key: &[u8]) -> Result<()> {
    std::fs::write(path, key)
        .map_err(|e| VaultError::Io(format!("Berkas kunci vault tidak bisa ditulis: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Pembungkus kunci DPAPI Windows.
pub mod dpapi {
    use super::{Result, VaultError};

    /// Bungkus (enkripsi) data dengan DPAPI pengguna saat ini.
    #[cfg(windows)]
    pub fn protect(data: &[u8]) -> Result<Vec<u8>> {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::LocalFree;
        use windows::Win32::Security::Cryptography::{
            CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        };
        unsafe {
            let input = CRYPT_INTEGER_BLOB {
                cbData: data.len() as u32,
                pbData: data.as_ptr() as *mut u8,
            };
            let mut output = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
            CryptProtectData(
                &input,
                PCWSTR::null(),
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
            .map_err(|e| VaultError::KeyUnavailable(format!("DPAPI gagal membungkus kunci vault: {e}")))?;
            let wrapped = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
            let _ = LocalFree(Some(windows::Win32::Foundation::HLOCAL(output.pbData as *mut core::ffi::c_void)));
            Ok(wrapped)
        }
    }

    /// Buka bungkus DPAPI.
    #[cfg(windows)]
    pub fn unprotect(wrapped: &[u8]) -> Result<Vec<u8>> {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::LocalFree;
        use windows::Win32::Security::Cryptography::{
            CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        };
        unsafe {
            let input = CRYPT_INTEGER_BLOB {
                cbData: wrapped.len() as u32,
                pbData: wrapped.as_ptr() as *mut u8,
            };
            let mut output = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
            CryptUnprotectData(
                &input,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
            .map_err(|_| {
                VaultError::KeyUnavailable(
                    "Kunci vault tidak bisa dibuka DPAPI (mungkin vault dibuat pengguna Windows lain).".into(),
                )
            })?;
            let key = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
            let _ = LocalFree(Some(windows::Win32::Foundation::HLOCAL(output.pbData as *mut core::ffi::c_void)));
            if key.len() != 32 {
                return Err(VaultError::KeyUnavailable("Kunci vault hasil DPAPI tidak valid.".into()));
            }
            let _ = PCWSTR::null();
            Ok(key)
        }
    }

    #[cfg(not(windows))]
    pub fn protect(_data: &[u8]) -> Result<Vec<u8>> {
        Err(VaultError::KeyUnavailable(
            "DPAPI hanya tersedia di Windows; platform ini memakai berkas kunci vault.".into(),
        ))
    }

    #[cfg(not(windows))]
    pub fn unprotect(_wrapped: &[u8]) -> Result<Vec<u8>> {
        Err(VaultError::KeyUnavailable(
            "Vault ini dikunci DPAPI Windows dan tidak bisa dibuka di platform ini.".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::AccountKind;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("neox-vault-test-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn sample_data() -> VaultData {
        let mut data = VaultData::default();
        data.accounts.push(Account::new_web("muse", 1));
        let api = Account::new_api("DeepSeek", "deepseek", AccountKind::ApiKey, "https://api.deepseek.com/v1");
        let api_id = api.id.clone();
        data.accounts.push(api);
        data.save_api_key(&api_id, "sk-uji-123");
        data.settings.language = "id".into();
        data
    }

    #[test]
    fn roundtrip_amplop_dengan_kunci() {
        let data = sample_data();
        let key = [7u8; 32];
        let env = encrypt_vault(&data, &key, "file", None).unwrap();
        assert!(!env.contains("sk-uji-123"), "kunci tidak boleh tampil plaintext");
        let back = decrypt_vault(&env, &key).unwrap();
        assert_eq!(back, data);
        let wrong = [9u8; 32];
        assert!(matches!(decrypt_vault(&env, &wrong), Err(VaultError::Corrupt(_))));
    }

    #[test]
    fn simpan_dan_muat_dari_disk() {
        let dir = temp_dir("roundtrip");
        let vault = Vault::open(&dir).unwrap();
        // Belum ada berkas → bawaan kosong.
        assert_eq!(vault.load().unwrap(), VaultData::default());
        let data = sample_data();
        vault.save(&data).unwrap();
        assert!(vault.vault_path().exists());
        #[cfg(not(windows))]
        {
            let key_path = dir.join(KEY_FILE);
            assert!(key_path.exists());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&key_path).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600);
            }
        }
        let loaded = vault.load().unwrap();
        assert_eq!(loaded, data);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn berkas_rusak_gagal_bersih_tanpa_mengubah_asli() {
        let dir = temp_dir("rusak");
        let vault = Vault::open(&dir).unwrap();
        vault.save(&sample_data()).unwrap();
        let path = vault.vault_path();
        let original = std::fs::read_to_string(&path).unwrap();
        let mut env: Value = serde_json::from_str(&original).unwrap();
        env["data"] = json!(b64(&[1, 2, 3, 4]));
        let broken = env.to_string();
        std::fs::write(&path, &broken).unwrap();
        assert!(matches!(vault.load(), Err(VaultError::Corrupt(_))));
        // Berkas rusak tidak ditimpa oleh kegagalan muat.
        assert_eq!(std::fs::read_to_string(&path).unwrap(), broken);
        // Bukan JSON sama sekali juga gagal bersih.
        std::fs::write(&path, "ini bukan vault").unwrap();
        assert!(matches!(vault.load(), Err(VaultError::Corrupt(_))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kunci_hanya_tersimpan_bila_dipilih() {
        let mut data = VaultData::default();
        let api = Account::new_api("Groq", "groq", AccountKind::ApiKey, "https://api.groq.com/openai/v1");
        let id = api.id.clone();
        data.accounts.push(api);
        assert!(data.saved_api_key(&id).is_none());
        data.save_api_key(&id, "gsk_uji");
        assert_eq!(data.saved_api_key(&id), Some("gsk_uji"));
        assert!(data.account(&id).unwrap().save_api_key);
        data.remove_api_key(&id);
        assert!(data.saved_api_key(&id).is_none());
        assert!(!data.account(&id).unwrap().save_api_key);
    }

    #[cfg(not(windows))]
    #[test]
    fn dpapi_stub_di_non_windows_jelas() {
        assert!(matches!(dpapi::protect(&[1u8; 32]), Err(VaultError::KeyUnavailable(_))));
        assert!(matches!(dpapi::unprotect(&[1u8; 32]), Err(VaultError::KeyUnavailable(_))));
    }
}
