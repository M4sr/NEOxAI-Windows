//! Kompatibilitas berkas backup `.neox` Android ↔ Rust (Fase 1 Windows).
//!
//! Port setia `BackupCrypto.java` (NEO x AI Android v1.47.26):
//! amplop JSON `magic="NEOXAI-BACKUP"`, `format=1`, dua varian:
//! - `password`: kunci AES-256 dari PBKDF2 (salt acak 16 byte;
//!   PBKDF2WithHmacSHA256 210.000 iterasi, fallback lama
//!   PBKDF2WithHmacSHA1 630.000 tercatat di amplop).
//! - `session`: kunci AES-256 acak sekali-pakai (QR sinkron LAN/relay).
//!
//! Isi selalu AES-256-GCM (IV 12 byte, tag 128 bit) + SHA-256 plaintext
//! hex untuk verifikasi integritas. Base64 standar ber-padding, tanpa
//! wrap (Android `Base64.NO_WRAP`).
//!
//! ## Konversi sandi ke byte (temuan penting)
//!
//! Premis awal "byte rendah tiap char UTF-16" **tidak** berlaku pada
//! provider modern. Bukti empiris (JDK 17 SunJCE, `SecretKeyFactory`
//! PBKDF2WithHmacSHA256/SHA1): sandi dikonversi ke byte dengan
//! **UTF-8** — cocok persis untuk `é` (U+00E9), `Ā` (U+0100), dan emoji
//! pasangan surrogate. Provider Android modern (Conscrypt, API 26+
//! untuk SHA256) berperilaku sama; varian `...And8Bit` di Android ada
//! justru karena varian polosnya bukan truncasi 8-bit.
//!
//! Pengecualian warisan: Android API 24–25 (minSdk NEO x AI) tidak punya
//! PBKDF2WithHmacSHA256, sehingga `BackupCrypto` jatuh ke
//! PBKDF2WithHmacSHA1 dari provider BouncyCastle lama yang memotong
//! tiap char ke byte rendahnya (PKCS#5 klasik). Agar backup dari
//! perangkat lama itu tetap terbuka, dekripsi di sini mencoba UTF-8
//! dulu lalu — hanya bila tag GCM gagal — konversi byte-rendah
//! per unit UTF-16. Tag GCM membuat tebakan salah mustahil lolos,
//! jadi fallback ini tidak melemahkan keamanan. Enkripsi selalu
//! menulis SHA256 + UTF-8 seperti Android modern.
//!
//! Batas surrogate: Rust `&str` selalu UTF-8 valid sehingga unit
//! UTF-16-nya selalu berpasangan rapi; Java `char[]` dari kolom teks
//! UI juga demikian. Surrogate tak berpasangan tidak dapat dinyatakan
//! di Rust dan tidak muncul dari UI Android.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use hmac::Hmac;
use rand::RngCore;
use serde_json::{json, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256};

pub const MAGIC: &str = "NEOXAI-BACKUP";
pub const FORMAT: i64 = 1;
pub const KIND_PASSWORD: &str = "password";
pub const KIND_SESSION: &str = "session";

pub const KDF_SHA256: &str = "PBKDF2WithHmacSHA256";
pub const KDF_SHA1: &str = "PBKDF2WithHmacSHA1";
pub const PBKDF2_ITERATIONS_SHA256: u32 = 210_000;
pub const PBKDF2_ITERATIONS_SHA1: u32 = 630_000;

const SALT_BYTES: usize = 16;
const IV_BYTES: usize = 12;
const KEY_BYTES: usize = 32;
/// Batas aman iterasi saat membaca amplop asing (amplop sah: 210k/630k).
/// Android tidak punya batas ini; batas hanya menolak amplop jahat yang
/// akan membuat dekripsi menggantung, tanpa mengubah amplop sah apa pun.
const MAX_ITERATIONS: u32 = 10_000_000;

/// Galat `.neox`, dibedakan seperti Android:
/// `BadPassword` = sandi/kunci salah atau data rusak (gagal bersih),
/// `BadFormat` = amplop tidak dikenal / format tidak didukung.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NeoxError {
    BadPassword(String),
    BadFormat(String),
}

impl fmt::Display for NeoxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NeoxError::BadPassword(m) | NeoxError::BadFormat(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for NeoxError {}

type Result<T> = std::result::Result<T, NeoxError>;

fn bad_password(msg: &str) -> NeoxError {
    NeoxError::BadPassword(msg.to_string())
}

fn bad_format(msg: &str) -> NeoxError {
    NeoxError::BadFormat(msg.to_string())
}

/// Metadata amplop yang terbaca tanpa sandi (pratinjau impor).
#[derive(Debug, Clone, PartialEq)]
pub struct NeoxMeta {
    pub format: i64,
    pub kind: String,
    pub created_at: i64,
    pub app_version: String,
    /// Hitungan per kategori dari bidang `meta` amplop (bukan rahasia).
    pub counts: Value,
}

// ------------------------------------------------------------------ util

fn b64(data: &[u8]) -> String {
    STANDARD.encode(data)
}

fn unb64(s: &str) -> Option<Vec<u8>> {
    STANDARD.decode(s).ok()
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut buf);
    buf
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn wipe(data: &mut [u8]) {
    data.fill(0);
}

/// Konversi warisan BouncyCastle lama: byte rendah tiap unit UTF-16.
/// Hanya dipakai sebagai fallback dekripsi (lihat catatan modul).
fn password_bytes_legacy(password: &str) -> Vec<u8> {
    password.encode_utf16().map(|u| (u & 0xFF) as u8).collect()
}

fn derive_key(password_bytes: &[u8], salt: &[u8], algo: &str, iterations: u32) -> Result<[u8; KEY_BYTES]> {
    if iterations == 0 || iterations > MAX_ITERATIONS {
        return Err(bad_password("Kata sandi salah atau berkas rusak"));
    }
    let mut key = [0u8; KEY_BYTES];
    let res = match algo {
        KDF_SHA256 => pbkdf2::pbkdf2::<Hmac<Sha256>>(password_bytes, salt, iterations, &mut key),
        KDF_SHA1 => pbkdf2::pbkdf2::<Hmac<Sha1>>(password_bytes, salt, iterations, &mut key),
        _ => return Err(bad_password("Kata sandi salah atau berkas rusak")),
    };
    match res {
        Ok(()) => Ok(key),
        Err(_) => Err(bad_password("Kata sandi salah atau berkas rusak")),
    }
}

// --------------------------------------------------------------- amplop

fn parse_envelope(envelope: &str) -> Result<Value> {
    let env: Value = serde_json::from_str(envelope)
        .map_err(|_| bad_format("Berkas backup tidak terbaca"))?;
    if env.get("magic").and_then(Value::as_str) != Some(MAGIC) {
        return Err(bad_format("Berkas bukan backup NEO x AI"));
    }
    let format = env.get("format").and_then(Value::as_i64).unwrap_or(0);
    if !(1..=FORMAT).contains(&format) {
        return Err(bad_format(&format!("Format backup tidak didukung: {format}")));
    }
    Ok(env)
}

/// Metadata amplop tanpa kata sandi: tanggal, versi asal, hitungan.
pub fn parse_meta(envelope: &str) -> Result<NeoxMeta> {
    let env = parse_envelope(envelope)?;
    Ok(NeoxMeta {
        format: env.get("format").and_then(Value::as_i64).unwrap_or(0),
        kind: env
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        created_at: env.get("createdAt").and_then(Value::as_i64).unwrap_or(0),
        app_version: env
            .get("appVersion")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        counts: env.get("meta").cloned().unwrap_or_else(|| json!({})),
    })
}

fn build_envelope(
    plaintext: &str,
    key: &[u8],
    kind: &str,
    kdf: Option<Value>,
    meta: &Value,
    app_version: &str,
    iv: &[u8],
    created_at: i64,
) -> Result<String> {
    if key.len() != KEY_BYTES {
        return Err(bad_format("Kunci sesi tidak valid"));
    }
    if iv.len() != IV_BYTES {
        return Err(bad_format("IV tidak valid"));
    }
    let plain = plaintext.as_bytes();
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| bad_format("Kunci sesi tidak valid"))?;
    let data = cipher
        .encrypt(Nonce::from_slice(iv), plain)
        .map_err(|_| bad_password("Dekripsi gagal"))?;
    let mut env = json!({
        "magic": MAGIC,
        "format": FORMAT,
        "kind": kind,
        "createdAt": created_at,
        "appVersion": app_version,
        "iv": b64(iv),
        "sha256": sha256_hex(plain),
        "meta": meta,
        "data": b64(&data),
    });
    if let Some(kdf) = kdf {
        env["kdf"] = kdf;
    }
    Ok(env.to_string())
}

fn decrypt_envelope(env: &Value, key: &[u8]) -> Result<String> {
    let fail = || bad_password("Dekripsi gagal");
    let iv = env
        .get("iv")
        .and_then(Value::as_str)
        .and_then(unb64)
        .ok_or_else(fail)?;
    let data = env
        .get("data")
        .and_then(Value::as_str)
        .and_then(unb64)
        .ok_or_else(fail)?;
    if iv.len() != IV_BYTES || key.len() != KEY_BYTES {
        return Err(fail());
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| fail())?;
    let plain = cipher
        .decrypt(Nonce::from_slice(&iv), data.as_slice())
        .map_err(|_| fail())?;
    let expected = env.get("sha256").and_then(Value::as_str).unwrap_or("");
    if !expected.is_empty() && expected != sha256_hex(&plain) {
        return Err(bad_password("Checksum tidak cocok"));
    }
    // Android `new String(plain, UTF_8)` mengganti byte rusak; cerminkan.
    Ok(String::from_utf8_lossy(&plain).into_owned())
}

// ------------------------------------------------------------ kata sandi

/// Enkripsi plaintext snapshot menjadi amplop `.neox` ber-kata sandi.
/// `meta` berisi hitungan per kategori (bukan rahasia) untuk pratinjau
/// impor sebelum kata sandi dimasukkan.
pub fn encrypt_with_password(
    plaintext: &str,
    password: &str,
    meta: &Value,
    app_version: &str,
) -> Result<String> {
    let salt = random_bytes(SALT_BYTES);
    let iv = random_bytes(IV_BYTES);
    encrypt_with_password_fixed(plaintext, password, meta, app_version, &salt, &iv, now_millis())
}

/// Varian deterministik (salt/IV/waktu tetap) untuk fixture uji silang.
/// Produksi memakai [`encrypt_with_password`] yang mengacak salt & IV.
pub fn encrypt_with_password_fixed(
    plaintext: &str,
    password: &str,
    meta: &Value,
    app_version: &str,
    salt: &[u8],
    iv: &[u8],
    created_at: i64,
) -> Result<String> {
    let mut key = derive_key(password.as_bytes(), salt, KDF_SHA256, PBKDF2_ITERATIONS_SHA256)?;
    let kdf = json!({
        "algo": KDF_SHA256,
        "iterations": PBKDF2_ITERATIONS_SHA256,
        "salt": b64(salt),
    });
    let out = build_envelope(plaintext, &key, KIND_PASSWORD, Some(kdf), meta, app_version, iv, created_at);
    wipe(&mut key);
    out
}

/// Dekripsi amplop ber-kata sandi. Sandi salah gagal bersih tanpa
/// mengubah apa pun. Mencoba UTF-8 dulu, lalu fallback warisan
/// byte-rendah untuk backup Android API 24–25 (lihat catatan modul).
pub fn decrypt_with_password(envelope: &str, password: &str) -> Result<String> {
    let env = parse_envelope(envelope)?;
    if env.get("kind").and_then(Value::as_str) != Some(KIND_PASSWORD) {
        return Err(bad_format("Bukan backup ber-kata sandi"));
    }
    let kdf = env
        .get("kdf")
        .ok_or_else(|| bad_password("Kata sandi salah atau berkas rusak"))?;
    let algo = kdf
        .get("algo")
        .and_then(Value::as_str)
        .ok_or_else(|| bad_password("Kata sandi salah atau berkas rusak"))?;
    let iterations = kdf
        .get("iterations")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| bad_password("Kata sandi salah atau berkas rusak"))?;
    let salt = kdf
        .get("salt")
        .and_then(Value::as_str)
        .and_then(unb64)
        .ok_or_else(|| bad_password("Kata sandi salah atau berkas rusak"))?;

    // Jalur utama: UTF-8 (Android API 26+ / SunJCE).
    let mut key = derive_key(password.as_bytes(), &salt, algo, iterations)?;
    let primary = decrypt_envelope(&env, &key);
    wipe(&mut key);
    let primary_err = match primary {
        Ok(plain) => return Ok(plain),
        Err(e) => e,
    };
    // Checksum tidak cocok berarti tag GCM lolos (kunci benar) tetapi
    // isi tidak sesuai checksum: definitif, kembalikan apa adanya
    // seperti Android, tanpa mencoba fallback.
    if primary_err.to_string() == "Checksum tidak cocok" {
        return Err(primary_err);
    }
    // Fallback warisan: byte rendah per unit UTF-16 (BC lama, API 24–25).
    // Hanya berbeda dari UTF-8 bila sandi non-ASCII; tag GCM menjaga
    // agar sandi salah tetap gagal bersih di kedua jalur.
    let legacy_bytes = password_bytes_legacy(password);
    if legacy_bytes != password.as_bytes() {
        let mut legacy_key = derive_key(&legacy_bytes, &salt, algo, iterations)?;
        let legacy = decrypt_envelope(&env, &legacy_key);
        wipe(&mut legacy_key);
        if legacy.is_ok() {
            return legacy;
        }
    }
    Err(primary_err)
}

// ------------------------------------------------------------ kunci sesi

/// Enkripsi dengan kunci sesi acak 32 byte (LAN/relay); kunci tinggal
/// di QR/kode sinkron pada perangkat pengguna.
pub fn encrypt_with_session_key(
    plaintext: &str,
    session_key: &[u8],
    meta: &Value,
    app_version: &str,
) -> Result<String> {
    let iv = random_bytes(IV_BYTES);
    encrypt_with_session_key_fixed(plaintext, session_key, meta, app_version, &iv, now_millis())
}

/// Varian deterministik untuk fixture uji silang.
pub fn encrypt_with_session_key_fixed(
    plaintext: &str,
    session_key: &[u8],
    meta: &Value,
    app_version: &str,
    iv: &[u8],
    created_at: i64,
) -> Result<String> {
    build_envelope(plaintext, session_key, KIND_SESSION, None, meta, app_version, iv, created_at)
}

/// Dekripsi payload sinkron sesi.
pub fn decrypt_with_session_key(envelope: &str, session_key: &[u8]) -> Result<String> {
    let env = parse_envelope(envelope)?;
    if env.get("kind").and_then(Value::as_str) != Some(KIND_SESSION) {
        return Err(bad_format("Bukan payload sinkron sesi"));
    }
    decrypt_envelope(&env, session_key)
        .map_err(|_| bad_password("Kunci sinkron salah atau data rusak"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const META: &str = r#"{"accounts":3,"groups":1,"cookies":2}"#;

    fn meta() -> Value {
        serde_json::from_str(META).unwrap()
    }

    #[test]
    fn roundtrip_password() {
        let env = encrypt_with_password("{\"halo\":\"dunia\"}", "sandi-uji-123", &meta(), "1.47.26").unwrap();
        let out = decrypt_with_password(&env, "sandi-uji-123").unwrap();
        assert_eq!(out, "{\"halo\":\"dunia\"}");
    }

    #[test]
    fn roundtrip_password_plaintext_unicode_dan_kosong() {
        let env = encrypt_with_password("halo \u{1f600} é", "sandi", &meta(), "1.47.26").unwrap();
        assert_eq!(decrypt_with_password(&env, "sandi").unwrap(), "halo \u{1f600} é");
        let env = encrypt_with_password("", "sandi", &meta(), "1.47.26").unwrap();
        assert_eq!(decrypt_with_password(&env, "sandi").unwrap(), "");
    }

    #[test]
    fn sandi_salah_gagal_bersih() {
        let env = encrypt_with_password("rahasia-uji", "sandi-benar", &meta(), "1.47.26").unwrap();
        let err = decrypt_with_password(&env, "sandi-salah").unwrap_err();
        assert!(matches!(err, NeoxError::BadPassword(_)), "{err:?}");
    }

    #[test]
    fn checksum_rusak_ditolak() {
        let env = encrypt_with_password("isi-uji", "sandi", &meta(), "1.47.26").unwrap();
        let mut v: Value = serde_json::from_str(&env).unwrap();
        v["sha256"] = json!("0000000000000000000000000000000000000000000000000000000000000000");
        let err = decrypt_with_password(&v.to_string(), "sandi").unwrap_err();
        assert!(matches!(err, NeoxError::BadPassword(_)), "{err:?}");
        assert!(err.to_string().contains("Checksum"));
    }

    #[test]
    fn data_rusak_ditolak() {
        let env = encrypt_with_password("isi-uji", "sandi", &meta(), "1.47.26").unwrap();
        let mut v: Value = serde_json::from_str(&env).unwrap();
        let data = v["data"].as_str().unwrap().to_string();
        let mut bytes = unb64(&data).unwrap();
        bytes[0] ^= 0xFF;
        v["data"] = json!(b64(&bytes));
        let err = decrypt_with_password(&v.to_string(), "sandi").unwrap_err();
        assert!(matches!(err, NeoxError::BadPassword(_)), "{err:?}");
    }

    #[test]
    fn magic_dan_format_salah_ditolak() {
        let err = decrypt_with_password("bukan json", "sandi").unwrap_err();
        assert!(matches!(err, NeoxError::BadFormat(_)), "{err:?}");

        let env = encrypt_with_password("isi", "sandi", &meta(), "1.47.26").unwrap();
        let mut v: Value = serde_json::from_str(&env).unwrap();
        v["magic"] = json!("BUKAN-NEOX");
        assert!(matches!(
            decrypt_with_password(&v.to_string(), "sandi").unwrap_err(),
            NeoxError::BadFormat(_)
        ));
        v["magic"] = json!(MAGIC);
        v["format"] = json!(2);
        assert!(matches!(
            decrypt_with_password(&v.to_string(), "sandi").unwrap_err(),
            NeoxError::BadFormat(_)
        ));
        v["format"] = json!(0);
        assert!(matches!(
            parse_meta(&v.to_string()).unwrap_err(),
            NeoxError::BadFormat(_)
        ));
    }

    #[test]
    fn jenis_amplop_salah_ditolak() {
        let key = [7u8; 32];
        let session_env = encrypt_with_session_key("isi", &key, &meta(), "1.47.26").unwrap();
        assert!(matches!(
            decrypt_with_password(&session_env, "sandi").unwrap_err(),
            NeoxError::BadFormat(_)
        ));
        let pw_env = encrypt_with_password("isi", "sandi", &meta(), "1.47.26").unwrap();
        assert!(matches!(
            decrypt_with_session_key(&pw_env, &key).unwrap_err(),
            NeoxError::BadFormat(_)
        ));
    }

    #[test]
    fn meta_terbaca_tanpa_sandi() {
        let env = encrypt_with_password_fixed(
            "isi",
            "sandi",
            &meta(),
            "1.47.26",
            &[0x10; 16],
            &[0xB0; 12],
            1_734_000_000_000,
        )
        .unwrap();
        let m = parse_meta(&env).unwrap();
        assert_eq!(m.format, 1);
        assert_eq!(m.kind, "password");
        assert_eq!(m.created_at, 1_734_000_000_000);
        assert_eq!(m.app_version, "1.47.26");
        assert_eq!(m.counts["accounts"], 3);
        assert_eq!(m.counts["groups"], 1);
    }

    #[test]
    fn amplop_mencatat_kdf_sha256_210k() {
        let env = encrypt_with_password("isi", "sandi", &meta(), "1.47.26").unwrap();
        let v: Value = serde_json::from_str(&env).unwrap();
        assert_eq!(v["kdf"]["algo"], KDF_SHA256);
        assert_eq!(v["kdf"]["iterations"], PBKDF2_ITERATIONS_SHA256);
        assert_eq!(unb64(v["kdf"]["salt"].as_str().unwrap()).unwrap().len(), 16);
        assert_eq!(unb64(v["iv"].as_str().unwrap()).unwrap().len(), 12);
    }

    #[test]
    fn roundtrip_session_key() {
        let key: Vec<u8> = (0u8..32).collect();
        let env = encrypt_with_session_key("payload-sinkron", &key, &meta(), "1.47.26").unwrap();
        assert_eq!(decrypt_with_session_key(&env, &key).unwrap(), "payload-sinkron");
        let wrong = [9u8; 32];
        assert!(matches!(
            decrypt_with_session_key(&env, &wrong).unwrap_err(),
            NeoxError::BadPassword(_)
        ));
    }

    #[test]
    fn sandi_non_ascii_roundtrip() {
        let pw = "caf\u{e9}-\u{1f600}-uji";
        let env = encrypt_with_password("isi-non-ascii", pw, &meta(), "1.47.26").unwrap();
        assert_eq!(decrypt_with_password(&env, pw).unwrap(), "isi-non-ascii");
        // Sandi yang hanya beda di byte tinggi harus gagal (UTF-8, bukan truncasi).
        assert!(matches!(
            decrypt_with_password(&env, "caf\u{1e9}-\u{1f600}-uji").unwrap_err(),
            NeoxError::BadPassword(_)
        ));
    }

    #[test]
    fn konversi_warisan_byte_rendah_per_unit_utf16() {
        // é = U+00E9 -> [0xE9]; Ā = U+0100 -> [0x00];
        // 😀 = U+D83D U+DE00 -> [0x3D, 0x00].
        assert_eq!(password_bytes_legacy("caf\u{e9}"), vec![b'c', b'a', b'f', 0xE9]);
        assert_eq!(password_bytes_legacy("a\u{100}b"), vec![b'a', 0x00, b'b']);
        assert_eq!(password_bytes_legacy("x\u{1f600}y"), vec![b'x', 0x3D, 0x00, b'y']);
    }

    #[test]
    fn pbkdf2_vektor_rfc6070_sha1() {
        // RFC 6070: P="password", S="salt", c=1, dkLen=20 -> 0c60c80f...
        let mut out = [0u8; 20];
        pbkdf2::pbkdf2::<Hmac<Sha1>>(b"password", b"salt", 1, &mut out).unwrap();
        let expected: [u8; 20] = [
            0x0c, 0x60, 0xc8, 0x0f, 0x96, 0x1f, 0x0e, 0x71, 0xf3, 0xa9, 0xb5, 0x24, 0xaf, 0x60,
            0x12, 0x06, 0x2f, 0xe0, 0x37, 0xa6,
        ];
        assert_eq!(out, expected);
    }

    // ---- Bukti silang: fixture dihasilkan JCE Java asli
    // (tests/fixtures-neox/NeoxFixture.java, salt/IV tetap).
    // Regenerasi: tests/fixtures-neox/run-cross-proof.sh

    #[test]
    fn fixture_java_password_terdekripsi() {
        let env = include_str!("../tests/fixtures-neox/java-password.neox");
        let out = decrypt_with_password(env.trim(), "sandi-uji-123").unwrap();
        assert_eq!(out, "{\"snapshot\":\"dari-java\",\"accounts\":3}");
    }

    #[test]
    fn fixture_java_password_non_ascii_terdekripsi() {
        let env = include_str!("../tests/fixtures-neox/java-password-nonascii.neox");
        let out = decrypt_with_password(env.trim(), "caf\u{e9}-\u{1f600}-uji").unwrap();
        assert_eq!(out, "{\"snapshot\":\"java-non-ascii-\u{e9}\u{1f600}\"}");
    }

    #[test]
    fn fixture_java_session_terdekripsi() {
        let env = include_str!("../tests/fixtures-neox/java-session.neox");
        let key: Vec<u8> = (0u8..32).collect();
        let out = decrypt_with_session_key(env.trim(), &key).unwrap();
        assert_eq!(out, "{\"snapshot\":\"java-session\"}");
    }

    #[test]
    fn fixture_java_warisan_sha1_byte_rendah_terdekripsi() {
        // Simulasi Android API 24–25: PBKDF2-HMAC-SHA1 630k dengan
        // konversi byte-rendah BouncyCastle lama, sandi non-ASCII.
        let env = include_str!("../tests/fixtures-neox/java-legacy-sha1.neox");
        let out = decrypt_with_password(env.trim(), "caf\u{e9}-uji").unwrap();
        assert_eq!(out, "{\"snapshot\":\"java-warisan-sha1\"}");
    }
}
