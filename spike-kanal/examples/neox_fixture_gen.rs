//! Hasilkan fixture `.neox` dari sisi Rust untuk uji silang dengan
//! JCE Java (`tests/fixtures-neox/NeoxFixture.java`).
//!
//! Jalankan dari folder `spike-kanal`:
//!   cargo run --example neox_fixture_gen
//!
//! Menulis `rust-password.neox`, `rust-password-nonascii.neox`, dan
//! `rust-session.neox` ke `tests/fixtures-neox/` dengan salt/IV/waktu
//! tetap. Sandi dummy uji, sama dengan yang dipakai NeoxFixture.java.

use spike_kanal::neox::{
    encrypt_with_password_fixed, encrypt_with_session_key_fixed,
};
use serde_json::json;

fn main() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures-neox");
    let meta = json!({"accounts": 3, "groups": 1, "cookies": 2});
    let salt: Vec<u8> = (0x10u8..0x20).collect();
    let iv: Vec<u8> = (0xB0u8..0xBC).collect();
    let created_at: i64 = 1_734_000_000_000;

    let pw = encrypt_with_password_fixed(
        "{\"snapshot\":\"dari-rust\",\"accounts\":3}",
        "sandi-uji-123",
        &meta,
        "1.47.26",
        &salt,
        &iv,
        created_at,
    )
    .expect("enkripsi fixture password");
    std::fs::write(format!("{dir}/rust-password.neox"), format!("{pw}\n")).unwrap();
    println!("GEN-OK rust-password.neox");

    let pw_nonascii = encrypt_with_password_fixed(
        "{\"snapshot\":\"rust-non-ascii-\u{e9}\u{1f600}\"}",
        "caf\u{e9}-\u{1f600}-uji",
        &meta,
        "1.47.26",
        &salt,
        &iv,
        created_at,
    )
    .expect("enkripsi fixture password non-ascii");
    std::fs::write(
        format!("{dir}/rust-password-nonascii.neox"),
        format!("{pw_nonascii}\n"),
    )
    .unwrap();
    println!("GEN-OK rust-password-nonascii.neox");

    let key: Vec<u8> = (0u8..32).collect();
    let session = encrypt_with_session_key_fixed(
        "{\"snapshot\":\"rust-session\"}",
        &key,
        &meta,
        "1.47.26",
        &iv,
        created_at,
    )
    .expect("enkripsi fixture session");
    std::fs::write(format!("{dir}/rust-session.neox"), format!("{session}\n")).unwrap();
    println!("GEN-OK rust-session.neox");
}
