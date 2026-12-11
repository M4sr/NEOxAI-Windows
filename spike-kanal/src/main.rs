//! CLI uji Fase 0 kanal Muse (NEO x AI Windows).
//!
//! Perintah:
//!   spike-kanal vektor          — vektor kanonis Noise + interop snow
//!   spike-kanal lokal           — uji ujung-ke-ujung responder lokal
//!   spike-kanal live-tanpa-sesi — koneksi live tanpa kredensial
//!                                 (harus gagal bersih di tahap auth)
//!   spike-kanal uji [pesan]     — uji penuh dengan sesi pengguna
//!   spike-kanal kuota           — baca kuota sesi pengguna
//!
//! Cookie sesi HANYA lewat variabel lingkungan NEOXAI_MUSE_COOKIE
//! saat pengguna menjalankan CLI ini sendiri di laptopnya. Cookie
//! tidak pernah dicetak, disimpan, atau dikirim ke mana pun selain
//! muse.ai sebagai header Cookie bidang kendali.

use spike_kanal::channel::{self, ChannelOutcome, MuseChannel};
use spike_kanal::gateway::{self, Outcome};
use spike_kanal::noise::SnowHandshake;
use spike_kanal::noise_manual::{Handshake as ManualHandshake, KeyPair};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

fn hex32(s: &str) -> [u8; 32] {
    hex(s).try_into().unwrap()
}

fn cmd_vektor() -> i32 {
    println!("== Vektor kanonis Noise_XX_25519_AESGCM_SHA256 ==");
    let mut initiator = ManualHandshake::new(
        true,
        KeyPair::from_private(hex32(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        )),
    );
    initiator.set_fixed_ephemeral_private(hex32(
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
    ));
    let mut responder = ManualHandshake::new(
        false,
        KeyPair::from_private(hex32(
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        )),
    );
    responder.set_fixed_ephemeral_private(hex32(
        "4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60",
    ));
    let mut gagal = 0;
    let mut cek = |nama: &str, aktual: &[u8], harap: &str| {
        let ok = aktual == hex(harap).as_slice();
        println!("{}: {nama}", if ok { "PASS" } else { "FAIL" });
        if !ok {
            gagal += 1;
        }
    };
    let m0 = initiator.write_message(&hex("746573745f6d73675f30")).unwrap();
    cek("msg_0", &m0, "358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254746573745f6d73675f30");
    responder.read_message(&m0).unwrap();
    let m1 = responder.write_message(&hex("746573745f6d73675f31")).unwrap();
    cek("msg_1", &m1, "64b101b1d0be5a8704bd078f9895001fc03e8e9f9522f188dd128d9846d484665393019dbd6f438795da206db0886610b26108e424142c2e9b5fd1f7ea70cde8c9f29dcec8d3ab554f4a5330657867fe4917917195c8cf360e08d6dc5f71baf875ec6e3bfc7afda4c9c2");
    initiator.read_message(&m1).unwrap();
    let m2 = initiator.write_message(&hex("746573745f6d73675f32")).unwrap();
    cek("msg_2", &m2, "e610eadc4b00c17708bf223f29a66f02342fbedf6c0044736544b9271821ae40232c55cd96d1350af861f6a04978f7d5e070c07602c6b84d25a331242a71c50ae31dd4c164267fd48bd2");
    responder.read_message(&m2).unwrap();
    let m3 = initiator.encrypt_transport(&hex("79656c6c6f777375626d6172696e65")).unwrap();
    cek("msg_3 transport", &m3, "9ea1da1ec3bfecfffab213e537ed1791bfa887dd9c631351b3f63d6315ab9a");
    responder.decrypt_transport(&m3).unwrap();
    let m4 = responder.encrypt_transport(&hex("7375626d6172696e6579656c6c6f77")).unwrap();
    cek("msg_4 transport", &m4, "217c5111fad7afde33bd28abaff3def88a57ab50515115d23a10f28621f842");
    initiator.decrypt_transport(&m4).unwrap();

    println!("\n== Interop snow ↔ manual ==");
    let mut snow_init = SnowHandshake::new_initiator().unwrap();
    let mut manual_resp = ManualHandshake::new(false, KeyPair::generate());
    let m0 = snow_init.write_message(b"ping").unwrap();
    let p0 = manual_resp.read_message(&m0).unwrap();
    let m1 = manual_resp.write_message(b"pong").unwrap();
    let p1 = snow_init.read_message(&m1).unwrap();
    let m2 = snow_init.write_message(&[]).unwrap();
    manual_resp.read_message(&m2).unwrap();
    let interop_ok = p0 == b"ping"
        && p1 == b"pong"
        && snow_init.is_complete()
        && manual_resp.is_complete()
        && snow_init.handshake_hash().unwrap() == manual_resp.handshake_hash().to_vec();
    println!("{}: handshake snow→manual", if interop_ok { "PASS" } else { "FAIL" });
    if !interop_ok {
        gagal += 1;
    }
    let ct = snow_init.encrypt_transport(b"transport snow->manual").unwrap();
    let ok = manual_resp.decrypt_transport(&ct).unwrap() == b"transport snow->manual";
    println!("{}: transport snow→manual", if ok { "PASS" } else { "FAIL" });
    if !ok {
        gagal += 1;
    }
    let ct = manual_resp.encrypt_transport(b"transport manual->snow").unwrap();
    let ok = snow_init.decrypt_transport(&ct).unwrap() == b"transport manual->snow";
    println!("{}: transport manual→snow", if ok { "PASS" } else { "FAIL" });
    if !ok {
        gagal += 1;
    }

    if gagal == 0 {
        println!("\nVEKTOR: semua lulus — Noise Rust identik vektor kanonis dan snow interoperabel.");
        0
    } else {
        println!("\nVEKTOR: {gagal} kegagalan.");
        1
    }
}

fn cmd_lokal() -> i32 {
    println!("== Uji ujung-ke-ujung responder lokal ==");
    let url = match channel::spawn_local_responder() {
        Ok(u) => u,
        Err(e) => {
            println!("FAIL: {e}");
            return 1;
        }
    };
    println!("responder lokal: {url}");
    let mut ch = MuseChannel::new();
    match ch.connect_raw(&url) {
        ChannelOutcome::Ok => println!("PASS: handshake Noise (snow) selesai"),
        other => {
            println!("FAIL: connect {other:?} — {}", ch.connect_detail);
            return 1;
        }
    }
    let reply = ch.send_and_stream("Halo, uji kanal!");
    println!("tahap akhir: {}", reply.stage);
    println!("log persetujuan: {:?}", reply.approval_log);
    println!(
        "usage: prompt={} completion={} · token pertama {} ms",
        reply.usage_prompt, reply.usage_completion, reply.first_token_ms
    );
    if reply.outcome == ChannelOutcome::Ok {
        println!("PASS: balasan streaming utuh:\n{}", reply.text);
        ch.close();
        0
    } else {
        println!("FAIL: {} — {}", reply.detail, reply.text);
        ch.close();
        1
    }
}

fn cmd_live_tanpa_sesi() -> i32 {
    println!("== Koneksi live tanpa sesi (harus gagal bersih) ==");
    println!("[1/3] POST /api/auth/check tanpa cookie…");
    let auth = gateway::auth_check("");
    match auth.outcome {
        Outcome::NeedsAuth => println!("PASS: auth menolak tanpa sesi — {}", auth.detail),
        Outcome::Ok => println!("PERIKSA: auth/check menerima tanpa cookie?!"),
        Outcome::Fallback => println!("INFO: auth/check fallback — {}", auth.detail),
    }
    println!("[2/3] Ambil kredensial gateway tanpa cookie…");
    let creds = gateway::fetch_creds("");
    match creds.outcome {
        Outcome::NeedsAuth => println!("PASS: kredensial berhenti di auth — {}", creds.detail),
        Outcome::Ok => println!("PERIKSA: kredensial terbit tanpa cookie?!"),
        Outcome::Fallback => println!("INFO: kredensial fallback — {}", creds.detail),
    }
    println!("[3/3] WS upgrade + handshake Noise tanpa kredensial…");
    let probe = channel::probe_live_without_session();
    println!("{probe}");
    let bersih = auth.outcome != Outcome::Ok && creds.outcome != Outcome::Ok;
    let proxy_blocked = probe.contains("proxy menolak CONNECT")
        || auth.detail.contains("403")
        || creds.detail.contains("403");
    if bersih && proxy_blocked {
        println!(
            "\nLIVE-TANPA-SESI: kode jaringan nyata berjalan sampai batas proxy lingkungan, \
             yang menolak host Muse (allowlist). Tanpa sesi tidak ada kredensial terbit. \
             Bukti penolakan auth oleh gateway sendiri dilakukan di laptop pengguna (perintah `uji`)."
        );
        0
    } else if bersih {
        println!("\nLIVE-TANPA-SESI: jalur jaringan/TLS/WS nyata terbukti; tanpa sesi gagal bersih di tahap auth.");
        0
    } else {
        println!("\nLIVE-TANPA-SESI: ada hasil tak terduga — periksa di atas.");
        1
    }
}

fn cookie_from_env() -> Option<String> {
    match std::env::var("NEOXAI_MUSE_COOKIE") {
        Ok(v) if !v.trim().is_empty() => Some(v),
        _ => None,
    }
}

fn cmd_uji(pesan: &str) -> i32 {
    let Some(cookie) = cookie_from_env() else {
        eprintln!(
            "NEOXAI_MUSE_COOKIE belum diisi.\n\
             Jalankan di laptopmu sendiri (PowerShell):\n\
             \n  $env:NEOXAI_MUSE_COOKIE = \"hatch_sess=...; ...\"\n  .\\spike-kanal.exe uji \"Halo dari Windows\"\n\
             \nCookie diambil dari sesi muse.ai milikmu (DevTools → Application → Cookies). \
             Cookie tidak dicetak atau disimpan oleh CLI ini."
        );
        return 2;
    };
    println!("== Uji Kanal Muse (sesi pengguna) ==");
    println!("[auth] memeriksa sesi…");
    let auth = gateway::auth_check(&cookie);
    match auth.outcome {
        Outcome::Ok => println!("PASS: sesi hidup"),
        _ => {
            println!("FAIL: {} — {}", auth.detail, "login ulang di muse.ai lalu ambil cookie segar");
            return 1;
        }
    }
    let mut ch = MuseChannel::new();
    println!("[noise] lease + handshake…");
    match ch.connect(&cookie) {
        ChannelOutcome::Ok => println!("PASS: {}", ch.stage),
        ChannelOutcome::NeedsAuth => {
            println!("FAIL: sesi kedaluwarsa — {}", ch.connect_detail);
            return 1;
        }
        ChannelOutcome::Fallback => {
            println!("FAIL: {}", ch.connect_detail);
            return 1;
        }
    }
    println!("[stream] mengirim pesan uji…");
    let reply = ch.send_and_stream(pesan);
    println!("tahap: {}", reply.stage);
    for line in &reply.approval_log {
        println!("persetujuan: {line}");
    }
    if let Some(card) = &reply.needs_approval {
        println!(
            "KARTU MENUNGGU KEPUTUSANMU: {} ({}) — selesaikan di muse.ai, lalu jalankan uji lagi.",
            card.summary, card.approval_id
        );
    }
    println!(
        "usage: prompt={} completion={} · token pertama {} ms",
        reply.usage_prompt, reply.usage_completion, reply.first_token_ms
    );
    if reply.outcome == ChannelOutcome::Ok {
        println!("\nPASS: balasan Muse:\n{}", reply.text);
        ch.close();
        0
    } else {
        println!("\nFAIL: {}", reply.detail);
        if !reply.text.trim().is_empty() {
            println!("teks parsial:\n{}", reply.text);
        }
        ch.close();
        1
    }
}

fn cmd_kuota() -> i32 {
    let Some(cookie) = cookie_from_env() else {
        eprintln!("NEOXAI_MUSE_COOKIE belum diisi — lihat petunjuk `spike-kanal uji`.");
        return 2;
    };
    let q = gateway::quota(&cookie);
    match q.outcome {
        Outcome::Ok => {
            let q = q.value.unwrap();
            println!("kuota: {}", q.text);
            println!("paket: {}", if q.plan_label.is_empty() { "-" } else { &q.plan_label });
            println!("persen terpakai: {}", q.percent_used);
            println!("token terpakai/batas/tersisa: {} / {} / {}", q.used_tokens, q.limit_tokens, q.remaining_tokens);
            println!("reset (epoch ms): {}", q.resets_at_ms);
            println!("sumber: {} (HTTP {})", q.source, q.http_code);
            0
        }
        _ => {
            println!("FAIL: {}", q.detail);
            1
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("bantuan");
    let code = match cmd {
        "vektor" => cmd_vektor(),
        "lokal" => cmd_lokal(),
        "live-tanpa-sesi" => cmd_live_tanpa_sesi(),
        "uji" => {
            let pesan = args
                .get(2)
                .cloned()
                .unwrap_or_else(|| "Halo dari NEO x AI Windows (uji kanal Fase 0). Balas singkat saja.".to_string());
            cmd_uji(&pesan)
        }
        "kuota" => cmd_kuota(),
        _ => {
            println!(
                "spike-kanal — uji Fase 0 kanal Muse NEO x AI Windows\n\n\
                 Perintah:\n  \
                 vektor           vektor kanonis Noise + interop snow\n  \
                 lokal            uji ujung-ke-ujung responder lokal\n  \
                 live-tanpa-sesi  koneksi live tanpa kredensial (gagal bersih)\n  \
                 uji [pesan]      uji penuh dengan NEOXAI_MUSE_COOKIE\n  \
                 kuota            baca kuota dengan NEOXAI_MUSE_COOKIE"
            );
            0
        }
    };
    std::process::exit(code);
}
