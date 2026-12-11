# spike-kanal — Fase 0 kanal Muse untuk NEO x AI Windows

Crate Rust yang memport kanal protokol Muse dari NEO x AI Android
(v1.47.26) ke Rust: Noise_XX_25519_AESGCM_SHA256 (snow), Protobuf
HTTP-over-Noise, bidang kendali HTTPS muse.ai (auth/check →
vm/wake → lease-vm → token → noise-notary-token, host bersama lebih
dulu), streaming NDJSON, Sentinel approvals, dan kuota RSC.

## Perintah CLI

| Perintah | Bukti |
|---|---|
| `spike-kanal vektor` | Vektor kanonis Noise identik byte-per-byte + interop snow ↔ implementasi manual |
| `spike-kanal lokal` | Ujung-ke-ujung tanpa kredensial: handshake, RPC, streaming, kartu persetujuan allow_once, kelanjutan streaming |
| `spike-kanal live-tanpa-sesi` | Koneksi live tanpa kredensial — harus gagal bersih di tahap auth |
| `spike-kanal uji [pesan]` | Uji penuh dengan sesi pengguna (cookie dari variabel lingkungan) |
| `spike-kanal kuota` | Baca kuota sesi pengguna |

## Uji dengan sesi sendiri (5 menit, di laptop Windows)

Cookie sesi **hanya** lewat variabel lingkungan saat kamu menjalankan
CLI ini sendiri. Cookie tidak pernah masuk chat, repo, atau berkas;
CLI tidak mencetak atau menyimpannya.

1. Login di https://muse.ai di browser laptopmu.
2. Buka DevTools (F12) → Application → Cookies → `https://muse.ai`
   → salin nilai cookie sesi (`hatch_sess` dan kawan-kawannya) sebagai
   satu header: `nama=nilai; nama2=nilai2`.
3. Di PowerShell, di folder berisi `spike-kanal.exe`:

```powershell
$env:NEOXAI_MUSE_COOKIE = "hatch_sess=...; ..."
.\spike-kanal.exe uji "Halo dari NEO x AI Windows"
.\spike-kanal.exe kuota
```

Hasil yang diharapkan: tahap `auth` PASS → `noise: host bersama` →
balasan Muse tercetak → usage token tampil. Kartu persetujuan
kategori terizinkan diklik `allow_once` otomatis dan tercatat;
kartu denylist (pembayaran/OTP/kata sandi/hapus data/keluar akun)
berhenti dengan pesan "menunggu keputusanmu" — selesaikan di
muse.ai lalu jalankan lagi.

Bila Windows SmartScreen memperingatkan exe belum bertanda tangan:
More info → Run anyway (exe dibangun dari source di repo ini;
SHA-256-nya tercatat di laporan Fase 0).

## Build

```powershell
cargo test -p spike-kanal
cargo build -p spike-kanal --release
```

Di belakang proxy: CLI menghormati `HTTPS_PROXY` (bidang kendali
HTTPS + tunnel CONNECT untuk WebSocket).

## Batas jujur

- Bukti live penuh (lease → Noise → balasan nyata) hanya bisa
  dilakukan dengan sesi pengguna di laptopnya — sandbox pengembangan
  tidak memegang cookie dan proxy egress-nya menolak host Muse.
- Pemulihan kirim 502/reconnect-reconcile Android belum diport
  (Fase 2); spike membuktikan jalur hidupnya.
- Koleksi media/interaktif dari event belum diport (Fase 1 UI).
