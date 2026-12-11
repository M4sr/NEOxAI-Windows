# NEO x AI Windows

Versi Windows (Tauri 2) dari NEO x AI — manajer multi-akun AI dengan
Grup AI. Rencana: `NEOxAI-Windows-Rencana.md` (folder goals NEO x AI).

## Struktur

- `spike-kanal/` — crate Rust kanal protokol Muse (Fase 0, gerbang
  kelayakan) + CLI uji. Lihat `spike-kanal/README.md`.
- `neox-core/` — inti Fase 1: akun & katalog layanan, preset API/CLI
  Agent, chat OpenAI-compatible streaming, vault terenkripsi (DPAPI
  di Windows), ekstraksi dokumen, sysinfo, kuota, impor/ekspor
  `.neox`, i18n ID/EN/AR/JA.
- `src-tauri/` — shell Tauri 2 Fase 1: commands di
  `src/commands.rs`, adaptor tipis ke `neox-core` di
  `src/core_adapter.rs` (installer NSIS per-user, WebView2
  downloadBootstrapper; updater mati sampai Fase 4).
- `src/` — frontend satu berkas (UI 3 kolom, tema terang/gelap,
  mode demo bila dibuka di browser biasa).
- `renders/` — render periksa UI mode demo (1280/900, chat,
  persetujuan, gelap, RTL Arab).
- `.github/workflows/windows.yml` — CI Windows: tes workspace, exe
  uji, installer NSIS. Hanya membangun artefak; publikasi rilis
  tetap manual oleh pemilik.

## Fase

0. Spike kanal Muse (crate ini) — gerbang: lulus di laptop pemilik
   sebelum UI ditulis.
1. Shell + akun + Chat AI + impor backup .neox — **dibangun**
   (menunggu verifikasi WebView2/DPAPI di Windows asli).
2. Grup AI (Komandan, routing kuota, persetujuan per kategori).
3. Proxy langganan.
4. Jaringan Muse lintas perangkat + installer publik.
