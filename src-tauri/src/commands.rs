//! Tauri commands NEO x AI Windows Fase 1.
//!
//! Semua error dikembalikan sebagai string manusiawi Bahasa
//! Indonesia. Streaming chat dikirim lewat event `chat-token`
//! (teks penuh sejauh ini), kartu persetujuan lewat `approval-card`,
//! log persetujuan lewat `approval-log`, selesai lewat `chat-done`,
//! dan perubahan data lewat `state-changed`.

use crate::core_adapter as core;
use serde::Serialize;
use spike_kanal::channel::{ChannelOutcome, MuseChannel};
use spike_kanal::gateway;
use spike_kanal::sentinel::{self, ApprovalRequest};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder};

pub struct PendingApproval {
    pub request: ApprovalRequest,
    pub partial_text: String,
}

pub struct AppState {
    pub vault_handle: core::Vault,
    pub data: Mutex<core::VaultData>,
    pub profiles_dir: PathBuf,
    pub channels: Mutex<HashMap<String, Arc<Mutex<MuseChannel>>>>,
    pub pending: Mutex<HashMap<String, PendingApproval>>,
    pub approval_log: Mutex<Vec<String>>,
    pub log_seen: Mutex<HashMap<String, usize>>,
}

impl AppState {
    fn save(&self) -> Result<(), String> {
        let data = self.data.lock().unwrap();
        core::vault_save(&self.vault_handle, &data)
    }

    fn channel_for(&self, account_id: &str) -> Arc<Mutex<MuseChannel>> {
        let mut map = self.channels.lock().unwrap();
        map.entry(account_id.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(MuseChannel::new())))
            .clone()
    }

    fn push_log(&self, app: &AppHandle, line: String) {
        self.approval_log.lock().unwrap().push(line.clone());
        let _ = app.emit("approval-log", LogEvent { line });
    }
}

// ---------- payload event ----------

#[derive(Clone, Serialize)]
struct TokenEvent {
    account_id: String,
    text: String,
}

#[derive(Clone, Serialize)]
struct DoneEvent {
    account_id: String,
    text: String,
    usage_prompt: i64,
    usage_completion: i64,
}

#[derive(Clone, Serialize)]
struct ErrorEvent {
    account_id: String,
    message: String,
}

#[derive(Clone, Serialize)]
struct ApprovalEvent {
    account_id: String,
    approval_id: String,
    summary: String,
    category: String,
    blocked: bool,
    unreadable: bool,
}

#[derive(Clone, Serialize)]
struct LogEvent {
    line: String,
}

#[derive(Clone, Serialize)]
pub struct ChatResultDto {
    pub text: String,
    pub usage_prompt: i64,
    pub usage_completion: i64,
    pub needs_approval: bool,
}

// ---------- state & akun ----------

#[tauri::command]
pub fn get_state(state: State<'_, AppState>) -> Result<core::StateDto, String> {
    let data = state.data.lock().unwrap();
    Ok(core::StateDto {
        accounts: core::accounts(&data),
        services: core::services(&data),
        presets: core::presets(),
        settings: core::settings_of(&data),
        version: env!("CARGO_PKG_VERSION").to_string(),
        approval_log: state.approval_log.lock().unwrap().clone(),
    })
}

#[tauri::command]
pub fn add_account(
    state: State<'_, AppState>,
    name: String,
    service_id: String,
    kind: String,
    base_url: Option<String>,
    api_key: Option<String>,
    model: Option<String>,
) -> Result<core::AccountDto, String> {
    let name = name.trim().to_string();
    if name.is_empty() {
        return Err("Nama akun tidak boleh kosong".to_string());
    }
    let mut data = state.data.lock().unwrap();
    let dto = if kind == "muse" || kind == "web" {
        core::account_add_web(&mut data, &name, &service_id)?
    } else {
        let base = base_url.unwrap_or_default();
        if base.trim().is_empty() {
            return Err("Alamat server (base URL) wajib diisi untuk akun API/CLI".to_string());
        }
        let base = core::validate_base(base.trim())?;
        core::account_add_api(
            &mut data,
            &name,
            &service_id,
            &kind,
            &base,
            api_key.as_deref().unwrap_or(""),
            model.as_deref().unwrap_or(""),
        )?
    };
    drop(data);
    state.save()?;
    Ok(dto)
}

#[tauri::command]
pub fn remove_account(state: State<'_, AppState>, account_id: String) -> Result<(), String> {
    {
        let mut data = state.data.lock().unwrap();
        core::account_remove(&mut data, &account_id)?;
    }
    state.channels.lock().unwrap().remove(&account_id);
    state.pending.lock().unwrap().remove(&account_id);
    state.save()
}

#[tauri::command]
pub fn set_favorite(
    state: State<'_, AppState>,
    account_id: String,
    favorite: bool,
) -> Result<(), String> {
    {
        let mut data = state.data.lock().unwrap();
        core::account_set_favorite(&mut data, &account_id, favorite)?;
    }
    state.save()
}

#[tauri::command]
pub fn save_settings(
    state: State<'_, AppState>,
    theme: String,
    lang: String,
    auto_approve: Option<bool>,
) -> Result<(), String> {
    {
        let mut data = state.data.lock().unwrap();
        let mut settings = core::settings_of(&data);
        settings.theme = if theme == "dark" { "dark".into() } else { "light".into() };
        settings.lang = match lang.as_str() {
            "en" | "ar" | "ja" => lang,
            _ => "id".into(),
        };
        if let Some(a) = auto_approve {
            settings.auto_approve = a;
        }
        core::settings_apply(&mut data, &settings);
    }
    state.save()
}

// ---------- login web & cookie ----------

fn login_label(account_id: &str) -> String {
    let clean: String = account_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .collect();
    format!("login-{clean}")
}

fn service_login_url(state: &AppState, account_id: &str) -> Result<(String, String), String> {
    let data = state.data.lock().unwrap();
    let detail = core::account_detail(&data, account_id)
        .ok_or_else(|| "Akun tidak ditemukan".to_string())?;
    let service_id = detail.service_id.clone();
    let name = detail.name.clone();
    let url = core::services(&data)
        .into_iter()
        .find(|s| s.id == service_id)
        .map(|s| s.login_url)
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| {
            if service_id == "muse" {
                "https://muse.ai".to_string()
            } else {
                String::new()
            }
        });
    if url.is_empty() {
        return Err("Layanan ini tidak punya halaman login web".to_string());
    }
    Ok((url, name))
}

#[tauri::command]
pub fn open_login_window(
    app: AppHandle,
    state: State<'_, AppState>,
    account_id: String,
) -> Result<(), String> {
    let label = login_label(&account_id);
    if let Some(win) = app.get_webview_window(&label) {
        let _ = win.show();
        let _ = win.set_focus();
        return Ok(());
    }
    let (url, name) = service_login_url(&state, &account_id)?;
    let parsed: tauri::Url = url
        .parse()
        .map_err(|_| format!("URL login tidak sah: {url}"))?;
    // ID akun inti berbentuk "muse:1" — titik dua ilegal di path
    // Windows, jadi nama folder profil disanitasi seperti label.
    let profile = state.profiles_dir.join(&label);
    std::fs::create_dir_all(&profile)
        .map_err(|e| format!("Gagal menyiapkan profil login: {e}"))?;
    WebviewWindowBuilder::new(&app, &label, WebviewUrl::External(parsed))
        .title(format!("Login — {name}"))
        .inner_size(1100.0, 760.0)
        .min_inner_size(720.0, 520.0)
        .data_directory(profile)
        .build()
        .map_err(|e| format!("Gagal membuka jendela login: {e}"))?;
    Ok(())
}

fn host_of(url: &str) -> String {
    url.split("://")
        .nth(1)
        .unwrap_or(url)
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_string()
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::new();
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%' && idx + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[idx + 1..idx + 3]).unwrap_or("");
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                out.push(v);
                idx += 3;
                continue;
            }
        }
        out.push(bytes[idx]);
        idx += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Ambil cookie sesi dari jendela login akun.
/// Jalur utama: `Webview::cookies()` Tauri v2 (melihat juga cookie
/// httpOnly). Fallback jujur bila itu gagal/kosong: eval JS
/// `document.cookie` lewat trik fragment URL — fallback ini TIDAK
/// melihat cookie httpOnly, jadi sesi yang murni httpOnly hanya
/// tertangkap jalur utama.
#[tauri::command]
pub async fn capture_cookies(
    app: AppHandle,
    state: State<'_, AppState>,
    account_id: String,
) -> Result<String, String> {
    let label = login_label(&account_id);
    let win = app
        .get_webview_window(&label)
        .ok_or_else(|| "Jendela login belum terbuka. Tekan \"Login\" dulu.".to_string())?;
    let (login_url, _name) = service_login_url(&state, &account_id)?;
    let host = host_of(&login_url);

    // Jalur utama: cookies() / cookies_for_url() Tauri v2.
    let mut header = String::new();
    if let Ok(url) = login_url.parse::<tauri::Url>() {
        if let Ok(cookies) = win.cookies_for_url(url) {
            header = cookies
                .iter()
                .map(|c| format!("{}={}", c.name(), c.value()))
                .collect::<Vec<_>>()
                .join("; ");
        }
    }
    if header.is_empty() {
        if let Ok(cookies) = win.cookies() {
            let root = host.rsplit('.').take(2).collect::<Vec<_>>().join(".");
            let root = if root.is_empty() { host.clone() } else { root };
            header = cookies
                .iter()
                .filter(|c| {
                    c.domain()
                        .map(|d| d.trim_start_matches('.').ends_with(&root) || root.ends_with(d.trim_start_matches('.')))
                        .unwrap_or(true)
                })
                .map(|c| format!("{}={}", c.name(), c.value()))
                .collect::<Vec<_>>()
                .join("; ");
        }
    }

    // Fallback JS: document.cookie lewat fragment URL.
    if header.is_empty() {
        let _ = win.eval("location.href='about:blank#neoxcookie='+encodeURIComponent(document.cookie)");
        std::thread::sleep(std::time::Duration::from_millis(500));
        if let Ok(url) = win.url() {
            if let Some(frag) = url.fragment() {
                if let Some(enc) = frag.strip_prefix("neoxcookie=") {
                    header = percent_decode(enc);
                }
            }
        }
    }

    if header.trim().is_empty() {
        return Err(
            "Belum ada cookie terbaca. Selesaikan login di jendela login, lalu tekan \"Saya sudah login\" lagi."
                .to_string(),
        );
    }
    {
        let mut data = state.data.lock().unwrap();
        core::account_set_cookie(&mut data, &account_id, &header)?;
    }
    state.save()?;
    // Cookie baru: kanal lama (sesi lama) dibuang supaya chat
    // berikutnya menyambung dengan sesi yang baru ditangkap.
    state.channels.lock().unwrap().remove(&account_id);
    let _ = app.emit("state-changed", ());
    Ok("Sesi login tersimpan. Akun siap dipakai.".to_string())
}

// ---------- chat ----------

#[tauri::command]
pub async fn send_chat(
    app: AppHandle,
    state: State<'_, AppState>,
    account_id: String,
    messages: Vec<core::ChatMessageDto>,
    attachments_text: Option<String>,
    model: Option<String>,
) -> Result<ChatResultDto, String> {
    let (detail, auto_approve) = {
        let data = state.data.lock().unwrap();
        let detail = core::account_detail(&data, &account_id)
            .ok_or_else(|| "Akun tidak ditemukan".to_string())?;
        (detail, core::settings_of(&data).auto_approve)
    };
    let kind = detail.kind.clone();
    let attach = attachments_text.unwrap_or_default();

    if kind == "muse" {
        send_chat_muse(app, state, account_id, detail, messages, attach, auto_approve).await
    } else if kind == "api" || kind == "cli" {
        let mut detail = detail;
        if let Some(m) = model.filter(|m| !m.trim().is_empty()) {
            detail.model = m;
        }
        send_chat_api(app, state, account_id, detail, messages, attach).await
    } else {
        Err("Akun web ini menyimpan sesi login. Chat langsung di Fase 1 tersedia untuk akun Muse dan API/CLI Agent.".to_string())
    }
}

async fn send_chat_muse(
    app: AppHandle,
    state: State<'_, AppState>,
    account_id: String,
    detail: core::AccountDetail,
    messages: Vec<core::ChatMessageDto>,
    attach: String,
    auto_approve: bool,
) -> Result<ChatResultDto, String> {
    let cookie = detail.cookie.clone();
    if cookie.is_empty() {
        return Err("Akun Muse ini belum login. Buka Login lalu tekan \"Saya sudah login\".".to_string());
    }
    let last_user = messages
        .iter()
        .rev()
        .find(|m| m.role == "user")
        .map(|m| m.content.clone())
        .unwrap_or_default();
    if last_user.trim().is_empty() && attach.trim().is_empty() {
        return Err("Pesan kosong".to_string());
    }
    let text = if attach.trim().is_empty() {
        last_user
    } else {
        format!("{last_user}\n\n[Lampiran dokumen]\n{attach}")
    };

    let channel = state.channel_for(&account_id);
    let app2 = app.clone();
    let acc2 = account_id.clone();
    let reply = tauri::async_runtime::spawn_blocking(move || {
        let mut ch = channel.lock().unwrap();
        ch.auto_approve = auto_approve;
        if !ch.connected {
            match ch.connect(&cookie) {
                ChannelOutcome::Ok => {}
                ChannelOutcome::NeedsAuth => {
                    return Err(format!(
                        "Sesi Muse kedaluwarsa atau ditolak: {}. Login ulang akun ini.",
                        ch.connect_detail
                    ));
                }
                ChannelOutcome::Fallback => {
                    return Err(format!("Kanal Muse gagal tersambung: {}", ch.connect_detail));
                }
            }
        }
        let mut on_text = |full: &str| {
            let _ = app2.emit(
                "chat-token",
                TokenEvent {
                    account_id: acc2.clone(),
                    text: full.to_string(),
                },
            );
        };
        Ok(ch.send_and_stream_cb(&text, &mut on_text))
    })
    .await
    .map_err(|e| format!("Tugas chat terputus: {e}"))??;

    // Log persetujuan baru → panel kanan + state.
    {
        let mut seen = state.log_seen.lock().unwrap();
        let count = seen.entry(account_id.clone()).or_insert(0);
        if reply.approval_log.len() > *count {
            let new_lines: Vec<String> = reply.approval_log[*count..].to_vec();
            *count = reply.approval_log.len();
            drop(seen);
            for line in new_lines {
                state.push_log(&app, line);
            }
        }
    }

    // Kartu yang berhenti manual (denylist / auto-approve mati / gagal kirim).
    if let Some(req) = reply.needs_approval.clone() {
        let blocked = sentinel::is_blocked(&req);
        state.pending.lock().unwrap().insert(
            account_id.clone(),
            PendingApproval {
                request: req.clone(),
                partial_text: reply.text.clone(),
            },
        );
        let _ = app.emit(
            "approval-card",
            ApprovalEvent {
                account_id: account_id.clone(),
                approval_id: req.approval_id.clone(),
                summary: if req.summary.is_empty() {
                    "Kartu persetujuan Muse".to_string()
                } else {
                    req.summary.clone()
                },
                category: sentinel::classify(&req).to_string(),
                blocked,
                unreadable: req.unreadable,
            },
        );
        return Ok(ChatResultDto {
            text: reply.text,
            usage_prompt: reply.usage_prompt,
            usage_completion: reply.usage_completion,
            needs_approval: true,
        });
    }

    if reply.outcome != ChannelOutcome::Ok {
        let msg = if reply.detail.is_empty() {
            "Balasan Muse gagal diterima".to_string()
        } else {
            reply.detail.clone()
        };
        let _ = app.emit(
            "chat-error",
            ErrorEvent {
                account_id: account_id.clone(),
                message: msg.clone(),
            },
        );
        return Err(msg);
    }

    // Akumulasi token + segarkan kuota server (best-effort).
    {
        let mut data = state.data.lock().unwrap();
        core::account_apply_usage(
            &mut data,
            &account_id,
            reply.usage_prompt,
            reply.usage_completion,
            reply.usage_prompt < 0,
        );
    }
    let _ = refresh_quota_inner(&state, &account_id, &detail);
    let _ = state.save();
    let _ = app.emit(
        "chat-done",
        DoneEvent {
            account_id: account_id.clone(),
            text: reply.text.clone(),
            usage_prompt: reply.usage_prompt,
            usage_completion: reply.usage_completion,
        },
    );
    let _ = app.emit("state-changed", ());
    Ok(ChatResultDto {
        text: reply.text,
        usage_prompt: reply.usage_prompt,
        usage_completion: reply.usage_completion,
        needs_approval: false,
    })
}

async fn send_chat_api(
    app: AppHandle,
    state: State<'_, AppState>,
    account_id: String,
    detail: core::AccountDetail,
    mut messages: Vec<core::ChatMessageDto>,
    attach: String,
) -> Result<ChatResultDto, String> {
    let base = detail.base_url.clone();
    let key = detail.api_key.clone();
    let model = detail.model.clone();
    if base.is_empty() {
        return Err("Akun ini belum punya alamat server (base URL)".to_string());
    }
    if model.is_empty() {
        return Err("Akun ini belum punya model. Pilih model di layar Akun.".to_string());
    }
    if !attach.trim().is_empty() {
        messages.push(core::ChatMessageDto {
            role: "user".to_string(),
            content: format!("[Lampiran dokumen]\n{attach}"),
        });
    }
    let app2 = app.clone();
    let acc2 = account_id.clone();
    let outcome = tauri::async_runtime::spawn_blocking(move || {
        let mut full = String::new();
        let mut on_delta = |delta: &str| {
            full.push_str(delta);
            let _ = app2.emit(
                "chat-token",
                TokenEvent {
                    account_id: acc2.clone(),
                    text: full.clone(),
                },
            );
        };
        core::stream_chat(&base, &key, &model, &messages, &mut on_delta)
    })
    .await
    .map_err(|e| format!("Tugas chat terputus: {e}"))?;

    match outcome {
        Ok(out) => {
            {
                let mut data = state.data.lock().unwrap();
                core::account_apply_usage(&mut data, &account_id, out.usage_prompt, out.usage_completion, out.estimated);
            }
            let _ = state.save();
            let _ = app.emit(
                "chat-done",
                DoneEvent {
                    account_id: account_id.clone(),
                    text: out.text.clone(),
                    usage_prompt: out.usage_prompt,
                    usage_completion: out.usage_completion,
                },
            );
            let _ = app.emit("state-changed", ());
            Ok(ChatResultDto {
                text: out.text,
                usage_prompt: out.usage_prompt,
                usage_completion: out.usage_completion,
                needs_approval: false,
            })
        }
        Err(msg) => {
            let _ = app.emit(
                "chat-error",
                ErrorEvent {
                    account_id: account_id.clone(),
                    message: msg.clone(),
                },
            );
            Err(msg)
        }
    }
}

/// Keputusan kartu persetujuan dari UI: "allow_once" atau "deny".
/// Denylist selalu sampai ke sini (tidak pernah di-auto-approve).
#[tauri::command]
pub async fn decide_approval(
    app: AppHandle,
    state: State<'_, AppState>,
    account_id: String,
    approval_id: String,
    decision: String,
) -> Result<String, String> {
    let pending = state
        .pending
        .lock()
        .unwrap()
        .remove(&account_id)
        .ok_or_else(|| "Tidak ada kartu persetujuan tertunda untuk akun ini".to_string())?;
    if pending.request.approval_id != approval_id {
        state.pending.lock().unwrap().insert(account_id.clone(), pending);
        return Err("Kartu persetujuan sudah berganti; muat ulang tampilan".to_string());
    }
    let allow = sentinel::normalize_decision(&decision) == "allow_once";
    let channel = state.channel_for(&account_id);
    let req = pending.request.clone();
    let partial = pending.partial_text.clone();
    let app2 = app.clone();
    let acc2 = account_id.clone();

    let result = tauri::async_runtime::spawn_blocking(move || {
        let mut ch = channel.lock().unwrap();
        let accepted = ch.decide_approval(&req, &decision, false, "keputusan manual dari UI");
        if !accepted {
            return Err(format!(
                "Keputusan gagal terkirim ke Muse: {}",
                ch.last_sentinel_diag
            ));
        }
        if !allow {
            return Ok(partial.clone());
        }
        // Lanjutkan: ambil balasan lanjutan dari riwayat sampai stabil.
        let mut text = partial.clone();
        let mut stable_polls = 0;
        for _ in 0..60 {
            std::thread::sleep(std::time::Duration::from_millis(1500));
            if let Ok(events) = ch.fetch_history(15) {
                if let Some(latest) = latest_assistant_text(&events) {
                    if latest != text {
                        text = latest;
                        stable_polls = 0;
                        let _ = app2.emit(
                            "chat-token",
                            TokenEvent {
                                account_id: acc2.clone(),
                                text: text.clone(),
                            },
                        );
                    } else if !text.trim().is_empty() {
                        stable_polls += 1;
                        if stable_polls >= 2 {
                            break;
                        }
                    }
                }
            }
        }
        Ok(text)
    })
    .await
    .map_err(|e| format!("Tugas persetujuan terputus: {e}"))?;

    match result {
        Ok(text) => {
            state.push_log(
                &app,
                format!(
                    "manual|{}|{}|{}",
                    if allow { "allow_once" } else { "deny" },
                    sentinel::classify(&pending.request),
                    pending.request.summary
                ),
            );
            let _ = app.emit(
                "chat-done",
                DoneEvent {
                    account_id: account_id.clone(),
                    text,
                    usage_prompt: -1,
                    usage_completion: -1,
                },
            );
            Ok(if allow {
                "Diizinkan sekali. Balasan dilanjutkan.".to_string()
            } else {
                "Ditolak. Muse diberi tahu keputusanmu.".to_string()
            })
        }
        Err(msg) => {
            // Kartu dikembalikan supaya pengguna bisa mencoba lagi.
            state.pending.lock().unwrap().insert(account_id.clone(), pending);
            Err(msg)
        }
    }
}

fn latest_assistant_text(events: &[serde_json::Value]) -> Option<String> {
    let mut latest: Option<String> = None;
    for ev in events {
        let name = spike_kanal::collector::event_name(ev);
        if name.contains("assistant") {
            let t = spike_kanal::collector::extract_text(ev);
            if !t.trim().is_empty() {
                latest = Some(t);
            }
        }
    }
    latest
}

// ---------- kuota, model, dokumen, sistem ----------

fn refresh_quota_inner(state: &AppState, account_id: &str, detail: &core::AccountDetail) -> Result<(), String> {
    let cookie = detail.cookie.clone();
    if cookie.is_empty() {
        return Err("belum login".to_string());
    }
    let result = gateway::quota(&cookie);
    match result.outcome {
        gateway::Outcome::Ok => {
            let q = result.value.unwrap_or_default();
            let quota = core::ServerQuota {
                percent_used: if q.percent_used >= 0 { Some(q.percent_used as f32) } else { None },
                resets_at_ms: q.resets_at_ms,
                used_tokens: if q.used_tokens >= 0 { Some(q.used_tokens as u64) } else { None },
                limit_tokens: if q.limit_tokens > 0 { Some(q.limit_tokens as u64) } else { None },
                remaining_tokens: if q.remaining_tokens >= 0 { Some(q.remaining_tokens as u64) } else { None },
                idle: q.idle,
                fetched_at_ms: spike_kanal::channel::now_ms(),
            };
            let mut data = state.data.lock().unwrap();
            core::account_set_server_quota(&mut data, account_id, quota);
            core::account_set_status(&mut data, account_id, "siap");
            Ok(())
        }
        gateway::Outcome::NeedsAuth => {
            let mut data = state.data.lock().unwrap();
            core::account_set_status(&mut data, account_id, "belum_login");
            Err(format!("Sesi Muse perlu login ulang: {}", result.detail))
        }
        gateway::Outcome::Fallback => Err(format!("Kuota belum bisa dibaca: {}", result.detail)),
    }
}

#[tauri::command]
pub async fn refresh_quota(
    app: AppHandle,
    state: State<'_, AppState>,
    account_id: String,
) -> Result<(), String> {
    let detail = {
        let data = state.data.lock().unwrap();
        core::account_detail(&data, &account_id)
            .ok_or_else(|| "Akun tidak ditemukan".to_string())?
    };
    refresh_quota_inner(&state, &account_id, &detail)?;
    let _ = state.save();
    let _ = app.emit("state-changed", ());
    Ok(())
}

#[tauri::command]
pub async fn fetch_models(base: String, key: Option<String>) -> Result<Vec<String>, String> {
    let base = core::validate_base(base.trim())?;
    let key = key.unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || core::fetch_models(&base, &key))
        .await
        .map_err(|e| format!("Tugas ambil model terputus: {e}"))?
}

/// Daftar model untuk akun API/CLI yang sudah tersimpan (kunci
/// diambil dari vault di sisi Rust, tidak pernah ke UI).
#[tauri::command]
pub async fn account_models(
    state: State<'_, AppState>,
    account_id: String,
) -> Result<Vec<String>, String> {
    let detail = {
        let data = state.data.lock().unwrap();
        core::account_detail(&data, &account_id)
            .ok_or_else(|| "Akun tidak ditemukan".to_string())?
    };
    if detail.base_url.is_empty() {
        return Err("Akun ini belum punya alamat server (base URL)".to_string());
    }
    let base = detail.base_url.clone();
    let key = detail.api_key.clone();
    tauri::async_runtime::spawn_blocking(move || core::fetch_models(&base, &key))
        .await
        .map_err(|e| format!("Tugas ambil model terputus: {e}"))?
}

#[tauri::command]
pub async fn test_connection(base: String, key: Option<String>) -> Result<String, String> {
    let models = fetch_models(base, key).await?;
    Ok(format!(
        "Terhubung. {} model ditemukan di server ini.",
        models.len()
    ))
}

#[tauri::command]
pub async fn extract_doc(path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core::extract_doc(std::path::Path::new(&path))
    })
    .await
    .map_err(|e| format!("Tugas baca dokumen terputus: {e}"))?
}

#[tauri::command]
pub fn sys_sample() -> core::SysDto {
    core::sys_sample()
}

// ---------- impor/ekspor .neox ----------

#[tauri::command]
pub async fn import_neox(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
    password: String,
) -> Result<String, String> {
    let message = {
        let mut data = state.data.lock().unwrap();
        core::import_neox(&mut data, std::path::Path::new(&path), &password)?
    };
    state.save()?;
    let _ = app.emit("state-changed", ());
    Ok(message)
}

#[tauri::command]
pub async fn export_neox(
    state: State<'_, AppState>,
    path: String,
    password: String,
) -> Result<String, String> {
    if password.is_empty() {
        return Err("Kata sandi ekspor wajib diisi".to_string());
    }
    // Ekspor memakai salinan data supaya tidak memegang kunci
    // selama penulisan berkas.
    let snapshot: core::VaultData = state.data.lock().unwrap().clone();
    tauri::async_runtime::spawn_blocking(move || {
        core::export_neox(&snapshot, std::path::Path::new(&path), &password)
    })
    .await
    .map_err(|e| format!("Tugas ekspor terputus: {e}"))??;
    Ok("Ekspor .neox tersimpan. Jaga kata sandinya — tanpa kata sandi berkas tidak bisa dibuka.".to_string())
}

// ---------- diagnostik Fase 0 (dipertahankan) ----------

#[tauri::command]
pub fn kanal_status() -> String {
    spike_kanal::kanal_status()
}

#[tauri::command]
pub fn kanal_vektor() -> String {
    use spike_kanal::noise::SnowHandshake;
    use spike_kanal::noise_manual::{Handshake as ManualHandshake, KeyPair};

    let mut snow_init = match SnowHandshake::new_initiator() {
        Ok(s) => s,
        Err(e) => return format!("FAIL: {e}"),
    };
    let mut manual_resp = ManualHandshake::new(false, KeyPair::generate());
    let langkah = (|| -> Result<bool, String> {
        let m0 = snow_init.write_message(b"ping").map_err(|e| e.to_string())?;
        if manual_resp.read_message(&m0).map_err(|e| e.to_string())? != b"ping" {
            return Ok(false);
        }
        let m1 = manual_resp.write_message(b"pong").map_err(|e| e.to_string())?;
        if snow_init.read_message(&m1).map_err(|e| e.to_string())? != b"pong" {
            return Ok(false);
        }
        let m2 = snow_init.write_message(&[]).map_err(|e| e.to_string())?;
        manual_resp.read_message(&m2).map_err(|e| e.to_string())?;
        let ct = snow_init
            .encrypt_transport(b"NEO x AI Windows")
            .map_err(|e| e.to_string())?;
        Ok(manual_resp.decrypt_transport(&ct).map_err(|e| e.to_string())? == b"NEO x AI Windows")
    })();
    match langkah {
        Ok(true) => "PASS: handshake + transport snow ↔ implementasi vektor kanonis".to_string(),
        Ok(false) => "FAIL: payload tidak cocok".to_string(),
        Err(e) => format!("FAIL: {e}"),
    }
}

#[tauri::command]
pub fn kanal_lokal() -> String {
    use spike_kanal::channel::spawn_local_responder;
    let url = match spawn_local_responder() {
        Ok(u) => u,
        Err(e) => return format!("FAIL: {e}"),
    };
    let mut ch = MuseChannel::new();
    if ch.connect_raw(&url) != ChannelOutcome::Ok {
        return format!("FAIL: {}", ch.connect_detail);
    }
    let reply = ch.send_and_stream("Halo, uji kanal!");
    ch.close();
    if reply.outcome == ChannelOutcome::Ok {
        format!("PASS: {}", reply.text)
    } else {
        format!("FAIL: {}", reply.detail)
    }
}
