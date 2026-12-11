//! Kanal protokol Muse per akun: WSS + Noise XX (snow) + RPC
//! HTTP-over-Noise. Port jalur inti `MuseChannel.java` +
//! `MuseWs.java` (NEO x AI Android v1.47.26): connect (host bersama
//! lebih dulu), register-capabilities, subscribe stream 1, baseline
//! history, kirim /chat/stream, kumpulkan balasan, Sentinel
//! fetch/decide dengan coba ulang revisi 409/412.
//!
//! Pemulihan kirim 502 / reconnect-reconcile Android adalah pekerjaan
//! Fase 2; spike ini membuktikan jalur hidupnya.

use crate::collector::{baseline_seq, history_events, ReplyCollector};
use crate::gateway::{self, Creds, Outcome};
use crate::noise::SnowHandshake;
use crate::pb::{self, Assembler, Event, EventKind};
use crate::sentinel::{self, ApprovalRequest, PendingOutcome, SentinelResponse};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tungstenite::client::IntoClientRequest;
use tungstenite::http::header::{HeaderName, HeaderValue};
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{Message, WebSocket};

pub const CONNECT_TIMEOUT_MS: u64 = 20_000;
pub const HANDSHAKE_TIMEOUT_MS: u64 = 15_000;

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Persen-encode ala URLEncoder (UTF-8): alfanumerik + ".-_*" utuh,
/// spasi '+', sisanya %XX.
pub fn url_enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_' | b'*' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// URL WS lengkap dengan query kredensial (identik MuseChannel.connectWith).
pub fn build_ws_url(ws_base: &str, creds: &Creds) -> String {
    let mut url = format!(
        "{}?vm_id={}&auth_token={}",
        ws_base,
        url_enc(&creds.vm_id),
        url_enc(&creds.auth_token)
    );
    if let Some(notary) = &creds.notary_token {
        url.push_str(&format!("&notary_token={}", url_enc(notary)));
    }
    url.push_str(&format!("&app_id=hatch-web&request_id={}", uuid::Uuid::new_v4()));
    url
}

#[derive(Debug, Clone, PartialEq)]
pub enum ChannelOutcome {
    Ok,
    NeedsAuth,
    Fallback,
}

#[derive(Debug, Clone, Default)]
pub struct Reply {
    pub outcome: ChannelOutcome,
    pub text: String,
    pub detail: String,
    pub stage: String,
    pub approval_log: Vec<String>,
    pub needs_approval: Option<ApprovalRequest>,
    pub usage_prompt: i64,
    pub usage_completion: i64,
    pub first_token_ms: i64,
}

impl Default for ChannelOutcome {
    fn default() -> Self {
        ChannelOutcome::Fallback
    }
}

pub struct UnaryResult {
    pub status: i64,
    pub text: String,
    pub json: Option<Value>,
    pub timed_out: bool,
    pub raw_bytes: Vec<u8>,
}

type WsStream = WebSocket<MaybeTlsStream<TcpStream>>;

pub struct MuseChannel {
    ws: Option<WsStream>,
    noise: Option<SnowHandshake>,
    assembler: Assembler,
    next_stream_id: u64,
    pub connected: bool,
    pub registered: bool,
    pub subscribed: bool,
    pub client_id: String,
    pub stage: String,
    pub connect_detail: String,
    pub last_sentinel_diag: String,
    pub approval_fetch_failed: bool,
    sub_buffer: String,
    queued_lines: VecDeque<String>,
    ignored_approvals: Vec<String>,
    pub approval_log: Vec<String>,
    last_history_seq: i64,
    baseline_seq: i64,
    send_stream_id: u64,
    send_state: SendStreamState,
    /// Kebijakan persetujuan spike: true = auto-allow_once kategori
    /// terizinkan; denylist selalu manual (berhenti).
    pub auto_approve: bool,
}

#[derive(Default)]
struct SendStreamState {
    status: i64,
    failed: bool,
    reset: bool,
    reset_code: i64,
    ack_message_id: String,
}

impl SendStreamState {
    fn accept(&mut self, ev: &Event, collector: &mut ReplyCollector) {
        match ev.kind {
            EventKind::Response => {
                self.status = ev.status as i64;
                if !(200..300).contains(&ev.status) {
                    self.failed = true;
                }
                let text = String::from_utf8_lossy(&ev.body).into_owned();
                if let Some(mid) = extract_ack_message_id(&text) {
                    self.ack_message_id = mid.clone();
                    if collector.ack_message_id.is_empty() {
                        collector.ack_message_id = mid;
                    }
                }
            }
            EventKind::BodyChunk => {
                let text = String::from_utf8_lossy(&ev.body).into_owned();
                if let Some(mid) = extract_ack_message_id(&text) {
                    if collector.ack_message_id.is_empty() {
                        collector.ack_message_id = mid;
                    }
                }
            }
            EventKind::Reset => {
                self.reset = true;
                self.reset_code = ev.reset_code as i64;
                self.failed = true;
            }
        }
    }
}

/// Ambil message_id ack dari body respons (JSON utuh atau NDJSON).
pub fn extract_ack_message_id(text: &str) -> Option<String> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    if let Ok(v) = serde_json::from_str::<Value>(t) {
        if let Some(mid) = v.get("message_id").and_then(|x| x.as_str()) {
            if !mid.is_empty() {
                return Some(mid.to_string());
            }
        }
        if let Some(mid) = v
            .get("payload")
            .and_then(|p| p.get("message_id"))
            .and_then(|x| x.as_str())
        {
            if !mid.is_empty() {
                return Some(mid.to_string());
            }
        }
    }
    for line in t.lines() {
        if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
            if let Some(mid) = v.get("message_id").and_then(|x| x.as_str()) {
                if !mid.is_empty() {
                    return Some(mid.to_string());
                }
            }
        }
    }
    None
}

impl MuseChannel {
    pub fn new() -> Self {
        MuseChannel {
            ws: None,
            noise: None,
            assembler: Assembler::new(),
            next_stream_id: 1,
            connected: false,
            registered: false,
            subscribed: false,
            client_id: String::new(),
            stage: String::new(),
            connect_detail: String::new(),
            last_sentinel_diag: String::new(),
            approval_fetch_failed: false,
            sub_buffer: String::new(),
            queued_lines: VecDeque::new(),
            ignored_approvals: Vec::new(),
            approval_log: Vec::new(),
            last_history_seq: -1,
            baseline_seq: -1,
            send_stream_id: 0,
            send_state: SendStreamState::default(),
            auto_approve: true,
        }
    }

    fn set_stage(&mut self, stage: &str) {
        self.stage = stage.to_string();
    }

    /// Sambungkan: kredensial gateway → kandidat host (bersama dulu) →
    /// WS upgrade → handshake Noise XX initiator (payload kosong).
    pub fn connect(&mut self, cookie_header: &str) -> ChannelOutcome {
        self.set_stage("auth+lease");
        let creds_result = gateway::fetch_creds(cookie_header);
        let creds = match creds_result.outcome {
            Outcome::Ok => creds_result.value.unwrap(),
            Outcome::NeedsAuth => {
                self.connect_detail = creds_result.detail;
                return ChannelOutcome::NeedsAuth;
            }
            Outcome::Fallback => {
                self.connect_detail = creds_result.detail;
                return ChannelOutcome::Fallback;
            }
        };
        for ws_base in gateway::ws_candidates(&creds.gateway_url) {
            let url = build_ws_url(&ws_base, &creds);
            let outcome = self.try_handshake(&url);
            if outcome == ChannelOutcome::Ok {
                self.set_stage(if ws_base == gateway::DEFAULT_WS {
                    "noise: host bersama"
                } else {
                    "noise: host lease"
                });
                return ChannelOutcome::Ok;
            }
            if self.connect_detail.contains("CVM") || self.connect_detail.contains("rahasia") {
                return outcome;
            }
            self.close_quietly();
        }
        ChannelOutcome::Fallback
    }

    /// Sambungkan ke URL WS mentah (responder lokal uji / jalur khusus).
    pub fn connect_raw(&mut self, url: &str) -> ChannelOutcome {
        self.try_handshake(url)
    }

    fn try_handshake(&mut self, url: &str) -> ChannelOutcome {
        self.close_quietly();
        match self.do_handshake(url) {
            Ok(()) => {
                self.connected = true;
                self.client_id = uuid::Uuid::new_v4().to_string();
                self.connect_detail = String::new();
                self.set_stage("noise OK");
                ChannelOutcome::Ok
            }
            Err(e) => {
                self.connect_detail = format!("noise: {e}");
                self.close_quietly();
                ChannelOutcome::Fallback
            }
        }
    }

    fn do_handshake(&mut self, url: &str) -> Result<(), String> {
        let mut request = url
            .into_client_request()
            .map_err(|e| format!("URL WS tidak sah: {e}"))?;
        let headers = request.headers_mut();
        headers.insert(
            HeaderName::from_static("origin"),
            HeaderValue::from_static("https://muse.ai"),
        );
        headers.insert(
            HeaderName::from_static("user-agent"),
            HeaderValue::from_static(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
            ),
        );
        let (mut ws, _resp) = ws_connect(request, url)
            .map_err(|e| format!("WS upgrade gagal: {e}"))?;
        set_read_timeout(&mut ws, HANDSHAKE_TIMEOUT_MS);
        let mut noise = SnowHandshake::new_initiator().map_err(|e| e.to_string())?;
        let msg1 = noise.write_message(&[]).map_err(|e| e.to_string())?;
        ws.send(Message::Binary(msg1.into()))
            .map_err(|e| format!("kirim handshake gagal: {e}"))?;
        let msg2 = read_binary(&mut ws)?.ok_or("koneksi tertutup saat handshake")?;
        let payload2 = noise.read_message(&msg2).map_err(|e| e.to_string())?;
        if String::from_utf8_lossy(&payload2).contains("confidential") {
            return Err("VM rahasia (CVM) butuh atestasi web".to_string());
        }
        let msg3 = noise.write_message(&[]).map_err(|e| e.to_string())?;
        ws.send(Message::Binary(msg3.into()))
            .map_err(|e| format!("kirim handshake gagal: {e}"))?;
        if !noise.is_complete() {
            return Err("handshake tidak selesai".to_string());
        }
        set_read_timeout(&mut ws, 30_000);
        self.ws = Some(ws);
        self.noise = Some(noise);
        self.assembler = Assembler::new();
        self.next_stream_id = 1;
        self.sub_buffer = String::new();
        self.queued_lines.clear();
        Ok(())
    }

    pub fn close(&mut self) {
        self.close_quietly();
    }

    fn close_quietly(&mut self) {
        if let Some(mut ws) = self.ws.take() {
            let _ = ws.close(None);
        }
        self.noise = None;
        self.connected = false;
        self.registered = false;
        self.subscribed = false;
    }

    // ---------- RPC ----------

    fn send_request(&mut self, stream_id: u64, service: u64, verb: &str, path: &str, body: Option<&[u8]>) -> Result<(), String> {
        let sr = pb::build_service_request(stream_id, service, verb, path, body);
        let chunk_id = rand::random::<u64>();
        let noise = self.noise.as_mut().ok_or("kanal belum tersambung")?;
        let ws = self.ws.as_mut().ok_or("kanal belum tersambung")?;
        for frame in pb::chunk_frames(&sr, chunk_id) {
            let ct = noise.encrypt_transport(&frame).map_err(|e| e.to_string())?;
            ws.send(Message::Binary(ct.into()))
                .map_err(|e| format!("kirim RPC gagal: {e}"))?;
        }
        Ok(())
    }

    fn read_event(&mut self, timeout_ms: u64) -> Result<Option<Event>, String> {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            if Instant::now() >= deadline {
                return Ok(None);
            }
            let remaining = deadline.saturating_duration_since(Instant::now()).as_millis() as u64;
            let raw = {
                let ws = self.ws.as_mut().ok_or("kanal belum tersambung")?;
                set_read_timeout(ws, remaining.max(1));
                match read_binary(ws) {
                    Ok(Some(b)) => b,
                    Ok(None) => return Err("Koneksi Noise tertutup".to_string()),
                    Err(e) if is_timeout(&e) => return Ok(None),
                    Err(e) => return Err(e),
                }
            };
            let plain = self
                .noise
                .as_mut()
                .ok_or("kanal belum tersambung")?
                .decrypt_transport(&raw)
                .map_err(|e| e.to_string())?;
            let whole = self.assembler.accept(&plain).map_err(|e| e.to_string())?;
            let Some(whole) = whole else { continue };
            if let Some(ev) = pb::decode_event(&whole).map_err(|e| e.to_string())? {
                return Ok(Some(ev));
            }
        }
    }

    /// RPC unary: status HTTP dipertahankan (penerimaan Sentinel = 2xx).
    pub fn unary_ex(&mut self, service: u64, verb: &str, path: &str, body: Option<&Value>, timeout_ms: u64) -> Result<UnaryResult, String> {
        let stream_id = self.next_stream_id;
        self.next_stream_id += 1;
        let body_bytes = body.map(|b| b.to_string().into_bytes());
        self.send_request(stream_id, service, verb, path, body_bytes.as_deref())?;
        let mut out = UnaryResult {
            status: -1,
            text: String::new(),
            json: None,
            timed_out: false,
            raw_bytes: Vec::new(),
        };
        let mut acc: Vec<u8> = Vec::new();
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let mut ended = false;
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now()).as_millis() as u64;
            let Some(ev) = self.read_event(remaining.max(1))? else { break };
            if ev.stream_id != stream_id {
                let mut sink = ReplyCollector::new();
                self.demux_foreign(&ev, &mut sink);
                continue;
            }
            if ev.kind == EventKind::Reset {
                return Err(format!("RPC reset {}: {}", ev.reset_code, ev.reset_reason));
            }
            if ev.kind == EventKind::Response {
                out.status = ev.status as i64;
            }
            acc.extend_from_slice(&ev.body);
            if ev.end_body {
                ended = true;
                break;
            }
        }
        out.timed_out = !ended && out.status < 0;
        out.text = String::from_utf8_lossy(&acc).trim().to_string();
        out.raw_bytes = acc;
        if !out.text.is_empty() {
            out.json = serde_json::from_str(&out.text).ok();
        }
        Ok(out)
    }

    pub fn unary(&mut self, service: u64, verb: &str, path: &str, body: Option<&Value>, timeout_ms: u64) -> Result<Value, String> {
        let r = self.unary_ex(service, verb, path, body, timeout_ms)?;
        match r.json {
            Some(v) => Ok(v),
            None if r.text.is_empty() => Ok(json!({})),
            None => serde_json::from_str(&r.text).map_err(|e| e.to_string()),
        }
    }

    fn queue_sub_bytes(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.sub_buffer.push_str(&String::from_utf8_lossy(data));
        while let Some(idx) = self.sub_buffer.find('\n') {
            let line: String = self.sub_buffer.drain(..=idx).collect();
            let line = line.trim();
            if !line.is_empty() {
                self.queued_lines.push_back(line.to_string());
            }
        }
    }

    fn demux_foreign(&mut self, ev: &Event, collector: &mut ReplyCollector) {
        if ev.stream_id == 1 {
            self.queue_sub_bytes(&ev.body);
        } else if self.send_stream_id != 0 && ev.stream_id == self.send_stream_id {
            self.send_state.accept(ev, collector);
        }
    }

    fn next_sub_line(&mut self, timeout_ms: u64, collector: &mut ReplyCollector) -> Result<Option<String>, String> {
        if let Some(line) = self.queued_lines.pop_front() {
            return Ok(Some(line));
        }
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now()).as_millis() as u64;
            let Some(ev) = self.read_event(remaining.max(1))? else {
                return Ok(None);
            };
            self.demux_foreign(&ev, collector);
            if self.send_state.failed {
                return Ok(None);
            }
            if let Some(line) = self.queued_lines.pop_front() {
                return Ok(Some(line));
            }
        }
        Ok(None)
    }

    // ---------- register / subscribe / history ----------

    pub fn register_capabilities(&mut self) {
        if self.registered {
            return;
        }
        self.set_stage("register");
        let body = json!({
            "client_id": self.client_id,
            "capabilities": ["delta_stream"],
        });
        match self.unary_ex(pb::SERVICE_DAEMON, "POST", "/client/register-capabilities", Some(&body), 8000) {
            Ok(r) => {
                self.registered = (200..300).contains(&r.status);
                self.set_stage(if self.registered {
                    "register OK"
                } else {
                    "register ditolak (lanjut subscribe)"
                });
            }
            Err(_) => {
                self.registered = false;
                self.set_stage("register gagal (lanjut subscribe)");
            }
        }
    }

    fn subscribe(&mut self) -> Result<(), String> {
        self.set_stage("subscribe");
        self.send_request(1, pb::SERVICE_DAEMON, "POST", "/chat/subscribe", Some(b"{\"delta_stream\":true}"))?;
        self.next_stream_id = self.next_stream_id.max(2);
        let deadline = Instant::now() + Duration::from_millis(2500);
        let mut acked = false;
        let mut sink = ReplyCollector::new();
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now()).as_millis() as u64;
            let Some(ev) = self.read_event(remaining.max(1))? else { break };
            let is_ack = ev.stream_id == 1 && ev.kind == EventKind::Response;
            let status = ev.status;
            self.demux_foreign(&ev, &mut sink);
            if is_ack {
                acked = (200..300).contains(&status);
                break;
            }
        }
        self.subscribed = true;
        self.set_stage(if acked {
            "subscribe OK"
        } else {
            "subscribe tanpa ack (lanjut via history)"
        });
        Ok(())
    }

    fn ensure_registered_and_subscribed(&mut self) -> Result<(), String> {
        self.register_capabilities();
        if !self.subscribed {
            self.subscribe()?;
        }
        Ok(())
    }

    pub fn fetch_history(&mut self, limit: u32) -> Result<Vec<Value>, String> {
        let resp = self.unary(
            pb::SERVICE_DAEMON,
            "GET",
            &format!("/chat/history?limit={limit}"),
            None,
            15_000,
        )?;
        Ok(history_events(&resp))
    }

    fn read_baseline(&mut self) {
        if self.last_history_seq >= 0 {
            self.baseline_seq = self.last_history_seq;
            return;
        }
        self.baseline_seq = -1;
        if let Ok(events) = self.fetch_history(5) {
            self.baseline_seq = baseline_seq(&events);
            if self.baseline_seq > self.last_history_seq {
                self.last_history_seq = self.baseline_seq;
            }
        }
    }

    // ---------- Sentinel ----------

    fn sentinel_call(&mut self, verb: &str, path: &str, body: Option<&Value>, timeout_ms: u64) -> Result<SentinelResponse, String> {
        let r = self.unary_ex(pb::SERVICE_SENTINEL, verb, path, body, timeout_ms)?;
        Ok(SentinelResponse {
            status: r.status,
            raw_text: r.text,
            json: r.json,
        })
    }

    pub fn fetch_pending_approval(&mut self) -> Option<ApprovalRequest> {
        match self.sentinel_call("GET", "/approvals", None, 8000) {
            Ok(resp) => match sentinel::first_pending(&resp, &self.ignored_approvals) {
                PendingOutcome::Card(req) => {
                    self.approval_fetch_failed = false;
                    self.last_sentinel_diag = format!("GET /approvals HTTP {} · kartu {}", resp.status, req.approval_id);
                    Some(req)
                }
                PendingOutcome::None => {
                    self.approval_fetch_failed = false;
                    self.last_sentinel_diag = format!("GET /approvals HTTP {} · 0 kartu", resp.status);
                    None
                }
                PendingOutcome::FetchFailed(d) => {
                    self.approval_fetch_failed = true;
                    self.last_sentinel_diag = d;
                    None
                }
            },
            Err(e) => {
                self.approval_fetch_failed = true;
                self.last_sentinel_diag = format!("GET /approvals gagal: {e}");
                None
            }
        }
    }

    /// Putuskan kartu; true bila server menerima (2xx). Coba ulang
    /// sekali; revisi basi 409/412 → coba lagi tanpa revisi.
    pub fn decide_approval(&mut self, req: &ApprovalRequest, decision: &str, auto: bool, reason: &str) -> bool {
        if !sentinel::valid_approval_id(&req.approval_id) {
            return false;
        }
        let norm = sentinel::normalize_decision(decision);
        let mut drop_revision = false;
        for attempt in 0..2 {
            let body = sentinel::decide_body(req, &norm, drop_revision);
            match self.sentinel_call("POST", &format!("/approvals/{}/decide", req.approval_id), Some(&body), 15_000) {
                Ok(resp) => {
                    if sentinel::decide_accepted(resp.status, resp.json.as_ref()) {
                        self.approval_log.push(format!(
                            "{}|{}|{}|{}",
                            if auto { "auto" } else { "manual" },
                            norm,
                            sentinel::classify(req),
                            req.summary
                        ));
                        self.ignored_approvals.push(req.approval_id.clone());
                        self.last_sentinel_diag = format!("POST decide HTTP {} · diterima", resp.status);
                        let _ = reason;
                        return true;
                    }
                    self.last_sentinel_diag = format!(
                        "POST /approvals/{}/decide HTTP {}",
                        req.approval_id, resp.status
                    );
                    if resp.status == 409 || resp.status == 412 {
                        drop_revision = true;
                    }
                }
                Err(e) => {
                    self.last_sentinel_diag = format!("POST decide gagal: {e}");
                }
            }
            if attempt == 0 {
                std::thread::sleep(Duration::from_millis(600));
            }
        }
        false
    }

    /// Tangani kartu tertunda bila ada: denylist → berhenti manual;
    /// auto-approve aktif → allow_once; selain itu berhenti manual.
    /// Mengembalikan Some(reply) bila giliran harus berhenti.
    fn maybe_handle_approval(&mut self, collector: &ReplyCollector) -> Option<Reply> {
        let req = self.fetch_pending_approval()?;
        if sentinel::is_blocked(&req) {
            let mut reply = Reply::default();
            reply.outcome = ChannelOutcome::Fallback;
            reply.text = collector.text();
            reply.detail = format!(
                "Kartu persetujuan denylist berhenti manual: {}",
                req.summary
            );
            reply.needs_approval = Some(req);
            return Some(reply);
        }
        if self.auto_approve {
            if self.decide_approval(&req, "allow_once", true, "spike Fase 0") {
                return None; // lanjut streaming
            }
            let mut reply = Reply::default();
            reply.outcome = ChannelOutcome::Fallback;
            reply.text = collector.text();
            reply.detail = format!("Keputusan persetujuan gagal terkirim: {}", self.last_sentinel_diag);
            reply.needs_approval = Some(req);
            return Some(reply);
        }
        let mut reply = Reply::default();
        reply.outcome = ChannelOutcome::Fallback;
        reply.text = collector.text();
        reply.detail = "Kartu persetujuan menunggu keputusan manual".to_string();
        reply.needs_approval = Some(req);
        Some(reply)
    }

    // ---------- chat ----------

    /// Kirim satu pesan dan terima balasan streaming (dengan persetujuan).
    pub fn send_and_stream(&mut self, text: &str) -> Reply {
        self.send_and_stream_cb(text, &mut |_| {})
    }

    /// Seperti `send_and_stream`, tetapi `on_text` dipanggil dengan teks
    /// balasan penuh sejauh ini setiap kali teks bertambah (delta
    /// streaming sungguhan dari collector, bukan potongan buatan).
    /// Dipakai shell Tauri untuk event `chat-token` per delta.
    pub fn send_and_stream_cb(&mut self, text: &str, on_text: &mut dyn FnMut(&str)) -> Reply {
        let mut reply = Reply {
            usage_prompt: -1,
            usage_completion: -1,
            first_token_ms: -1,
            ..Default::default()
        };
        let mut collector = ReplyCollector::new();
        let turn_start = now_ms();
        if !self.connected {
            reply.detail = format!("Kanal Muse belum tersambung: {}", self.connect_detail);
            return reply;
        }
        if let Err(e) = self.ensure_registered_and_subscribed() {
            reply.detail = format!("Kanal Muse gagal (tahap={}): {}", self.stage, e);
            return reply;
        }
        self.read_baseline();
        collector.reset();
        collector.set_baseline(self.baseline_seq);

        let body = json!({
            "items": [{ "type": "text", "text": text }],
            "node_id": self.client_id,
            "capabilities": ["delta_stream"],
        });
        self.queued_lines.clear();
        self.sub_buffer.clear();
        let send_start = now_ms();
        self.send_stream_id = self.next_stream_id;
        self.next_stream_id += 1;
        self.send_state = SendStreamState::default();
        self.set_stage("send");
        let body_bytes = body.to_string().into_bytes();
        if let Err(e) = self.send_request(self.send_stream_id, pb::SERVICE_DAEMON, "POST", "/chat/stream", Some(&body_bytes)) {
            reply.detail = format!("Kanal Muse gagal (tahap=send): {e}");
            return reply;
        }
        self.set_stage("stream");

        // Loop stream: baris langganan → collector; probe persetujuan
        // berkala; rekonsiliasi history bila stream sepi.
        let mut emitted_text = String::new();
        let deadline = Instant::now() + Duration::from_millis(180_000);
        let mut first_text_at: i64 = 0;
        let mut last_approval_probe = Instant::now() - Duration::from_millis(2000);
        let mut last_history_poll = Instant::now();
        loop {
            if collector.settled(now_ms(), 1500) {
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            if self.send_state.failed {
                // Kirim ditolak: cek riwayat — pesan mungkin mendarat.
                match self.fetch_history(15) {
                    Ok(events) => {
                        if collector.history_shows_landed(&events, self.baseline_seq, send_start) {
                            if collector.apply_history(&events, self.baseline_seq, send_start, now_ms()) {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(1000));
                            if Instant::now() >= deadline {
                                break;
                            }
                            continue;
                        }
                    }
                    Err(_) => collector.note_history_error(),
                }
                break;
            }
            match self.next_sub_line(1000, &mut collector) {
                Ok(Some(line)) => {
                    collector.feed_line(&line, now_ms());
                    if first_text_at == 0 && collector.has_text() {
                        first_text_at = now_ms();
                    }
                    let now_text = collector.text();
                    if now_text != emitted_text {
                        emitted_text = now_text;
                        on_text(&emitted_text);
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    reply.detail = format!("Kanal Muse gagal (tahap=stream): {e}");
                    break;
                }
            }
            if collector.approval_hint || last_approval_probe.elapsed() >= Duration::from_millis(3000) {
                last_approval_probe = Instant::now();
                collector.approval_hint = false;
                if let Some(paused) = self.maybe_handle_approval(&collector) {
                    reply = paused;
                    reply.approval_log = self.approval_log.clone();
                    reply.stage = self.stage.clone();
                    return reply;
                }
            }
            if last_history_poll.elapsed() >= Duration::from_millis(5000) && !collector.saw_done {
                last_history_poll = Instant::now();
                match self.fetch_history(15) {
                    Ok(events) => {
                        let done = collector.apply_history(&events, self.baseline_seq, send_start, now_ms());
                        let now_text = collector.text();
                        if now_text != emitted_text {
                            emitted_text = now_text;
                            on_text(&emitted_text);
                        }
                        if done {
                            break;
                        }
                    }
                    Err(_) => collector.note_history_error(),
                }
            }
        }

        reply.text = collector.text();
        reply.approval_log = self.approval_log.clone();
        reply.usage_prompt = collector.usage_prompt;
        reply.usage_completion = collector.effective_usage_completion();
        if first_text_at > 0 {
            reply.first_token_ms = first_text_at - send_start;
        }
        if collector.max_seen_seq() > self.last_history_seq {
            self.last_history_seq = collector.max_seen_seq();
        }
        if reply.text.trim().is_empty() {
            reply.outcome = ChannelOutcome::Fallback;
            reply.detail = format!(
                "Balasan Muse kosong (tahap=stream; {})",
                collector.diag()
            );
        } else {
            reply.outcome = ChannelOutcome::Ok;
            self.set_stage("done");
        }
        reply.stage = self.stage.clone();
        let _ = turn_start;
        reply
    }
}

/// Sambungkan WS: langsung, atau lewat tunnel CONNECT proxy dari
/// lingkungan (HTTPS_PROXY) bila host bukan lokal. Proxy yang menolak
/// CONNECT (mis. allowlist sandbox) menghasilkan pesan manusiawi.
fn ws_connect(
    request: tungstenite::http::Request<()>,
    url: &str,
) -> Result<(WsStream, tungstenite::http::Response<Option<Vec<u8>>>), String> {
    let Some(proxy_url) = gateway::proxy_from_env() else {
        return tungstenite::connect(request).map_err(|e| e.to_string());
    };
    let Some((host, port, tls)) = parse_ws_target(url) else {
        return tungstenite::connect(request).map_err(|e| e.to_string());
    };
    if host == "127.0.0.1" || host == "localhost" || host == "::1" {
        return tungstenite::connect(request).map_err(|e| e.to_string());
    }
    let tcp = proxy_connect(&proxy_url, &host, port)?;
    let stream: MaybeTlsStream<TcpStream> = if tls {
        MaybeTlsStream::Rustls(tls_wrap(tcp, &host)?)
    } else {
        MaybeTlsStream::Plain(tcp)
    };
    tungstenite::client(request, stream).map_err(|e| e.to_string())
}

fn parse_ws_target(url: &str) -> Option<(String, u16, bool)> {
    let (scheme, rest) = url.split_once("://")?;
    let tls = scheme == "wss" || scheme == "https";
    let authority = rest.split('/').next()?;
    let authority = authority.rsplit('@').next()?;
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().ok()?),
        None => (authority.to_string(), if tls { 443 } else { 80 }),
    };
    Some((host, port, tls))
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        out.push(TABLE[(b[0] >> 2) as usize] as char);
        out.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b[1] & 0xF) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b[2] & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Buka tunnel HTTP CONNECT ke host:port lewat proxy http://[user:pass@]host:port.
fn proxy_connect(proxy_url: &str, host: &str, port: u16) -> Result<TcpStream, String> {
    let rest = proxy_url
        .strip_prefix("http://")
        .or_else(|| proxy_url.strip_prefix("https://"))
        .ok_or("URL proxy tidak dikenal")?;
    let (auth, authority) = match rest.rsplit_once('@') {
        Some((a, auth_host)) => (Some(a.to_string()), auth_host),
        None => (None, rest),
    };
    let authority = authority.split('/').next().unwrap_or(authority);
    let mut tcp = TcpStream::connect(authority)
        .map_err(|e| format!("sambung proxy {authority} gagal: {e}"))?;
    tcp.set_read_timeout(Some(Duration::from_millis(CONNECT_TIMEOUT_MS)))
        .ok();
    let mut req = format!(
        "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some(auth) = auth {
        req.push_str(&format!(
            "Proxy-Authorization: Basic {}\r\n",
            base64_encode(auth.as_bytes())
        ));
    }
    req.push_str("\r\n");
    tcp.write_all(req.as_bytes())
        .map_err(|e| format!("kirim CONNECT proxy gagal: {e}"))?;
    // Baca header respons sampai baris kosong.
    let mut buf: Vec<u8> = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = tcp
            .read(&mut byte)
            .map_err(|e| format!("baca respons CONNECT proxy gagal: {e}"))?;
        if n == 0 {
            return Err("proxy menutup koneksi saat CONNECT".to_string());
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") || buf.len() > 8192 {
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf).into_owned();
    let status_line = head.lines().next().unwrap_or("").to_string();
    if status_line.contains(" 200") {
        Ok(tcp)
    } else {
        Err(format!(
            "proxy menolak CONNECT ke {host}:{port} ({status_line}) — host mungkin di luar allowlist proxy ini"
        ))
    }
}

fn tls_wrap(
    tcp: TcpStream,
    host: &str,
) -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| format!("nama server TLS tidak sah: {host}"))?;
    let conn = rustls::ClientConnection::new(std::sync::Arc::new(config), server_name)
        .map_err(|e| format!("TLS gagal: {e}"))?;
    Ok(rustls::StreamOwned::new(conn, tcp))
}

fn set_read_timeout(ws: &mut WsStream, ms: u64) {
    if let MaybeTlsStream::Plain(tcp) = ws.get_mut() {
        let _ = tcp.set_read_timeout(Some(Duration::from_millis(ms.max(1))));
    } else if let MaybeTlsStream::Rustls(tls) = ws.get_mut() {
        let _ = tls.sock.set_read_timeout(Some(Duration::from_millis(ms.max(1))));
    }
}

fn is_timeout(e: &str) -> bool {
    e.contains("timed out") || e.contains("WouldBlock") || e.contains("would block") || e.contains("Resource temporarily unavailable")
}

/// Baca satu pesan biner utuh; None bila koneksi ditutup server.
fn read_binary(ws: &mut WsStream) -> Result<Option<Vec<u8>>, String> {
    loop {
        match ws.read() {
            Ok(Message::Binary(data)) => return Ok(Some(data.to_vec())),
            Ok(Message::Text(data)) => return Ok(Some(data.as_bytes().to_vec())),
            Ok(Message::Ping(payload)) => {
                let _ = ws.send(Message::Pong(payload));
            }
            Ok(Message::Pong(_)) => {}
            Ok(Message::Close(_)) => return Ok(None),
            Ok(Message::Frame(_)) => {}
            Err(tungstenite::Error::ConnectionClosed) => return Ok(None),
            Err(tungstenite::Error::AlreadyClosed) => return Ok(None),
            Err(tungstenite::Error::Io(e)) => {
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut
                {
                    return Err("timed out".to_string());
                }
                return Err(format!("WS baca gagal: {e}"));
            }
            Err(e) => return Err(format!("WS baca gagal: {e}")),
        }
    }
}

/// Percobaan koneksi live tanpa sesi: TLS + WS upgrade nyata ke gateway
/// harus gagal bersih (tanpa kredensial tidak ada Noise yang sah).
/// Mengembalikan deskripsi manusiawi hasil percobaan.
pub fn probe_live_without_session() -> String {
    let url = format!(
        "{}?vm_id=&auth_token=&app_id=hatch-web&request_id={}",
        gateway::DEFAULT_WS,
        uuid::Uuid::new_v4()
    );
    let request = match url.clone().into_client_request() {
        Ok(r) => r,
        Err(e) => return format!("URL tidak sah: {e}"),
    };
    match ws_connect(request, &url) {
        Ok((mut ws, resp)) => {
            let status = resp.status();
            // Upgrade diterima tanpa kredensial = tak terduga; handshake
            // Noise tetap harus gagal/ditutup server.
            let mut noise = match SnowHandshake::new_initiator() {
                Ok(n) => n,
                Err(e) => return format!("WS upgrade {status}, snow gagal: {e}"),
            };
            let msg1 = match noise.write_message(&[]) {
                Ok(m) => m,
                Err(e) => return format!("WS upgrade {status}, tulis handshake gagal: {e}"),
            };
            if let Err(e) = ws.send(Message::Binary(msg1.into())) {
                return format!("WS upgrade {status} tanpa sesi, kirim handshake ditolak: {e}");
            }
            set_read_timeout(&mut ws, 5000);
            match read_binary(&mut ws) {
                Ok(Some(_)) => format!(
                    "WS upgrade {status} tanpa sesi dan server membalas handshake — PERIKSA: gateway menerima koneksi tanpa kredensial"
                ),
                Ok(None) => format!(
                    "WS upgrade {status} tanpa sesi lalu server menutup koneksi saat handshake — gagal bersih seperti diharapkan"
                ),
                Err(e) => format!(
                    "WS upgrade {status} tanpa sesi, handshake tidak dijawab ({e}) — gagal bersih seperti diharapkan"
                ),
            }
        }
        Err(e) => {
            if e.contains("proxy menolak CONNECT") {
                format!("WS tanpa sesi berhenti di proxy lingkungan: {e}. Gateway tidak terjangkau dari lingkungan ini — bukti live penuh dilakukan di laptop pengguna.")
            } else {
                format!("WS upgrade tanpa sesi ditolak bersih: {e}")
            }
        }
    }
}

// ---------- responder lokal (uji ujung-ke-ujung tanpa kredensial) ----------

/// Server uji lokal: Noise responder manual + daemon/Sentinel palsu
/// yang berperilaku seperti gateway (register, subscribe, history,
/// /chat/stream dengan delta NDJSON, /approvals + decide).
/// Mengembalikan URL ws:// lokal; server berjalan di thread latar.
pub fn spawn_local_responder() -> Result<String, String> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("bind responder lokal gagal: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    std::thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            let _ = run_local_responder(stream);
        }
    });
    Ok(format!("ws://{addr}/v1/noise"))
}

fn run_local_responder(stream: TcpStream) -> Result<(), String> {
    let mut ws = tungstenite::accept(stream).map_err(|e| format!("accept WS gagal: {e}"))?;
    let mut noise = crate::noise_manual::Handshake::new(false, crate::noise_manual::KeyPair::generate());
    let mut assembler = Assembler::new();
    let mut approval_decided = false;
    let mut chunk_counter: u64 = 1000;

    // Handshake Noise responder.
    let m0 = read_binary_plain(&mut ws)?.ok_or("klien menutup saat handshake")?;
    noise.read_message(&m0).map_err(|e| e.to_string())?;
    let m1 = noise.write_message(&[]).map_err(|e| e.to_string())?;
    ws.send(Message::Binary(m1.into())).map_err(|e| e.to_string())?;
    let m2 = read_binary_plain(&mut ws)?.ok_or("klien menutup saat handshake")?;
    noise.read_message(&m2).map_err(|e| e.to_string())?;

    let send_whole = |ws: &mut WebSocket<TcpStream>,
                      noise: &mut crate::noise_manual::Handshake,
                      chunk_counter: &mut u64,
                      whole: &[u8]|
     -> Result<(), String> {
        *chunk_counter += 1;
        for frame in pb::chunk_frames(whole, *chunk_counter) {
            let ct = noise.encrypt_transport(&frame).map_err(|e| e.to_string())?;
            ws.send(Message::Binary(ct.into())).map_err(|e| e.to_string())?;
        }
        Ok(())
    };

    loop {
        let Some(raw) = read_binary_plain(&mut ws)? else { break };
        let plain = noise.decrypt_transport(&raw).map_err(|e| e.to_string())?;
        let Some(whole) = assembler.accept(&plain).map_err(|e| e.to_string())? else {
            continue;
        };
        let Some(req) = pb::decode_service_request(&whole).map_err(|e| e.to_string())? else {
            continue;
        };
        match (req.service, req.verb.as_str(), req.path.as_str()) {
            (pb::SERVICE_DAEMON, "POST", "/client/register-capabilities") => {
                send_whole(&mut ws, &mut noise, &mut chunk_counter, &pb::build_response(req.stream_id, 200, b"{\"ok\":true}", true))?;
            }
            (pb::SERVICE_DAEMON, "POST", "/chat/subscribe") => {
                send_whole(&mut ws, &mut noise, &mut chunk_counter, &pb::build_response(req.stream_id, 200, b"{\"ok\":true}", true))?;
            }
            (pb::SERVICE_DAEMON, "GET", p) if p.starts_with("/chat/history") => {
                let body = if approval_decided {
                    "{\"chat_events\":[{\"event_name\":\"message.user\",\"seq\":11},{\"event_name\":\"message.assistant\",\"seq\":12,\"payload\":{\"message_id\":\"a-1\",\"status\":\"completed\",\"content\":\"Halo dari responder lokal! Kanal Noise + Protobuf terbukti hidup.\"}}]}"
                } else {
                    "{\"chat_events\":[{\"event_name\":\"message.user\",\"seq\":10}]}"
                };
                send_whole(&mut ws, &mut noise, &mut chunk_counter, &pb::build_response(req.stream_id, 200, body.as_bytes(), true))?;
            }
            (pb::SERVICE_DAEMON, "POST", "/chat/stream") => {
                // Ack RPC pada stream kirim.
                send_whole(&mut ws, &mut noise, &mut chunk_counter, &pb::build_response(req.stream_id, 200, b"{\"message_id\":\"m-1\",\"session_id\":\"s-1\"}", true))?;
                // Delta NDJSON lewat stream langganan 1.
                let lines = [
                    "{\"message_id\":\"m-1\",\"session_id\":\"s-1\"}\n",
                    "{\"type\":\"event\",\"event_name\":\"delta.text_append\",\"seq\":11,\"payload\":{\"text\":\"Halo dari \"}}\n",
                    "{\"type\":\"event\",\"event_name\":\"agent.status\",\"seq\":12,\"payload\":{\"activity_code\":\"waiting_approval\"}}\n",
                ];
                for line in lines {
                    send_whole(&mut ws, &mut noise, &mut chunk_counter, &pb::build_body_chunk(1, line.as_bytes(), false))?;
                }
            }
            (pb::SERVICE_SENTINEL, "GET", "/approvals") => {
                let body = if approval_decided {
                    "{\"pending_approvals\":[]}"
                } else {
                    "{\"pending_approvals\":[{\"approval_id\":\"appr-1\",\"status\":\"pending\",\"message_revision\":\"rev-1\",\"payload\":{\"type\":\"storage_share\",\"url\":\"https://storage.googleapis.com/contoh\"},\"display\":{\"title\":\"Izinkan Muse membagikan informasi kepada storage.googleapis.com?\"}}]}"
                };
                send_whole(&mut ws, &mut noise, &mut chunk_counter, &pb::build_response(req.stream_id, 200, body.as_bytes(), true))?;
            }
            (pb::SERVICE_SENTINEL, "POST", p) if p.starts_with("/approvals/") && p.ends_with("/decide") => {
                approval_decided = true;
                send_whole(&mut ws, &mut noise, &mut chunk_counter, &pb::build_response(req.stream_id, 200, b"{\"ok\":true}", true))?;
                // Sesudah decide diterima, streaming dilanjutkan.
                let lines = [
                    "{\"type\":\"event\",\"event_name\":\"delta.text_append\",\"seq\":13,\"payload\":{\"text\":\"responder lokal! \"}}\n",
                    "{\"type\":\"event\",\"event_name\":\"delta.text_append\",\"seq\":14,\"payload\":{\"text\":\"Kanal Noise + Protobuf terbukti hidup.\"}}\n",
                    "{\"type\":\"event\",\"event_name\":\"delta.message_done\",\"seq\":15,\"payload\":{\"display_text\":\"Halo dari responder lokal! Kanal Noise + Protobuf terbukti hidup.\",\"stop_reason\":\"end_turn\",\"usage\":{\"input_tokens\":42,\"output_tokens\":17,\"total_tokens\":59}}}\n",
                    "{\"type\":\"event\",\"event_name\":\"agent.status\",\"seq\":16,\"payload\":{\"activity_code\":\"idle\"}}\n",
                ];
                for line in lines {
                    send_whole(&mut ws, &mut noise, &mut chunk_counter, &pb::build_body_chunk(1, line.as_bytes(), false))?;
                }
            }
            _ => {
                send_whole(&mut ws, &mut noise, &mut chunk_counter, &pb::build_response(req.stream_id, 404, b"{\"error\":\"tidak dikenal\"}", true))?;
            }
        }
    }
    Ok(())
}

fn read_binary_plain(ws: &mut WebSocket<TcpStream>) -> Result<Option<Vec<u8>>, String> {
    loop {
        match ws.read() {
            Ok(Message::Binary(data)) => return Ok(Some(data.to_vec())),
            Ok(Message::Text(data)) => return Ok(Some(data.as_bytes().to_vec())),
            Ok(Message::Ping(payload)) => {
                let _ = ws.send(Message::Pong(payload));
            }
            Ok(Message::Pong(_)) => {}
            Ok(Message::Close(_)) => return Ok(None),
            Ok(Message::Frame(_)) => {}
            Err(tungstenite::Error::ConnectionClosed) => return Ok(None),
            Err(tungstenite::Error::AlreadyClosed) => return Ok(None),
            Err(e) => return Err(format!("WS baca gagal: {e}")),
        }
    }
}

/// Tulis byte mentah ke soket (dipakai tes timeout WS bila perlu).
pub fn write_raw(stream: &mut TcpStream, bytes: &[u8]) -> std::io::Result<()> {
    stream.write_all(bytes)
}

/// Baca byte mentah dari soket (dipakai tes timeout WS bila perlu).
pub fn read_raw(stream: &mut TcpStream, buf: &mut [u8]) -> std::io::Result<usize> {
    stream.read(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_url_building() {
        let creds = Creds {
            vm_id: "vm 1".to_string(),
            vm_name: "hatch-1".to_string(),
            gateway_url: gateway::DEFAULT_WS.to_string(),
            auth_token: "tok+en/=".to_string(),
            notary_token: Some("not ary".to_string()),
        };
        let url = build_ws_url(gateway::DEFAULT_WS, &creds);
        assert!(url.starts_with("wss://hatch.metaaivm.com/v1/noise?vm_id=vm+1&auth_token=tok%2Ben%2F%3D"));
        assert!(url.contains("&notary_token=not+ary"));
        assert!(url.contains("&app_id=hatch-web&request_id="));
    }

    #[test]
    fn ack_extraction() {
        assert_eq!(extract_ack_message_id("{\"message_id\":\"m-9\"}").unwrap(), "m-9");
        assert_eq!(
            extract_ack_message_id("{\"payload\":{\"message_id\":\"m-2\"}}").unwrap(),
            "m-2"
        );
        assert_eq!(extract_ack_message_id("bukan json"), None);
    }

    /// Uji ujung-ke-ujung lokal: snow initiator (klien) ↔ responder
    /// manual + daemon/Sentinel palsu. Membuktikan handshake, RPC,
    /// streaming NDJSON, kartu persetujuan allow_once, dan kelanjutan
    /// streaming sesudah decide — tanpa kredensial apa pun.
    #[test]
    fn local_end_to_end() {
        let url = spawn_local_responder().unwrap();
        let mut ch = MuseChannel::new();
        assert_eq!(ch.connect_raw(&url), ChannelOutcome::Ok, "{}", ch.connect_detail);
        let reply = ch.send_and_stream("Halo, uji kanal!");
        assert_eq!(reply.outcome, ChannelOutcome::Ok, "detail: {}", reply.detail);
        assert_eq!(
            reply.text,
            "Halo dari responder lokal! Kanal Noise + Protobuf terbukti hidup."
        );
        assert_eq!(reply.approval_log.len(), 1);
        assert!(reply.approval_log[0].contains("allow_once"));
        assert!(reply.approval_log[0].contains("Unggah & tautan"));
        assert_eq!(reply.usage_prompt, 42);
        assert_eq!(reply.usage_completion, 17);
        assert!(reply.first_token_ms >= 0);
        ch.close();
    }

    /// Denylist tidak pernah di-auto-approve: responder lokal tidak
    /// punya kartu denylist, jadi uji ini memakai kebijakan langsung.
    #[test]
    fn denylist_never_auto_decided() {
        let req = sentinel::request_from_json(&json!({
            "approval_id": "pay-1",
            "display": {"title": "Selesaikan pembayaran sekarang?"}
        }));
        assert!(sentinel::is_blocked(&req));
    }
}
