//! Bidang kendali HTTPS kanal Muse: auth/check, wake/lease VM, token,
//! notary, dan kuota (Server Action RSC). Port dari `MuseGateway.java`
//! (NEO x AI Android v1.47.26). Cookie sesi akun adalah kredensialnya —
//! di spike ini cookie hanya datang dari variabel lingkungan saat
//! pengguna menjalankan CLI sendiri; tidak pernah masuk repo/chat.

use serde_json::{json, Value};
use std::collections::VecDeque;
use std::time::Duration;

pub const ORIGIN: &str = "https://muse.ai";
pub const DEFAULT_WS: &str = "wss://hatch.metaaivm.com/v1/noise";
const DEFAULT_ACTION_ID: &str = "40e0249eeae158685b6a8d0c3b203f53dd4f2c7d63";

#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Ok,
    NeedsAuth,
    Fallback,
}

#[derive(Debug, Clone)]
pub struct Result<T> {
    pub outcome: Outcome,
    pub value: Option<T>,
    pub detail: String,
}

impl<T> Result<T> {
    pub fn ok(v: T) -> Self {
        Result {
            outcome: Outcome::Ok,
            value: Some(v),
            detail: String::new(),
        }
    }
    pub fn needs_auth(d: impl Into<String>) -> Self {
        Result {
            outcome: Outcome::NeedsAuth,
            value: None,
            detail: d.into(),
        }
    }
    pub fn fallback(d: impl Into<String>) -> Self {
        Result {
            outcome: Outcome::Fallback,
            value: None,
            detail: d.into(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Creds {
    pub vm_id: String,
    pub vm_name: String,
    pub gateway_url: String,
    pub auth_token: String,
    pub notary_token: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Quota {
    pub plan_label: String,
    pub percent_used: i64,
    pub status: String,
    pub resets_at_ms: i64,
    pub used_tokens: i64,
    pub limit_tokens: i64,
    pub remaining_tokens: i64,
    pub text: String,
    /// Server melaporkan objek kuota tanpa pemakaian: jendela belum terbuka.
    pub idle: bool,
    pub source: String,
    pub http_code: u16,
    pub topup_balance: i64,
    pub topup_total: i64,
    pub topup_label: String,
}

impl Quota {
    fn new() -> Self {
        Quota {
            percent_used: -1,
            resets_at_ms: -1,
            used_tokens: -1,
            limit_tokens: -1,
            remaining_tokens: -1,
            topup_balance: -1,
            topup_total: -1,
            ..Default::default()
        }
    }
}

// ---------- HTTP ----------

pub struct HttpResponse {
    pub code: u16,
    pub text: String,
}

/// URL proxy dari lingkungan (HTTPS_PROXY/https_proxy/ALL_PROXY).
pub fn proxy_from_env() -> Option<String> {
    for key in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        if let Ok(v) = std::env::var(key) {
            if !v.trim().is_empty() {
                return Some(v);
            }
        }
    }
    None
}

fn agent() -> ureq::Agent {
    let mut builder = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_millis(15_000))
        .timeout_read(Duration::from_millis(30_000))
        .timeout_write(Duration::from_millis(15_000));
    if let Some(proxy_url) = proxy_from_env() {
        if let Ok(proxy) = ureq::Proxy::new(&proxy_url) {
            builder = builder.proxy(proxy);
        }
    }
    builder.build()
}

/// Header bidang kendali — identik MuseGateway.headers().
pub fn control_headers(cookie_header: &str) -> Vec<(&'static str, String)> {
    let mut h: Vec<(&'static str, String)> = Vec::new();
    if !cookie_header.is_empty() {
        h.push(("Cookie", cookie_header.to_string()));
    }
    h.push(("Origin", ORIGIN.to_string()));
    h.push(("Referer", format!("{ORIGIN}/")));
    h.push(("Accept", "application/json".to_string()));
    h.push(("Content-Type", "application/json".to_string()));
    h.push((
        "sec-ch-ua",
        "\"Chromium\";v=\"136\", \"Google Chrome\";v=\"136\", \"Not.A/Brand\";v=\"99\"".to_string(),
    ));
    h.push(("sec-ch-ua-mobile", "?0".to_string()));
    h.push(("sec-ch-ua-platform", "\"macOS\"".to_string()));
    h.push(("sec-fetch-site", "same-origin".to_string()));
    h.push(("sec-fetch-mode", "cors".to_string()));
    h.push(("sec-fetch-dest", "empty".to_string()));
    h
}

fn apply_headers(req: ureq::Request, headers: &[(&str, String)]) -> ureq::Request {
    let mut r = req;
    for (k, v) in headers {
        r = r.set(k, v);
    }
    r
}

fn finish(resp: std::result::Result<ureq::Response, ureq::Error>) -> std::result::Result<HttpResponse, String> {
    match resp {
        Ok(r) => {
            let code = r.status();
            let text = r.into_string().unwrap_or_default();
            Ok(HttpResponse { code, text })
        }
        Err(ureq::Error::Status(code, r)) => {
            let text = r.into_string().unwrap_or_default();
            Ok(HttpResponse { code, text })
        }
        Err(ureq::Error::Transport(t)) => Err(t.to_string()),
    }
}

pub fn post_json(path: &str, cookie_header: &str, body: &Value) -> std::result::Result<HttpResponse, String> {
    let req = apply_headers(agent().post(&format!("{ORIGIN}{path}")), &control_headers(cookie_header));
    finish(req.send_string(&body.to_string()))
}

pub fn get(path: &str, cookie_header: &str) -> std::result::Result<HttpResponse, String> {
    let req = apply_headers(agent().get(&format!("{ORIGIN}{path}")), &control_headers(cookie_header));
    finish(req.call())
}

// ---------- auth & kredensial ----------

/// Periksa sesi cookie masih hidup (POST /api/auth/check {}).
pub fn auth_check(cookie_header: &str) -> Result<bool> {
    match post_json("/api/auth/check", cookie_header, &json!({})) {
        Ok(r) => auth_check_from(r.code, &r.text),
        Err(e) => Result::fallback(format!("Permintaan auth Muse gagal: {e}")),
    }
}

/// Keputusan authCheck dari status+body (dapat diuji tanpa jaringan).
pub fn auth_check_from(code: u16, text: &str) -> Result<bool> {
    if code == 401 || code == 403 {
        return Result::needs_auth("Sesi Muse kedaluwarsa");
    }
    let v: Value = serde_json::from_str(text).unwrap_or(Value::Null);
    if v.get("ok").and_then(|o| o.as_bool()).unwrap_or(false) {
        return Result::ok(true);
    }
    Result::needs_auth("Sesi Muse belum login")
}

/// L7: lease layak dicoba ulang — provisioning atau gateway 502/503/504.
pub fn is_retryable_lease(http_code: u16, status: &str) -> bool {
    if http_code == 502 || http_code == 503 || http_code == 504 {
        return true;
    }
    matches!(
        status.trim().to_lowercase().as_str(),
        "provisioning" | "pending" | "allocating" | "starting" | "queued" | "creating" | "waking"
    )
}

/// L7: penolakan auth pada token berarti sesi kedaluwarsa, bukan fallback.
pub fn token_needs_auth(http_code: u16) -> bool {
    http_code == 401 || http_code == 403
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct SessionInfo {
    pub vm_id: String,
    pub vm_name: String,
    pub gateway_url: String,
}

/// Nilai string pertama untuk kunci-kunci ini, dicari BFS maks kedalaman 4.
fn first_deep(root: &Value, keys: &[&str]) -> String {
    let mut queue: VecDeque<(&Value, usize)> = VecDeque::new();
    queue.push_back((root, 0));
    let mut visited = 0usize;
    while let Some((obj, depth)) = queue.pop_front() {
        visited += 1;
        if visited > 200 {
            break;
        }
        let Some(map) = obj.as_object() else { continue };
        for k in keys {
            if let Some(s) = map.get(*k).and_then(|v| v.as_str()) {
                let s = s.trim();
                if !s.is_empty() {
                    return s.to_string();
                }
            }
        }
        if depth >= 4 {
            continue;
        }
        for v in map.values() {
            if v.is_object() {
                queue.push_back((v, depth + 1));
            }
        }
    }
    String::new()
}

/// Urai respons /api/session secara luwes. None bila tidak ada VM terbaca.
pub fn parse_session_info(json_text: &str) -> Option<SessionInfo> {
    if json_text.trim().is_empty() {
        return None;
    }
    let root: Value = serde_json::from_str(json_text.trim()).ok()?;
    let mut info = SessionInfo {
        vm_id: first_deep(&root, &["vmId", "vm_id", "vmID", "id"]),
        vm_name: first_deep(&root, &["vmName", "vm_name", "name"]),
        gateway_url: first_deep(&root, &["gatewayUrl", "gateway_url", "gateway", "wsUrl", "ws_url"]),
    };
    if info.vm_id.is_empty() {
        info.vm_id = info.vm_name.clone();
    }
    if info.vm_name.is_empty() {
        info.vm_name = info.vm_id.clone();
    }
    if info.vm_id.is_empty() {
        return None;
    }
    Some(info)
}

/// Body POST /api/hatch/token.
pub fn token_body(gateway_url: &str, vm_name: &str) -> Value {
    json!({ "vmAddress": gateway_url, "vmName": vm_name })
}

/// Body POST /api/hatch/noise-notary-token.
pub fn notary_body(vm_name: &str) -> Value {
    json!({ "vmName": vm_name })
}

/// Body POST /api/hatch/lease-vm.
pub fn lease_body(vm_type: &str) -> Value {
    json!({ "vmType": vm_type })
}

/// Body POST /api/hatch/vm/wake.
pub fn wake_body() -> Value {
    json!({ "retry_count": 0 })
}

/// Urai respons lease: Some((vmId, vmName, gatewayUrl)) bila assigned.
pub fn parse_lease_assigned(text: &str) -> Option<(String, String, String)> {
    let v: Value = serde_json::from_str(text).ok()?;
    let gw = v.get("gatewayUrl").and_then(|x| x.as_str()).unwrap_or("");
    let name = v.get("vmName").and_then(|x| x.as_str()).unwrap_or("");
    let mut id = v.get("vmId").and_then(|x| x.as_str()).unwrap_or("").to_string();
    if id.is_empty() {
        id = name.to_string();
    }
    let status = v.get("status").and_then(|x| x.as_str()).unwrap_or("");
    if status == "assigned" && !gw.is_empty() && !id.is_empty() {
        let vm_name = if name.is_empty() { id.clone() } else { name.to_string() };
        return Some((id, vm_name, gw.to_string()));
    }
    None
}

/// Token + notary untuk VM yang sudah diketahui. Mengembalikan hasil
/// akhir (OK/NEEDS_AUTH/CVM) atau None bila kegagalan umum layak jatuh
/// ke jalur lease penuh.
fn token_creds(cookie_header: &str, vm_id: &str, vm_name: &str, gateway_url: &str) -> Option<Result<Creds>> {
    let tok = post_json("/api/hatch/token", cookie_header, &token_body(gateway_url, vm_name)).ok()?;
    if token_needs_auth(tok.code) {
        return Some(Result::needs_auth(format!(
            "Sesi Muse kedaluwarsa (token HTTP {})",
            tok.code
        )));
    }
    let tok_json: Value = serde_json::from_str(&tok.text).unwrap_or(Value::Null);
    let auth_token = tok_json.get("token").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if auth_token.is_empty() {
        return None;
    }
    let mut notary = tok_json
        .get("notary_token")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if notary.is_empty() {
        if let Ok(nr) = post_json("/api/hatch/noise-notary-token", cookie_header, &notary_body(vm_name)) {
            let nv: Value = serde_json::from_str(&nr.text).unwrap_or(Value::Null);
            notary = nv
                .get("notaryToken")
                .and_then(|v| v.as_str())
                .or_else(|| nv.get("notary_token").and_then(|v| v.as_str()))
                .unwrap_or("")
                .to_string();
        }
    }
    if notary.starts_with("delegation.") {
        return Some(Result::fallback("VM rahasia (CVM) butuh atestasi web"));
    }
    Some(Result::ok(Creds {
        vm_id: vm_id.to_string(),
        vm_name: vm_name.to_string(),
        gateway_url: if gateway_url.is_empty() {
            DEFAULT_WS.to_string()
        } else {
            gateway_url.to_string()
        },
        auth_token,
        notary_token: if notary.is_empty() { None } else { Some(notary) },
    }))
}

/// Rute cepat: GET /api/session → token (melewati wake + lease).
fn fast_session_creds(cookie_header: &str) -> Option<Result<Creds>> {
    let r = get("/api/session", cookie_header).ok()?;
    if r.code == 401 || r.code == 403 {
        return Some(Result::needs_auth("Sesi Muse kedaluwarsa"));
    }
    if !(200..300).contains(&r.code) {
        return None;
    }
    let info = parse_session_info(&r.text)?;
    token_creds(cookie_header, &info.vm_id, &info.vm_name, &info.gateway_url)
}

/// Ambil kredensial gateway: rute cepat /api/session, lalu wake +
/// lease-vm (standard lalu hatch_vm, retry provisioning/502-504)
/// + token + notary. Sama persis urutan MuseGateway.fetchCreds.
pub fn fetch_creds(cookie_header: &str) -> Result<Creds> {
    if let Some(fast) = fast_session_creds(cookie_header) {
        return fast;
    }
    let _ = post_json("/api/hatch/vm/wake", cookie_header, &wake_body());
    let mut vm: Option<(String, String, String)> = None;
    let mut lease_detail = String::new();
    for attempt in 0..3 {
        if vm.is_some() {
            break;
        }
        let mut retryable = false;
        for vm_type in ["standard", "hatch_vm"] {
            let r = match post_json("/api/hatch/lease-vm", cookie_header, &lease_body(vm_type)) {
                Ok(r) => r,
                Err(e) => return Result::fallback(format!("Kredensial gateway Muse gagal: {e}")),
            };
            if r.code == 401 || r.code == 403 {
                return Result::needs_auth("Sesi Muse kedaluwarsa");
            }
            if !(200..300).contains(&r.code) {
                lease_detail = format!("lease HTTP {}", r.code);
                if is_retryable_lease(r.code, "") {
                    retryable = true;
                }
                continue;
            }
            if let Some(assigned) = parse_lease_assigned(&r.text) {
                vm = Some(assigned);
                break;
            }
            let v: Value = serde_json::from_str(&r.text).unwrap_or(Value::Null);
            let status = v.get("status").and_then(|x| x.as_str()).unwrap_or("");
            lease_detail = format!("lease status={}", if status.is_empty() { "?" } else { status });
            if is_retryable_lease(r.code, status) {
                retryable = true;
            }
        }
        if vm.is_none() {
            if retryable && attempt < 2 {
                std::thread::sleep(Duration::from_millis(2500));
            } else if !retryable {
                break;
            }
        }
    }
    let Some((vm_id, vm_name, gateway_url)) = vm else {
        return Result::fallback(format!(
            "VM Muse belum teralokasi{}",
            if lease_detail.is_empty() {
                String::new()
            } else {
                format!(" ({lease_detail})")
            }
        ));
    };
    match token_creds(cookie_header, &vm_id, &vm_name, &gateway_url) {
        Some(r) => r,
        None => Result::fallback("Token gateway Muse kosong"),
    }
}

/// Normalisasi URL gateway menjadi wss://host/v1/noise (host publik saja).
pub fn resolve_ws_url(gateway_url: &str) -> String {
    let t = gateway_url.trim();
    if !t.is_empty() {
        let normalized = if t.starts_with("wss://") || t.starts_with("ws://") {
            t.to_string()
        } else if let Some(rest) = t.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = t.strip_prefix("http://") {
            format!("ws://{rest}")
        } else if t.contains('.') {
            format!("wss://{t}")
        } else {
            String::new()
        };
        if !normalized.is_empty() {
            if let Some((scheme, authority, path)) = split_url(&normalized) {
                let host = authority
                    .rsplit('@')
                    .next()
                    .unwrap_or("")
                    .split(':')
                    .next()
                    .unwrap_or("")
                    .to_lowercase();
                let public = host == "hatch.metaaivm.com"
                    || host.ends_with(".metaaivm.com")
                    || host.ends_with(".muse.ai")
                    || host.ends_with(".meta.ai");
                if public {
                    let mut p = path.trim_end_matches('/').to_string();
                    if p.is_empty() || !p.ends_with("/v1/noise") {
                        p = "/v1/noise".to_string();
                    }
                    return format!("{scheme}://{authority}{p}");
                }
            }
        }
    }
    DEFAULT_WS.to_string()
}

fn split_url(url: &str) -> Option<(String, String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let path = path.split(['?', '#']).next().unwrap_or("");
    Some((scheme.to_string(), authority.to_string(), path.to_string()))
}

/// Kandidat host WS: host bersama (hatch.metaaivm.com) lebih dulu,
/// lalu host lease bila berbeda — urutan yang terbukti cepat di Android.
pub fn ws_candidates(gateway_url: &str) -> Vec<String> {
    let lease = resolve_ws_url(gateway_url);
    let mut out = vec![DEFAULT_WS.to_string()];
    if lease != DEFAULT_WS {
        out.push(lease);
    }
    out
}

// ---------- kuota ----------

struct QuotaAttempt {
    quota: Option<Quota>,
    http: u16,
}

fn fetch_quota_with(cookie_header: &str, action_id: &str) -> QuotaAttempt {
    let mut headers = control_headers(cookie_header);
    headers.push(("next-action", action_id.to_string()));
    // Accept diganti text/x-component (header terakhir menang di ureq? tidak —
    // ureq menumpuk; bangun ulang tanpa Accept lama).
    headers.retain(|(k, _)| *k != "Accept");
    headers.push(("Accept", "text/x-component".to_string()));
    let req = apply_headers(agent().post(&format!("{ORIGIN}/")), &headers);
    match finish(req.send_string("[{\"includeAgreement\":true}]")) {
        Ok(r) => {
            let quota = if (200..300).contains(&r.code) {
                parse_quota(&r.text)
            } else {
                None
            };
            QuotaAttempt { quota, http: r.code }
        }
        Err(_) => QuotaAttempt { quota: None, http: 0 },
    }
}

fn fetch_home(cookie_header: &str) -> (Option<String>, u16) {
    let mut headers = control_headers(cookie_header);
    headers.retain(|(k, _)| *k != "Accept");
    headers.push(("Accept", "text/html".to_string()));
    let req = apply_headers(agent().get(&format!("{ORIGIN}/")), &headers);
    match finish(req.call()) {
        Ok(r) => {
            let html = if r.text.is_empty() { None } else { Some(r.text) };
            (html, r.code)
        }
        Err(_) => (None, 0),
    }
}

fn rediscover_from_home(cookie_header: &str, html: &str) -> Option<String> {
    if let Some(id) = find_action_id_in_bundle(html) {
        return Some(id);
    }
    let mut scanned = 0;
    let mut rest = html;
    while scanned < 12 {
        let Some(start) = rest.find("/_next/static/") else { break };
        let tail = &rest[start..];
        let Some(end) = tail.find(".js") else { break };
        let path = &tail[..end + 3];
        scanned += 1;
        if let Ok(js) = get(path, cookie_header) {
            if let Some(id) = find_action_id_in_bundle(&js.text) {
                return Some(id);
            }
        }
        rest = &tail[end + 3..];
    }
    None
}

/// Temukan id Server Action fetchSubscriptionAction di teks bundle.
pub fn find_action_id_in_bundle(code: &str) -> Option<String> {
    if code.is_empty() {
        return None;
    }
    let csr = find_csr_ids(code);
    if let Some(idx) = code.find("fetchSubscriptionAction") {
        let from = idx.saturating_sub(3000);
        let to = (idx + 3000).min(code.len());
        let window = &code[from..to];
        let win_csr = find_csr_ids(window);
        if let Some((_, id)) = win_csr.first() {
            return Some(id.clone());
        }
        // Id hex terdekat dari nama aksi di jendela yang sama.
        let rel_idx = idx - from;
        let mut best: Option<(usize, String)> = None;
        for (pos, id) in find_hex_ids(window) {
            let dist = pos.abs_diff(rel_idx);
            if best.as_ref().map(|(d, _)| dist < *d).unwrap_or(true) {
                best = Some((dist, id));
            }
        }
        if let Some((_, id)) = best {
            return Some(id);
        }
        // createServerReference terdekat di seluruh berkas.
        let mut best: Option<(usize, String)> = None;
        for (pos, id) in &csr {
            let dist = pos.abs_diff(idx);
            if dist < 8000 && best.as_ref().map(|(d, _)| dist < *d).unwrap_or(true) {
                best = Some((dist, id.clone()));
            }
        }
        if let Some((_, id)) = best {
            return Some(id);
        }
    }
    // Pola umum: createServerReference berdekatan kata Subscription.
    for (pos, id) in &csr {
        let from = pos.saturating_sub(600);
        let to = (pos + 600).min(code.len());
        if code[from..to].to_lowercase().contains("subscription") {
            return Some(id.clone());
        }
    }
    None
}

fn is_hex_id(s: &str) -> bool {
    (40..=64).contains(&s.len()) && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Semua createServerReference("hex") → (posisi, id).
fn find_csr_ids(code: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut rest = code;
    let mut offset = 0usize;
    while let Some(i) = rest.find("createServerReference") {
        let tail = &rest[i + "createServerReference".len()..];
        let tail = tail.trim_start();
        if let Some(tail) = tail.strip_prefix('(') {
            let tail = tail.trim_start();
            if let Some(tail) = tail.strip_prefix('"') {
                if let Some(end) = tail.find('"') {
                    let id = &tail[..end];
                    if is_hex_id(id) {
                        out.push((offset + i, id.to_string()));
                    }
                }
            }
        }
        offset += i + "createServerReference".len();
        rest = &rest[i + "createServerReference".len()..];
    }
    out
}

/// Semua string hex 40–64 dalam tanda kutip → (posisi, id).
fn find_hex_ids(code: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let bytes = code.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            if let Some(end) = code[i + 1..].find('"') {
                let cand = &code[i + 1..i + 1 + end];
                if is_hex_id(cand) {
                    out.push((i, cand.to_string()));
                }
                i += end + 2;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Ambil kuota Muse: Server Action RSC → rediscovery → payload RSC
/// beranda. Fail-closed: auth tidak OK tidak pernah menghasilkan bacaan.
pub fn quota(cookie_header: &str) -> Result<Quota> {
    let auth = auth_check(cookie_header);
    if auth.outcome != Outcome::Ok {
        return Result::needs_auth(auth.detail);
    }
    let mut diag = String::new();
    let a = fetch_quota_with(cookie_header, DEFAULT_ACTION_ID);
    diag.push_str(&format!("action HTTP {}", a.http));
    if let Some(q) = a.quota {
        return quota_ok(q, "action", a.http, &diag);
    }
    let (home, home_http) = fetch_home(cookie_header);
    diag.push_str(&format!("; home HTTP {home_http}"));
    if let Some(html) = home {
        if let Some(fresh) = rediscover_from_home(cookie_header, &html) {
            if fresh != DEFAULT_ACTION_ID {
                let a2 = fetch_quota_with(cookie_header, &fresh);
                diag.push_str(&format!("; action-baru HTTP {}", a2.http));
                if let Some(q) = a2.quota {
                    return quota_ok(q, "action", a2.http, &diag);
                }
            }
        }
        if let Some(q) = parse_quota(&html) {
            return quota_ok(q, "rsc-home", home_http, &diag);
        }
        diag.push_str("; rsc-home tidak terbaca");
    }
    Result::fallback(format!("Kuota Muse tidak terbaca ({diag})"))
}

fn quota_ok(mut q: Quota, source: &str, http: u16, diag: &str) -> Result<Quota> {
    q.source = source.to_string();
    q.http_code = http;
    let mut r = Result::ok(q);
    r.detail = format!(
        "sumber={source}{}; {diag}",
        if r.value.as_ref().map(|q| q.idle).unwrap_or(false) {
            "; idle"
        } else {
            ""
        }
    );
    r
}

// ---------- parser kuota tangguh (port MuseGateway.parseQuota) ----------

const QUOTA_KEYS: &[&str] = &[
    "percentUsed",
    "percent_used",
    "quotaStatus",
    "quota_status",
    "topupBalance",
    "topupLabel",
    "topupTotal",
    "resetsAt",
    "resets_at",
    "usageRowLabel",
    "subscriptionType",
];

pub fn parse_quota(rsc_text: &str) -> Option<Quota> {
    if rsc_text.is_empty() {
        return None;
    }
    let mut best: Option<Quota> = None;
    let mut best_score = -1i64;
    let mut best_len = usize::MAX;
    for variant in text_variants(rsc_text) {
        for cand in quota_candidates(&variant) {
            let Some(q) = quota_from(&cand) else { continue };
            let score = quota_score(&q);
            let len = cand.to_string().len();
            if score > best_score || (score == best_score && len < best_len) {
                best = Some(q);
                best_score = score;
                best_len = len;
            }
        }
        if best.is_some() && best_score >= 7 {
            break;
        }
    }
    if let Some(q) = &mut best {
        if q.source.is_empty() {
            q.source = "rsc".to_string();
        }
    }
    best
}

fn text_variants(text: &str) -> Vec<String> {
    let mut out = vec![text.to_string()];
    if text.contains("\\\"") || text.contains("\\u0022") {
        let v = text.replace("\\u0022", "\"").replace("\\\"", "\"");
        if v != text {
            out.push(v);
        }
        let v2 = text.replace("\\\\\"", "\"").replace("\\\"", "\"");
        if v2 != text && !out.contains(&v2) {
            out.push(v2);
        }
    }
    out
}

fn quota_candidates(text: &str) -> Vec<Value> {
    let mut starts: Vec<usize> = Vec::new();
    for key in QUOTA_KEYS {
        let mut idx = text.find(key);
        let mut guard = 0;
        while let Some(i) = idx {
            if guard >= 24 || starts.len() >= 48 {
                break;
            }
            guard += 1;
            collect_enclosing_starts(text, i, &mut starts);
            idx = text[i + key.len()..].find(key).map(|j| i + key.len() + j);
        }
    }
    let mut out = Vec::new();
    for start in starts {
        if let Some(end) = matching_end(text, start) {
            if end > start {
                if let Ok(v) = serde_json::from_str::<Value>(&text[start..end]) {
                    out.push(v);
                }
            }
        }
    }
    out
}

fn collect_enclosing_starts(text: &str, key_idx: usize, starts: &mut Vec<usize>) {
    let bytes = text.as_bytes();
    let mut found = 0;
    let mut i = key_idx;
    while i > 0 && found < 10 {
        i -= 1;
        if bytes[i] == b'{' {
            found += 1;
            if matching_end(text, i).map(|e| e > key_idx).unwrap_or(false) && !starts.contains(&i) {
                starts.push(i);
            }
        }
    }
}

/// Indeks sesudah '}' pasangan '{' di start (menghormati string).
fn matching_end(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0i64;
    let mut in_string = false;
    let mut escaped = false;
    for (i, &c) in bytes.iter().enumerate().skip(start) {
        if in_string {
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == b'"' {
                in_string = false;
            }
            continue;
        }
        match c {
            b'"' => in_string = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// Semua nilai untuk kunci-kunci ini, BFS maks kedalaman 6 (objek+array).
fn find_all(root: &Value, keys: &[&str]) -> Vec<Value> {
    let mut out = Vec::new();
    let mut queue: VecDeque<(&Value, usize)> = VecDeque::new();
    queue.push_back((root, 0));
    let mut visited = 0usize;
    while let Some((obj, depth)) = queue.pop_front() {
        visited += 1;
        if visited > 400 {
            break;
        }
        let Some(map) = obj.as_object() else { continue };
        for k in keys {
            if let Some(v) = map.get(*k) {
                out.push(v.clone());
            }
        }
        if depth >= 6 {
            continue;
        }
        for v in map.values() {
            if v.is_object() {
                queue.push_back((v, depth + 1));
            } else if let Some(arr) = v.as_array() {
                for e in arr {
                    if e.is_object() {
                        queue.push_back((e, depth + 1));
                    }
                }
            }
        }
    }
    out
}

fn first_string(root: &Value, keys: &[&str]) -> String {
    for v in find_all(root, keys) {
        if let Some(s) = v.as_str() {
            if !s.trim().is_empty() {
                return s.trim().to_string();
            }
        }
    }
    String::new()
}

fn as_long(v: &Value) -> i64 {
    if let Some(n) = v.as_f64() {
        return n.round() as i64;
    }
    if let Some(s) = v.as_str() {
        let s = s.trim().replace('%', "");
        if s.is_empty() {
            return -1;
        }
        if let Ok(d) = s.replace(',', ".").parse::<f64>() {
            return d.round() as i64;
        }
    }
    -1
}

fn find_long(root: &Value, keys: &[&str]) -> i64 {
    for v in find_all(root, keys) {
        let n = as_long(&v);
        if n >= 0 {
            return n;
        }
    }
    -1
}

fn direct_long(o: &Value, key: &str) -> i64 {
    match o.get(key) {
        Some(v) if !v.is_null() => as_long(v),
        _ => -1,
    }
}

fn quota_from(root: &Value) -> Option<Quota> {
    if !root.is_object() {
        return None;
    }
    let percents = find_all(root, &["percentUsed", "percent_used"]);
    let percent_present = !percents.is_empty();
    let mut percent_null = false;
    let mut percent: i64 = -1;
    for v in &percents {
        if v.is_null() {
            percent_null = true;
            continue;
        }
        let n = as_long(v);
        if n >= 0 {
            percent = n.clamp(0, 100);
            break;
        }
    }
    let status = first_string(root, &["quotaStatus", "quota_status"]);
    let mut plan = first_string(
        root,
        &[
            "usageRowLabel",
            "tier",
            "subscriptionType",
            "subscriptionTier",
            "planLabel",
            "subscription_tier",
        ],
    );
    if plan.is_empty() {
        if let Some(p) = root.get("plan").and_then(|v| v.as_str()) {
            if !p.trim().is_empty() {
                plan = p.trim().to_string();
            }
        }
    }
    let mut resets: i64 = -1;
    for v in find_all(root, &["resetsAt", "resets_at", "resetAt", "reset_at"]) {
        resets = parse_reset_value(&v);
        if resets > 0 {
            break;
        }
    }
    let mut used = find_long(
        root,
        &["usedTokens", "tokensUsed", "used_tokens", "tokens_used", "usageTokens"],
    );
    if used < 0 {
        used = direct_long(root, "used");
    }
    let mut limit = find_long(
        root,
        &[
            "limitTokens",
            "tokenLimit",
            "limit_tokens",
            "token_limit",
            "totalTokens",
            "total_tokens",
            "quotaTokens",
        ],
    );
    if limit < 0 {
        limit = direct_long(root, "limit");
    }
    let mut remaining = find_long(
        root,
        &["remainingTokens", "tokensRemaining", "remaining_tokens", "tokens_remaining"],
    );
    if remaining < 0 {
        remaining = direct_long(root, "remaining");
    }
    let topup_balance = find_long(root, &["topupBalance", "topup_balance", "topUpBalance"]);
    let topup_total = find_long(root, &["topupTotal", "topup_total", "topUpTotal"]);
    let topup_label = first_string(root, &["topupLabel", "topup_label", "topUpLabel"]);

    let has_evidence = percent_present
        || !status.is_empty()
        || resets > 0
        || used >= 0
        || limit > 0
        || remaining >= 0
        || topup_balance >= 0
        || topup_total > 0
        || !topup_label.is_empty();
    if !has_evidence {
        return None;
    }

    let mut q = Quota::new();
    q.status = status.clone();
    q.plan_label = plan;
    q.resets_at_ms = resets;
    q.topup_balance = topup_balance;
    q.topup_total = topup_total;
    q.topup_label = topup_label.clone();

    if limit < 0 && topup_total > 0 && topup_balance >= 0 {
        limit = topup_total;
    }
    if used < 0 && topup_total > 0 && topup_balance >= 0 {
        used = (topup_total - topup_balance).max(0);
    }
    if remaining < 0 && used >= 0 && limit > 0 {
        remaining = (limit - used).max(0);
    }
    if remaining < 0 && topup_balance >= 0 {
        remaining = topup_balance;
    }
    if remaining < 0 && !topup_label.is_empty() {
        remaining = parse_topup_label(&topup_label);
    }
    q.used_tokens = used;
    q.limit_tokens = limit;
    q.remaining_tokens = remaining;

    let idle = percent < 0
        && (percent_null
            || (!percent_present
                && !status.is_empty()
                && used < 0
                && remaining < 0
                && topup_balance < 0
                && topup_label.is_empty()));
    if idle {
        q.idle = true;
        percent = 0;
    } else if percent < 0 && used >= 0 && limit > 0 {
        percent = ((used as f64 * 100.0 / limit as f64).round() as i64).clamp(0, 100);
    }
    q.percent_used = percent;
    q.text = format!(
        "{}{}",
        if q.idle {
            "0% terpakai (jendela belum terbuka)".to_string()
        } else if percent >= 0 {
            format!("{percent}% terpakai")
        } else {
            "kuota terbaca".to_string()
        },
        if status.is_empty() {
            String::new()
        } else {
            format!(" • {status}")
        }
    );
    Some(q)
}

fn quota_score(q: &Quota) -> i64 {
    let mut s = 0;
    if q.percent_used >= 0 {
        s += 3;
    }
    if q.idle {
        s += 1;
    }
    if !q.status.is_empty() {
        s += 2;
    }
    if q.resets_at_ms > 0 {
        s += 2;
    }
    if q.used_tokens >= 0 {
        s += 1;
    }
    if q.limit_tokens > 0 {
        s += 1;
    }
    if q.remaining_tokens >= 0 {
        s += 1;
    }
    if q.topup_balance >= 0 || q.topup_total > 0 || !q.topup_label.is_empty() {
        s += 1;
    }
    if !q.plan_label.is_empty() {
        s += 1;
    }
    s
}

/// resetsAt: epoch detik/ms (angka atau string) atau ISO-8601.
pub fn parse_reset_value(v: &Value) -> i64 {
    if let Some(n) = v.as_i64() {
        if n <= 0 {
            return -1;
        }
        return if n < 100_000_000_000 { n * 1000 } else { n };
    }
    if let Some(s) = v.as_str() {
        let s = s.trim();
        if s.is_empty() {
            return -1;
        }
        if let Ok(n) = s.parse::<i64>() {
            if n <= 0 {
                return -1;
            }
            return if n < 100_000_000_000 { n * 1000 } else { n };
        }
        return parse_iso_ms(s);
    }
    -1
}

/// Parser ISO-8601 manual (setara parseIsoMs Java).
pub fn parse_iso_ms(s: &str) -> i64 {
    let s = s.trim();
    // Bentuk: YYYY-MM-DD[T ]HH:MM[:SS[.frac]] [Z|±HH:MM|±HHMM]
    let bytes = s.as_bytes();
    if bytes.len() < 10 {
        return -1;
    }
    let num = |a: usize, b: usize| -> Option<i64> { s.get(a..b)?.parse().ok() };
    let (Some(year), Some(month), Some(day)) = (num(0, 4), num(5, 7), num(8, 10)) else {
        return -1;
    };
    if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return -1;
    }
    let mut idx = 10;
    let (mut hh, mut mm, mut ss, mut ms) = (0i64, 0i64, 0i64, 0i64);
    if idx < bytes.len() && (bytes[idx] == b'T' || bytes[idx] == b' ') {
        idx += 1;
        let (Some(h), Some(m)) = (num(idx, idx + 2), num(idx + 3, idx + 5)) else {
            return -1;
        };
        hh = h;
        mm = m;
        idx += 5;
        if bytes.get(idx) == Some(&b':') {
            let Some(sec) = num(idx + 1, idx + 3) else { return -1 };
            ss = sec;
            idx += 3;
            if bytes.get(idx) == Some(&b'.') {
                let start = idx + 1;
                let mut end = start;
                while end < bytes.len() && bytes[end].is_ascii_digit() && end - start < 9 {
                    end += 1;
                }
                if end == start {
                    return -1;
                }
                let frac = &s[start..end];
                let padded = format!("{frac}000");
                ms = padded[..3].parse().unwrap_or(0);
                idx = end;
            }
        }
    }
    while idx < bytes.len() && bytes[idx] == b' ' {
        idx += 1;
    }
    let mut offset_ms: i64 = 0;
    if idx < bytes.len() {
        match bytes[idx] {
            b'Z' | b'z' => idx += 1,
            b'+' | b'-' => {
                let sign = if bytes[idx] == b'-' { -1 } else { 1 };
                let digits: String = s[idx + 1..].chars().filter(|c| *c != ':').collect();
                if digits.len() != 4 || !digits.chars().all(|c| c.is_ascii_digit()) {
                    return -1;
                }
                let oh: i64 = digits[..2].parse().unwrap();
                let om: i64 = digits[2..].parse().unwrap();
                offset_ms = sign * (oh * 3_600_000 + om * 60_000);
                idx = bytes.len();
            }
            _ => return -1,
        }
    }
    if idx != bytes.len() {
        return -1;
    }
    days_from_civil(year, month, day) * 86_400_000 + hh * 3_600_000 + mm * 60_000 + ss * 1000 + ms
        - offset_ms
}

/// Hari sejak epoch untuk tanggal sipil (algoritma Howard Hinnant).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Token absolut tersisa dari label topup ("1B tokens left" → 1e9).
pub fn parse_topup_label(label: &str) -> i64 {
    if label.is_empty() {
        return -1;
    }
    let lower = label.to_lowercase();
    // Pola 1 & 2: angka [suffix] [tokens] (left|remaining|tersisa|sisa)?
    for (num, suffix, after) in scan_numbers(label) {
        let after_low = after.to_lowercase();
        let has_token_word = after_low.contains("token");
        let has_left = ["left", "remaining", "tersisa", "sisa"]
            .iter()
            .any(|w| after_low.contains(w));
        if has_left || has_token_word {
            let v = parse_human_number(&num, suffix.as_deref());
            if v >= 0 {
                return v;
            }
        }
    }
    // Pola 3: angka+suffix wajib, label harus menyebut token.
    if lower.contains("token") {
        for (num, suffix, _) in scan_numbers(label) {
            if suffix.is_some() {
                let v = parse_human_number(&num, suffix.as_deref());
                if v >= 0 {
                    return v;
                }
            }
        }
    }
    -1
}

/// Pindai angka dalam label: (angka, suffix opsional, teks sesudahnya).
/// Angka persen ("0% used") dilewati seperti Java.
fn scan_numbers(label: &str) -> Vec<(String, Option<String>, String)> {
    const SUFFIXES: &[&str] = &["miliar", "juta", "ribu", "bn", "mn", "rb", "jt", "b", "m", "k"];
    let bytes = label.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.' || bytes[i] == b',') {
                i += 1;
            }
            let num = &label[start..i];
            // Angka persen bukan token tersisa.
            if bytes.get(i) == Some(&b'%') {
                continue;
            }
            let mut j = i;
            while j < bytes.len() && bytes[j] == b' ' {
                j += 1;
            }
            let rest = &label[j..];
            let mut suffix = None;
            for suf in SUFFIXES {
                if rest.to_lowercase().starts_with(suf) {
                    let after_suf = &rest[suf.len()..];
                    // Suffix satu huruf harus berbatas kata/bukan huruf.
                    let boundary_ok = after_suf
                        .chars()
                        .next()
                        .map(|c| !c.is_alphabetic())
                        .unwrap_or(true);
                    if boundary_ok || suf.len() > 1 {
                        suffix = Some(suf.to_string());
                        break;
                    }
                }
            }
            let after = match &suffix {
                Some(suf) => rest[suf.len()..].to_string(),
                None => rest.to_string(),
            };
            out.push((num.to_string(), suffix, after));
            continue;
        }
        i += 1;
    }
    out
}

fn parse_human_number(num: &str, suffix: Option<&str>) -> i64 {
    let s = num.trim();
    let value: f64 = if is_id_thousands(s) {
        match s.replace('.', "").replace(',', ".").parse() {
            Ok(v) => v,
            Err(_) => return -1,
        }
    } else if s.contains(',') && s.contains('.') {
        let cleaned = if s.rfind(',') > s.rfind('.') {
            s.replace('.', "").replace(',', ".")
        } else {
            s.replace(',', "")
        };
        match cleaned.parse() {
            Ok(v) => v,
            Err(_) => return -1,
        }
    } else {
        match s.replace(',', ".").parse() {
            Ok(v) => v,
            Err(_) => return -1,
        }
    };
    let mult: i64 = match suffix.map(|s| s.to_lowercase()).as_deref() {
        Some("b") | Some("bn") | Some("miliar") => 1_000_000_000,
        Some("m") | Some("mn") | Some("jt") | Some("juta") => 1_000_000,
        Some("k") | Some("rb") | Some("ribu") => 1_000,
        _ => 1,
    };
    (value * mult as f64).round() as i64
}

fn is_id_thousands(s: &str) -> bool {
    // \d{1,3}(\.\d{3})+(,\d+)?
    let (int_part, frac_ok) = match s.split_once(',') {
        Some((a, b)) => (a, !b.is_empty() && b.chars().all(|c| c.is_ascii_digit())),
        None => (s, true),
    };
    if !frac_ok {
        return false;
    }
    let groups: Vec<&str> = int_part.split('.').collect();
    if groups.len() < 2 {
        return false;
    }
    if groups[0].is_empty() || groups[0].len() > 3 || !groups[0].chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    groups[1..]
        .iter()
        .all(|g| g.len() == 3 && g.chars().all(|c| c.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_check_decisions() {
        assert_eq!(auth_check_from(200, "{\"ok\":true}").outcome, Outcome::Ok);
        assert_eq!(auth_check_from(401, "").outcome, Outcome::NeedsAuth);
        assert_eq!(auth_check_from(403, "").outcome, Outcome::NeedsAuth);
        assert_eq!(auth_check_from(200, "{\"ok\":false}").outcome, Outcome::NeedsAuth);
        assert_eq!(auth_check_from(200, "bukan json").outcome, Outcome::NeedsAuth);
    }

    #[test]
    fn request_bodies_match_android() {
        assert_eq!(wake_body(), json!({ "retry_count": 0 }));
        assert_eq!(lease_body("standard"), json!({ "vmType": "standard" }));
        assert_eq!(
            token_body("wss://hatch.metaaivm.com/v1/noise", "vm-1"),
            json!({ "vmAddress": "wss://hatch.metaaivm.com/v1/noise", "vmName": "vm-1" })
        );
        assert_eq!(notary_body("vm-1"), json!({ "vmName": "vm-1" }));
        let h = control_headers("hatch_sess=abc");
        assert!(h.iter().any(|(k, v)| *k == "Cookie" && v == "hatch_sess=abc"));
        assert!(h.iter().any(|(k, v)| *k == "Origin" && v == ORIGIN));
    }

    #[test]
    fn lease_retry_rules() {
        assert!(is_retryable_lease(502, ""));
        assert!(is_retryable_lease(503, ""));
        assert!(is_retryable_lease(200, "provisioning"));
        assert!(is_retryable_lease(200, " Waking "));
        assert!(!is_retryable_lease(200, "assigned"));
        assert!(!is_retryable_lease(400, ""));
        assert!(token_needs_auth(401) && token_needs_auth(403) && !token_needs_auth(500));
    }

    #[test]
    fn session_info_flat_and_nested() {
        let flat = parse_session_info(
            "{\"vmId\":\"vm-9\",\"vmName\":\"hatch-9\",\"gatewayUrl\":\"wss://hatch.metaaivm.com/v1/noise\"}",
        )
        .unwrap();
        assert_eq!(flat.vm_id, "vm-9");
        assert_eq!(flat.vm_name, "hatch-9");

        let nested = parse_session_info(
            "{\"session\":{\"vm\":{\"id\":\"vm-7\",\"name\":\"hatch-7\",\"gateway\":\"hatch.metaaivm.com\"}}}",
        )
        .unwrap();
        assert_eq!(nested.vm_id, "vm-7");
        assert_eq!(nested.gateway_url, "hatch.metaaivm.com");

        assert!(parse_session_info("{}").is_none());
        assert!(parse_session_info("").is_none());
        assert!(parse_session_info("bukan json").is_none());
    }

    #[test]
    fn lease_assigned_parsing() {
        let ok = parse_lease_assigned(
            "{\"status\":\"assigned\",\"vmId\":\"vm-1\",\"vmName\":\"hatch-1\",\"gatewayUrl\":\"wss://x.metaaivm.com\"}",
        )
        .unwrap();
        assert_eq!(ok.0, "vm-1");
        assert!(parse_lease_assigned("{\"status\":\"provisioning\"}").is_none());
        assert!(parse_lease_assigned("{\"status\":\"assigned\"}").is_none());
    }

    #[test]
    fn ws_url_resolution() {
        assert_eq!(resolve_ws_url(""), DEFAULT_WS);
        assert_eq!(
            resolve_ws_url("https://hatch.metaaivm.com"),
            "wss://hatch.metaaivm.com/v1/noise"
        );
        assert_eq!(
            resolve_ws_url("wss://vm-1.metaaivm.com/v1/noise"),
            "wss://vm-1.metaaivm.com/v1/noise"
        );
        assert_eq!(
            resolve_ws_url("wss://jahat.example.com/v1/noise"),
            DEFAULT_WS
        );
        assert_eq!(
            resolve_ws_url("hatch.metaaivm.com"),
            "wss://hatch.metaaivm.com/v1/noise"
        );
        let cands = ws_candidates("wss://vm-1.metaaivm.com/v1/noise");
        assert_eq!(cands[0], DEFAULT_WS, "host bersama lebih dulu");
        assert_eq!(cands[1], "wss://vm-1.metaaivm.com/v1/noise");
    }

    #[test]
    fn quota_percent_and_reset() {
        let rsc = "0:[\"$\",\"div\",null,{\"subscription\":{\"percentUsed\":42,\"quotaStatus\":\"active\",\"resetsAt\":\"2026-12-11T12:00:00Z\",\"usageRowLabel\":\"Muse Pro\"}}]";
        let q = parse_quota(rsc).unwrap();
        assert_eq!(q.percent_used, 42);
        assert_eq!(q.status, "active");
        assert_eq!(q.plan_label, "Muse Pro");
        assert_eq!(q.resets_at_ms, parse_iso_ms("2026-12-11T12:00:00Z"));
        assert!(!q.idle);
    }

    #[test]
    fn quota_idle_null_percent() {
        let rsc = "{\"usage\":{\"percentUsed\":null,\"quotaStatus\":\"ok\"}}";
        let q = parse_quota(rsc).unwrap();
        assert!(q.idle);
        assert_eq!(q.percent_used, 0);
    }

    #[test]
    fn quota_topup_label() {
        assert_eq!(parse_topup_label("0% used (1B tokens left)"), 1_000_000_000);
        assert_eq!(parse_topup_label("500M tokens left"), 500_000_000);
        assert_eq!(parse_topup_label("128rb tersisa"), 128_000);
        assert_eq!(parse_topup_label("tanpa angka"), -1);
        let rsc = "{\"percentUsed\":10,\"topupLabel\":\"0% used (1B tokens left)\"}";
        let q = parse_quota(rsc).unwrap();
        assert_eq!(q.remaining_tokens, 1_000_000_000);
    }

    #[test]
    fn quota_escaped_rsc_and_derived_percent() {
        let rsc = "1:{\\\"quotaStatus\\\":\\\"active\\\",\\\"usedTokens\\\":250,\\\"limitTokens\\\":1000}";
        let q = parse_quota(rsc).unwrap();
        assert_eq!(q.percent_used, 25);
        assert_eq!(q.remaining_tokens, 750);
    }

    #[test]
    fn reset_value_forms() {
        assert_eq!(parse_reset_value(&json!(1_700_000_000)), 1_700_000_000_000);
        assert_eq!(parse_reset_value(&json!(1_700_000_000_000i64)), 1_700_000_000_000);
        assert_eq!(parse_reset_value(&json!("1700000000")), 1_700_000_000_000);
        assert_eq!(
            parse_reset_value(&json!("2026-12-11T07:00:00+07:00")),
            parse_iso_ms("2026-12-11T00:00:00Z")
        );
        assert_eq!(parse_reset_value(&json!("")), -1);
        assert_eq!(parse_iso_ms("bukan tanggal"), -1);
    }

    #[test]
    fn action_id_discovery() {
        let bundle = "x=createServerReference(\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\");fetchSubscriptionAction();";
        assert_eq!(
            find_action_id_in_bundle(bundle).unwrap(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        let bundle2 = "Subscription stuff createServerReference(\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\")";
        assert_eq!(
            find_action_id_in_bundle(bundle2).unwrap(),
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        );
        assert!(find_action_id_in_bundle("tidak ada").is_none());
    }
}
