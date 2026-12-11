//! Sentinel approvals: daftar kartu persetujuan + keputusan.
//! Port dari jalur Sentinel di `MuseChannel.java` + `ApprovalPolicy.fromJson`
//! (NEO x AI Android v1.47.26).
//!
//! Aturan yang dipertahankan persis:
//! - Penerimaan keputusan ditentukan status HTTP 2xx (bentuk body tidak
//!   menentukan); respons tanpa status (timeout) adalah kegagalan.
//! - Daftar kartu dicari luwes (array langsung / kunci dikenal /
//!   bersarang maks 3 tingkat); 2xx tanpa daftar dikenali = gagal ambil,
//!   bukan "tidak ada kartu".
//! - Denylist keras (pembayaran, hapus data, kata sandi, OTP, keluar
//!   akun) diperiksa sebelum kategori dan selalu manual.

use serde_json::{json, Value};

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ApprovalRequest {
    pub approval_id: String,
    pub summary: String,
    pub payload_type: String,
    pub message_revision: String,
    pub always_scope: String,
    /// Seluruh teks payload JSON (kunci + nilai, rekursif) untuk pemindaian blokir.
    pub raw_text: String,
    pub unreadable: bool,
}

#[derive(Debug, Clone)]
pub struct SentinelResponse {
    pub status: i64,
    pub raw_text: String,
    pub json: Option<Value>,
}

pub fn is_terminal_approval_status(status: &str) -> bool {
    matches!(
        status.trim().to_lowercase().as_str(),
        "approved"
            | "denied"
            | "decided"
            | "resolved"
            | "expired"
            | "cancelled"
            | "canceled"
            | "completed"
            | "rejected"
            | "allowed"
            | "done"
    )
}

const APPROVAL_LIST_KEYS: &[&str] = &[
    "pending_approvals",
    "pendingApprovals",
    "approvals",
    "items",
    "data",
    "results",
    "pending",
    "requests",
    "cards",
    "approvals_list",
];

fn looks_like_approval_array(a: &[Value]) -> bool {
    if a.is_empty() {
        return true;
    }
    a.iter().any(|o| {
        o.as_object().map(|m| {
            [
                "approval_id",
                "approvalId",
                "id",
                "request_id",
                "requestId",
                "card_id",
                "display",
                "payload",
                "approval",
            ]
            .iter()
            .any(|k| m.contains_key(*k))
        })
        .unwrap_or(false)
    })
}

fn find_approval_array(node: &Value, depth: usize) -> Option<Vec<Value>> {
    if depth > 3 {
        return None;
    }
    let map = node.as_object()?;
    for k in APPROVAL_LIST_KEYS {
        if let Some(a) = map.get(*k).and_then(|v| v.as_array()) {
            if looks_like_approval_array(a) {
                return Some(a.clone());
            }
        }
    }
    for v in map.values() {
        if let Some(a) = v.as_array() {
            if looks_like_approval_array(a) {
                return Some(a.clone());
            }
        }
        if v.is_object() {
            if let Some(found) = find_approval_array(v, depth + 1) {
                return Some(found);
            }
        }
    }
    None
}

/// Temukan daftar kartu dalam respons Sentinel secara luwes.
pub fn approval_list_of(resp: &SentinelResponse) -> Option<Vec<Value>> {
    match &resp.json {
        None => {
            let raw = resp.raw_text.trim();
            if raw.starts_with('[') {
                if let Ok(Value::Array(a)) = serde_json::from_str::<Value>(raw) {
                    return Some(a);
                }
            }
            None
        }
        Some(Value::Array(a)) => Some(a.clone()),
        Some(json) => find_approval_array(json, 0),
    }
}

fn first_string(item: &Value, keys: &[&str]) -> String {
    for k in keys {
        if let Some(s) = item.get(*k).and_then(|v| v.as_str()) {
            if !s.trim().is_empty() {
                return s.trim().to_string();
            }
        }
        // ID numerik diterima sebagai string.
        if let Some(n) = item.get(*k).and_then(|v| v.as_i64()) {
            return n.to_string();
        }
    }
    String::new()
}

/// Kumpulkan seluruh teks (kunci + nilai string) rekursif untuk pemindaian.
fn collect_raw_text(v: &Value, out: &mut String) {
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                out.push_str(k);
                out.push(' ');
                collect_raw_text(val, out);
            }
        }
        Value::Array(arr) => {
            for e in arr {
                collect_raw_text(e, out);
            }
        }
        Value::String(s) => {
            out.push_str(s);
            out.push(' ');
        }
        Value::Number(n) => {
            out.push_str(&n.to_string());
            out.push(' ');
        }
        Value::Bool(b) => {
            out.push_str(if *b { "true " } else { "false " });
        }
        Value::Null => {}
    }
}

fn append_card_text(sum: &mut String, node: Option<&Value>) {
    let Some(node) = node else { return };
    for k in ["title", "heading", "message", "description", "summary", "text", "body", "label"] {
        if let Some(s) = node.get(k).and_then(|v| v.as_str()) {
            if !s.trim().is_empty() {
                if !sum.is_empty() {
                    sum.push_str(" • ");
                }
                sum.push_str(s.trim());
            }
        }
    }
}

/// Urai satu kartu dari JSON Sentinel (port ApprovalPolicy.fromJson).
pub fn request_from_json(item: &Value) -> ApprovalRequest {
    let mut r = ApprovalRequest {
        always_scope: "destination_domain".to_string(),
        ..Default::default()
    };
    r.approval_id = first_string(
        item,
        &["approval_id", "approvalId", "id", "request_id", "requestId", "card_id"],
    );
    if r.approval_id.is_empty() {
        if let Some(nested) = item.get("approval").filter(|v| v.is_object()) {
            r.approval_id = first_string(
                nested,
                &["approval_id", "approvalId", "id", "request_id", "requestId"],
            );
        }
    }
    if r.approval_id.is_empty() {
        if let Some(req) = item.get("request").filter(|v| v.is_object()) {
            r.approval_id = first_string(req, &["approval_id", "id", "request_id"]);
        }
    }
    r.message_revision = first_string(
        item,
        &["message_revision", "messageRevision", "revision", "expected_message_revision"],
    );
    let payload = item.get("payload").filter(|v| v.is_object());
    if let Some(payload) = payload {
        r.payload_type = first_string(payload, &["type", "kind", "action_type", "actionType"]);
    }
    if r.payload_type.is_empty() {
        r.payload_type = first_string(item, &["type", "kind", "category"]);
    }
    if r.approval_id.is_empty() {
        if let Some(payload) = payload {
            r.approval_id = first_string(payload, &["approval_id", "approvalId", "id"]);
        }
    }
    let mut sum = String::new();
    append_card_text(&mut sum, item.get("display").filter(|v| v.is_object()));
    append_card_text(&mut sum, payload);
    let direct = first_string(item, &["summary", "description", "message", "title"]);
    if !direct.is_empty() {
        if !sum.is_empty() {
            sum.push_str(" • ");
        }
        sum.push_str(&direct);
    }
    r.summary = sum;
    let mut raw = String::new();
    collect_raw_text(item, &mut raw);
    r.raw_text = raw;
    r
}

pub fn valid_approval_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}

/// Normalisasi keputusan ke kosakata Sentinel.
pub fn normalize_decision(decision: &str) -> String {
    match decision.trim().to_lowercase().as_str() {
        "allow" | "allow_once" | "approved" | "approve" => "allow_once".to_string(),
        "allow_always" | "always" => "allow_always".to_string(),
        "deny" | "denied" | "reject" => "deny".to_string(),
        "deny_always" => "deny_always".to_string(),
        other => other.to_string(),
    }
}

/// Body POST /approvals/{id}/decide (identik MuseChannel.decideApproval).
pub fn decide_body(req: &ApprovalRequest, decision: &str, drop_revision: bool) -> Value {
    let norm = normalize_decision(decision);
    let mut body = json!({
        "approval_id": req.approval_id,
        "decision": norm,
        "notification_channel": "ui",
    });
    if norm == "allow_always" || norm == "deny_always" {
        body["always_scope"] = json!(req.always_scope);
    }
    if !drop_revision && !req.message_revision.is_empty() {
        body["expected_message_revision"] = json!(req.message_revision);
    }
    body
}

/// Penerimaan keputusan: status HTTP 2xx berarti diterima server.
/// Body eksplisit approved/denied/ok:true juga diterima. Tanpa status
/// (timeout, status -1) adalah kegagalan.
pub fn decide_accepted(status: i64, resp: Option<&Value>) -> bool {
    if (200..300).contains(&status) {
        return true;
    }
    let Some(resp) = resp else { return false };
    let s = resp
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_lowercase();
    s == "approved"
        || s == "denied"
        || s == "allowed"
        || resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false)
}

/// Hasil pengambilan kartu tertunda pertama.
#[derive(Debug, Clone, PartialEq)]
pub enum PendingOutcome {
    /// Kartu tertunda ditemukan.
    Card(ApprovalRequest),
    /// Server menjawab sah dan tidak ada kartu tertunda.
    None,
    /// Gagal ambil (status non-2xx / daftar tak dikenali / kartu tanpa ID).
    FetchFailed(String),
}

/// Ambil kartu tertunda pertama dari respons GET /approvals yang sudah
/// diterima (logika fetchPendingApproval tanpa transport).
pub fn first_pending(resp: &SentinelResponse, ignored: &[String]) -> PendingOutcome {
    if resp.status < 200 || resp.status >= 300 {
        return PendingOutcome::FetchFailed(format!(
            "GET /approvals HTTP {}",
            resp.status
        ));
    }
    let Some(list) = approval_list_of(resp) else {
        return PendingOutcome::FetchFailed(format!(
            "GET /approvals HTTP {} · daftar kartu tidak dikenali",
            resp.status
        ));
    };
    let mut saw_unusable = false;
    for item in &list {
        if !item.is_object() {
            continue;
        }
        let status = first_string(item, &["status", "state", "approval_status"]);
        if is_terminal_approval_status(&status) {
            continue;
        }
        let req = request_from_json(item);
        if req.approval_id.is_empty() {
            saw_unusable = true;
            continue;
        }
        if ignored.iter().any(|i| i == &req.approval_id) {
            continue;
        }
        return PendingOutcome::Card(req);
    }
    if saw_unusable {
        return PendingOutcome::FetchFailed(format!(
            "GET /approvals HTTP {} · kartu tanpa ID terbaca",
            resp.status
        ));
    }
    PendingOutcome::None
}

/// Denylist keras Fase 6a: diperiksa sebelum kategori, selalu manual.
/// Pemindaian atas seluruh teks payload kartu (bukan hanya tampilan).
pub fn is_blocked(req: &ApprovalRequest) -> bool {
    let text = format!(
        "{} {} {}",
        req.summary, req.payload_type, req.raw_text
    )
    .to_lowercase();
    const BLOCKED: &[&str] = &[
        // pembayaran / checkout
        "payment", "checkout", "pay now", "bayar", "pembayaran", "purchase", "billing",
        "credit card", "kartu kredit", "transfer dana", "qris",
        // hapus akun/data
        "delete account", "hapus akun", "delete data", "hapus data", "permanently delete",
        "hapus permanen", "erase all", "wipe",
        // kata sandi / kredensial
        "password", "kata sandi", "change password", "ganti kata sandi", "credential",
        "reset password",
        // OTP
        "otp", "one-time code", "kode verifikasi", "verification code", "kode otp",
        // keluar akun
        "sign out", "log out", "logout", "keluar akun", "sign-out",
    ];
    BLOCKED.iter().any(|w| text.contains(w))
}

/// Kategori persetujuan Fase 6a (penyederhanaan classify untuk spike;
/// aturan penuh diport pada Fase 2 bersama ApprovalPolicy).
pub fn classify(req: &ApprovalRequest) -> &'static str {
    let text = format!("{} {} {}", req.summary, req.payload_type, req.raw_text).to_lowercase();
    if text.contains("upload") || text.contains("unggah") || text.contains("share")
        || text.contains("berbagi") || text.contains("link") || text.contains("tautan")
        || text.contains("storage.googleapis")
    {
        "Unggah & tautan"
    } else if text.contains("drive") || text.contains("storage") || text.contains("penyimpanan") {
        "Penyimpanan/Drive"
    } else if text.contains("send message") || text.contains("kirim pesan") || text.contains("email") {
        "Kirim pesan"
    } else if text.contains("post") || text.contains("posting") || text.contains("publish") {
        "Posting publik"
    } else if text.contains("read file") || text.contains("baca berkas") || text.contains("download") {
        "Baca berkas"
    } else if text.contains("run") || text.contains("execute") || text.contains("jalankan") || text.contains("tool") {
        "Jalankan alat"
    } else {
        "Lainnya"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(status: i64, body: &str) -> SentinelResponse {
        SentinelResponse {
            status,
            raw_text: body.to_string(),
            json: serde_json::from_str(body).ok(),
        }
    }

    #[test]
    fn list_shapes() {
        let r = resp(200, "[{\"approval_id\":\"a1\",\"status\":\"pending\"}]");
        assert_eq!(approval_list_of(&r).unwrap().len(), 1);

        let r = resp(200, "{\"pending_approvals\":[{\"id\":\"a2\"}]}");
        assert_eq!(approval_list_of(&r).unwrap().len(), 1);

        let r = resp(200, "{\"data\":{\"approvals\":[{\"request_id\":\"a3\",\"display\":{}}]}}");
        assert_eq!(approval_list_of(&r).unwrap().len(), 1);

        let r = resp(200, "{\"sesuatu\":true}");
        assert!(approval_list_of(&r).is_none());
    }

    #[test]
    fn first_pending_skips_terminal_and_ignored() {
        let r = resp(
            200,
            "{\"approvals\":[{\"approval_id\":\"done-1\",\"status\":\"approved\"},{\"approval_id\":\"skip-1\",\"status\":\"pending\"},{\"approval_id\":\"next-1\",\"status\":\"pending\",\"message_revision\":\"rev-9\"}]}",
        );
        match first_pending(&r, &["skip-1".to_string()]) {
            PendingOutcome::Card(req) => {
                assert_eq!(req.approval_id, "next-1");
                assert_eq!(req.message_revision, "rev-9");
            }
            other => panic!("harusnya kartu, dapat {other:?}"),
        }
    }

    #[test]
    fn first_pending_fetch_failures() {
        assert!(matches!(
            first_pending(&resp(500, "err"), &[]),
            PendingOutcome::FetchFailed(_)
        ));
        assert!(matches!(
            first_pending(&resp(200, "{\"aneh\":1}"), &[]),
            PendingOutcome::FetchFailed(_)
        ));
        assert!(matches!(
            first_pending(&resp(200, "{\"approvals\":[{\"status\":\"pending\"}]}"), &[]),
            PendingOutcome::FetchFailed(_)
        ));
        assert_eq!(
            first_pending(&resp(200, "{\"approvals\":[]}"), &[]),
            PendingOutcome::None
        );
    }

    #[test]
    fn decide_acceptance_rules() {
        assert!(decide_accepted(200, None));
        assert!(decide_accepted(204, None));
        assert!(!decide_accepted(-1, None));
        assert!(!decide_accepted(500, None));
        assert!(decide_accepted(500, Some(&json!({"ok": true}))));
        assert!(decide_accepted(409, Some(&json!({"status": "approved"}))));
        assert!(!decide_accepted(409, Some(&json!({"status": "conflict"}))));
    }

    #[test]
    fn decide_body_shape() {
        let req = ApprovalRequest {
            approval_id: "a1".to_string(),
            message_revision: "rev-1".to_string(),
            always_scope: "destination_domain".to_string(),
            ..Default::default()
        };
        let body = decide_body(&req, "allow_once", false);
        assert_eq!(body["approval_id"], "a1");
        assert_eq!(body["decision"], "allow_once");
        assert_eq!(body["notification_channel"], "ui");
        assert_eq!(body["expected_message_revision"], "rev-1");
        assert!(body.get("always_scope").is_none());

        let body = decide_body(&req, "allow_always", true);
        assert_eq!(body["always_scope"], "destination_domain");
        assert!(body.get("expected_message_revision").is_none());
    }

    #[test]
    fn from_json_variants() {
        let req = request_from_json(&json!({
            "requestId": "r-7",
            "revision": "rev-3",
            "payload": {"type": "storage_share", "url": "https://storage.googleapis.com/x"},
            "display": {"title": "Izinkan berbagi berkas?"}
        }));
        assert_eq!(req.approval_id, "r-7");
        assert_eq!(req.message_revision, "rev-3");
        assert_eq!(req.payload_type, "storage_share");
        assert!(req.summary.contains("Izinkan berbagi berkas?"));
        assert!(!is_blocked(&req));
        assert_eq!(classify(&req), "Unggah & tautan");
    }

    #[test]
    fn denylist_blocks_before_category() {
        for payload in [
            json!({"approval_id":"p1","display":{"title":"Selesaikan pembayaran QRIS?"}}),
            json!({"approval_id":"p2","payload":{"type":"otp","text":"Masukkan kode OTP"}}),
            json!({"approval_id":"p3","display":{"title":"Ganti kata sandi akun?"}}),
            json!({"approval_id":"p4","display":{"title":"Hapus akun secara permanen?"}}),
            json!({"approval_id":"p5","display":{"title":"Keluar akun sekarang?"}}),
            // Denylist di dalam payload walau tampilan tampak aman.
            json!({"approval_id":"p6","display":{"title":"Izinkan akses?"},"payload":{"action":"checkout payment"}}),
        ] {
            let req = request_from_json(&payload);
            assert!(is_blocked(&req), "harus terblokir: {payload}");
        }
    }

    #[test]
    fn approval_id_validation() {
        assert!(valid_approval_id("appr-123_ABC.xyz:1"));
        assert!(!valid_approval_id(""));
        assert!(!valid_approval_id("id dengan spasi"));
        assert!(!valid_approval_id("../etc"));
    }
}
