//! Pengumpul balasan streaming kanal Muse — port inti
//! `MuseReplyCollector.java` (NEO x AI Android v1.47.26).
//!
//! Bentuk event live: `{type:"event", event_name:"delta.text_append",
//! seq, payload:{text}}`; `delta.message_done` membawa teks akhir di
//! `payload.display_text`/`payload.content`.
//!
//! Yang diport: ack, delta (termasuk snapshot kumulatif), message_done,
//! message.assistant, agent.status, guard baseline (replay pra-kirim
//! diabaikan), prioritas teks, rekonsiliasi history (kandidat, status
//! terminal, stabilitas 2 poll), pemindaian usage token nyata.
//! Yang sengaja belum: koleksi media/interaktif (Fase 1 UI).

use serde_json::Value;

#[derive(Default)]
pub struct ReplyCollector {
    pub saw_done: bool,
    pub saw_idle: bool,
    pub saw_assistant: bool,
    pub approval_hint: bool,
    pub history_hint: bool,
    pub history_confirmed: bool,
    pub ack_message_id: String,
    pub last_assistant_message_id: String,
    pub last_stop_reason: String,
    pub last_status_code: String,
    pub last_event_name: String,
    pub last_reject_reason: String,
    pub events_seen: i64,
    pub ignored_pre_send: i64,
    pub max_seq: i64,
    pub done_at_ms: i64,
    pub idle_at_ms: i64,
    pub last_event_at_ms: i64,
    pub last_text_change_at_ms: i64,
    pub hist_poll: i64,
    pub hist_err: i64,
    pub hist_seq_min: i64,
    pub hist_seq_max: i64,
    pub usage_prompt: i64,
    pub usage_completion: i64,
    pub usage_total: i64,
    baseline_guard: i64,
    live_text: String,
    final_text: String,
    partial_text: String,
    history_text: String,
    last_history_candidate: String,
    stable_polls: i64,
    prev_text_snapshot: String,
}

impl ReplyCollector {
    pub fn new() -> Self {
        ReplyCollector {
            max_seq: -1,
            hist_seq_min: -1,
            hist_seq_max: -1,
            usage_prompt: -1,
            usage_completion: -1,
            usage_total: -1,
            baseline_guard: -1,
            ..Default::default()
        }
    }

    pub fn reset(&mut self) {
        *self = ReplyCollector::new();
    }

    /// Event live dengan seq <= baseline diabaikan (replay pra-kirim).
    pub fn set_baseline(&mut self, baseline_seq: i64) {
        self.baseline_guard = baseline_seq;
    }

    pub fn note_history_error(&mut self) {
        self.hist_err += 1;
    }

    /// Stream boleh berhenti: penanda selesai + tenang sejak perubahan
    /// teks terakhir (acuan tenang selalu >= done_at_ms).
    pub fn settled(&self, now_ms: i64, quiet_ms: i64) -> bool {
        if !self.saw_done && !self.history_confirmed {
            return false;
        }
        let mut reference = self.done_at_ms;
        if self.last_text_change_at_ms > reference {
            reference = self.last_text_change_at_ms;
        }
        now_ms - reference >= quiet_ms
    }

    pub fn feed_line(&mut self, line: &str, now_ms: i64) {
        if line.trim().is_empty() {
            return;
        }
        if let Ok(ev) = serde_json::from_str::<Value>(line) {
            self.feed_event(&ev, now_ms);
        }
    }

    pub fn feed_event(&mut self, ev: &Value, now_ms: i64) {
        if !ev.is_object() {
            return;
        }
        let p = payload_of(ev);
        let seq = ev
            .get("seq")
            .and_then(|v| v.as_i64())
            .unwrap_or_else(|| p.get("seq").and_then(|v| v.as_i64()).unwrap_or(-1));
        if self.baseline_guard >= 0 && seq >= 0 && seq <= self.baseline_guard {
            self.ignored_pre_send += 1;
            return;
        }
        self.events_seen += 1;
        self.last_event_at_ms = now_ms;
        if seq > self.max_seq {
            self.max_seq = seq;
        }
        self.scan_usage(ev);
        let name = event_name(ev);
        if !name.is_empty() {
            self.last_event_name = name.clone();
        }

        if name.is_empty() {
            let mid = first_non_empty(&[
                str_field(ev, "message_id"),
                str_field(p, "message_id"),
            ]);
            if !mid.is_empty() {
                self.ack_message_id = mid;
            }
            self.after_mutation(now_ms);
            return;
        }

        match name.as_str() {
            "delta.text_append" => {
                let delta = first_non_empty(&[
                    string_field(p, "text"),
                    string_field(p, "delta"),
                    string_field(ev, "text"),
                    string_field(ev, "delta"),
                ]);
                if !delta.is_empty() {
                    self.apply_delta(&delta);
                }
            }
            "delta.message_done" | "message_done" => {
                self.mark_done(now_ms);
                self.last_stop_reason = first_non_empty(&[
                    str_field(p, "stop_reason"),
                    str_field(ev, "stop_reason"),
                ]);
                let fin = extract_text(ev);
                if !fin.is_empty() {
                    self.final_text = fin;
                }
                if approval_stop(&self.last_stop_reason) || approval_stop(&str_field(p, "status")) {
                    self.approval_hint = true;
                }
            }
            "message.assistant" => {
                let reply_to = reply_to_of(ev);
                if !self.ack_message_id.is_empty()
                    && !reply_to.is_empty()
                    && reply_to != self.ack_message_id
                {
                    self.last_reject_reason = "reply_to-beda".to_string();
                } else {
                    self.saw_assistant = true;
                    let mid = first_non_empty(&[
                        str_field(p, "message_id"),
                        str_field(ev, "message_id"),
                    ]);
                    if !mid.is_empty() {
                        self.last_assistant_message_id = mid;
                    }
                    let t = extract_text(ev);
                    let status = first_non_empty(&[str_field(p, "status"), str_field(ev, "status")]);
                    if is_terminal_status(&status) {
                        if !t.is_empty() {
                            self.final_text = t;
                        }
                        self.mark_done(now_ms);
                    } else if !t.is_empty() {
                        self.partial_text = t;
                        self.last_reject_reason = "status-kosong".to_string();
                    }
                }
            }
            "agent.status" => {
                let code = first_non_empty(&[
                    str_field(p, "activity_code"),
                    str_field(p, "code"),
                    str_field(p, "status"),
                    str_field(ev, "activity_code"),
                ]);
                if !code.is_empty() {
                    self.last_status_code = code.clone();
                }
                let low = code.to_lowercase();
                if low.contains("idle") || low.contains("done") || low.contains("complete") {
                    self.saw_idle = true;
                    self.idle_at_ms = now_ms;
                }
                if low.contains("approv")
                    || low.contains("permission")
                    || low.contains("consent")
                    || low.contains("confirm")
                {
                    self.approval_hint = true;
                }
            }
            "delta.presentation" => {}
            "sessions.updated" => {
                self.history_hint = true;
            }
            _ => {
                if !str_field(p, "approval_id").is_empty()
                    || !str_field(ev, "approval_id").is_empty()
                {
                    self.approval_hint = true;
                }
            }
        }
        self.after_mutation(now_ms);
    }

    /// Delta kumulatif (diawali akumulasi saat ini) = snapshot.
    fn apply_delta(&mut self, delta: &str) {
        if self.live_text.is_empty() {
            self.live_text.push_str(delta);
        } else if delta.starts_with(&self.live_text) {
            self.live_text = delta.to_string();
        } else if self.live_text.starts_with(delta) {
            // Snapshot lama yang sudah tercakup — abaikan.
        } else {
            self.live_text.push_str(delta);
        }
    }

    fn mark_done(&mut self, now_ms: i64) {
        if !self.saw_done {
            self.saw_done = true;
            self.done_at_ms = now_ms;
        }
    }

    fn after_mutation(&mut self, now_ms: i64) {
        let t = self.text();
        if t != self.prev_text_snapshot {
            self.prev_text_snapshot = t;
            self.last_text_change_at_ms = now_ms;
        }
    }

    /// Teks terbaik: history terkonfirmasi > final message_done > parsial.
    pub fn text(&self) -> String {
        if self.history_confirmed && !self.history_text.is_empty() {
            return self.history_text.clone();
        }
        if !self.final_text.is_empty() {
            return self.final_text.clone();
        }
        let mut best = self.live_text.clone();
        if self.partial_text.len() > best.len() {
            best = self.partial_text.clone();
        }
        if self.history_text.len() > best.len() {
            best = self.history_text.clone();
        }
        best
    }

    pub fn has_text(&self) -> bool {
        !self.text().trim().is_empty()
    }

    pub fn diag(&self) -> String {
        format!(
            "event={}; terakhir={}; seq={}; done={}; idle={}; ack={}; histPoll={}; histErr={}; histSeq=[{}..{}]; tolak={}; len live={} final={} history={}",
            self.events_seen,
            if self.last_event_name.is_empty() { "-" } else { &self.last_event_name },
            self.max_seq,
            self.saw_done,
            self.saw_idle,
            if self.ack_message_id.is_empty() { "-" } else { &self.ack_message_id },
            self.hist_poll,
            self.hist_err,
            self.hist_seq_min,
            self.hist_seq_max,
            self.last_reject_reason,
            self.live_text.len(),
            self.final_text.len(),
            self.history_text.len()
        )
    }

    // ---------- usage token nyata ----------

    fn scan_usage(&mut self, ev: &Value) {
        scan_usage_into(ev, 0, &mut self.usage_prompt, &mut self.usage_completion, &mut self.usage_total);
    }

    pub fn effective_usage_completion(&self) -> i64 {
        if self.usage_completion >= 0 {
            return self.usage_completion;
        }
        if self.usage_total > 0 && self.usage_prompt >= 0 {
            return (self.usage_total - self.usage_prompt).max(0);
        }
        if self.usage_total > 0 {
            self.usage_total
        } else {
            -1
        }
    }

    // ---------- rekonsiliasi history ----------

    fn scan_candidates(
        &mut self,
        events: &[Value],
        baseline: i64,
        send_start_ms: i64,
        ack: &str,
        record_reject: bool,
    ) -> Vec<Value> {
        let mut out = Vec::new();
        for ev in events {
            if event_name(ev) != "message.assistant" {
                continue;
            }
            let seq = ev.get("seq").and_then(|v| v.as_i64()).unwrap_or(-1);
            if baseline >= 0 {
                if seq <= baseline {
                    if record_reject {
                        self.last_reject_reason = "seq<=baseline".to_string();
                    }
                    continue;
                }
            } else {
                let at = ev.get("occurred_at_ms").and_then(|v| v.as_i64()).unwrap_or(0);
                if at > 0 && at < send_start_ms - 2000 {
                    if record_reject {
                        self.last_reject_reason = "seq<=baseline".to_string();
                    }
                    continue;
                }
            }
            if is_self_referential(ev) {
                if record_reject {
                    self.last_reject_reason = "self-ref".to_string();
                }
                continue;
            }
            if !ack.is_empty() {
                let reply_to = reply_to_of(ev);
                if !reply_to.is_empty() && reply_to != ack {
                    if record_reject {
                        self.last_reject_reason = "reply_to-beda".to_string();
                    }
                    continue;
                }
            }
            if extract_text(ev).trim().is_empty() {
                if record_reject {
                    self.last_reject_reason = "teks-kosong".to_string();
                }
                continue;
            }
            out.push(ev.clone());
        }
        out
    }

    /// True bila riwayat membuktikan pesan giliran ini mendarat di server.
    pub fn history_shows_landed(&mut self, events: &[Value], baseline: i64, send_start_ms: i64) -> bool {
        for ev in events {
            let seq = ev.get("seq").and_then(|v| v.as_i64()).unwrap_or(-1);
            if baseline >= 0 {
                if seq <= baseline {
                    continue;
                }
            } else {
                let at = ev.get("occurred_at_ms").and_then(|v| v.as_i64()).unwrap_or(0);
                if at > 0 && at < send_start_ms - 2000 {
                    continue;
                }
            }
            if event_name(ev) == "message.user" {
                return true;
            }
            if !self.ack_message_id.is_empty() {
                let mid = first_non_empty(&[
                    str_field(payload_of(ev), "message_id"),
                    str_field(ev, "message_id"),
                ]);
                if mid == self.ack_message_id {
                    return true;
                }
            }
        }
        let ack = self.ack_message_id.clone();
        !self.scan_candidates(events, baseline, send_start_ms, &ack, false).is_empty()
    }

    /// Terapkan satu poll history; true hanya bila balasan terkonfirmasi
    /// final (semua kandidat terminal, atau teks sama pada 2 poll).
    pub fn apply_history(&mut self, events: &[Value], baseline: i64, send_start_ms: i64, now_ms: i64) -> bool {
        self.hist_poll += 1;
        self.hist_seq_min = -1;
        self.hist_seq_max = -1;
        for ev in events {
            let seq = ev.get("seq").and_then(|v| v.as_i64()).unwrap_or(-1);
            if seq >= 0 {
                if self.hist_seq_min < 0 || seq < self.hist_seq_min {
                    self.hist_seq_min = seq;
                }
                if seq > self.hist_seq_max {
                    self.hist_seq_max = seq;
                }
            }
            if seq > self.max_seq {
                self.max_seq = seq;
            }
        }
        let ack = self.ack_message_id.clone();
        let candidates = self.scan_candidates(events, baseline, send_start_ms, &ack, true);
        if candidates.is_empty() {
            self.stable_polls = 0;
            self.last_history_candidate = String::new();
            self.after_mutation(now_ms);
            return self.history_confirmed;
        }
        let mut joined = String::new();
        let mut all_terminal = true;
        for ev in &candidates {
            self.scan_usage(ev);
            let t = extract_text(ev).trim().to_string();
            if t.is_empty() {
                continue;
            }
            if !joined.is_empty() {
                joined.push_str("\n\n");
            }
            joined.push_str(&t);
            let mid = first_non_empty(&[
                str_field(payload_of(ev), "message_id"),
                str_field(ev, "message_id"),
            ]);
            if !mid.is_empty() {
                self.last_assistant_message_id = mid;
            }
            if !is_terminal_status(&status_of(ev)) {
                all_terminal = false;
            }
        }
        if joined.is_empty() {
            self.last_reject_reason = "teks-kosong".to_string();
            self.after_mutation(now_ms);
            return self.history_confirmed;
        }
        self.saw_assistant = true;
        self.history_text = joined.clone();
        if joined == self.last_history_candidate {
            self.stable_polls += 1;
        } else {
            self.last_history_candidate = joined;
            self.stable_polls = 1;
        }
        if all_terminal || self.stable_polls >= 2 {
            self.history_confirmed = true;
            self.mark_done(now_ms);
            self.last_event_name = "chat.history".to_string();
        } else {
            self.last_reject_reason = "status-kosong".to_string();
        }
        self.after_mutation(now_ms);
        self.history_confirmed
    }

    pub fn max_seen_seq(&self) -> i64 {
        self.max_seq.max(self.hist_seq_max)
    }
}

const USAGE_PROMPT_KEYS: &[&str] = &[
    "input_tokens",
    "prompt_tokens",
    "inputTokens",
    "promptTokens",
    "promptTokenCount",
    "inputTokenCount",
];
const USAGE_COMPLETION_KEYS: &[&str] = &[
    "output_tokens",
    "completion_tokens",
    "outputTokens",
    "completionTokens",
    "candidatesTokenCount",
    "outputTokenCount",
];
const USAGE_TOTAL_KEYS: &[&str] = &[
    "total_tokens",
    "totalTokens",
    "totalTokenCount",
    "tokenCount",
    "token_count",
];

fn scan_usage_into(v: &Value, depth: usize, prompt: &mut i64, completion: &mut i64, total: &mut i64) {
    if depth > 5 {
        return;
    }
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                if let Some(n) = val.as_i64() {
                    if USAGE_PROMPT_KEYS.contains(&k.as_str()) && n > *prompt {
                        *prompt = n;
                    }
                    if USAGE_COMPLETION_KEYS.contains(&k.as_str()) && n > *completion {
                        *completion = n;
                    }
                    if USAGE_TOTAL_KEYS.contains(&k.as_str()) && n > *total {
                        *total = n;
                    }
                }
                scan_usage_into(val, depth + 1, prompt, completion, total);
            }
        }
        Value::Array(arr) => {
            for e in arr {
                scan_usage_into(e, depth + 1, prompt, completion, total);
            }
        }
        _ => {}
    }
}

// ---------- ekstraksi ----------

pub fn event_name(ev: &Value) -> String {
    let n = str_field(ev, "event_name");
    if !n.is_empty() {
        return n;
    }
    let t = str_field(ev, "type");
    if !t.is_empty() && t != "event" {
        return t;
    }
    str_field(ev, "event")
}

pub fn payload_of(ev: &Value) -> &Value {
    match ev.get("payload") {
        Some(p) if p.is_object() => p,
        _ => ev,
    }
}

fn str_field(o: &Value, key: &str) -> String {
    o.get(key).and_then(|v| v.as_str()).unwrap_or("").to_string()
}

/// Field string sejati — array/objek tidak pernah dipaksa jadi string.
fn string_field(o: &Value, key: &str) -> String {
    match o.get(key) {
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    }
}

fn first_non_empty(items: &[String]) -> String {
    for s in items {
        if !s.is_empty() {
            return s.clone();
        }
    }
    String::new()
}

pub fn reply_to_of(ev: &Value) -> String {
    let p = payload_of(ev);
    first_non_empty(&[
        str_field(ev, "reply_to_message_id"),
        str_field(p, "reply_to_message_id"),
        str_field(ev, "reply_to"),
        str_field(p, "reply_to"),
    ])
}

fn status_of(ev: &Value) -> String {
    let p = payload_of(ev);
    first_non_empty(&[str_field(p, "status"), str_field(ev, "status")])
}

/// Status terminal eksplisit — satu-satunya bukti "sudah selesai ditulis".
pub fn is_terminal_status(status: &str) -> bool {
    let low = status.trim().to_lowercase();
    if low.is_empty() {
        return false;
    }
    if low.contains("incomplete")
        || low.contains("in_progress")
        || low.contains("in-progress")
        || low.contains("streaming")
        || low.contains("pending")
        || low.contains("running")
        || low.contains("writing")
        || low.contains("queued")
    {
        return false;
    }
    matches!(
        low.as_str(),
        "completed"
            | "complete"
            | "done"
            | "finished"
            | "finish"
            | "end_turn"
            | "succeeded"
            | "success"
            | "final"
            | "stopped"
            | "cancelled"
            | "canceled"
            | "error"
            | "failed"
    ) || low.contains("end_turn")
}

fn approval_stop(s: &str) -> bool {
    let low = s.to_lowercase();
    low.contains("approv") || low.contains("permission") || low.contains("consent")
}

fn is_self_referential(ev: &Value) -> bool {
    // Push proaktif/self-referential: reply_to menunjuk dirinya sendiri.
    let mid = first_non_empty(&[
        str_field(payload_of(ev), "message_id"),
        str_field(ev, "message_id"),
    ]);
    !mid.is_empty() && reply_to_of(ev) == mid
}

/// Teks pesan dari berbagai bentuk payload (display_text/content/parts).
pub fn extract_text(ev: &Value) -> String {
    let p = payload_of(ev);
    let t = first_non_empty(&[string_field(p, "display_text"), string_field(ev, "display_text")]);
    if !t.is_empty() {
        return t;
    }
    let t = content_text(p.get("content"));
    if !t.is_empty() {
        return t;
    }
    let t = content_text(ev.get("content"));
    if !t.is_empty() {
        return t;
    }
    let t = first_non_empty(&[string_field(ev, "text"), string_field(p, "text")]);
    if !t.is_empty() {
        return t;
    }
    for c in ["transcript", "message"] {
        let holder = p.get(c).filter(|v| v.is_object()).or_else(|| ev.get(c).filter(|v| v.is_object()));
        if let Some(holder) = holder {
            let inner = first_non_empty(&[
                string_field(holder, "display_text"),
                content_text(holder.get("content")),
                string_field(holder, "text"),
                join_parts(holder.get("parts")),
            ]);
            if !inner.is_empty() {
                return inner;
            }
        }
    }
    let joined = join_parts(p.get("parts"));
    if !joined.is_empty() {
        return joined;
    }
    join_parts(ev.get("parts"))
}

fn content_text(content: Option<&Value>) -> String {
    match content {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(_)) => join_parts(content),
        Some(Value::Object(o)) => {
            let holder = Value::Object(o.clone());
            let t = first_non_empty(&[
                string_field(&holder, "display_text"),
                string_field(&holder, "text"),
                string_field(&holder, "value"),
            ]);
            if !t.is_empty() {
                return t;
            }
            let joined = join_parts(holder.get("parts"));
            if !joined.is_empty() {
                return joined;
            }
            content_text(holder.get("content"))
        }
        _ => String::new(),
    }
}

/// Part bertipe mengandung "text" (termasuk output_text), field text/content/value.
fn join_parts(parts: Option<&Value>) -> String {
    let Some(Value::Array(parts)) = parts else {
        return String::new();
    };
    let mut sb = String::new();
    for item in parts {
        match item {
            Value::String(s) => sb.push_str(s),
            Value::Object(part) => {
                let holder = Value::Object(part.clone());
                let ty = str_field(&holder, "type").to_lowercase();
                if !ty.is_empty() && !ty.contains("text") {
                    continue;
                }
                let t = first_non_empty(&[
                    string_field(&holder, "text"),
                    string_field(&holder, "value"),
                    content_text(holder.get("content")),
                ]);
                sb.push_str(&t);
            }
            _ => {}
        }
    }
    sb
}

/// Ambil daftar event dari respons chat.history (beberapa bentuk bungkus).
pub fn history_events(resp: &Value) -> Vec<Value> {
    let mut arr: Option<&Vec<Value>> = None;
    if let Some(a) = resp.get("chat_events").and_then(|v| v.as_array()) {
        arr = Some(a);
    }
    if arr.is_none() {
        if let Some(a) = resp
            .get("result")
            .and_then(|r| r.get("chat_events"))
            .and_then(|v| v.as_array())
        {
            arr = Some(a);
        }
    }
    if arr.is_none() {
        arr = resp.get("events").and_then(|v| v.as_array());
    }
    if arr.is_none() {
        arr = resp.get("items").and_then(|v| v.as_array());
    }
    let Some(arr) = arr else { return Vec::new() };
    let mut out: Vec<Value> = arr.iter().filter(|e| e.is_object()).cloned().collect();
    out.sort_by_key(|e| e.get("seq").and_then(|v| v.as_i64()).unwrap_or(0));
    out
}

pub fn baseline_seq(events: &[Value]) -> i64 {
    events
        .iter()
        .map(|e| e.get("seq").and_then(|v| v.as_i64()).unwrap_or(-1))
        .max()
        .unwrap_or(-1)
}

/// Balasan asisten ASLI (final): kandidat berstatus terminal eksplisit.
pub fn genuine_replies(events: &[Value], baseline: i64, send_start_ms: i64, ack: &str) -> Vec<Value> {
    let mut probe = ReplyCollector::new();
    probe
        .scan_candidates(events, baseline, send_start_ms, ack, false)
        .into_iter()
        .filter(|ev| is_terminal_status(&status_of(ev)))
        .collect()
}

/// Teks balasan asisten terbaru walau masih ditulis (untuk progres).
pub fn partial_reply_text(events: &[Value], baseline: i64, send_start_ms: i64) -> String {
    let mut probe = ReplyCollector::new();
    let mut best = String::new();
    for ev in probe.scan_candidates(events, baseline, send_start_ms, "", false) {
        let t = extract_text(&ev);
        if t.len() > best.len() {
            best = t;
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ack_then_delta_then_done() {
        let mut c = ReplyCollector::new();
        c.set_baseline(10);
        c.feed_line("{\"message_id\":\"m-1\",\"session_id\":\"s-1\"}", 1000);
        assert_eq!(c.ack_message_id, "m-1");
        c.feed_line(
            "{\"type\":\"event\",\"event_name\":\"delta.text_append\",\"seq\":11,\"payload\":{\"text\":\"Halo \"}}",
            1100,
        );
        c.feed_line(
            "{\"type\":\"event\",\"event_name\":\"delta.text_append\",\"seq\":12,\"payload\":{\"text\":\"dunia\"}}",
            1200,
        );
        assert_eq!(c.text(), "Halo dunia");
        c.feed_line(
            "{\"type\":\"event\",\"event_name\":\"delta.message_done\",\"seq\":13,\"payload\":{\"display_text\":\"Halo dunia!\",\"stop_reason\":\"end_turn\"}}",
            1300,
        );
        assert!(c.saw_done);
        assert_eq!(c.text(), "Halo dunia!");
        assert!(c.settled(1300 + 2000, 1500));
    }

    #[test]
    fn baseline_guard_ignores_replay() {
        let mut c = ReplyCollector::new();
        c.set_baseline(10);
        c.feed_line(
            "{\"type\":\"event\",\"event_name\":\"delta.text_append\",\"seq\":9,\"payload\":{\"text\":\"lama\"}}",
            1000,
        );
        assert_eq!(c.ignored_pre_send, 1);
        assert!(!c.has_text());
        assert!(!c.saw_done);
    }

    #[test]
    fn cumulative_delta_is_snapshot() {
        let mut c = ReplyCollector::new();
        c.feed_line(
            "{\"event_name\":\"delta.text_append\",\"seq\":1,\"payload\":{\"text\":\"abc\"}}",
            100,
        );
        c.feed_line(
            "{\"event_name\":\"delta.text_append\",\"seq\":2,\"payload\":{\"text\":\"abcdef\"}}",
            200,
        );
        assert_eq!(c.text(), "abcdef");
        // Snapshot lama yang tercakup tidak menggandakan.
        c.feed_line(
            "{\"event_name\":\"delta.text_append\",\"seq\":3,\"payload\":{\"text\":\"abc\"}}",
            300,
        );
        assert_eq!(c.text(), "abcdef");
    }

    #[test]
    fn assistant_partial_then_terminal() {
        let mut c = ReplyCollector::new();
        c.feed_event(
            &json!({"event_name":"message.assistant","seq":5,"payload":{"message_id":"a1","status":"streaming","content":"sebagian"}}),
            100,
        );
        assert_eq!(c.text(), "sebagian");
        assert!(!c.saw_done);
        c.feed_event(
            &json!({"event_name":"message.assistant","seq":6,"payload":{"message_id":"a1","status":"completed","content":"lengkap"}}),
            200,
        );
        assert!(c.saw_done);
        assert_eq!(c.text(), "lengkap");
    }

    #[test]
    fn assistant_reply_to_mismatch_rejected() {
        let mut c = ReplyCollector::new();
        c.feed_line("{\"message_id\":\"m-1\"}", 100);
        c.feed_event(
            &json!({"event_name":"message.assistant","seq":5,"payload":{"reply_to_message_id":"m-lain","status":"completed","content":"bukan untukku"}}),
            200,
        );
        assert!(!c.has_text());
        assert_eq!(c.last_reject_reason, "reply_to-beda");
    }

    #[test]
    fn agent_status_idle_and_approval_hint() {
        let mut c = ReplyCollector::new();
        c.feed_event(
            &json!({"event_name":"agent.status","seq":1,"payload":{"activity_code":"waiting_approval"}}),
            100,
        );
        assert!(c.approval_hint);
        c.feed_event(
            &json!({"event_name":"agent.status","seq":2,"payload":{"activity_code":"idle"}}),
            200,
        );
        assert!(c.saw_idle);
        // Idle sebelum done tidak menyelesaikan stream.
        assert!(!c.settled(10_000, 100));
    }

    #[test]
    fn history_terminal_confirms() {
        let events = history_events(&json!({
            "chat_events": [
                {"event_name":"message.user","seq":11},
                {"event_name":"message.assistant","seq":12,"payload":{"message_id":"a1","status":"completed","content":"jawaban final"}}
            ]
        }));
        assert_eq!(baseline_seq(&events), 12);
        let mut c = ReplyCollector::new();
        assert!(c.history_shows_landed(&events, 10, 0));
        assert!(c.apply_history(&events, 10, 0, 1000));
        assert_eq!(c.text(), "jawaban final");
        assert!(c.history_confirmed);
    }

    #[test]
    fn history_stability_two_polls() {
        let events = history_events(&json!({
            "events": [
                {"event_name":"message.assistant","seq":12,"payload":{"message_id":"a1","content":"tanpa status"}}
            ]
        }));
        let mut c = ReplyCollector::new();
        assert!(!c.apply_history(&events, 10, 0, 1000));
        assert_eq!(c.text(), "tanpa status");
        assert!(c.apply_history(&events, 10, 0, 2000));
        assert!(c.history_confirmed);
    }

    #[test]
    fn history_baseline_excludes_old() {
        let events = history_events(&json!({
            "items": [
                {"event_name":"message.assistant","seq":5,"payload":{"status":"completed","content":"lama"}}
            ]
        }));
        let mut c = ReplyCollector::new();
        assert!(!c.apply_history(&events, 10, 0, 1000));
        assert!(!c.has_text());
        assert!(genuine_replies(&events, 10, 0, "").is_empty());
        assert_eq!(partial_reply_text(&events, 10, 0), "");
    }

    #[test]
    fn extract_text_forms() {
        assert_eq!(
            extract_text(&json!({"payload":{"display_text":"langsung"}})),
            "langsung"
        );
        assert_eq!(
            extract_text(&json!({"payload":{"content":[{"type":"output_text","text":"dari part"}]}})),
            "dari part"
        );
        assert_eq!(
            extract_text(&json!({"payload":{"content":{"text":"objek"}}})),
            "objek"
        );
        assert_eq!(
            extract_text(&json!({"payload":{"parts":[{"type":"image","text":"abaikan"},{"type":"text","value":"ambil"}]}})),
            "ambil"
        );
    }

    #[test]
    fn usage_scan_real_numbers() {
        let mut c = ReplyCollector::new();
        c.feed_event(
            &json!({"event_name":"delta.message_done","seq":1,"payload":{"display_text":"x","usage":{"input_tokens":120,"output_tokens":30,"total_tokens":150}}}),
            100,
        );
        assert_eq!(c.usage_prompt, 120);
        assert_eq!(c.effective_usage_completion(), 30);
    }

    #[test]
    fn terminal_status_vocabulary() {
        assert!(is_terminal_status("completed"));
        assert!(is_terminal_status("end_turn"));
        assert!(!is_terminal_status("in_progress"));
        assert!(!is_terminal_status("streaming"));
        assert!(!is_terminal_status(""));
        assert!(!is_terminal_status("incomplete"));
    }
}
