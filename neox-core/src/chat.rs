//! Klien chat OpenAI-compatible dengan streaming SSE.
//!
//! Parser SSE murni (tanpa jaringan) agar teruji penuh; pengiriman
//! memakai ureq dan memanggil callback per potongan teks — di Tauri
//! callback ini meneruskan token sebagai event ke UI.

use std::fmt;
use std::io::{BufRead, BufReader, Read};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Satu pesan chat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

impl ChatMessage {
    pub fn system(content: &str) -> Self {
        ChatMessage { role: "system".into(), content: content.into() }
    }
    pub fn user(content: &str) -> Self {
        ChatMessage { role: "user".into(), content: content.into() }
    }
    pub fn assistant(content: &str) -> Self {
        ChatMessage { role: "assistant".into(), content: content.into() }
    }
}

/// Kejadian dari aliran SSE.
#[derive(Debug, Clone, PartialEq)]
pub enum ChatEvent {
    /// Potongan teks jawaban.
    Delta(String),
    /// Potongan teks penalaran (model reasoning), bila server mengirimnya.
    ReasoningDelta(String),
    /// Pemakaian token dari server (bila dilaporkan).
    Usage { prompt_tokens: u64, completion_tokens: u64, total_tokens: u64 },
    /// Server mengirim galat di tengah aliran.
    Error(String),
    /// Aliran selesai (`data: [DONE]`).
    Done,
}

/// Hasil akhir satu putaran chat.
#[derive(Debug, Clone, PartialEq)]
pub struct ChatOutcome {
    pub text: String,
    pub reasoning: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    /// True bila token berasal dari laporan server, false bila perkiraan.
    pub usage_from_server: bool,
}

/// Galat chat (pesan manusiawi Bahasa Indonesia).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChatError {
    /// Base URL ditolak kebijakan jaringan.
    Policy(String),
    /// Jaringan tidak terjangkau / putus.
    Network(String),
    /// Server menjawab status HTTP galat.
    Http { status: u16, message: String },
    /// Respons tidak terbaca.
    BadResponse(String),
}

impl fmt::Display for ChatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChatError::Policy(m) | ChatError::Network(m) | ChatError::BadResponse(m) => write!(f, "{m}"),
            ChatError::Http { message, .. } => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for ChatError {}

type Result<T> = std::result::Result<T, ChatError>;

/// Bangun badan permintaan chat completion.
pub fn build_chat_request(model: &str, messages: &[ChatMessage], stream: bool) -> Value {
    let msgs: Vec<Value> = messages
        .iter()
        .map(|m| json!({ "role": m.role, "content": m.content }))
        .collect();
    let mut body = json!({
        "model": model,
        "messages": msgs,
        "stream": stream,
    });
    if stream {
        // Minta laporan pemakaian token di potongan terakhir (server
        // yang tidak mendukung mengabaikannya).
        body["stream_options"] = json!({ "include_usage": true });
    }
    body
}

/// Parser SSE inkremental: beri potongan teks mentah (boleh terpotong
/// di tengah baris), terima kejadian yang sudah lengkap.
#[derive(Debug, Default)]
pub struct SseParser {
    buffer: String,
}

impl SseParser {
    pub fn new() -> Self {
        SseParser { buffer: String::new() }
    }

    /// Umpankan potongan berikutnya; kembalikan kejadian lengkap.
    pub fn feed(&mut self, chunk: &str) -> Vec<ChatEvent> {
        self.buffer.push_str(chunk);
        let mut events = Vec::new();
        while let Some(pos) = self.buffer.find('\n') {
            let line: String = self.buffer.drain(..=pos).collect();
            if let Some(ev) = parse_sse_line(line.trim_end_matches(['\r', '\n'])) {
                events.extend(ev);
            }
        }
        events
    }

    /// Selesaikan aliran: proses sisa baris tanpa newline akhir.
    pub fn finish(&mut self) -> Vec<ChatEvent> {
        let rest = std::mem::take(&mut self.buffer);
        if rest.trim().is_empty() {
            return Vec::new();
        }
        parse_sse_line(rest.trim()).unwrap_or_default()
    }
}

fn parse_sse_line(line: &str) -> Option<Vec<ChatEvent>> {
    let line = line.trim();
    if line.is_empty() || line.starts_with(':') {
        return None; // baris kosong / komentar heartbeat
    }
    let payload = line.strip_prefix("data:")?.trim();
    if payload == "[DONE]" {
        return Some(vec![ChatEvent::Done]);
    }
    let value: Value = serde_json::from_str(payload).ok()?;
    Some(events_from_chunk(&value))
}

/// Ambil kejadian dari satu potongan JSON chat completion.
pub fn events_from_chunk(value: &Value) -> Vec<ChatEvent> {
    let mut events = Vec::new();
    if let Some(err) = value.get("error") {
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("Server mengirim galat tanpa pesan")
            .to_string();
        events.push(ChatEvent::Error(msg));
        return events;
    }
    if let Some(choices) = value.get("choices").and_then(Value::as_array) {
        for choice in choices {
            let delta = choice.get("delta").or_else(|| choice.get("message"));
            if let Some(delta) = delta {
                if let Some(text) = delta.get("content").and_then(Value::as_str) {
                    if !text.is_empty() {
                        events.push(ChatEvent::Delta(text.to_string()));
                    }
                }
                if let Some(text) = delta.get("reasoning_content").and_then(Value::as_str) {
                    if !text.is_empty() {
                        events.push(ChatEvent::ReasoningDelta(text.to_string()));
                    }
                }
            }
        }
    }
    if let Some(usage) = value.get("usage") {
        if !usage.is_null() {
            let get = |k: &str| usage.get(k).and_then(Value::as_u64).unwrap_or(0);
            let total = get("total_tokens");
            if total > 0 || get("prompt_tokens") > 0 || get("completion_tokens") > 0 {
                events.push(ChatEvent::Usage {
                    prompt_tokens: get("prompt_tokens"),
                    completion_tokens: get("completion_tokens"),
                    total_tokens: if total > 0 { total } else { get("prompt_tokens") + get("completion_tokens") },
                });
            }
        }
    }
    events
}

/// Parse respons non-streaming (JSON utuh) menjadi hasil chat.
pub fn parse_completion_json(body: &str) -> Result<ChatOutcome> {
    let value: Value = serde_json::from_str(body)
        .map_err(|_| ChatError::BadResponse("Respons server tidak terbaca sebagai JSON.".into()))?;
    let mut outcome = ChatOutcome {
        text: String::new(),
        reasoning: String::new(),
        prompt_tokens: 0,
        completion_tokens: 0,
        total_tokens: 0,
        usage_from_server: false,
    };
    for ev in events_from_chunk(&value) {
        apply_event(&mut outcome, ev)?;
    }
    if outcome.text.is_empty() && outcome.reasoning.is_empty() {
        return Err(ChatError::BadResponse("Server menjawab tanpa isi pesan.".into()));
    }
    Ok(outcome)
}

fn apply_event(outcome: &mut ChatOutcome, event: ChatEvent) -> Result<()> {
    match event {
        ChatEvent::Delta(t) => outcome.text.push_str(&t),
        ChatEvent::ReasoningDelta(t) => outcome.reasoning.push_str(&t),
        ChatEvent::Usage { prompt_tokens, completion_tokens, total_tokens } => {
            outcome.prompt_tokens = prompt_tokens;
            outcome.completion_tokens = completion_tokens;
            outcome.total_tokens = total_tokens;
            outcome.usage_from_server = true;
        }
        ChatEvent::Error(m) => return Err(ChatError::BadResponse(m)),
        ChatEvent::Done => {}
    }
    Ok(())
}

/// Parse daftar model dari respons `GET /models`.
pub fn parse_models_response(body: &str) -> Result<Vec<String>> {
    let value: Value = serde_json::from_str(body)
        .map_err(|_| ChatError::BadResponse("Daftar model dari server tidak terbaca.".into()))?;
    let data = value
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| ChatError::BadResponse("Daftar model dari server tidak terbaca.".into()))?;
    let mut models: Vec<String> = data
        .iter()
        .filter_map(|m| m.get("id").and_then(Value::as_str).map(|s| s.to_string()))
        .collect();
    models.sort();
    models.dedup();
    Ok(models)
}

/// Pesan manusiawi untuk status HTTP galat.
pub fn humanize_http_error(status: u16, body_snippet: &str) -> String {
    // Ambil pesan resmi server bila ada (error.message), tapi jangan
    // tampilkan mentah-mentah bila terlalu panjang/teknis.
    let server_msg = extract_server_message(body_snippet);
    let base = match status {
        400 => "Permintaan ditolak server. Periksa nama model dan isi pesan.".to_string(),
        401 | 403 => "Kunci API ditolak server. Periksa kunci API kamu, mungkin salah atau sudah kedaluwarsa.".to_string(),
        404 => "Model atau alamat tidak ditemukan di server. Periksa nama model dan alamat server.".to_string(),
        408 => "Server terlalu lama menjawab. Coba lagi sebentar lagi.".to_string(),
        429 => "Batas pemakaian tercapai (terlalu banyak permintaan atau kuota habis). Tunggu sebentar lalu coba lagi.".to_string(),
        500..=599 => "Server penyedia sedang bermasalah. Coba lagi nanti.".to_string(),
        _ => format!("Server menjawab dengan galat (kode {status})."),
    };
    match server_msg {
        Some(m) if m.chars().count() <= 160 && !base.contains(&m) => format!("{base} ({m})"),
        _ => base,
    }
}

fn extract_server_message(body: &str) -> Option<String> {
    let value: Value = serde_json::from_str(body).ok()?;
    let msg = value
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
        .or_else(|| value.get("message").and_then(Value::as_str))?;
    let msg = msg.trim().to_string();
    if msg.is_empty() {
        None
    } else {
        Some(msg)
    }
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(std::time::Duration::from_secs(15))
        .timeout_read(std::time::Duration::from_secs(120))
        .build()
}

fn read_error_body(resp: ureq::Response) -> (u16, String) {
    let status = resp.status();
    let mut body = String::new();
    let _ = resp.into_reader().take(4096).read_to_string(&mut body);
    (status, body)
}

/// Ambil daftar model `GET {base}/models`.
pub fn fetch_models(base_url: &str, api_key: &str) -> Result<Vec<String>> {
    let base = crate::netpolicy::validate_base(base_url)
        .map_err(|e| ChatError::Policy(e.0))?;
    let url = format!("{}/models", base.url);
    let mut req = agent().get(&url);
    if !api_key.trim().is_empty() {
        req = req.set("Authorization", &format!("Bearer {}", api_key.trim()));
    }
    match req.call() {
        Ok(resp) => {
            let body = resp
                .into_string()
                .map_err(|_| ChatError::BadResponse("Daftar model dari server tidak terbaca.".into()))?;
            parse_models_response(&body)
        }
        Err(ureq::Error::Status(_, resp)) => {
            let (status, body) = read_error_body(resp);
            Err(ChatError::Http { status, message: humanize_http_error(status, &body) })
        }
        Err(ureq::Error::Transport(t)) => Err(ChatError::Network(format!(
            "Tidak bisa menjangkau server. Periksa koneksi internet dan alamat server. ({})",
            t.kind()
        ))),
    }
}

/// Kirim chat streaming. `on_token` dipanggil untuk setiap potongan
/// teks jawaban (dan penalaran diberi awalan terpisah lewat
/// `on_reasoning` bila disediakan lewat [`send_chat_streaming_ex`]).
pub fn send_chat_streaming(
    base_url: &str,
    api_key: &str,
    model: &str,
    messages: &[ChatMessage],
    on_token: &mut dyn FnMut(&str),
) -> Result<ChatOutcome> {
    send_chat_streaming_ex(base_url, api_key, model, messages, on_token, &mut |_| {})
}

/// Varian dengan callback penalaran terpisah.
pub fn send_chat_streaming_ex(
    base_url: &str,
    api_key: &str,
    model: &str,
    messages: &[ChatMessage],
    on_token: &mut dyn FnMut(&str),
    on_reasoning: &mut dyn FnMut(&str),
) -> Result<ChatOutcome> {
    let base = crate::netpolicy::validate_base(base_url)
        .map_err(|e| ChatError::Policy(e.0))?;
    if model.trim().is_empty() {
        return Err(ChatError::BadResponse("Model belum dipilih.".into()));
    }
    let url = format!("{}/chat/completions", base.url);
    let body = build_chat_request(model, messages, true);
    let mut req = agent().post(&url).set("Content-Type", "application/json");
    if !api_key.trim().is_empty() {
        req = req.set("Authorization", &format!("Bearer {}", api_key.trim()));
    }
    let resp = match req.send_json(body) {
        Ok(r) => r,
        Err(ureq::Error::Status(_, resp)) => {
            let (status, err_body) = read_error_body(resp);
            return Err(ChatError::Http { status, message: humanize_http_error(status, &err_body) });
        }
        Err(ureq::Error::Transport(t)) => {
            return Err(ChatError::Network(format!(
                "Tidak bisa menjangkau server. Periksa koneksi internet dan alamat server. ({})",
                t.kind()
            )));
        }
    };

    let content_type = resp.content_type().to_string();
    let mut outcome = ChatOutcome {
        text: String::new(),
        reasoning: String::new(),
        prompt_tokens: 0,
        completion_tokens: 0,
        total_tokens: 0,
        usage_from_server: false,
    };

    if content_type.contains("application/json") {
        // Server mengabaikan streaming dan menjawab JSON utuh.
        let body_text = resp
            .into_string()
            .map_err(|_| ChatError::BadResponse("Respons server tidak terbaca.".into()))?;
        let parsed = parse_completion_json(&body_text)?;
        if !parsed.text.is_empty() {
            on_token(&parsed.text);
        }
        return Ok(parsed);
    }

    let reader = BufReader::new(resp.into_reader());
    let mut parser = SseParser::new();
    for line in reader.lines() {
        let line = line.map_err(|_| {
            ChatError::Network("Koneksi ke server terputus di tengah jawaban.".into())
        })?;
        for event in parser.feed(&format!("{line}\n")) {
            match &event {
                ChatEvent::Delta(t) => on_token(t),
                ChatEvent::ReasoningDelta(t) => on_reasoning(t),
                _ => {}
            }
            apply_event(&mut outcome, event)?;
        }
    }
    for event in parser.finish() {
        if let ChatEvent::Delta(t) = &event {
            on_token(t);
        }
        apply_event(&mut outcome, event)?;
    }
    if outcome.text.is_empty() && outcome.reasoning.is_empty() {
        return Err(ChatError::BadResponse("Server menjawab tanpa isi pesan.".into()));
    }
    if !outcome.usage_from_server {
        // Perkiraan lokal chars/4 (ditandai usage_from_server=false).
        let prompt_chars: usize = messages.iter().map(|m| m.content.chars().count()).sum();
        outcome.prompt_tokens = crate::quota::estimate_tokens_chars(prompt_chars);
        outcome.completion_tokens = crate::quota::estimate_tokens(&outcome.text);
        outcome.total_tokens = outcome.prompt_tokens + outcome.completion_tokens;
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bangun_request_stream_dengan_usage() {
        let msgs = vec![ChatMessage::user("halo")];
        let body = build_chat_request("gpt-4o-mini", &msgs, true);
        assert_eq!(body["model"], "gpt-4o-mini");
        assert_eq!(body["stream"], true);
        assert_eq!(body["stream_options"]["include_usage"], true);
        assert_eq!(body["messages"][0]["content"], "halo");
        let body2 = build_chat_request("m", &msgs, false);
        assert!(body2.get("stream_options").is_none());
    }

    #[test]
    fn parser_sse_delta_dan_done() {
        let mut p = SseParser::new();
        let ev = p.feed("data: {\"choices\":[{\"delta\":{\"content\":\"Ha\"}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"lo\"}}]}\n\ndata: [DONE]\n");
        assert_eq!(
            ev,
            vec![
                ChatEvent::Delta("Ha".into()),
                ChatEvent::Delta("lo".into()),
                ChatEvent::Done
            ]
        );
    }

    #[test]
    fn parser_sse_potong_di_tengah_baris() {
        let mut p = SseParser::new();
        assert!(p.feed("data: {\"choices\":[{\"delta\":{\"con").is_empty());
        let ev = p.feed("tent\":\"x\"}}]}\n");
        assert_eq!(ev, vec![ChatEvent::Delta("x".into())]);
        // Baris terakhir tanpa newline diproses finish().
        let mut p2 = SseParser::new();
        p2.feed("data: [DONE]");
        assert_eq!(p2.finish(), vec![ChatEvent::Done]);
    }

    #[test]
    fn parser_sse_usage_reasoning_dan_galat() {
        let mut p = SseParser::new();
        let ev = p.feed("data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"mikir\"}}]}\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5,\"total_tokens\":15}}\n");
        assert_eq!(ev[0], ChatEvent::ReasoningDelta("mikir".into()));
        assert_eq!(ev[1], ChatEvent::Usage { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 });
        let ev2 = p.feed("data: {\"error\":{\"message\":\"model tidak ada\"}}\n");
        assert_eq!(ev2, vec![ChatEvent::Error("model tidak ada".into())]);
        // Heartbeat & baris rusak diabaikan.
        assert!(p.feed(": ping\n\ndata: bukan-json\n").is_empty());
    }

    #[test]
    fn parse_completion_json_non_streaming() {
        let body = r#"{"choices":[{"message":{"content":"jawaban"}}],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}"#;
        let out = parse_completion_json(body).unwrap();
        assert_eq!(out.text, "jawaban");
        assert_eq!(out.total_tokens, 5);
        assert!(out.usage_from_server);
        assert!(parse_completion_json("{}").is_err());
        assert!(parse_completion_json("bukan json").is_err());
    }

    #[test]
    fn parse_daftar_model() {
        let body = r#"{"data":[{"id":"b-model"},{"id":"a-model"},{"id":"a-model"}]}"#;
        assert_eq!(parse_models_response(body).unwrap(), vec!["a-model", "b-model"]);
        assert!(parse_models_response("{}").is_err());
    }

    #[test]
    fn pesan_galat_manusiawi() {
        assert!(humanize_http_error(401, "").contains("Kunci API ditolak"));
        assert!(humanize_http_error(429, "").contains("Batas pemakaian"));
        assert!(humanize_http_error(404, "").contains("tidak ditemukan"));
        assert!(humanize_http_error(500, "").contains("bermasalah"));
        let with_msg = humanize_http_error(400, r#"{"error":{"message":"model xyz tidak dikenal"}}"#);
        assert!(with_msg.contains("model xyz tidak dikenal"));
    }

    #[test]
    fn kirim_ditolak_kebijakan_tanpa_jaringan() {
        let msgs = vec![ChatMessage::user("halo")];
        let err = send_chat_streaming("http://api.openai.com/v1", "k", "m", &msgs, &mut |_| {}).unwrap_err();
        assert!(matches!(err, ChatError::Policy(_)));
        let err2 = fetch_models("ftp://x", "k").unwrap_err();
        assert!(matches!(err2, ChatError::Policy(_)));
    }
}
