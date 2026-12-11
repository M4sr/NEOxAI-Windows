//! Codec Protobuf tulis-tangan + framing HTTP-over-Noise kanal Muse.
//! Port 1:1 dari `MusePb.java` (NEO x AI Android v1.47.26).
//!
//! Struktur:
//!   NoiseTransportFrame{1:chunk_id, 2:index, 3:total, 4:payload}
//!   ServiceRequest{1:service (dihilangkan bila 0), 2:frame}
//!   ServiceFrame{1:stream_id, 2:request, 3:response, 4:body_chunk, 5:reset}
//!   ApplicationRequest{1:verb, 2:path, 3:headers[{1:name,2:value}], 4:body, 5:end_body}
//!   ApplicationResponse{1:status, 3:body, 4:end_body}
//!   BodyChunk{1:data, 2:end_body}  Reset{1:code, 2:reason}
//!   ServiceResponse masuk: field 1 = frame.

use std::collections::HashMap;

pub const MAX_CHUNK: usize = 65489;
pub const SERVICE_DAEMON: u64 = 0;
pub const SERVICE_SENTINEL: u64 = 1;

#[derive(Debug, Clone, PartialEq)]
pub enum PbError {
    FieldZero,
    TruncatedBytes,
    TruncatedVarint,
    VarintOverflow,
    UnsupportedWire(u64),
    InvalidChunk,
    TooManyAssemblies,
}

impl std::fmt::Display for PbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PbError::FieldZero => write!(f, "pb: field 0"),
            PbError::TruncatedBytes => write!(f, "pb: truncated bytes"),
            PbError::TruncatedVarint => write!(f, "pb: truncated varint"),
            PbError::VarintOverflow => write!(f, "pb: varint overflow"),
            PbError::UnsupportedWire(w) => write!(f, "pb: unsupported wire {w}"),
            PbError::InvalidChunk => write!(f, "pb: chunk tidak valid"),
            PbError::TooManyAssemblies => write!(f, "pb: terlalu banyak rakitan"),
        }
    }
}
impl std::error::Error for PbError {}

// ---------- writer ----------

#[derive(Default)]
pub struct Writer {
    out: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    fn varint(&mut self, mut v: u64) {
        while v & !0x7F != 0 {
            self.out.push(((v & 0x7F) | 0x80) as u8);
            v >>= 7;
        }
        self.out.push(v as u8);
    }

    fn tag(&mut self, field: u64, wire: u64) {
        self.varint((field << 3) | wire);
    }

    pub fn uint(mut self, field: u64, v: u64) -> Self {
        self.tag(field, 0);
        self.varint(v);
        self
    }

    pub fn boolean(self, field: u64, v: bool) -> Self {
        self.uint(field, if v { 1 } else { 0 })
    }

    pub fn bytes(mut self, field: u64, v: &[u8]) -> Self {
        self.tag(field, 2);
        self.varint(v.len() as u64);
        self.out.extend_from_slice(v);
        self
    }

    pub fn string(self, field: u64, v: &str) -> Self {
        self.bytes(field, v.as_bytes())
    }

    pub fn finish(self) -> Vec<u8> {
        self.out
    }
}

// ---------- reader ----------

#[derive(Debug, Clone)]
pub struct Field {
    pub field: u64,
    pub int_value: Option<u64>,
    pub bytes: Option<Vec<u8>>,
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, PbError> {
    let mut res: u64 = 0;
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() {
            return Err(PbError::TruncatedVarint);
        }
        let b = buf[*pos];
        *pos += 1;
        res |= ((b & 0x7F) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok(res);
        }
        shift += 7;
        if shift > 63 {
            return Err(PbError::VarintOverflow);
        }
    }
}

pub fn decode(buf: &[u8]) -> Result<Vec<Field>, PbError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        let key = read_varint(buf, &mut pos)?;
        let field = key >> 3;
        let wire = key & 7;
        if field == 0 {
            return Err(PbError::FieldZero);
        }
        let mut f = Field {
            field,
            int_value: None,
            bytes: None,
        };
        match wire {
            0 => f.int_value = Some(read_varint(buf, &mut pos)?),
            2 => {
                let len = read_varint(buf, &mut pos)? as usize;
                if pos + len > buf.len() {
                    return Err(PbError::TruncatedBytes);
                }
                f.bytes = Some(buf[pos..pos + len].to_vec());
                pos += len;
            }
            1 => pos = (pos + 8).min(buf.len()),
            5 => pos = (pos + 4).min(buf.len()),
            w => return Err(PbError::UnsupportedWire(w)),
        }
        out.push(f);
    }
    Ok(out)
}

pub fn get<'a>(fields: &'a [Field], n: u64) -> Option<&'a Field> {
    fields.iter().find(|f| f.field == n)
}

// ---------- framing ----------

fn header(name: &str, value: &str) -> Vec<u8> {
    Writer::new().string(1, name).string(2, value).finish()
}

/// Bangun plaintext ServiceRequest untuk satu RPC (identik MusePb.java).
pub fn build_service_request(
    stream_id: u64,
    service: u64,
    verb: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Vec<u8> {
    let mut app = Writer::new().string(1, verb).string(2, path);
    app = app.bytes(3, &header("x-request-id", &uuid::Uuid::new_v4().to_string()));
    app = app.bytes(3, &header("x-app-id", "hatch-web"));
    app = app.bytes(3, &header("Accept-Encoding", "identity"));
    let has_body = body.map(|b| !b.is_empty()).unwrap_or(false);
    if verb != "GET" || has_body {
        app = app.bytes(3, &header("content-type", "application/json"));
    }
    if has_body {
        app = app.bytes(4, body.unwrap());
    }
    let app_bytes = app.boolean(5, true).finish();
    let frame = Writer::new().uint(1, stream_id).bytes(2, &app_bytes).finish();
    let mut sr = Writer::new();
    if service != 0 {
        sr = sr.uint(1, service);
    }
    sr.bytes(2, &frame).finish()
}

/// Pecah ServiceRequest menjadi plaintext NoiseTransportFrame per chunk.
pub fn chunk_frames(service_request: &[u8], chunk_id: u64) -> Vec<Vec<u8>> {
    let total = ((service_request.len() + MAX_CHUNK - 1) / MAX_CHUNK).max(1);
    let mut frames = Vec::with_capacity(total);
    for i in 0..total {
        let start = i * MAX_CHUNK;
        let end = (start + MAX_CHUNK).min(service_request.len());
        frames.push(
            Writer::new()
                .uint(1, chunk_id)
                .uint(2, i as u64)
                .uint(3, total as u64)
                .bytes(4, &service_request[start..end])
                .finish(),
        );
    }
    frames
}

/// Perakit chunk masuk per chunk_id (identik MusePb.Assembler).
#[derive(Default)]
pub struct Assembler {
    pending: HashMap<u64, Vec<Option<Vec<u8>>>>,
    counts: HashMap<u64, usize>,
}

impl Assembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Payload utuh bila rakitan selesai, None bila menunggu chunk lain.
    pub fn accept(&mut self, transport_plain: &[u8]) -> Result<Option<Vec<u8>>, PbError> {
        let nf = decode(transport_plain)?;
        let chunk_id = get(&nf, 1).and_then(|f| f.int_value).unwrap_or(0);
        let idx = get(&nf, 2).and_then(|f| f.int_value).unwrap_or(0) as usize;
        let total = get(&nf, 3).and_then(|f| f.int_value).unwrap_or(1) as usize;
        let part = get(&nf, 4)
            .and_then(|f| f.bytes.clone())
            .unwrap_or_default();
        if total <= 1 {
            return Ok(Some(part));
        }
        if total > 256 || idx >= total {
            return Err(PbError::InvalidChunk);
        }
        if !self.pending.contains_key(&chunk_id) {
            if self.pending.len() >= 16 {
                return Err(PbError::TooManyAssemblies);
            }
            self.pending.insert(chunk_id, vec![None; total]);
            self.counts.insert(chunk_id, 0);
        }
        let parts = self.pending.get_mut(&chunk_id).unwrap();
        if parts[idx].is_none() {
            parts[idx] = Some(part);
            *self.counts.get_mut(&chunk_id).unwrap() += 1;
        }
        if self.counts[&chunk_id] < total {
            return Ok(None);
        }
        let parts = self.pending.remove(&chunk_id).unwrap();
        self.counts.remove(&chunk_id);
        let mut joined = Vec::new();
        for p in parts.into_iter().flatten() {
            joined.extend_from_slice(&p);
        }
        Ok(Some(joined))
    }
}

// ---------- event masuk ----------

#[derive(Debug, Clone, PartialEq)]
pub enum EventKind {
    Response,
    BodyChunk,
    Reset,
}

#[derive(Debug, Clone)]
pub struct Event {
    pub kind: EventKind,
    pub stream_id: u64,
    pub status: u64,
    pub body: Vec<u8>,
    pub end_body: bool,
    pub reset_code: u64,
    pub reset_reason: String,
}

/// Dekode payload ServiceResponse utuh menjadi Event; None bila tidak dikenal.
pub fn decode_event(whole: &[u8]) -> Result<Option<Event>, PbError> {
    let sr = decode(whole)?;
    let Some(sf_f) = get(&sr, 1).and_then(|f| f.bytes.as_ref()) else {
        return Ok(None);
    };
    let sf = decode(sf_f)?;
    let mut ev = Event {
        kind: EventKind::Response,
        stream_id: get(&sf, 1).and_then(|f| f.int_value).unwrap_or(0),
        status: 0,
        body: Vec::new(),
        end_body: false,
        reset_code: 0,
        reset_reason: String::new(),
    };
    if let Some(resp) = get(&sf, 3).and_then(|f| f.bytes.as_ref()) {
        let rf = decode(resp)?;
        ev.kind = EventKind::Response;
        ev.status = get(&rf, 1).and_then(|f| f.int_value).unwrap_or(200);
        if let Some(bd) = get(&rf, 3).and_then(|f| f.bytes.clone()) {
            ev.body = bd;
        }
        ev.end_body = get(&rf, 4)
            .and_then(|f| f.int_value)
            .map(|v| v != 0)
            .unwrap_or(false);
        return Ok(Some(ev));
    }
    if let Some(bc) = get(&sf, 4).and_then(|f| f.bytes.as_ref()) {
        let bf = decode(bc)?;
        ev.kind = EventKind::BodyChunk;
        if let Some(d) = get(&bf, 1).and_then(|f| f.bytes.clone()) {
            ev.body = d;
        }
        ev.end_body = get(&bf, 2)
            .and_then(|f| f.int_value)
            .map(|v| v != 0)
            .unwrap_or(false);
        return Ok(Some(ev));
    }
    if let Some(rst) = get(&sf, 5).and_then(|f| f.bytes.as_ref()) {
        let rf = decode(rst)?;
        ev.kind = EventKind::Reset;
        ev.reset_code = get(&rf, 1).and_then(|f| f.int_value).unwrap_or(0);
        if let Some(r) = get(&rf, 2).and_then(|f| f.bytes.as_ref()) {
            ev.reset_reason = String::from_utf8_lossy(r).into_owned();
        }
        return Ok(Some(ev));
    }
    Ok(None)
}

// ---------- sisi responder (untuk responder lokal uji) ----------

/// Permintaan RPC terdekode dari ServiceRequest utuh (sisi server uji).
#[derive(Debug, Clone)]
pub struct DecodedRequest {
    pub service: u64,
    pub stream_id: u64,
    pub verb: String,
    pub path: String,
    pub body: Vec<u8>,
}

pub fn decode_service_request(whole: &[u8]) -> Result<Option<DecodedRequest>, PbError> {
    let sr = decode(whole)?;
    let service = get(&sr, 1).and_then(|f| f.int_value).unwrap_or(0);
    let Some(frame_f) = get(&sr, 2).and_then(|f| f.bytes.as_ref()) else {
        return Ok(None);
    };
    let frame = decode(frame_f)?;
    let stream_id = get(&frame, 1).and_then(|f| f.int_value).unwrap_or(0);
    let Some(req_f) = get(&frame, 2).and_then(|f| f.bytes.as_ref()) else {
        return Ok(None);
    };
    let req = decode(req_f)?;
    let verb = get(&req, 1)
        .and_then(|f| f.bytes.as_ref())
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    let path = get(&req, 2)
        .and_then(|f| f.bytes.as_ref())
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    let body = get(&req, 4)
        .and_then(|f| f.bytes.clone())
        .unwrap_or_default();
    Ok(Some(DecodedRequest {
        service,
        stream_id,
        verb,
        path,
        body,
    }))
}

/// Bangun ServiceResponse{1:frame{1:stream_id, 3:response{1:status, 3:body, 4:end_body}}}.
pub fn build_response(stream_id: u64, status: u64, body: &[u8], end_body: bool) -> Vec<u8> {
    let mut resp = Writer::new().uint(1, status);
    if !body.is_empty() {
        resp = resp.bytes(3, body);
    }
    let resp = resp.boolean(4, end_body).finish();
    let frame = Writer::new().uint(1, stream_id).bytes(3, &resp).finish();
    Writer::new().bytes(1, &frame).finish()
}

/// Bangun ServiceResponse{1:frame{1:stream_id, 4:body_chunk{1:data, 2:end_body}}}.
pub fn build_body_chunk(stream_id: u64, data: &[u8], end_body: bool) -> Vec<u8> {
    let chunk = Writer::new().bytes(1, data).boolean(2, end_body).finish();
    let frame = Writer::new().uint(1, stream_id).bytes(4, &chunk).finish();
    Writer::new().bytes(1, &frame).finish()
}

/// Bangun ServiceResponse{1:frame{1:stream_id, 5:reset{1:code, 2:reason}}}.
pub fn build_reset(stream_id: u64, code: u64, reason: &str) -> Vec<u8> {
    let reset = Writer::new().uint(1, code).string(2, reason).finish();
    let frame = Writer::new().uint(1, stream_id).bytes(5, &reset).finish();
    Writer::new().bytes(1, &frame).finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_request_roundtrip() {
        let sr = build_service_request(7, SERVICE_SENTINEL, "POST", "/approvals/x/decide", Some(b"{}"));
        let dec = decode_service_request(&sr).unwrap().unwrap();
        assert_eq!(dec.service, SERVICE_SENTINEL);
        assert_eq!(dec.stream_id, 7);
        assert_eq!(dec.verb, "POST");
        assert_eq!(dec.path, "/approvals/x/decide");
        assert_eq!(dec.body, b"{}");
    }

    #[test]
    fn daemon_service_omits_field1() {
        let sr = build_service_request(2, SERVICE_DAEMON, "GET", "/chat/history?limit=5", None);
        let fields = decode(&sr).unwrap();
        assert!(get(&fields, 1).is_none());
        let dec = decode_service_request(&sr).unwrap().unwrap();
        assert_eq!(dec.service, 0);
        assert_eq!(dec.path, "/chat/history?limit=5");
    }

    #[test]
    fn chunk_assemble_multi() {
        let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let frames = chunk_frames(&big, 42);
        assert_eq!(frames.len(), 4);
        let mut asm = Assembler::new();
        // Urutan terbalik: rakitan harus tetap utuh.
        let mut whole = None;
        for f in frames.iter().rev() {
            whole = asm.accept(f).unwrap();
        }
        assert_eq!(whole.unwrap(), big);
    }

    #[test]
    fn chunk_single_passthrough() {
        let frames = chunk_frames(b"halo", 1);
        assert_eq!(frames.len(), 1);
        let mut asm = Assembler::new();
        assert_eq!(asm.accept(&frames[0]).unwrap().unwrap(), b"halo");
    }

    #[test]
    fn decode_event_response() {
        let whole = build_response(9, 200, b"{\"ok\":true}", true);
        let ev = decode_event(&whole).unwrap().unwrap();
        assert_eq!(ev.kind, EventKind::Response);
        assert_eq!(ev.stream_id, 9);
        assert_eq!(ev.status, 200);
        assert_eq!(ev.body, b"{\"ok\":true}");
        assert!(ev.end_body);
    }

    #[test]
    fn decode_event_body_chunk_and_reset() {
        let ev = decode_event(&build_body_chunk(1, b"baris\n", false))
            .unwrap()
            .unwrap();
        assert_eq!(ev.kind, EventKind::BodyChunk);
        assert_eq!(ev.body, b"baris\n");
        assert!(!ev.end_body);

        let ev = decode_event(&build_reset(3, 502, "gateway sibuk"))
            .unwrap()
            .unwrap();
        assert_eq!(ev.kind, EventKind::Reset);
        assert_eq!(ev.reset_code, 502);
        assert_eq!(ev.reset_reason, "gateway sibuk");
    }

    #[test]
    fn decode_rejects_truncated() {
        assert!(decode(&[0x0A, 0x05, 0x01]).is_err());
        assert!(decode(&[0x00]).is_err());
    }
}
