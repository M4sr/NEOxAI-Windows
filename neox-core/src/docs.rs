//! Ekstraksi teks lampiran dokumen untuk dibaca AI.
//!
//! Format teks polos dibaca langsung; docx/xlsx/pptx dibaca dari
//! XML di dalam arsip zip (crate `zip`); PDF dibaca dari aliran
//! kontennya (teks `Tj`/`TJ`, termasuk FlateDecode). Batas: berkas
//! maks 5 MB, hasil maks 20.000 karakter. PDF hasil pindai (gambar)
//! tidak punya teks — galat jujur, bukan hasil kosong.

use std::fmt;
use std::io::{Cursor, Read};

/// Batas ukuran berkas lampiran (5 MB).
pub const MAX_BYTES: usize = 5 * 1024 * 1024;
/// Batas panjang teks hasil ekstraksi (karakter).
pub const MAX_CHARS: usize = 20_000;

/// Galat ekstraksi dokumen (pesan manusiawi Bahasa Indonesia).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocError {
    TooLarge,
    Unsupported(String),
    Corrupt(String),
    Encrypted,
    NoText,
}

impl fmt::Display for DocError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DocError::TooLarge => write!(f, "Berkas terlalu besar (maksimal 5 MB)."),
            DocError::Unsupported(ext) => write!(f, "Format berkas .{ext} belum didukung untuk dibaca AI."),
            DocError::Corrupt(m) => write!(f, "Berkas rusak atau tidak terbaca: {m}"),
            DocError::Encrypted => write!(f, "Berkas terenkripsi/berkata sandi, tidak bisa dibaca."),
            DocError::NoText => write!(f, "Tidak ada teks yang bisa dibaca dari berkas ini (mungkin hasil pindai/gambar)."),
        }
    }
}

impl std::error::Error for DocError {}

type Result<T> = std::result::Result<T, DocError>;

fn extension_of(filename: &str) -> String {
    filename
        .rsplit('.')
        .next()
        .filter(|e| !e.is_empty() && e.len() < filename.len())
        .unwrap_or("")
        .to_lowercase()
}

/// Ekstrak teks dari isi berkas berdasarkan nama/ekstensinya.
pub fn extract_text(bytes: &[u8], filename: &str) -> Result<String> {
    if bytes.len() > MAX_BYTES {
        return Err(DocError::TooLarge);
    }
    let ext = extension_of(filename);
    let text = match ext.as_str() {
        "txt" | "md" | "markdown" | "csv" | "json" | "log" | "xml" | "text" => {
            String::from_utf8_lossy(bytes).into_owned()
        }
        "docx" => extract_docx(bytes)?,
        "xlsx" => extract_xlsx(bytes)?,
        "pptx" => extract_pptx(bytes)?,
        "pdf" => extract_pdf(bytes)?,
        other => return Err(DocError::Unsupported(other.to_string())),
    };
    let text = text.trim().to_string();
    if text.is_empty() {
        return Err(DocError::NoText);
    }
    Ok(truncate_chars(&text, MAX_CHARS))
}

/// Ekstrak teks dari berkas di disk.
pub fn extract_text_from_path(path: &std::path::Path) -> Result<String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| DocError::Corrupt(format!("tidak bisa membuka berkas ({e})")))?;
    if meta.len() as usize > MAX_BYTES {
        return Err(DocError::TooLarge);
    }
    let bytes = std::fs::read(path)
        .map_err(|e| DocError::Corrupt(format!("tidak bisa membaca berkas ({e})")))?;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    extract_text(&bytes, &name)
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars).collect();
    out.push_str("\n…[teks dipotong pada 20000 karakter]");
    out
}

// ------------------------------------------------------------- zip/xml

fn zip_read(bytes: &[u8], name: &str) -> Result<Option<String>> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|_| DocError::Corrupt("arsip zip tidak terbaca".into()))?;
    let result = match archive.by_name(name) {
        Ok(mut file) => {
            let mut buf = Vec::new();
            file.read_to_end(&mut buf)
                .map_err(|_| DocError::Corrupt(format!("bagian {name} tidak terbaca")))?;
            Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
        }
        Err(zip::result::ZipError::FileNotFound) => Ok(None),
        Err(_) => Err(DocError::Corrupt(format!("bagian {name} tidak terbaca"))),
    };
    result
}

fn zip_list(bytes: &[u8]) -> Result<Vec<String>> {
    let archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|_| DocError::Corrupt("arsip zip tidak terbaca".into()))?;
    Ok(archive
        .file_names()
        .filter_map(|n| n.ok().map(|s| s.into_owned()))
        .collect())
}

/// Dekode entitas XML dasar (&amp; &lt; &#123; &#x7B; dsb.).
pub fn decode_xml_entities(text: &str) -> String {
    if !text.contains('&') {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 1..];
        match after.find(';') {
            Some(end) if end <= 10 => {
                let entity = &after[..end];
                let decoded: Option<String> = match entity {
                    "amp" => Some("&".into()),
                    "lt" => Some("<".into()),
                    "gt" => Some(">".into()),
                    "quot" => Some("\"".into()),
                    "apos" => Some("'".into()),
                    _ => {
                        if let Some(hex) = entity.strip_prefix("#x").or_else(|| entity.strip_prefix("#X")) {
                            u32::from_str_radix(hex, 16).ok().and_then(char::from_u32).map(|c| c.to_string())
                        } else if let Some(dec) = entity.strip_prefix('#') {
                            dec.parse::<u32>().ok().and_then(char::from_u32).map(|c| c.to_string())
                        } else {
                            None
                        }
                    }
                };
                match decoded {
                    Some(d) => out.push_str(&d),
                    None => {
                        out.push('&');
                        out.push_str(entity);
                        out.push(';');
                    }
                }
                rest = &after[end + 1..];
            }
            _ => {
                out.push('&');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Ambil teks dari elemen `<prefix:t>` dengan jeda paragraf.
/// `text_tag` mis. "w:t", `para_end` mis. "w:p".
fn extract_tagged(xml: &str, text_tag: &str, para_end: &str) -> String {
    let mut out = String::new();
    let mut rest = xml;
    let open_prefix = format!("<{text_tag}");
    let close_tag = format!("</{text_tag}>");
    let para_close = format!("</{para_end}>");
    loop {
        // Cari kejadian berikutnya yang relevan.
        let next_open = rest.find(&open_prefix);
        let next_para = rest.find(&para_close);
        match (next_open, next_para) {
            (Some(o), Some(p)) if p < o => {
                out.push('\n');
                rest = &rest[p + para_close.len()..];
            }
            (Some(o), _) => {
                let after_open = &rest[o + open_prefix.len()..];
                // Pastikan ini benar tag text_tag (bukan w:tab dsb.).
                let next_char = after_open.chars().next().unwrap_or('>');
                if next_char != '>' && next_char != ' ' && next_char != '/' {
                    rest = &rest[o + open_prefix.len()..];
                    continue;
                }
                match after_open.find('>') {
                    Some(gt) => {
                        let content_start = &after_open[gt + 1..];
                        if after_open[..gt].ends_with('/') {
                            rest = content_start;
                            continue;
                        }
                        match content_start.find(&close_tag) {
                            Some(end) => {
                                out.push_str(&decode_xml_entities(&content_start[..end]));
                                rest = &content_start[end + close_tag.len()..];
                            }
                            None => break,
                        }
                    }
                    None => break,
                }
            }
            (None, Some(p)) => {
                out.push('\n');
                rest = &rest[p + para_close.len()..];
            }
            (None, None) => break,
        }
    }
    // Tab & jeda baris eksplisit di docx.
    out
}

fn extract_docx(bytes: &[u8]) -> Result<String> {
    let xml = zip_read(bytes, "word/document.xml")?
        .ok_or_else(|| DocError::Corrupt("word/document.xml tidak ada".into()))?;
    let xml = xml.replace("<w:tab/>", "<w:t>\t</w:t>").replace("<w:br/>", "<w:t>\n</w:t>");
    Ok(extract_tagged(&xml, "w:t", "w:p"))
}

fn extract_pptx(bytes: &[u8]) -> Result<String> {
    let mut slides: Vec<String> = zip_list(bytes)?
        .into_iter()
        .filter(|n| n.starts_with("ppt/slides/slide") && n.ends_with(".xml"))
        .collect();
    slides.sort_by_key(|n| {
        n.trim_start_matches("ppt/slides/slide")
            .trim_end_matches(".xml")
            .parse::<u32>()
            .unwrap_or(0)
    });
    if slides.is_empty() {
        return Err(DocError::Corrupt("tidak ada slide di pptx".into()));
    }
    let mut out = String::new();
    for (i, slide) in slides.iter().enumerate() {
        if let Some(xml) = zip_read(bytes, slide)? {
            if i > 0 {
                out.push_str("\n\n");
            }
            out.push_str(&extract_tagged(&xml, "a:t", "a:p"));
        }
    }
    Ok(out)
}

fn extract_xlsx(bytes: &[u8]) -> Result<String> {
    // String bersama: tiap <si> berisi satu/beberapa <t>.
    let mut shared: Vec<String> = Vec::new();
    if let Some(xml) = zip_read(bytes, "xl/sharedStrings.xml")? {
        for si in xml.split("<si>").skip(1) {
            let end = si.find("</si>").unwrap_or(si.len());
            shared.push(extract_tagged(&si[..end], "t", "si"));
        }
    }
    let mut sheets: Vec<String> = zip_list(bytes)?
        .into_iter()
        .filter(|n| n.starts_with("xl/worksheets/sheet") && n.ends_with(".xml"))
        .collect();
    sheets.sort();
    if sheets.is_empty() {
        return Err(DocError::Corrupt("tidak ada lembar kerja di xlsx".into()));
    }
    let mut out = String::new();
    for sheet in &sheets {
        let xml = match zip_read(bytes, sheet)? {
            Some(x) => x,
            None => continue,
        };
        for row in xml.split("<row").skip(1) {
            let row_end = row.find("</row>").unwrap_or(row.len());
            let row_xml = &row[..row_end];
            let mut cells: Vec<String> = Vec::new();
            for cell in row_xml.split("<c ").skip(1).chain(row_xml.split("<c>").skip(1)) {
                let cell_end = cell.find("</c>").unwrap_or(cell.len());
                let cell_xml = &cell[..cell_end];
                let is_shared = cell_xml.contains("t=\"s\"");
                let value = if let Some(v) = between(cell_xml, "<v>", "</v>") {
                    if is_shared {
                        v.trim().parse::<usize>().ok()
                            .and_then(|i| shared.get(i).cloned())
                            .unwrap_or_default()
                    } else {
                        decode_xml_entities(v.trim())
                    }
                } else {
                    // String inline <is><t>…</t></is>
                    extract_tagged(cell_xml, "t", "is")
                };
                cells.push(value);
            }
            if cells.iter().any(|c| !c.is_empty()) {
                out.push_str(&cells.join("\t"));
                out.push('\n');
            }
        }
    }
    Ok(out)
}

fn between<'a>(text: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let start = text.find(open)? + open.len();
    let end = text[start..].find(close)? + start;
    Some(&text[start..end])
}

// ------------------------------------------------------------------ pdf

fn extract_pdf(bytes: &[u8]) -> Result<String> {
    if find_bytes(bytes, b"/Encrypt").is_some() {
        return Err(DocError::Encrypted);
    }
    let mut out = String::new();
    let mut pos = 0usize;
    while let Some(rel) = find_bytes(&bytes[pos..], b"stream") {
        let stream_start = pos + rel;
        // "stream" harus berdiri sendiri (bukan bagian "endstream").
        if stream_start >= 3 && &bytes[stream_start - 3..stream_start] == b"end" {
            pos = stream_start + 6;
            continue;
        }
        let mut data_start = stream_start + 6;
        if bytes.get(data_start) == Some(&b'\r') {
            data_start += 1;
        }
        if bytes.get(data_start) == Some(&b'\n') {
            data_start += 1;
        }
        let end_rel = match find_bytes(&bytes[data_start..], b"endstream") {
            Some(e) => e,
            None => break,
        };
        let mut data_end = data_start + end_rel;
        while data_end > data_start && matches!(bytes[data_end - 1], b'\r' | b'\n') {
            data_end -= 1;
        }
        // Kamus objek sebelum stream: cari FlateDecode.
        let dict_start = stream_start.saturating_sub(1024);
        let dict = &bytes[dict_start..stream_start];
        let raw = &bytes[data_start..data_end];
        let content: Vec<u8> = if find_bytes(dict, b"FlateDecode").is_some() {
            match inflate_zlib(raw).or_else(|| inflate_raw(raw)) {
                Some(c) => c,
                None => {
                    pos = data_end;
                    continue;
                }
            }
        } else {
            raw.to_vec()
        };
        let text = pdf_content_text(&content);
        if !text.trim().is_empty() {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&text);
        }
        pos = data_end;
    }
    if out.trim().is_empty() {
        return Err(DocError::NoText);
    }
    Ok(out)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn inflate_zlib(data: &[u8]) -> Option<Vec<u8>> {
    let mut decoder = flate2::read::ZlibDecoder::new(data);
    let mut out = Vec::new();
    decoder.read_to_end(&mut out).ok()?;
    Some(out)
}

fn inflate_raw(data: &[u8]) -> Option<Vec<u8>> {
    let mut decoder = flate2::read::DeflateDecoder::new(data);
    let mut out = Vec::new();
    decoder.read_to_end(&mut out).ok()?;
    Some(out)
}

/// Ambil teks dari aliran konten PDF: operator Tj/TJ/'/" atas
/// string literal `(…)` dan heks `<…>`, jeda baris dari Td/TD/T*.
fn pdf_content_text(content: &[u8]) -> String {
    let mut out = String::new();
    let mut last_string: Vec<u8> = Vec::new();
    let mut last_array: Vec<Vec<u8>> = Vec::new();
    let mut i = 0usize;
    while i < content.len() {
        let b = content[i];
        match b {
            b'(' => {
                let (s, next) = parse_pdf_literal(content, i);
                last_string = s;
                i = next;
            }
            b'<' if content.get(i + 1) != Some(&b'<') => {
                let (s, next) = parse_pdf_hex(content, i);
                last_string = s;
                i = next;
            }
            b'[' => {
                let (arr, next) = parse_pdf_array(content, i);
                last_array = arr;
                i = next;
            }
            b'T' if content.get(i + 1) == Some(&b'j') => {
                out.push_str(&decode_pdf_string(&last_string));
                i += 2;
            }
            b'T' if content.get(i + 1) == Some(&b'J') => {
                for s in &last_array {
                    out.push_str(&decode_pdf_string(s));
                }
                i += 2;
            }
            b'\'' | b'"' => {
                out.push('\n');
                out.push_str(&decode_pdf_string(&last_string));
                i += 1;
            }
            b'T' if matches!(content.get(i + 1), Some(b'd') | Some(b'D') | Some(b'*')) => {
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
                i += 2;
            }
            _ => i += 1,
        }
    }
    out
}

fn parse_pdf_literal(content: &[u8], start: usize) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut depth = 1i32;
    let mut i = start + 1;
    while i < content.len() && depth > 0 {
        match content[i] {
            b'\\' => {
                i += 1;
                if i >= content.len() {
                    break;
                }
                match content[i] {
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'(' => out.push(b'('),
                    b')' => out.push(b')'),
                    b'\\' => out.push(b'\\'),
                    b'\n' => {}
                    b'\r' => {
                        if content.get(i + 1) == Some(&b'\n') {
                            i += 1;
                        }
                    }
                    c @ b'0'..=b'7' => {
                        let mut val = (c - b'0') as u32;
                        for _ in 0..2 {
                            match content.get(i + 1) {
                                Some(n @ b'0'..=b'7') => {
                                    val = val * 8 + (n - b'0') as u32;
                                    i += 1;
                                }
                                _ => break,
                            }
                        }
                        out.push((val & 0xFF) as u8);
                    }
                    c => out.push(c),
                }
                i += 1;
            }
            b'(' => {
                depth += 1;
                out.push(b'(');
                i += 1;
            }
            b')' => {
                depth -= 1;
                if depth > 0 {
                    out.push(b')');
                }
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    (out, i)
}

fn parse_pdf_hex(content: &[u8], start: usize) -> (Vec<u8>, usize) {
    let mut digits = String::new();
    let mut i = start + 1;
    while i < content.len() && content[i] != b'>' {
        if (content[i] as char).is_ascii_hexdigit() {
            digits.push(content[i] as char);
        }
        i += 1;
    }
    if digits.len() % 2 == 1 {
        digits.push('0');
    }
    let mut out = Vec::new();
    let bytes = digits.as_bytes();
    let mut j = 0;
    while j + 1 < bytes.len() {
        if let Ok(v) = u8::from_str_radix(&digits[j..j + 2], 16) {
            out.push(v);
        }
        j += 2;
    }
    (out, (i + 1).min(content.len()))
}

fn parse_pdf_array(content: &[u8], start: usize) -> (Vec<Vec<u8>>, usize) {
    let mut out = Vec::new();
    let mut i = start + 1;
    while i < content.len() && content[i] != b']' {
        match content[i] {
            b'(' => {
                let (s, next) = parse_pdf_literal(content, i);
                out.push(s);
                i = next;
            }
            b'<' if content.get(i + 1) != Some(&b'<') => {
                let (s, next) = parse_pdf_hex(content, i);
                out.push(s);
                i = next;
            }
            _ => i += 1,
        }
    }
    (out, (i + 1).min(content.len()))
}

fn decode_pdf_string(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        // UTF-16BE (teks Unicode dari generator PDF modern).
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| ((c[0] as u16) << 8) | c[1] as u16)
            .collect();
        return String::from_utf16_lossy(&units);
    }
    // WinAnsi ≈ Latin-1 untuk teks umum; buang kontrol selain spasi.
    bytes
        .iter()
        .map(|&b| b as char)
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn make_zip(entries: &[(&str, &str)]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut buf);
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            for (name, content) in entries {
                writer.start_file(*name, options).unwrap();
                writer.write_all(content.as_bytes()).unwrap();
            }
            writer.finish().unwrap();
        }
        buf.into_inner()
    }

    #[test]
    fn teks_polos_langsung_dan_batas_ukuran() {
        assert_eq!(extract_text("halo dunia".as_bytes(), "catatan.txt").unwrap(), "halo dunia");
        assert_eq!(extract_text("{\"a\":1}".as_bytes(), "data.json").unwrap(), "{\"a\":1}");
        let big = vec![b'a'; MAX_BYTES + 1];
        assert_eq!(extract_text(&big, "besar.txt"), Err(DocError::TooLarge));
        assert!(matches!(extract_text(b"x", "gambar.png"), Err(DocError::Unsupported(_))));
        assert_eq!(extract_text(b"   ", "kosong.txt"), Err(DocError::NoText));
    }

    #[test]
    fn potong_20000_karakter() {
        let long = "a".repeat(25_000);
        let out = extract_text(long.as_bytes(), "panjang.txt").unwrap();
        assert!(out.starts_with(&"a".repeat(20_000)));
        assert!(out.contains("dipotong"));
    }

    #[test]
    fn docx_ekstrak_paragraf() {
        let docx = make_zip(&[(
            "word/document.xml",
            "<w:document><w:body><w:p><w:r><w:t>Halo &amp; dunia</w:t></w:r></w:p><w:p><w:r><w:t>Baris kedua</w:t></w:r></w:p></w:body></w:document>",
        )]);
        let out = extract_text(&docx, "surat.docx").unwrap();
        assert!(out.contains("Halo & dunia"), "{out}");
        assert!(out.contains("Baris kedua"), "{out}");
        assert!(out.contains('\n'));
    }

    #[test]
    fn xlsx_string_bersama_dan_angka() {
        let xlsx = make_zip(&[
            ("xl/sharedStrings.xml", "<sst><si><t>Nama</t></si><si><t>Budi</t></si></sst>"),
            ("xl/worksheets/sheet1.xml", "<worksheet><sheetData><row><c t=\"s\"><v>0</v></c><c><v>42</v></c></row><row><c t=\"s\"><v>1</v></c><c><v>7</v></c></row></sheetData></worksheet>"),
        ]);
        let out = extract_text(&xlsx, "data.xlsx").unwrap();
        assert!(out.contains("Nama\t42"), "{out}");
        assert!(out.contains("Budi\t7"), "{out}");
    }

    #[test]
    fn pptx_per_slide() {
        let pptx = make_zip(&[
            ("ppt/slides/slide2.xml", "<p:sld><a:p><a:r><a:t>Slide dua</a:t></a:r></a:p></p:sld>"),
            ("ppt/slides/slide1.xml", "<p:sld><a:p><a:r><a:t>Slide satu</a:t></a:r></a:p></p:sld>"),
        ]);
        let out = extract_text(&pptx, "presentasi.pptx").unwrap();
        let pos1 = out.find("Slide satu").unwrap();
        let pos2 = out.find("Slide dua").unwrap();
        assert!(pos1 < pos2, "urutan slide harus numerik: {out}");
    }

    #[test]
    fn pdf_tanpa_kompresi_dan_flate() {
        let plain = b"%PDF-1.4\n1 0 obj\n<< /Length 60 >>\nstream\nBT (Halo PDF) Tj ET\nendstream\nendobj\n%%EOF";
        assert_eq!(extract_text(plain, "a.pdf").unwrap(), "Halo PDF");

        // FlateDecode + TJ array + string heks UTF-16BE.
        let content = b"BT [(Ha) 10 (lo)] TJ <FEFF0020> Tj ET";
        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(content).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut pdf = b"%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n".to_vec();
        pdf.extend_from_slice(&compressed);
        pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF");
        let out = extract_text(&pdf, "b.pdf").unwrap();
        assert!(out.contains("Halo"), "{out}");
    }

    #[test]
    fn pdf_terenkripsi_dan_tanpa_teks_jujur() {
        let enc = b"%PDF-1.4\ntrailer << /Encrypt 5 0 R >>\n%%EOF";
        assert_eq!(extract_text(enc, "x.pdf"), Err(DocError::Encrypted));
        let blank = b"%PDF-1.4\n1 0 obj\n<< >>\nstream\nBT ET\nendstream\n%%EOF";
        assert_eq!(extract_text(blank, "x.pdf"), Err(DocError::NoText));
    }

    #[test]
    fn entitas_xml_didekode() {
        assert_eq!(decode_xml_entities("a &amp; b &lt;x&gt; &#65;&#x42;"), "a & b <x> AB");
        assert_eq!(decode_xml_entities("tanpa entitas"), "tanpa entitas");
        assert_eq!(decode_xml_entities("&asing; tetap"), "&asing; tetap");
    }

    #[test]
    fn zip_rusak_gagal_bersih() {
        assert!(matches!(extract_text(b"bukan zip", "x.docx"), Err(DocError::Corrupt(_))));
    }
}
