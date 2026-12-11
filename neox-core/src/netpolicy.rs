//! Kebijakan jaringan untuk base URL API.
//!
//! Port `AiProviderStore.isLocalBase` Android: HTTP polos hanya
//! diizinkan ke host privat/lokal (gateway CLI Agent di LAN,
//! Tailscale, dsb.); host publik wajib HTTPS agar kunci API tidak
//! melintasi jaringan terbuka.

use std::fmt;

/// Galat validasi base URL (pesan manusiawi Bahasa Indonesia).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetPolicyError(pub String);

impl fmt::Display for NetPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for NetPolicyError {}

/// Base URL yang lolos validasi.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedBase {
    /// URL ternormalisasi (tanpa garis miring akhir).
    pub url: String,
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    /// Host privat/lokal (HTTP diizinkan).
    pub local: bool,
}

fn parse_ipv4(host: &str) -> Option<[u16; 4]> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out = [0u16; 4];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() || p.len() > 3 || !p.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let v: u16 = p.parse().ok()?;
        if v > 255 {
            return None;
        }
        out[i] = v;
    }
    Some(out)
}

/// Pecah URL menjadi (skema, host, port, ada userinfo).
/// Mengembalikan `None` bila bentuknya tidak terbaca.
fn split_url(url: &str) -> Option<(String, String, Option<u16>, bool)> {
    let s = url.trim();
    if s.is_empty() || s.chars().any(|c| c.is_whitespace()) {
        return None;
    }
    let (scheme, rest) = match s.find("://") {
        Some(i) => (s[..i].to_lowercase(), &s[i + 3..]),
        None => (String::new(), s),
    };
    let authority = match rest.find('/') {
        Some(i) => &rest[..i],
        None => rest,
    };
    let authority = authority.split(['?', '#']).next().unwrap_or(authority);
    let (has_userinfo, hostport) = match authority.rfind('@') {
        Some(i) => (true, &authority[i + 1..]),
        None => (false, authority),
    };
    if hostport.is_empty() {
        return None;
    }
    let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
        let close = stripped.find(']')?;
        let host = stripped[..close].to_lowercase();
        let after = &stripped[close + 1..];
        let port = if let Some(p) = after.strip_prefix(':') {
            Some(p.parse::<u16>().ok()?)
        } else if after.is_empty() {
            None
        } else {
            return None;
        };
        (host, port)
    } else {
        match hostport.rfind(':') {
            Some(i) => {
                let p = &hostport[i + 1..];
                if p.is_empty() {
                    (hostport[..i].to_lowercase(), None)
                } else {
                    (hostport[..i].to_lowercase(), Some(p.parse::<u16>().ok()?))
                }
            }
            None => (hostport.to_lowercase(), None),
        }
    };
    if host.is_empty() {
        return None;
    }
    Some((scheme, host, port, has_userinfo))
}

/// Host (huruf kecil, tanpa port) dari URL, `None` bila tak terbaca.
pub fn host_of(url: &str) -> Option<String> {
    split_url(url).map(|(_, host, _, _)| host)
}

/// True bila host URL adalah alamat privat/lokal:
/// 10/8, 172.16/12, 192.168/16, 169.254/16, 100.64/10 (Tailscale),
/// 127/8, `localhost`, `::1`, `*.local`, `*.ts.net`.
pub fn is_local_base(url: &str) -> bool {
    let host = match host_of(url) {
        Some(h) => h,
        None => return false,
    };
    if host == "localhost" || host == "::1" || host.ends_with(".local") || host.ends_with(".ts.net") {
        return true;
    }
    let ip = match parse_ipv4(&host) {
        Some(ip) => ip,
        None => return false,
    };
    ip[0] == 127
        || ip[0] == 10
        || (ip[0] == 172 && (16..=31).contains(&ip[1]))
        || (ip[0] == 192 && ip[1] == 168)
        || (ip[0] == 169 && ip[1] == 254)
        || (ip[0] == 100 && (64..=127).contains(&ip[1]))
}

/// Validasi base URL API: skema http/https; HTTP hanya untuk host
/// privat; kredensial tertanam (`user:pass@host`) ditolak.
pub fn validate_base(url: &str) -> Result<ValidatedBase, NetPolicyError> {
    let err = |m: &str| NetPolicyError(m.to_string());
    let (scheme, host, port, has_userinfo) =
        split_url(url).ok_or_else(|| err("Alamat server tidak terbaca. Periksa kembali URL-nya."))?;
    if has_userinfo {
        return Err(err("Alamat server tidak boleh memuat nama pengguna/kata sandi. Masukkan kunci API di kolom kunci."));
    }
    if scheme != "http" && scheme != "https" {
        return Err(err("Alamat server harus diawali https:// (atau http:// untuk server lokal)."));
    }
    let local = is_local_base(url);
    if scheme == "http" && !local {
        return Err(err("Server publik wajib memakai https:// agar kunci API aman. http:// hanya untuk server di jaringan lokal/privat."));
    }
    let normalized = url.trim().trim_end_matches('/').to_string();
    Ok(ValidatedBase { url: normalized, scheme, host, port, local })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_privat_terdeteksi() {
        for u in [
            "http://192.168.1.10:11434/v1",
            "http://10.0.0.5/v1",
            "http://172.16.0.1/v1",
            "http://172.31.255.1/v1",
            "http://169.254.1.1/v1",
            "http://100.100.1.2:4096/v1",
            "http://localhost:1234/v1",
            "http://127.0.0.1:8317/v1",
            "http://pc-saya.ts.net:4096/v1",
            "http://server.local/v1",
            "http://[::1]:11434/v1",
        ] {
            assert!(is_local_base(u), "{u} harus lokal");
        }
    }

    #[test]
    fn host_publik_bukan_lokal() {
        for u in [
            "https://api.openai.com/v1",
            "http://172.32.0.1/v1",
            "http://100.128.0.1/v1",
            "http://8.8.8.8/v1",
            "https://contoh.local.evil.com/v1",
            "https://ts.net.evil.com/v1",
        ] {
            assert!(!is_local_base(u), "{u} harus publik");
        }
    }

    #[test]
    fn http_publik_ditolak_https_diterima() {
        assert!(validate_base("http://api.openai.com/v1").is_err());
        let ok = validate_base("https://api.openai.com/v1/").unwrap();
        assert_eq!(ok.url, "https://api.openai.com/v1");
        assert_eq!(ok.host, "api.openai.com");
        assert!(!ok.local);
    }

    #[test]
    fn http_lokal_diterima_dengan_port() {
        let ok = validate_base("http://192.168.1.10:11434/v1").unwrap();
        assert!(ok.local);
        assert_eq!(ok.port, Some(11434));
        assert_eq!(ok.scheme, "http");
    }

    #[test]
    fn skema_dan_userinfo_ditolak() {
        assert!(validate_base("ftp://192.168.1.1/v1").is_err());
        assert!(validate_base("api.openai.com/v1").is_err());
        assert!(validate_base("https://user:rahasia@api.openai.com/v1").is_err());
        assert!(validate_base("").is_err());
        assert!(validate_base("https://api.openai.com:abc/v1").is_err());
    }

    #[test]
    fn host_of_ipv6_dan_port() {
        assert_eq!(host_of("http://[::1]:11434/v1").as_deref(), Some("::1"));
        assert_eq!(host_of("https://API.OpenAI.com/v1").as_deref(), Some("api.openai.com"));
    }
}
