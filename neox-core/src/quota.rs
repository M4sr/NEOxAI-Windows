//! Akumulasi token per akun per hari + gabungan kuota server.
//!
//! Mengikuti `TokenUsageStore` Android: per putaran, token dicatat
//! lokal per akun per hari (angka server bila dilaporkan, perkiraan
//! chars/4 bila tidak — ditandai `estimated`); bacaan kuota server
//! (persen terpakai, reset, sisa token) digabung di atasnya dan
//! selalu menang untuk tampilan sisa kuota.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Pemakaian satu akun pada satu hari.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DayUsage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub requests: u64,
    /// True bila sebagian angka adalah perkiraan chars/4.
    #[serde(default)]
    pub estimated: bool,
}

/// Bacaan kuota dari server (mis. kuota Muse RSC).
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct ServerQuota {
    /// Persen kuota terpakai (0–100), `None` bila server tak melaporkan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percent_used: Option<f32>,
    /// Waktu reset kuota (epoch ms), 0 bila tidak diketahui.
    #[serde(default)]
    pub resets_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_tokens: Option<u64>,
    /// Jendela kuota belum terbuka (bacaan sah 0% terpakai).
    #[serde(default)]
    pub idle: bool,
    /// Kapan bacaan ini diambil (epoch ms).
    #[serde(default)]
    pub fetched_at_ms: i64,
}

impl ServerQuota {
    /// Persen tersisa menurut server.
    pub fn remaining_percent(&self) -> Option<f32> {
        if self.idle {
            return Some(100.0);
        }
        if let Some(used) = self.percent_used {
            return Some((100.0 - used).clamp(0.0, 100.0));
        }
        match (self.remaining_tokens, self.limit_tokens) {
            (Some(rem), Some(limit)) if limit > 0 => {
                Some((rem as f32 / limit as f32 * 100.0).clamp(0.0, 100.0))
            }
            _ => None,
        }
    }

    /// Bacaan basi untuk pemicu ambil-ulang otomatis (>15 menit).
    pub fn is_stale(&self, now_ms: i64) -> bool {
        self.fetched_at_ms <= 0 || now_ms - self.fetched_at_ms >= 15 * 60 * 1000
    }
}

/// Buku pemakaian semua akun.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UsageBook {
    /// akun → tanggal `yyyy-MM-dd` → pemakaian hari itu.
    #[serde(default)]
    pub by_account: BTreeMap<String, BTreeMap<String, DayUsage>>,
    /// Bacaan kuota server terakhir per akun.
    #[serde(default)]
    pub server: BTreeMap<String, ServerQuota>,
}

impl UsageBook {
    pub fn new() -> Self {
        UsageBook::default()
    }

    /// Catat satu putaran chat. `total` dihitung dari prompt+completion
    /// bila 0. `estimated` menandai angka perkiraan chars/4.
    pub fn record(&mut self, account_id: &str, date: &str, prompt: u64, completion: u64, total: u64, estimated: bool) {
        let total = if total > 0 { total } else { prompt + completion };
        let day = self
            .by_account
            .entry(account_id.to_string())
            .or_default()
            .entry(date.to_string())
            .or_default();
        day.prompt_tokens += prompt;
        day.completion_tokens += completion;
        day.total_tokens += total;
        day.requests += 1;
        if estimated {
            day.estimated = true;
        }
    }

    /// Pemakaian satu akun pada satu tanggal.
    pub fn day(&self, account_id: &str, date: &str) -> DayUsage {
        self.by_account
            .get(account_id)
            .and_then(|d| d.get(date))
            .copied()
            .unwrap_or_default()
    }

    /// Token tercatat hari ini (akumulasi lokal).
    pub fn tokens_today(&self, account_id: &str, date: &str) -> u64 {
        self.day(account_id, date).total_tokens
    }

    /// Total semua hari tercatat untuk satu akun.
    pub fn tokens_lifetime(&self, account_id: &str) -> u64 {
        self.by_account
            .get(account_id)
            .map(|days| days.values().map(|d| d.total_tokens).sum())
            .unwrap_or(0)
    }

    /// Gabung bacaan kuota server: bacaan lebih baru menang; bacaan
    /// lama (fetched_at lebih kecil) diabaikan.
    pub fn merge_server_quota(&mut self, account_id: &str, quota: ServerQuota) {
        match self.server.get(account_id) {
            Some(existing) if existing.fetched_at_ms > quota.fetched_at_ms => {}
            _ => {
                self.server.insert(account_id.to_string(), quota);
            }
        }
    }

    /// Persen kuota tersisa untuk tampilan: server menang; tanpa
    /// bacaan server, `None` (UI menampilkan token lokal saja).
    pub fn remaining_percent(&self, account_id: &str) -> Option<f32> {
        self.server.get(account_id).and_then(|q| q.remaining_percent())
    }

    /// Token hari ini untuk tampilan: angka server bila ada, jika
    /// tidak akumulasi lokal.
    pub fn display_tokens_today(&self, account_id: &str, date: &str) -> u64 {
        if let Some(q) = self.server.get(account_id) {
            if let Some(used) = q.used_tokens {
                return used;
            }
        }
        self.tokens_today(account_id, date)
    }

    /// Buang catatan hari lebih tua dari `keep_days` hari sebelum
    /// `today` (tanggal `yyyy-MM-dd`), agar vault tidak membengkak.
    pub fn prune(&mut self, today: &str, keep_days: i64) {
        let today_days = match parse_date_days(today) {
            Some(d) => d,
            None => return,
        };
        for days in self.by_account.values_mut() {
            days.retain(|date, _| match parse_date_days(date) {
                Some(d) => today_days - d < keep_days,
                None => false,
            });
        }
        self.by_account.retain(|_, days| !days.is_empty());
    }
}

/// Perkiraan token dari teks: chars/4 dibulatkan ke atas (gaya Android).
pub fn estimate_tokens(text: &str) -> u64 {
    estimate_tokens_chars(text.chars().count())
}

/// Perkiraan token dari jumlah karakter.
pub fn estimate_tokens_chars(chars: usize) -> u64 {
    ((chars as u64) + 3) / 4
}

/// Tanggal lokal `yyyy-MM-dd` dari epoch ms + offset zona (menit).
pub fn date_string(epoch_ms: i64, tz_offset_minutes: i64) -> String {
    let local_ms = epoch_ms + tz_offset_minutes * 60_000;
    let days = local_ms.div_euclid(86_400_000);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Hari sejak epoch untuk tanggal `yyyy-MM-dd` (algoritma Hinnant).
pub fn parse_date_days(date: &str) -> Option<i64> {
    let mut parts = date.split('-');
    let y: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let d: i64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    Some(days_from_civil(y, m, d))
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catat_dan_jumlah_per_hari() {
        let mut book = UsageBook::new();
        book.record("muse:1", "2026-12-11", 100, 50, 0, false);
        book.record("muse:1", "2026-12-11", 10, 5, 20, true);
        book.record("muse:1", "2026-12-10", 7, 3, 10, false);
        let day = book.day("muse:1", "2026-12-11");
        assert_eq!(day.total_tokens, 170);
        assert_eq!(day.requests, 2);
        assert!(day.estimated);
        assert_eq!(book.tokens_today("muse:1", "2026-12-11"), 170);
        assert_eq!(book.tokens_lifetime("muse:1"), 180);
        assert_eq!(book.tokens_today("akun-asing", "2026-12-11"), 0);
    }

    #[test]
    fn kuota_server_menang_dan_bacaan_lama_diabaikan() {
        let mut book = UsageBook::new();
        book.record("muse:1", "2026-12-11", 10, 10, 20, false);
        book.merge_server_quota("muse:1", ServerQuota {
            percent_used: Some(40.0), used_tokens: Some(999), fetched_at_ms: 2000, ..Default::default()
        });
        assert_eq!(book.remaining_percent("muse:1"), Some(60.0));
        assert_eq!(book.display_tokens_today("muse:1", "2026-12-11"), 999);
        // Bacaan lebih lama tidak menimpa.
        book.merge_server_quota("muse:1", ServerQuota {
            percent_used: Some(90.0), fetched_at_ms: 1000, ..Default::default()
        });
        assert_eq!(book.remaining_percent("muse:1"), Some(60.0));
    }

    #[test]
    fn persen_tersisa_dari_token_dan_idle() {
        let q = ServerQuota { remaining_tokens: Some(250), limit_tokens: Some(1000), ..Default::default() };
        assert_eq!(q.remaining_percent(), Some(25.0));
        let idle = ServerQuota { idle: true, percent_used: Some(0.0), ..Default::default() };
        assert_eq!(idle.remaining_percent(), Some(100.0));
        assert_eq!(ServerQuota::default().remaining_percent(), None);
        assert!(ServerQuota::default().is_stale(10_000));
    }

    #[test]
    fn perkiraan_token_chars_per_4() {
        assert_eq!(estimate_tokens(""), 0);
        assert_eq!(estimate_tokens("abcd"), 1);
        assert_eq!(estimate_tokens("abcde"), 2);
        assert_eq!(estimate_tokens("halo dunia"), 3);
    }

    #[test]
    fn tanggal_dari_epoch_dan_zona() {
        // 2026-12-11T00:00:00Z = 1796947200000 ms.
        assert_eq!(date_string(1_796_947_200_000, 0), "2026-12-11");
        // WIB (+7 jam) masih tanggal sama; UTC-5 masih hari sebelumnya.
        assert_eq!(date_string(1_796_947_200_000, 7 * 60), "2026-12-11");
        assert_eq!(date_string(1_796_947_200_000, -5 * 60), "2026-12-10");
        assert_eq!(parse_date_days("2026-12-11"), Some(20_798));
        assert_eq!(parse_date_days("bukan-tanggal"), None);
        // Kabisat.
        assert_eq!(date_string(parse_date_days("2024-02-29").unwrap() * 86_400_000, 0), "2024-02-29");
    }

    #[test]
    fn prune_hari_lama() {
        let mut book = UsageBook::new();
        book.record("a", "2026-11-01", 1, 1, 2, false);
        book.record("a", "2026-12-10", 1, 1, 2, false);
        book.prune("2026-12-11", 30);
        assert_eq!(book.tokens_today("a", "2026-11-01"), 0);
        assert_eq!(book.tokens_today("a", "2026-12-10"), 2);
    }
}
