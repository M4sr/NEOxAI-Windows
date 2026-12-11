//! Info sistem untuk panel RAM hero Beranda.
//!
//! Linux dibaca langsung dari `/proc` (meminfo, stat, self/status);
//! Windows memakai crate `sysinfo`. CPU persen dihitung dari delta
//! dua bacaan, jadi pakai [`SysSampler`] yang disimpan antar-frame;
//! fungsi bebas [`sample`] memakai sampler per-thread.

/// Satu bacaan info sistem.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct SysSample {
    /// Total RAM perangkat (byte).
    pub ram_total: u64,
    /// RAM terpakai (byte): total − tersedia.
    pub ram_used: u64,
    /// Persen RAM terpakai (0–100).
    pub ram_percent: f32,
    /// Persen CPU terpakai (0–100), dari delta bacaan sebelumnya.
    pub cpu_percent: f32,
    /// RAM proses aplikasi ini (MB).
    pub app_ram_mb: f32,
}

/// Sampler stateful (menyimpan bacaan CPU sebelumnya).
#[derive(Debug, Default)]
pub struct SysSampler {
    #[cfg(target_os = "linux")]
    prev_cpu: Option<(u64, u64)>,
    #[cfg(windows)]
    system: Option<sysinfo::System>,
}

impl SysSampler {
    pub fn new() -> Self {
        SysSampler::default()
    }

    /// Ambil satu bacaan.
    pub fn sample(&mut self) -> SysSample {
        #[cfg(target_os = "linux")]
        {
            self.sample_linux()
        }
        #[cfg(windows)]
        {
            self.sample_windows()
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            SysSample::default()
        }
    }

    #[cfg(target_os = "linux")]
    fn sample_linux(&mut self) -> SysSample {
        let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let (ram_total, ram_available) = parse_meminfo(&meminfo);
        let ram_used = ram_total.saturating_sub(ram_available);
        let ram_percent = if ram_total > 0 {
            ram_used as f32 / ram_total as f32 * 100.0
        } else {
            0.0
        };
        let stat = std::fs::read_to_string("/proc/stat").unwrap_or_default();
        let cpu_now = parse_cpu_stat(&stat);
        let cpu_percent = match (self.prev_cpu, cpu_now) {
            (Some(prev), Some(now)) => cpu_percent_between(prev, now),
            _ => 0.0,
        };
        if cpu_now.is_some() {
            self.prev_cpu = cpu_now;
        }
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let app_ram_mb = parse_vmrss_kb(&status) as f32 / 1024.0;
        SysSample { ram_total, ram_used, ram_percent, cpu_percent, app_ram_mb }
    }

    #[cfg(windows)]
    fn sample_windows(&mut self) -> SysSample {
        if self.system.is_none() {
            self.system = sysinfo::System::new().ok();
        }
        let system = match self.system.as_mut() {
            Some(s) => s,
            None => return SysSample::default(),
        };
        system.refresh_memory();
        system.refresh_cpu_usage();
        let ram_total = system.total_memory();
        let ram_used = system.used_memory();
        let ram_percent = if ram_total > 0 {
            ram_used as f32 / ram_total as f32 * 100.0
        } else {
            0.0
        };
        let cpu_percent = system.global_cpu_usage();
        system.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        let app_ram_mb = sysinfo::get_current_pid()
            .ok()
            .and_then(|pid| system.process(pid))
            .map(|p| p.memory() as f32 / (1024.0 * 1024.0))
            .unwrap_or(0.0);
        SysSample { ram_total, ram_used, ram_percent, cpu_percent, app_ram_mb }
    }
}

thread_local! {
    static SAMPLER: std::cell::RefCell<SysSampler> = std::cell::RefCell::new(SysSampler::new());
}

/// Ambil satu bacaan (sampler per-thread; bacaan pertama CPU = 0).
pub fn sample() -> SysSample {
    SAMPLER.with(|s| s.borrow_mut().sample())
}

// ------------------------------------------------------- parser /proc

/// Parse `/proc/meminfo` → (MemTotal byte, MemAvailable byte).
pub fn parse_meminfo(text: &str) -> (u64, u64) {
    let mut total = 0u64;
    let mut available = 0u64;
    let mut free = 0u64;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (key, value) = match (parts.next(), parts.next()) {
            (Some(k), Some(v)) => (k, v),
            _ => continue,
        };
        let kb: u64 = value.parse().unwrap_or(0);
        match key {
            "MemTotal:" => total = kb * 1024,
            "MemAvailable:" => available = kb * 1024,
            "MemFree:" => free = kb * 1024,
            _ => {}
        }
    }
    if available == 0 {
        available = free;
    }
    (total, available)
}

/// Parse baris `cpu` agregat `/proc/stat` → (idle+iowait, total) jiffies.
pub fn parse_cpu_stat(text: &str) -> Option<(u64, u64)> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("cpu ") {
            let fields: Vec<u64> = rest
                .split_whitespace()
                .map(|f| f.parse().unwrap_or(0))
                .collect();
            if fields.len() < 5 {
                return None;
            }
            // user nice system idle iowait irq softirq steal ...
            let idle = fields[3] + fields[4];
            let total: u64 = fields.iter().sum();
            return Some((idle, total));
        }
    }
    None
}

/// Persen CPU sibuk di antara dua bacaan (idle, total).
pub fn cpu_percent_between(prev: (u64, u64), now: (u64, u64)) -> f32 {
    let total_delta = now.1.saturating_sub(prev.1);
    if total_delta == 0 {
        return 0.0;
    }
    let idle_delta = now.0.saturating_sub(prev.0);
    let busy = total_delta.saturating_sub(idle_delta);
    (busy as f32 / total_delta as f32 * 100.0).clamp(0.0, 100.0)
}

/// Parse VmRSS (KB) dari `/proc/self/status`.
pub fn parse_vmrss_kb(text: &str) -> u64 {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(0);
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_meminfo_total_dan_tersedia() {
        let text = "MemTotal:       16384000 kB\nMemFree:         1024000 kB\nMemAvailable:    8192000 kB\n";
        let (total, avail) = parse_meminfo(text);
        assert_eq!(total, 16_384_000 * 1024);
        assert_eq!(avail, 8_192_000 * 1024);
        // Tanpa MemAvailable jatuh ke MemFree.
        let (t2, a2) = parse_meminfo("MemTotal: 1000 kB\nMemFree: 250 kB\n");
        assert_eq!((t2, a2), (1000 * 1024, 250 * 1024));
    }

    #[test]
    fn cpu_persen_dari_delta() {
        let prev = parse_cpu_stat("cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 1 2 3 4 5\n").unwrap();
        assert_eq!(prev, (800, 1000));
        let now = parse_cpu_stat("cpu  200 0 200 1600 0 0 0 0 0 0\n").unwrap();
        // total +1000, idle +800 → sibuk 20%.
        assert!((cpu_percent_between(prev, now) - 20.0).abs() < 0.01);
        assert_eq!(cpu_percent_between(prev, prev), 0.0);
        assert!(parse_cpu_stat("tidak ada").is_none());
    }

    #[test]
    fn parse_vmrss() {
        assert_eq!(parse_vmrss_kb("Name:\ttest\nVmRSS:\t   12345 kB\n"), 12345);
        assert_eq!(parse_vmrss_kb(""), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sample_linux_nyata_masuk_akal() {
        let mut sampler = SysSampler::new();
        let first = sampler.sample();
        assert!(first.ram_total > 0);
        assert!(first.ram_used <= first.ram_total);
        assert!(first.ram_percent >= 0.0 && first.ram_percent <= 100.0);
        assert!(first.app_ram_mb > 0.0);
        let second = sampler.sample();
        assert!(second.cpu_percent >= 0.0 && second.cpu_percent <= 100.0);
    }
}
