// dynprobe.rs -- real process-level observation for every dynamic mode on
// platforms without Linux x86-64 ptrace (Windows in particular).
//
// Why this module exists: on Windows / other non-ptrace hosts the previous
// monitor printed only explanatory prose and zero counters, because it tried
// to read /proc. This probe replaces prose with actual measurements, sampled
// live while the target runs:
//
//   Windows : Win32 GetProcessIoCounters (read/write/other OPERATION COUNTS
//             and TRANSFER COUNTS), GetProcessTimes (user/kernel CPU),
//             GetProcessMemoryInfo (working set, page faults),
//             GetProcessHandleCount, Toolhelp thread snapshot,
//             EnumProcessModules / GetModuleFileNameExW (loaded DLLs),
//             GetSystemInfo + GlobalMemoryStatusEx + GetLogicalDriveStringsW.
//   Unix    : /proc/<pid>/io, stat, status, maps, fd.
//
// Plus three evidence chains that work everywhere:
//   * file-artifact diff -- snapshot the target's directory before and after,
//     classify every created/changed file by extension;
//   * target-output parsing -- URLs, HTTP status lines and byte counts the
//     target itself reports (clearly labelled as inferred evidence);
//   * the companion HTTP(S) proxy (dynproxy.rs) when a GUI session is live.
//
// Everything becomes tagged Event values, so --json / --dyn-report / --gui /
// -o consume real data instead of a "limited" note. The report explains the
// principle of each counter and is explicit that these are PROCESS-LEVEL
// aggregates, not individual syscalls. std only; Win32 access is plain FFI.

use dynevent::{Event, EvKind};
use dynfacts;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Default)]
pub struct Sample {
    pub t_ms: u64,
    pub r_ops: u64, pub w_ops: u64, pub o_ops: u64,
    pub r_bytes: u64, pub w_bytes: u64, pub o_bytes: u64,
    pub cpu_user_ms: u64, pub cpu_kernel_ms: u64,
    pub rss: u64, pub handles: u64, pub threads: u64,
}

#[derive(Clone, Debug, Default)]
pub struct Delta {
    pub t_ms: u64,
    pub r_ops: u64, pub w_ops: u64, pub o_ops: u64,
    pub r_bytes: u64, pub w_bytes: u64, pub o_bytes: u64,
    pub cpu_user_ms: u64, pub cpu_kernel_ms: u64,
    pub rss: u64, pub handles: i64, pub threads: i64,
}

fn ms_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() * 1000 + d.subsec_millis() as u64).unwrap_or(0)
}

// =========================================================================
// Windows: Win32 process counters (no crates, plain extern "system")
// =========================================================================
#[cfg(windows)]
mod win {
    use super::Sample;
    use std::ffi::c_void;
    use std::time::Instant;

    #[repr(C)] pub struct IoCounters {
        pub r_ops: u64, pub w_ops: u64, pub o_ops: u64,
        pub r_bytes: u64, pub w_bytes: u64, pub o_bytes: u64,
    }
    #[repr(C)] pub struct FileTime { pub low: u32, pub high: u32 }
    #[repr(C)] pub struct Pmc {
        pub cb: u32, pub page_faults: u32, pub peak_ws: usize, pub ws: usize,
        pub q_peak_paged: usize, pub q_paged: usize, pub q_peak_np: usize,
        pub q_np: usize, pub pagefile: usize, pub peak_pagefile: usize,
    }
    #[repr(C)] pub struct SysInfo {
        pub arch: u16, pub reserved: u16, pub page_size: u32,
        pub min_app: usize, pub max_app: usize, pub active_mask: usize,
        pub num_cpus: u32, pub cpu_type: u32, pub granularity: u32,
        pub level: u16, pub revision: u16,
    }
    #[repr(C)] pub struct MemEx {
        pub len: u32, pub load: u32, pub total_phys: u64, pub avail_phys: u64,
        pub total_page: u64, pub avail_page: u64, pub total_virt: u64,
        pub avail_virt: u64, pub avail_ext_virt: u64,
    }
    #[repr(C)] pub struct ThreadEntry {
        pub size: u32, pub usage: u32, pub tid: u32, pub pid: u32,
        pub base_pri: i32, pub delta_pri: i32, pub flags: u32,
    }

    pub const QUERY: u32 = 0x0400;
    pub const VM_READ: u32 = 0x0010;
    pub const LIMITED: u32 = 0x1000;

    #[link(name = "kernel32")]
    extern "system" {
        pub fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        pub fn CloseHandle(h: *mut c_void) -> i32;
        pub fn GetProcessIoCounters(h: *mut c_void, out: *mut IoCounters) -> i32;
        pub fn GetProcessTimes(h: *mut c_void, create: *mut FileTime, exit: *mut FileTime,
                               kernel: *mut FileTime, user: *mut FileTime) -> i32;
        pub fn GetProcessHandleCount(h: *mut c_void, out: *mut u32) -> i32;
        pub fn GetSystemInfo(out: *mut SysInfo);
        pub fn GlobalMemoryStatusEx(out: *mut MemEx) -> i32;
        pub fn GetLogicalDriveStringsW(len: u32, buf: *mut u16) -> u32;
        pub fn GetDriveTypeW(root: *const u16) -> u32;
        pub fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut c_void;
        pub fn Thread32First(h: *mut c_void, e: *mut ThreadEntry) -> i32;
        pub fn Thread32Next(h: *mut c_void, e: *mut ThreadEntry) -> i32;
    }
    #[link(name = "psapi")]
    extern "system" {
        pub fn GetProcessMemoryInfo(h: *mut c_void, out: *mut Pmc, cb: u32) -> i32;
        pub fn EnumProcessModules(h: *mut c_void, out: *mut *mut c_void, cb: u32, needed: *mut u32) -> i32;
        pub fn GetModuleFileNameExW(h: *mut c_void, m: *mut c_void, buf: *mut u16, len: u32) -> u32;
    }

    pub fn ft_ms(f: &FileTime) -> u64 {
        (((f.high as u64) << 32) | f.low as u64) / 10_000
    }
    pub fn from_utf16(buf: &[u16]) -> String {
        let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..n])
    }
    pub fn to_utf16(s: &str) -> Vec<u16> {
        let mut v: Vec<u16> = s.encode_utf16().collect();
        v.push(0);
        v
    }

    /// Open the target with the least privileges we need. PROCESS_VM_READ can
    /// be denied for protected / elevated processes while limited query is
    /// still allowed; failing to retry would make the monitor think the
    /// process had exited and stop sampling.
    fn open(pid: u32, with_vm: bool) -> *mut c_void {
        unsafe {
            let access = if with_vm { QUERY | LIMITED | VM_READ } else { QUERY | LIMITED };
            let h = OpenProcess(access, 0, pid);
            if !h.is_null() || !with_vm { return h; }
            OpenProcess(LIMITED, 0, pid)
        }
    }

    /// One aggregated counter snapshot; None when the process is gone.
    pub fn probe(pid: u32, base: Instant) -> Option<Sample> {
        unsafe {
            let h = open(pid, true);
            if h.is_null() { return None; }
            let mut s = Sample { t_ms: base.elapsed().as_millis() as u64, ..Sample::default() };
            let mut io = IoCounters { r_ops: 0, w_ops: 0, o_ops: 0, r_bytes: 0, w_bytes: 0, o_bytes: 0 };
            if GetProcessIoCounters(h, &mut io) != 0 {
                s.r_ops = io.r_ops; s.w_ops = io.w_ops; s.o_ops = io.o_ops;
                s.r_bytes = io.r_bytes; s.w_bytes = io.w_bytes; s.o_bytes = io.o_bytes;
            }
            let (mut a, mut b, mut k, mut u) = (FileTime { low: 0, high: 0 }, FileTime { low: 0, high: 0 },
                FileTime { low: 0, high: 0 }, FileTime { low: 0, high: 0 });
            if GetProcessTimes(h, &mut a, &mut b, &mut k, &mut u) != 0 {
                s.cpu_kernel_ms = ft_ms(&k); s.cpu_user_ms = ft_ms(&u);
            }
            let mut pmc = Pmc { cb: std::mem::size_of::<Pmc>() as u32, page_faults: 0, peak_ws: 0, ws: 0,
                q_peak_paged: 0, q_paged: 0, q_peak_np: 0, q_np: 0, pagefile: 0, peak_pagefile: 0 };
            if GetProcessMemoryInfo(h, &mut pmc, pmc.cb) != 0 { s.rss = pmc.ws as u64; }
            let mut hc = 0u32;
            if GetProcessHandleCount(h, &mut hc) != 0 { s.handles = hc as u64; }
            s.threads = thread_count(pid) as u64;
            CloseHandle(h);
            Some(s)
        }
    }

    pub fn alive(pid: u32) -> bool {
        unsafe {
            let h = OpenProcess(LIMITED, 0, pid);
            if h.is_null() { false } else { CloseHandle(h); true }
        }
    }

    fn thread_count(pid: u32) -> usize {
        unsafe {
            let snap = CreateToolhelp32Snapshot(0x4, 0); // TH32CS_SNAPTHREAD
            if snap.is_null() || snap as isize == -1 { return 0; }
            let mut e = ThreadEntry { size: std::mem::size_of::<ThreadEntry>() as u32, usage: 0,
                tid: 0, pid: 0, base_pri: 0, delta_pri: 0, flags: 0 };
            let mut n = 0usize;
            if Thread32First(snap, &mut e) != 0 {
                loop {
                    if e.pid == pid { n += 1; }
                    if Thread32Next(snap, &mut e) == 0 { break; }
                }
            }
            CloseHandle(snap);
            n
        }
    }

    pub fn modules(pid: u32) -> Vec<String> {
        unsafe {
            let h = open(pid, true);
            if h.is_null() { return Vec::new(); }
            let mut arr: Vec<*mut c_void> = vec![std::ptr::null_mut(); 512];
            let mut needed = 0u32;
            let mut out = Vec::new();
            if EnumProcessModules(h, arr.as_mut_ptr(), (arr.len() * 8) as u32, &mut needed) != 0 {
                let n = (needed as usize / 8).min(arr.len());
                for &m in &arr[..n] {
                    let mut buf = vec![0u16; 1024];
                    let len = GetModuleFileNameExW(h, m, buf.as_mut_ptr(), 1024);
                    if len > 0 {
                        let s = from_utf16(&buf);
                        if !s.is_empty() && !out.contains(&s) { out.push(s); }
                    }
                }
            }
            CloseHandle(h);
            out
        }
    }

    pub fn hardware() -> Vec<(String, String)> {
        let mut v = Vec::new();
        unsafe {
            let mut si = SysInfo { arch: 0, reserved: 0, page_size: 0, min_app: 0, max_app: 0,
                active_mask: 0, num_cpus: 0, cpu_type: 0, granularity: 0, level: 0, revision: 0 };
            GetSystemInfo(&mut si);
            v.push(("cpu count".into(), format!("{} logical processor(s), architecture id {}, level {}.{}",
                si.num_cpus, si.arch, si.level, si.revision)));
            v.push(("page size".into(), format!("{} bytes (allocation granularity {} bytes)", si.page_size, si.granularity)));
            let mut me = MemEx { len: std::mem::size_of::<MemEx>() as u32, load: 0, total_phys: 0,
                avail_phys: 0, total_page: 0, avail_page: 0, total_virt: 0, avail_virt: 0, avail_ext_virt: 0 };
            if GlobalMemoryStatusEx(&mut me) != 0 {
                v.push(("memory".into(), format!("{:.1} GiB physical, {:.1} GiB available, {}% load",
                    me.total_phys as f64 / 1073741824.0, me.avail_phys as f64 / 1073741824.0, me.load)));
            }
            let mut buf = vec![0u16; 1024];
            let n = GetLogicalDriveStringsW(1024, buf.as_mut_ptr()) as usize;
            if n > 0 && n < 1024 {
                let mut drives = Vec::new();
                let mut i = 0;
                while i < n {
                    let s = from_utf16(&buf[i..]);
                    if s.is_empty() { break; }
                    let t = GetDriveTypeW(to_utf16(&s).as_ptr());
                    drives.push(format!("{} (type {})", s, t));
                    i += s.encode_utf16().count() + 1;
                }
                if !drives.is_empty() { v.push(("logical drives".into(), drives.join(", ").chars().take(160).collect())); }
            }
        }
        for (k, label) in &[("PROCESSOR_IDENTIFIER", "cpu"), ("NUMBER_OF_PROCESSORS", "cpu env"),
            ("OS", "os env"), ("COMPUTERNAME", "machine"), ("USERNAME", "user")] {
            if let Ok(x) = std::env::var(k) {
                let s: String = x.chars().take(120).collect();
                if !v.iter().any(|(a, b)| a == label && b == &s) { v.push((label.to_string(), s)); }
            }
        }
        v
    }
}

#[cfg(windows)]
pub use self::win::{alive, hardware, modules};

// =========================================================================
// Unix (non-Linux-x86-64): /proc counters
// =========================================================================
#[cfg(all(unix, not(all(target_os = "linux", target_arch = "x86_64"))))]
pub fn alive(pid: u32) -> bool {
    fs::metadata(format!("/proc/{}", pid)).is_ok()
}

#[cfg(all(unix, not(all(target_os = "linux", target_arch = "x86_64"))))]
pub fn modules(pid: u32) -> Vec<String> {
    let mut v = Vec::new();
    if let Ok(s) = fs::read_to_string(format!("/proc/{}/maps", pid)) {
        for l in s.lines() {
            if let Some(p) = l.split_whitespace().last() {
                if p.starts_with('/') && !v.iter().any(|x: &String| x == p) { v.push(p.to_string()); }
            }
        }
    }
    v
}

#[cfg(all(unix, not(all(target_os = "linux", target_arch = "x86_64"))))]
pub fn hardware() -> Vec<(String, String)> { dynfacts::hardware_snapshot() }

// =========================================================================
// Linux x86-64 (ptrace path): still expose /proc helpers for uniformity
// =========================================================================
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn alive(pid: u32) -> bool { fs::metadata(format!("/proc/{}", pid)).is_ok() }
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn modules(pid: u32) -> Vec<String> {
    let mut v = Vec::new();
    if let Ok(s) = fs::read_to_string(format!("/proc/{}/maps", pid)) {
        for l in s.lines() {
            if let Some(p) = l.split_whitespace().last() {
                if p.starts_with('/') && !v.iter().any(|x: &String| x == p) { v.push(p.to_string()); }
            }
        }
    }
    v
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn hardware() -> Vec<(String, String)> { dynfacts::hardware_snapshot() }

/// Platform-independent probe entry point.
pub fn probe(pid: u32, base: Instant) -> Option<Sample> {
    #[cfg(windows)]
    { return win::probe(pid, base); }
    #[cfg(all(unix, not(windows)))]
    { return unix_probe(pid, base); }
    #[allow(unreachable_code)]
    None
}

#[cfg(unix)]
fn unix_probe(pid: u32, base: Instant) -> Option<Sample> {
    let mut s = Sample { t_ms: base.elapsed().as_millis() as u64, ..Sample::default() };
    if let Ok(io) = fs::read_to_string(format!("/proc/{}/io", pid)) {
        for l in io.lines() {
            let mut it = l.split_whitespace();
            let k = it.next().unwrap_or("");
            let v = it.next().and_then(|x| x.parse::<u64>().ok()).unwrap_or(0);
            match k {
                "syscr:" => s.r_ops = v, "syscw:" => s.w_ops = v,
                "rchar:" => s.r_bytes = v, "wchar:" => s.w_bytes = v,
                "read_bytes:" => s.r_bytes = s.r_bytes.max(v),
                "write_bytes:" => s.w_bytes = s.w_bytes.max(v),
                _ => {}
            }
        }
        // /proc/io has no "other" counter; use stat's syscall-neutral fields.
        s.o_ops = 0;
    }
    if let Ok(st) = fs::read_to_string(format!("/proc/{}/stat", pid)) {
        // field 14/15 = utime/stime (clock ticks), field 20 = num_threads
        if let Some(i) = st.rfind(')') {
            let f: Vec<&str> = st[i + 1..].split_whitespace().collect();
            if f.len() > 17 {
                let hz = 100u64;
                s.cpu_user_ms = f[11].parse::<u64>().unwrap_or(0) * 1000 / hz;
                s.cpu_kernel_ms = f[12].parse::<u64>().unwrap_or(0) * 1000 / hz;
                s.threads = f[17].parse::<u64>().unwrap_or(0);
            }
        }
    }
    if let Ok(st) = fs::read_to_string(format!("/proc/{}/status", pid)) {
        for l in st.lines() {
            if l.starts_with("VmRSS:") {
                s.rss = l.split_whitespace().nth(1).and_then(|x| x.parse::<u64>().ok()).unwrap_or(0) * 1024;
            }
        }
    }
    if let Ok(rd) = fs::read_dir(format!("/proc/{}/fd", pid)) { s.handles = rd.count() as u64; }
    if !alive(pid) { return None; }
    Some(s)
}

fn diff_of(a: &Sample, b: &Sample) -> Delta {
    let sub = |x: u64, y: u64| x.saturating_sub(y);
    Delta {
        t_ms: b.t_ms,
        r_ops: sub(b.r_ops, a.r_ops), w_ops: sub(b.w_ops, a.w_ops), o_ops: sub(b.o_ops, a.o_ops),
        r_bytes: sub(b.r_bytes, a.r_bytes), w_bytes: sub(b.w_bytes, a.w_bytes), o_bytes: sub(b.o_bytes, a.o_bytes),
        cpu_user_ms: sub(b.cpu_user_ms, a.cpu_user_ms), cpu_kernel_ms: sub(b.cpu_kernel_ms, a.cpu_kernel_ms),
        rss: b.rss, handles: b.handles as i64 - a.handles as i64,
        threads: b.threads as i64 - a.threads as i64,
    }
}

pub fn delta(a: &Sample, b: &Sample) -> Delta { diff_of(a, b) }

// =========================================================================
// File-artifact diff (works on every platform)
// =========================================================================
pub type Snap = BTreeMap<String, (u64, u64)>; // relative path -> (size, mtime secs)

pub fn snapshot(root: &Path, budget: usize) -> Snap {
    let mut out = Snap::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > 8 || out.len() >= budget { continue; }
        let rd = match fs::read_dir(&dir) { Ok(x) => x, Err(_) => continue };
        for e in rd.flatten() {
            if out.len() >= budget { break; }
            let p = e.path();
            let m = match e.metadata() { Ok(x) => x, Err(_) => continue };
            let key = p.strip_prefix(root).unwrap_or(&p).to_string_lossy().replace('\\', "/");
            if m.is_dir() { stack.push((p, depth + 1)); }
            else {
                let mt = m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs()).unwrap_or(0);
                out.insert(key, (m.len(), mt));
            }
        }
    }
    out
}

pub struct FileChange { pub path: String, pub size: u64, pub ext: String, pub is_new: bool }

pub fn file_diff(before: &Snap, after: &Snap) -> Vec<FileChange> {
    let mut v = Vec::new();
    for (k, &(sz, mt)) in after {
        let new = !before.contains_key(k);
        let changed = before.get(k).map(|&(s, m)| s != sz || m != mt).unwrap_or(false);
        if new || changed {
            let ext = Path::new(k).extension().map(|x| x.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
            v.push(FileChange { path: k.clone(), size: sz, ext: ext, is_new: new });
        }
    }
    v
}

pub fn file_category(ext: &str) -> &'static str {
    match ext {
        "html" | "htm" | "txt" | "json" | "xml" | "md" | "log" => "document",
        "css" => "style", "js" | "mjs" => "script",
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "svg" | "ico" | "avif" => "image",
        "woff" | "woff2" | "ttf" | "otf" | "eot" => "font",
        "mp4" | "webm" | "mp3" | "wav" | "ogg" | "m4a" | "mov" => "media",
        "exe" | "dll" | "so" | "pyd" | "bin" => "binary",
        _ => "other",
    }
}

// =========================================================================
// Target-output evidence parsing (clearly labelled as inferred)
// =========================================================================
#[derive(Default)]
pub struct OutputEvidence {
    pub urls: Vec<String>,
    pub http: Vec<String>,
    pub byte_counts: Vec<u64>,
    pub lines: usize,
}

pub fn parse_line(line: &str, ev: &mut OutputEvidence) {
    ev.lines += 1;
    for tok in line.split(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '<' || c == '>') {
        if tok.starts_with("http://") || tok.starts_with("https://") {
            let u = tok.trim_end_matches(|c: char| c == ',' || c == ';' || c == ')' || c == '.');
            if u.len() > 8 && !ev.urls.contains(&u.to_string()) { ev.urls.push(u.to_string()); }
        }
    }
    let low = line.to_ascii_lowercase();
    if low.contains("http ") && low.contains("200") ||
       low.contains("http/") || low.contains("状态") && low.contains("200") {
        let s: String = line.trim().chars().take(120).collect();
        if !ev.http.contains(&s) { ev.http.push(s); }
    }
    if let Some(i) = line.find("字节") {
        let pre: String = line[..i].trim_end().chars().rev()
            .take_while(|c| c.is_ascii_digit()).collect::<String>().chars().rev().collect();
        if let Ok(n) = pre.parse::<u64>() { if n > 0 { ev.byte_counts.push(n); } }
    }
}

// =========================================================================
// Recorder: live sampling + final observation
// =========================================================================
pub struct Recorder {
    pub pid: u32,
    pub start: Instant,
    pub samples: Vec<Sample>,
    pub deltas: Vec<Delta>,
    pub mods: Vec<String>,
    pub mod_set: std::collections::HashSet<String>,
    pub roots: Vec<(PathBuf, Snap)>,
    pub changes: Vec<FileChange>,
    pub out_ev: OutputEvidence,
    pub elapsed_ms: u64,
}

impl Recorder {
    /// roots: directories to snapshot (typically the target exe's folder and cwd).
    pub fn new(pid: u32, roots: Vec<PathBuf>) -> Recorder {
        let snaps: Vec<(PathBuf, Snap)> = roots.into_iter()
            .map(|p| { let s = snapshot(&p, 3000); (p, s) }).collect();
        Recorder { pid: pid, start: Instant::now(), samples: Vec::new(), deltas: Vec::new(),
            mods: Vec::new(), mod_set: std::collections::HashSet::new(), roots: snaps, changes: Vec::new(),
            out_ev: OutputEvidence::default(), elapsed_ms: 0 }
    }

    /// Take one sample; returns the delta against the previous sample.
    pub fn tick(&mut self) -> Option<Delta> {
        for m in modules(self.pid) {
            if self.mod_set.insert(m.clone()) { self.mods.push(m); }
        }
        let s = probe(self.pid, self.start)?;
        let d = if let Some(prev) = self.samples.last() { diff_of(prev, &s) }
                else { Delta { t_ms: s.t_ms, r_ops: s.r_ops, w_ops: s.w_ops, o_ops: s.o_ops,
                    r_bytes: s.r_bytes, w_bytes: s.w_bytes, o_bytes: s.o_bytes,
                    cpu_user_ms: s.cpu_user_ms, cpu_kernel_ms: s.cpu_kernel_ms,
                    rss: s.rss, handles: s.handles as i64, threads: s.threads as i64 } };
        self.deltas.push(d.clone());
        self.samples.push(s);
        Some(d)
    }

    pub fn note_target(&mut self, line: &str) { parse_line(line, &mut self.out_ev); }

    pub fn finish(&mut self) {
        self.elapsed_ms = self.start.elapsed().as_millis() as u64;
        for (p, before) in &self.roots {
            let after = snapshot(p, 3000);
            for c in file_diff(before, &after) {
                let full = format!("{}/{}", p.display(), c.path);
                if !self.changes.iter().any(|x| x.path == full) {
                    self.changes.push(FileChange { path: full, size: c.size, ext: c.ext, is_new: c.is_new });
                }
            }
        }
    }

    pub fn totals(&self) -> (u64, u64, u64, u64, u64, u64) {
        let mut t = (0, 0, 0, 0, 0, 0);
        for d in &self.deltas {
            t.0 += d.r_ops; t.1 += d.w_ops; t.2 += d.o_ops;
            t.3 += d.r_bytes; t.4 += d.w_bytes; t.5 += d.o_bytes;
        }
        t
    }
}

/// Did the OS actually complete work in this interval?
pub fn activity(d: &Delta) -> bool {
    d.r_ops > 0 || d.w_ops > 0 || d.o_ops > 0 ||
    d.r_bytes > 0 || d.w_bytes > 0 || d.o_bytes > 0 ||
    d.cpu_user_ms > 0 || d.cpu_kernel_ms > 0 || d.handles != 0 || d.threads != 0
}

fn add(a: &mut Delta, b: &Delta) {
    a.t_ms = b.t_ms;
    a.r_ops += b.r_ops; a.w_ops += b.w_ops; a.o_ops += b.o_ops;
    a.r_bytes += b.r_bytes; a.w_bytes += b.w_bytes; a.o_bytes += b.o_bytes;
    a.cpu_user_ms += b.cpu_user_ms; a.cpu_kernel_ms += b.cpu_kernel_ms;
    a.rss = b.rss; a.handles += b.handles; a.threads += b.threads;
}

/// Decouple accurate 250 ms sampling from screen output: idle intervals are
/// silent, active ones are merged into ~1 s updates, so the monitor never
/// floods the upper half. Returns (sample count, one line, one mechanism).
pub struct DisplayThrottle {
    acc: Delta,
    last: Instant,
    n: usize,
    shown: usize,
    interval_ms: u64,
}
impl DisplayThrottle {
    pub fn new() -> DisplayThrottle {
        DisplayThrottle { acc: Delta::default(), last: Instant::now(),
            n: 0, shown: 0, interval_ms: 1000 }
    }
    pub fn feed(&mut self, d: &Delta) -> Option<(usize, String, &'static str)> {
        self.n += 1;
        if activity(d) { add(&mut self.acc, d); }
        if activity(&self.acc) && self.last.elapsed().as_millis() as u64 >= self.interval_ms {
            self.last = Instant::now();
            self.shown += 1;
            let acc = std::mem::replace(&mut self.acc, Delta::default());
            Some((self.n, delta_line(&acc, self.shown), delta_why(&acc)))
        } else { None }
    }
    /// Emit the leftover aggregated activity at the end of the run.
    pub fn flush(&mut self) -> Option<(usize, String, &'static str)> {
        if !activity(&self.acc) { return None; }
        let acc = std::mem::replace(&mut self.acc, Delta::default());
        self.shown += 1;
        Some((self.n, delta_line(&acc, self.shown), delta_why(&acc)))
    }
    pub fn updates(&self) -> usize { self.shown }
}

/// A compact one-line real-time counter entry for the lower (monitor) half.
pub fn delta_line(d: &Delta, n: usize) -> String {
    format!("  [{:>4}] +{:<8.3} read={} ({}B) write={} ({}B) other={} ({}B) cpu={}+{}ms rss={}KB handles={:+} threads={:+}",
        n, d.t_ms as f64 / 1000.0, d.r_ops, d.r_bytes, d.w_ops, d.w_bytes, d.o_ops, d.o_bytes,
        d.cpu_user_ms, d.cpu_kernel_ms, d.rss / 1024, d.handles, d.threads)
}

pub fn delta_why(d: &Delta) -> &'static str {
    if d.r_ops > 0 && d.r_bytes > 0 {
        "Read operation/byte counters grew: the kernel completed read requests (file, pipe or socket recv); bytes were copied from a kernel buffer into the process."
    } else if d.w_ops > 0 {
        "Write operation/byte counters grew: the kernel completed write requests (file writes, console output or socket sends) and copied or queued the buffer."
    } else if d.o_ops > 0 {
        "Other-operation counters grew (Windows OtherOperationCount): a non-read/write operation (open/close/device control/seek) went through the kernel's object manager -- the file/device-domain signal."
    } else if d.cpu_user_ms > 0 || d.cpu_kernel_ms > 0 {
        "GetProcessTimes advanced: the scheduler gave this process CPU time; kernel time means the processor was in kernel mode on its behalf."
    } else if d.handles != 0 || d.threads != 0 {
        "Handle / thread count changed: the kernel created or released objects in this process's handle table, or a thread was scheduled."
    } else {
        "Process alive, counters steady: the target was blocked (waiting on I/O, a GUI message loop or input), so no new I/O completed in this interval."
    }
}

/// Short screen summary: the full principle + statistics report stays in the
/// file outputs so the lower pane / merged stream never floods the target.
pub fn summary(r: &Recorder) -> String {
    let (ro, wo, oo, rb, wb, ob) = r.totals();
    let last = r.samples.last().cloned().unwrap_or_default();
    let peak = r.samples.iter().map(|s| s.rss).max().unwrap_or(0);
    let active = r.deltas.iter().filter(|d| activity(d)).count();
    let mut s = String::new();
    s.push_str("== Observation summary (full report in -o / --copy-log) ==\n");
    s.push_str(&format!("  {} samples / {:.1}s, {} active intervals, {} idle (silent)\n",
        r.samples.len(), r.elapsed_ms as f64 / 1000.0, active, r.deltas.len() - active));
    s.push_str(&format!("  io       read {} ops / {} B, write {} ops / {} B\n", ro, rb, wo, wb));
    s.push_str(&format!("  file     other {} ops / {} B, {} artifacts\n", oo, ob, r.changes.len()));
    s.push_str(&format!("  network  {} urls / {} http lines (inferred from target output)\n",
        r.out_ev.urls.len(), r.out_ev.http.len()));
    s.push_str(&format!("  process  cpu user {} ms / kernel {} ms, {} modules\n",
        last.cpu_user_ms, last.cpu_kernel_ms, r.mods.len()));
    s.push_str(&format!("  memory   peak working set {} KiB\n", peak / 1024));
    s
}

/// Full "principle + statistics" report for the non-ptrace path.
pub fn render(r: &Recorder) -> String {
    let (ro, wo, oo, rb, wb, ob) = r.totals();
    let peak_rss = r.samples.iter().map(|s| s.rss).max().unwrap_or(0);
    let last = r.samples.last().cloned().unwrap_or_default();
    let mut s = String::new();
    s.push_str("== Observation method ==\n");
    s.push_str("  OS per-process counters sampled every 250 ms; idle intervals are silent,\n");
    s.push_str("  active ones merge into ~1 s monitor updates. Module table, file-artifact\n");
    s.push_str("  diff and target-output parsing complete the evidence. Numbers are\n");
    s.push_str("  PROCESS-LEVEL aggregates, not a per-syscall list; nothing is injected.\n");
    s.push_str(&format!("  platform            {}\n", std::env::consts::OS));
    s.push_str(&format!("  pid / samples       {} / {} ({} ms)\n", r.pid, r.samples.len(), r.elapsed_ms));
    s.push_str(&format!("  final cpu           user {} ms, kernel {} ms\n", last.cpu_user_ms, last.cpu_kernel_ms));
    s.push_str(&format!("  peak working set    {} KiB, final handles {}, final threads {}\n",
        peak_rss / 1024, last.handles, last.threads));

    s.push_str("\n== Activity timeline (only intervals with measured work, last 12) ==\n");
    let active: Vec<(usize, &Delta)> = r.deltas.iter().enumerate()
        .filter(|(_, d)| activity(d)).map(|(i, d)| (i + 1, d)).collect();
    let start = active.len().saturating_sub(12);
    for (i, d) in &active[start..] {
        let mut line = delta_line(d, *i);
        if line.len() > 150 { line.truncate(150); }
        s.push_str(&line);
        s.push('\n');
    }
    if active.is_empty() { s.push_str("  (no measured activity)\n"); }
    s.push_str(&format!("  {} of {} intervals active; {} idle (silent on screen)\n",
        active.len(), r.deltas.len(), r.deltas.len() - active.len()));

    s.push_str("\n== Call statistics by domain (aggregated kernel counters) ==\n");
    s.push_str(&format!("  io       read operations  {:<8} read bytes  {}\n", ro, rb));
    s.push_str(&format!("  io       write operations {:<8} write bytes {}\n", wo, wb));
    s.push_str(&format!("  file     other operations {:<8} other bytes {}\n", oo, ob));
    s.push_str(&format!("  network  URLs seen {}   HTTP status lines {}   byte reports {}\n",
        r.out_ev.urls.len(), r.out_ev.http.len(), r.out_ev.byte_counts.len()));
    s.push_str(&format!("  process  {} thread(s) final, {} handle(s) final, {} samples\n",
        last.threads, last.handles, r.samples.len()));
    s.push_str(&format!("  memory   peak working set {} KiB\n", peak_rss / 1024));
    let fsz: u64 = r.changes.iter().map(|c| c.size).sum();
    s.push_str(&format!("  file     {} created/changed artifacts, {} bytes total\n", r.changes.len(), fsz));

    s.push_str("\n== Principle notes (what the counters mean) ==\n");
    s.push_str("  io    : every read/write the process issues becomes an IRP (I/O request\n");
    s.push_str("          packet) dispatched by the I/O manager to a file system, pipe or\n");
    s.push_str("          network driver; IO_COUNTERS counts completions and transferred\n");
    s.push_str("          bytes, so it is the aggregate of exactly the calls a syscall\n");
    s.push_str("          tracer would show one by one.\n");
    s.push_str("  file  : OtherOperationCount covers opens, closes, seeks and device\n");
    s.push_str("          controls. Created files below are the durable result of those\n");
    s.push_str("          operations -- for a web scraper, index.html / assets are proof\n");
    s.push_str("          of HTTP responses having been written to disk.\n");
    s.push_str("  network: a socket is a kernel handle too; its sends/receives contribute\n");
    s.push_str("          to the same counters. URLs and HTTP lines in the target's output\n");
    s.push_str("          are inferred evidence (clearly separated from measured data).\n");
    s.push_str("  process: GetProcessTimes / thread snapshot / handle count come from the\n");
    s.push_str("          scheduler and object manager; a flat CPU interval with a live\n");
    s.push_str("          thread usually means a blocking wait (I/O or GUI message loop).\n");
    s.push_str("  memory: working set is the subset of the process's virtual address space\n");
    s.push_str("          currently resident in RAM, maintained by the memory manager.\n");

    s.push_str(&format!("\n== Loaded modules ({} unique, from the OS module table) ==\n", r.mods.len()));
    if r.mods.is_empty() { s.push_str("  (none reported)\n"); }
    for m in r.mods.iter().take(40) { s.push_str(&format!("  module  {}\n", m)); }

    s.push_str(&format!("\n== File artifacts ({} created/changed) ==\n", r.changes.len()));
    if r.changes.is_empty() { s.push_str("  (none in the snapshot roots)\n"); }
    let mut cats: BTreeMap<String, (usize, u64)> = BTreeMap::new();
    for c in &r.changes {
        let e = cats.entry(file_category(&c.ext).to_string()).or_insert((0, 0));
        e.0 += 1; e.1 += c.size;
    }
    for (k, (n, b)) in &cats { s.push_str(&format!("  {:<10} {:<5} files, {} bytes\n", k, n, b)); }
    for c in r.changes.iter().take(40) {
        s.push_str(&format!("  {} {}  {}\n", if c.is_new { "NEW " } else { "CHG " }, c.size, c.path));
    }

    s.push_str("\n== Network evidence (parsed from target output, inferred) ==\n");
    if r.out_ev.urls.is_empty() && r.out_ev.http.is_empty() {
        s.push_str("  (no URL or HTTP status line in the captured output)\n");
    }
    for u in r.out_ev.urls.iter().take(20) { s.push_str(&format!("  url   {}\n", u)); }
    for h in r.out_ev.http.iter().take(20) { s.push_str(&format!("  http  {}\n", h)); }
    if !r.out_ev.byte_counts.is_empty() {
        s.push_str(&format!("  reported bytes: {:?}\n", r.out_ev.byte_counts.iter().take(20).collect::<Vec<_>>()));
    }

    s.push_str("\n== Limits ==\n");
    s.push_str("  Aggregated counters cannot name individual syscalls, arguments or\n");
    s.push_str("  return values; use a Linux x86-64 host with --explain / --capture for\n");
    s.push_str("  that. Module listing needs PROCESS_VM_READ; file diff covers only the\n");
    s.push_str("  snapshot roots (target folder + cwd, depth <= 8, 3000 files each).\n");
    s.push_str(&format!("  Target output captured: {} lines (upper half of the split view).\n", r.out_ev.lines));
    s
}

/// Turn the observation into the same tagged Event objects all other dynamic
/// modes consume (--json, --dyn-report, --gui, -o, --pcap-read correlations).
pub fn events(r: &Recorder) -> Vec<Event> {
    let mut v = Vec::new();
    let base = ms_now().saturating_sub(r.elapsed_ms);
    let mut e = Event::new(EvKind::Status, r.pid, "probe",
        &format!("process-level observation: {} samples, {} modules, {} artifacts",
            r.samples.len(), r.mods.len(), r.changes.len()));
    e.tag = "process".to_string();
    e.t = base;
    v.push(e);
    for (i, d) in r.deltas.iter().enumerate() {
        let t = base + d.t_ms;
        let mut mk = |name: &str, tag: &str, detail: String, bytes: usize| {
            let mut x = Event::new(EvKind::Api, r.pid, name, &detail);
            x.tag = tag.to_string(); x.t = t; x.bytes = bytes;
            v.push(x);
        };
        if d.r_ops > 0 || d.r_bytes > 0 {
            mk("io_read", "io", format!("ops={} bytes={} (ReadOperationCount/ReadTransferCount delta)", d.r_ops, d.r_bytes), d.r_bytes as usize);
        }
        if d.w_ops > 0 || d.w_bytes > 0 {
            mk("io_write", "io", format!("ops={} bytes={} (WriteOperationCount/WriteTransferCount delta)", d.w_ops, d.w_bytes), d.w_bytes as usize);
        }
        if d.o_ops > 0 || d.o_bytes > 0 {
            mk("file_control", "file", format!("ops={} bytes={} (OtherOperationCount delta: open/close/ioctl)", d.o_ops, d.o_bytes), d.o_bytes as usize);
        }
        if d.cpu_user_ms > 0 || d.cpu_kernel_ms > 0 {
            mk("cpu_tick", "sched", format!("user={}ms kernel={}ms (GetProcessTimes delta)", d.cpu_user_ms, d.cpu_kernel_ms), 0);
        }
        if d.handles != 0 || d.threads != 0 {
            mk("object_delta", "process", format!("handles={:+} threads={:+} (object manager / scheduler)", d.handles, d.threads), 0);
        }
        if i % 8 == 0 {
            let mut x = Event::new(EvKind::Note, r.pid, "counter_sample", &delta_line(d, i + 1));
            x.tag = "system".to_string(); x.t = t;
            v.push(x);
        }
    }
    for m in &r.mods {
        let mut x = Event::new(EvKind::Module, r.pid, "module", m);
        x.src = m.clone(); x.tag = "memory".to_string(); x.t = base;
        v.push(x);
    }
    for c in &r.changes {
        let mut x = Event::new(EvKind::File, r.pid, if c.is_new { "file_created" } else { "file_changed" }, &c.path);
        x.src = c.path.clone(); x.bytes = c.size as usize;
        x.tag = "file".to_string(); x.t = base + r.elapsed_ms;
        v.push(x);
    }
    for u in &r.out_ev.urls {
        let mut x = Event::new(EvKind::Http, r.pid, "url", &format!("inferred from target output: {}", u));
        x.src = u.clone(); x.tag = "network".to_string(); x.t = base;
        v.push(x);
    }
    for h in &r.out_ev.http {
        let mut x = Event::new(EvKind::Http, r.pid, "http_status", h);
        x.tag = "network".to_string(); x.t = base;
        v.push(x);
    }
    let mut n = Event::new(EvKind::Note, r.pid, "observation_report",
        "process-level counters + module table + file artifacts + inferred network evidence");
    n.tag = "system".to_string(); n.t = base;
    v.push(n);
    v
}
