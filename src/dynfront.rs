// dynfront.rs -- foreground-only view, command channel and monitor log sink.
//
// Reshaped behaviour (all live modes: --explain, --capture, --debug,
// --capture-pid, --debug-pid):
//
//   * FOREGROUND: the target owns the console. stdout/stderr are inherited,
//     so the program is the only thing on screen. rvsite never draws a split,
//     never draws a split and never prints monitor text to stdout.
//   * stdin is owned by rvsite and forwarded to the target line by line.
//     A line starting with "::" (rare prefix, configurable with --prefix) is
//     NOT forwarded: it is an order for the BACKGROUND monitor.
//   * BACKGROUND: every monitor line goes to a sink that can copy the live
//     log to the clipboard, write it to a file on demand, and append it to
//     a file in REAL TIME. Command responses enter the same log, so ::clip
//     followed by paste shows them.
//
// Orders can also be given on the command line with --cmd "..." (repeatable,
// ";"-separated). Options: --clip, --monitor-log F, --copy-log F,
// --target-log F, --plain, --prefix S, --echo.
//
// --plain (or redirected stdout) switches to capture mode: stdout/stderr are
// piped through reader threads and a merged [TARGET]/[MONITOR] stream is
// printed for redirection. stdin is still owned by rvsite (:: orders work).
// Un-terminated prompts show immediately.
//
// std only; Win32 clipboard access is plain FFI, Unix uses OSC 52.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin};
use std::sync::mpsc::Sender;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

// =========================================================================
// Clipboard: native Win32 API, OSC 52 on Unix terminals.
// =========================================================================
#[cfg(windows)]
mod clip {
    use std::ffi::c_void;
    #[link(name = "user32")]
    extern "system" {
        fn OpenClipboard(h: *mut c_void) -> i32;
        fn EmptyClipboard() -> i32;
        fn SetClipboardData(fmt: u32, h: *mut c_void) -> *mut c_void;
        fn CloseClipboard() -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalAlloc(flags: u32, bytes: usize) -> *mut c_void;
        fn GlobalLock(h: *mut c_void) -> *mut c_void;
        fn GlobalUnlock(h: *mut c_void) -> i32;
        fn GlobalFree(h: *mut c_void) -> *mut c_void;
    }
    const CF_UNICODETEXT: u32 = 13;
    const GMEM_MOVEABLE: u32 = 0x0002;

    /// Replace the clipboard with `text` (UTF-16 CF_UNICODETEXT).
    /// Retry a few times: another app may hold the clipboard briefly.
    pub fn set(text: &str) -> bool {
        unsafe {
            let mut buf: Vec<u16> = text.encode_utf16().collect();
            buf.push(0);
            let bytes = buf.len() * 2;
            let mut opened = false;
            for _ in 0..4 {
                if OpenClipboard(std::ptr::null_mut()) != 0 { opened = true; break; }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            if !opened { return false; }
            if EmptyClipboard() == 0 { CloseClipboard(); return false; }
            let h = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if h.is_null() { CloseClipboard(); return false; }
            let p = GlobalLock(h) as *mut u16;
            if p.is_null() { GlobalFree(h); CloseClipboard(); return false; }
            std::ptr::copy_nonoverlapping(buf.as_ptr(), p, buf.len());
            GlobalUnlock(h);
            let ok = !SetClipboardData(CF_UNICODETEXT, h).is_null();
            if !ok { GlobalFree(h); }   // on success the system owns h
            CloseClipboard();
            ok
        }
    }
}

#[cfg(unix)]
mod clip {
    use std::fs::OpenOptions;
    use std::io::Write;
    const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    fn b64(d: &[u8]) -> String {
        let mut s = String::new();
        let mut i = 0;
        while i < d.len() {
            let a = d[i] as u32;
            let b = if i + 1 < d.len() { d[i + 1] as u32 } else { 0 };
            let c = if i + 2 < d.len() { d[i + 2] as u32 } else { 0 };
            let v = (a << 16) | (b << 8) | c;
            s.push(B64[((v >> 18) & 63) as usize] as char);
            s.push(B64[((v >> 12) & 63) as usize] as char);
            s.push(if i + 1 < d.len() { B64[((v >> 6) & 63) as usize] as char } else { '=' });
            s.push(if i + 2 < d.len() { B64[((v & 63) as usize)] as char } else { '=' });
            i += 3;
        }
        s
    }
    /// OSC 52 to /dev/tty -- does not disturb the foreground program's stdout.
    pub fn set(text: &str) -> bool {
        let mut f = match OpenOptions::new().write(true).open("/dev/tty") { Ok(x) => x, Err(_) => return false };
        f.write_all(format!("\x1b]52;c;{}\x07", b64(text.as_bytes())).as_bytes()).is_ok()
    }
}

#[cfg(not(any(unix, windows)))]
mod clip { pub fn set(_: &str) -> bool { false } }

/// Is rvsite's stdin a real interactive console? On a console, an unexpected
/// EOF (Ctrl+Z / transient empty read) must NOT close the target's stdin --
/// doing so raises EOFError in the target and kills it. Only a pipe / redirect
/// should propagate EOF to the child (e.g. `cmd | rvsite --explain -- cat`).
#[cfg(windows)]
fn stdin_tty() -> bool {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(n: u32) -> *mut c_void;
        fn GetConsoleMode(h: *mut c_void, out: *mut u32) -> i32;
    }
    unsafe {
        let h = GetStdHandle(0xFFFFFFF6u32); // STD_INPUT_HANDLE (-10)
        let mut m = 0u32;
        !h.is_null() && GetConsoleMode(h, &mut m) != 0
    }
}
#[cfg(unix)]
fn stdin_tty() -> bool {
    extern "C" { fn isatty(fd: i32) -> i32; }
    unsafe { isatty(0) == 1 }
}
#[cfg(not(any(unix, windows)))]
fn stdin_tty() -> bool { false }

// =========================================================================
// Ctrl+C hygiene. The console broadcasts CTRL_C_EVENT to every attached
// process, which reaches the target too and makes Python programs raise
// KeyboardInterrupt. We put the child in its own process group (Windows:
// CREATE_NEW_PROCESS_GROUP disables Ctrl+C for that group) and install a
// handler in rvsite: the first Ctrl+C is swallowed with a hint to use ::stop,
// a second one terminates normally.
// =========================================================================
static CTRLS: AtomicUsize = AtomicUsize::new(0);
/// ::stop asks the monitor loops to exit gracefully so Emitter::finish()
/// (pcap / json / -o) still runs. Killing the process from the order handler
/// would silently drop those files.
static STOP: AtomicBool = AtomicBool::new(false);
pub fn request_stop() { STOP.store(true, Ordering::Relaxed); }
pub fn stop_requested() -> bool { STOP.load(Ordering::Relaxed) }

/// Keep the target out of our Ctrl+C broadcast group (no-op on Unix).
pub fn child_no_ctrl_c(c: &mut std::process::Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x00000200); // CREATE_NEW_PROCESS_GROUP
    }
    #[cfg(not(windows))]
    { let _ = c; }
}

#[cfg(windows)]
unsafe extern "system" fn ctrl_handler(typ: u32) -> i32 {
    if typ == 0 || typ == 1 { // CTRL_C_EVENT / CTRL_BREAK_EVENT
        let n = CTRLS.fetch_add(1, Ordering::Relaxed) + 1;
        if n < 2 {
            let _ = writeln!(io::stderr(), "rvsite: Ctrl+C ignored (it would also interrupt the program); use ::stop, or press Ctrl+C again to force");
            return 1; // TRUE: handled, keep running
        }
    }
    0 // FALSE: default handler terminates rvsite
}

#[cfg(windows)]
mod ctrlreg {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    extern "system" { fn SetConsoleCtrlHandler(h: Option<unsafe extern "system" fn(u32) -> i32>, add: i32) -> i32; }
    pub fn install(f: unsafe extern "system" fn(u32) -> i32) { unsafe { SetConsoleCtrlHandler(Some(f), 1); } }
}
#[cfg(unix)]
extern "C" fn sigint_handler(_: i32) {
    // Async-signal-safe: ONLY atomic ops and raw write(2). Using std::io
    // locks here can deadlock if the signal interrupted a thread holding the
    // stdout/stderr lock.
    extern "C" { fn write(fd: i32, buf: *const u8, n: usize) -> isize; }
    const MSG: &[u8] = b"rvsite: Ctrl+C ignored (it would also interrupt the program); use ::stop, or press Ctrl+C again to force\n";
    let n = CTRLS.fetch_add(1, Ordering::Relaxed) + 1;
    extern "C" { fn _exit(code: i32); }
    if n < 2 { unsafe { write(2, MSG.as_ptr(), MSG.len()); } }
    else { unsafe { _exit(130); } }
}
fn install_ctrl() {
    #[cfg(windows)]
    ctrlreg::install(ctrl_handler);
    #[cfg(unix)]
    unsafe { extern "C" { fn signal(sig: i32, h: usize) -> usize; } signal(2, sigint_handler as usize); }
}


// =========================================================================
// Config
// =========================================================================
#[derive(Default, Clone)]
pub struct SinkConfig {
    pub clip: bool,                    // --clip: auto-refresh clipboard
    pub monitor_log: Option<PathBuf>,  // --monitor-log: realtime monitor text
    pub copy_log: Option<PathBuf>,     // --copy-log: realtime merged stream
    pub target_log: Option<PathBuf>,   // --target-log: realtime target output
    pub quiet: bool,
    pub plain: bool,                   // capture mode: pipe target streams
    pub prefix: String,                // foreground command prefix, "::"
    pub echo: bool,                    // echo command responses to stdout
    pub cmds: Vec<String>,             // --cmd startup orders
}

fn open_append(p: &Path) -> Option<File> {
    match OpenOptions::new().create(true).append(true).open(p) {
        Ok(f) => Some(f),
        Err(e) => { eprintln!("rvsite: cannot open '{}' for live writing: {}", p.display(), e); None }
    }
}

/// How many recent monitor lines go to the clipboard by default.
const CLIP_TAIL: usize = 120;
const CLIP_MIN_MS: u64 = 400;

/// Structured running statistics, built incrementally ONLY from real [NNN]
/// event lines as they arrive. Descriptive / principle text and command
/// results are excluded, so ::stats is O(#domains), not O(log size).
#[derive(Default, Clone)]
pub struct Snapshot {
    pub lines: usize,           // total monitor lines (incl. command results)
    pub responses: usize,       // command-result lines
    pub descriptive: usize,
    pub events: usize,          // [NNN] data lines of any kind
    pub samples: usize,         // OS counter-sample lines
    pub calls: usize,           // individual kernel-call lines
    pub by_domain: std::collections::BTreeMap<String, usize>,
    pub by_call: std::collections::BTreeMap<String, usize>,
    pub failed: usize,
    pub io_ops: u64,
    pub io_bytes: u64,
    pub evidence: Vec<String>,
    pub errors: Vec<String>,
}

impl Snapshot {
    /// Feed one observation line. Zero Vec allocations for tokenization.
    fn feed(&mut self, l: &str) {
        let t = l.trim();
        if looks_evidence(t) && self.evidence.len() < 4000 {
            self.evidence.push(t.to_string());
        }
        if !t.starts_with('[') { self.descriptive += 1; return; }
        let pos = match t.find("] ") { Some(x) => x, None => { self.descriptive += 1; return; } };
        let head = &t[pos + 2..];
        let mut it = head.split_whitespace();
        let plus = match it.next() { Some(x) => x, None => { self.descriptive += 1; return; } };
        if !plus.starts_with('+') { self.descriptive += 1; return; }
        self.events += 1;
        let is_sample = head.split_whitespace().skip(1).any(|x| x.starts_with("read="));
        if is_sample {
            // One 250 ms OS counter sample: read=N (NB) write=N (NB) other=N (NB)
            self.samples += 1;
            let mut it = head.split_whitespace().skip(1).peekable();
            while let Some(tok) = it.next() {
                if tok.starts_with("read=") || tok.starts_with("write=") || tok.starts_with("other=") {
                    let ops = uint(tok);
                    self.io_ops += ops;
                    if let Some(b) = it.peek() { self.io_bytes += paren_bytes(b); }
                    let dom = if tok.starts_with("other=") { "file" } else { "io" };
                    *self.by_domain.entry(dom.to_string()).or_insert(0) += ops as usize;
                    let name = tok.split('=').next().unwrap_or("?").to_string() + "_ops";
                    *self.by_call.entry(name).or_insert(0) += ops as usize;
                }
            }
            return;
        }
        // One intercepted kernel call: <domain> <call> (...) = <ret>
        let mut it = head.split_whitespace().skip(1);
        let dom = match it.next() { Some(x) => x, None => return };
        let call = match it.next() { Some(x) => x, None => return };
        self.calls += 1;
        *self.by_domain.entry(dom.to_string()).or_insert(0) += 1;
        *self.by_call.entry(call.to_string()).or_insert(0) += 1;
        let mut ret_ok = true;
        let mut bytes = 0u64;
        let mut after_eq = false;
        for tok in it {
            if tok.starts_with("len=") { bytes = uint(tok); }
            if tok == "=" { after_eq = true; }
            else if after_eq {
                if tok.starts_with('-') || tok.contains("errno") { ret_ok = false; }
                after_eq = false;
            }
        }
        if bytes > 0 { self.io_bytes += bytes; self.io_ops += 1; }
        if !ret_ok {
            self.failed += 1;
            if self.errors.len() < 4000 { self.errors.push(t.to_string()); }
        }
    }
}

/// Digits out of a token, without allocating a String.
fn uint(s: &str) -> u64 {
    let mut n = 0u64;
    for c in s.bytes() {
        if c.is_ascii_digit() {
            n = n.saturating_mul(10).saturating_add((c - b'0') as u64);
        }
    }
    n
}
fn paren_bytes(s: &str) -> u64 {
    if s.starts_with('(') && s.ends_with('B') { uint(s) } else { 0 }
}
fn pct(n: usize, d: usize) -> String {
    if d == 0 { return "0.0%".into(); }
    format!("{:.1}%", n as f64 * 100.0 / d as f64)
}
fn looks_evidence(t: &str) -> bool {
    if t.starts_with("principle:") || t.starts_with("why") || t.starts_with("what") || t.starts_with("==") { return false; }
    t.starts_with("module  ") || t.contains("HTTP ") || t.contains("URL ") || t.contains("url ")
        || t.contains("endpoint") || t.contains("protocol") || t.contains("dissected")
        || t.contains("artifact") || t.contains("created/changed") || t.contains("device / sysfs")
        || t.contains("INFERRED") || t.contains("inferred")
}

pub struct View {
    pub monitor: Vec<String>,   // full monitor log (memory)

    pub target: Vec<String>,    // captured target lines (capture mode only)
    pub log_lines: usize,       // merged stream line count (content is live-written)
    pub last_log: Option<String>,
    pub acc: Snapshot,          // incremental observation statistics
    pub quiet: bool,
    pub partial: bool,
    pub clip: bool,             // auto clipboard refresh
    pub echo: bool,             // echo command responses to foreground
    pub last_clip: Instant,
    pub started: Instant,
    pub order_no: usize,
    pub target_stdin: Arc<Mutex<Option<ChildStdin>>>,
    pub live: Option<File>,         // --monitor-log (realtime)
    pub extra_live: Vec<(PathBuf, File)>, // ::live F (realtime, added at runtime)
    pub copy_file: Option<File>,    // --copy-log (realtime merged)
    pub target_file: Option<File>,  // --target-log (realtime)
}

impl View {
    fn append(f: &mut Option<File>, line: &str) {
        if let Some(ref mut h) = f {
            let _ = writeln!(h, "{}", line);
            let _ = h.flush();
        }
    }
    fn append_all(&mut self, line: &str) {
        Self::append(&mut self.live, line);
        for (_, f) in &mut self.extra_live {
            let _ = writeln!(f, "{}", line);
            let _ = f.flush();
        }
    }
    fn clip_text(&self, all: bool) -> String {
        let start = if all { 0 } else { self.monitor.len().saturating_sub(CLIP_TAIL) };
        let mut s = format!("# rvsite monitor log ({} lines, showing {})\n",
            self.monitor.len(), self.monitor.len() - start);
        for l in &self.monitor[start..] { s.push_str(l); s.push('\n'); }
        s
    }
    fn maybe_clip(&mut self, force: bool) {
        if !self.clip && !force { return; }
        if !force && (self.last_clip.elapsed().as_millis() as u64) < CLIP_MIN_MS { return; }
        if clip::set(&self.clip_text(false)) { self.last_clip = Instant::now(); }
    }

    /// Common sink: realtime files, clipboard, plain stdout.
    fn write_monitor_line(&mut self, s: &str) {
        self.append_all(s);
        let merged = format!("[MONITOR] {}", s);
        self.log_lines += 1;
        self.last_log = Some(merged.clone());
        Self::append(&mut self.copy_file, &merged);
        if !self.quiet && PLAIN.load(Ordering::Relaxed) { println!("{}", merged); }
        self.maybe_clip(false);
    }
    /// One real observation line -> statistics + sink.
    pub fn push_monitor(&mut self, s: &str) {
        self.monitor.push(s.to_string());
        self.acc.lines += 1;
        self.acc.feed(s);
        self.write_monitor_line(s);
    }
    /// One command-result line -> sink only, never counted as an observation.
    fn push_response(&mut self, s: &str) {
        self.monitor.push(s.to_string());
        self.acc.lines += 1;
        self.acc.responses += 1;
        self.write_monitor_line(s);
    }
    /// O(1) read of the running statistics (no clone of maps / evidence).
    pub fn snapshot(&self) -> &Snapshot { &self.acc }
    /// Full detail for -o / --copy-log without adding lines to the monitor log.
    pub fn push_log_only(&mut self, s: &str) {
        for l in s.lines() {
            let merged = format!("[MONITOR] {}", l);
            self.log_lines += 1;
            self.last_log = Some(merged.clone());
            Self::append(&mut self.copy_file, &merged);
        }
    }
    /// Captured target line; `partial` = no newline yet (an interactive prompt).
    pub fn push_target(&mut self, s: &str, partial: bool) {
        let merged = format!("[TARGET]  {}", s);
        if self.partial && !self.target.is_empty() {
            let n = self.target.len();
            self.target[n - 1] = s.to_string();
            self.last_log = Some(merged.clone());
            // A prompt without a newline was already emitted once; when the
            // line finally completes, emit the complete line too, otherwise
            // --copy-log / --plain would keep only the first fragment.
            if !partial {
                if PLAIN.load(Ordering::Relaxed) { println!("{}", merged); }
                Self::append(&mut self.copy_file, &merged);
            }
        } else {
            self.target.push(s.to_string());
            self.log_lines += 1;
            self.last_log = Some(merged.clone());
            if PLAIN.load(Ordering::Relaxed) { println!("{}", merged); }
            Self::append(&mut self.copy_file, &merged);
        }
        Self::append(&mut self.target_file, s);
        self.partial = partial;
    }
    /// Final clipboard refresh only when --clip / ::clip on requested it.
    /// Never emit an OSC-52 sequence on a plain foreground run (that would
    /// push clipboard bytes into the terminal stream at exit).
    pub fn finish_clip(&mut self) {
        if self.clip { self.maybe_clip(true); }
    }

    /// Order sequence for readable, unambiguous result blocks.
    pub fn take_order_no(&mut self) -> usize {
        self.order_no += 1;
        self.order_no
    }

    /// Execute one background order. Returns response lines (also appended to
    /// the monitor log so ::clip / --monitor-log / ::tail can see them).
    pub fn execute(&mut self, text: &str, dbg: &Option<Sender<String>>) -> Vec<String> {
        let mut out = Vec::new();
        for raw in text.split(';') {
            let t = raw.trim();
            if t.is_empty() { continue; }
            let mut it = t.splitn(2, char::is_whitespace);
            let cmd = it.next().unwrap_or("").to_ascii_lowercase();
            let arg = it.next().unwrap_or("").trim();
            match cmd.as_str() {
                "help" => {
                    out.push("== Orders (prefix :: ; change with --prefix S ; join with ';') ==".into());
                    out.push("  INFORMATION".into());
                    out.push("    ::help                  this list".into());
                    out.push("    ::status                session, clipboard, realtime file state".into());
                    out.push("    ::summary               one-screen overview of the run".into());
                    out.push("    ::stats                 structured observation statistics".into());
                    out.push("    ::calls [N]             top N kernel calls with counts / shares".into());
                    out.push("    ::errors                failed (-errno) call lines".into());
                    out.push("    ::evidence              URLs, HTTP, modules, file artifacts, endpoints".into());
                    out.push("    ::tail [N]              last N monitor lines, numbered".into());
                    out.push("    ::filter <KEYWORD>      monitor lines containing KEYWORD".into());
                    out.push("  COPY / FILES".into());
                    out.push("    ::clip                  copy the log to the clipboard now".into());
                    out.push("    ::clip on|off|all       auto-copy each new line / copy full log".into());
                    out.push("    ::log <F>               write the current log to F once".into());
                    out.push("    ::live <F>              append every line to F in REAL TIME".into());
                    out.push("    ::unlive [F]            stop realtime writing".into());
                    out.push("  CONTROL".into());
                    out.push("    ::send <TEXT>           forward TEXT to the program's stdin".into());
                    out.push("    ::echo on|off           toggle the foreground result block".into());
                    out.push("    ::quiet on|off          toggle the merged-stream echo".into());
                    out.push("    ::dbg <COMMAND>         send a debugger command (--debug)".into());
                    out.push("    ::stop [TEXT]           end the session cleanly (sends TEXT, default empty line)".into());
                    out.push("  == Reading a result ==".into());
                    out.push("    The marked block starts on a fresh line, repeats the order in its".into());
                    out.push("    header and ends with a newline; the program's output resumes below.".into());
                    out.push("    Select the whole block to copy, or use ::clip / ::log F.".into());
                    out.push("    End with ::stop instead of Ctrl+C: the console broadcasts Ctrl+C".into());
                    out.push("    to every attached process and can interrupt the program itself.".into());
                },
                "status" => {
                    out.push(format!("status: run +{:.1}s | {} monitor lines | {} target lines | {} merged lines",
                        self.started.elapsed().as_millis() as f64 / 1000.0,
                        self.monitor.len(), self.target.len(), self.log_lines));
                    out.push(format!("  clipboard auto={} | echo={} | quiet={} | realtime files={} (+{} from ::live)",
                        self.clip, self.echo, self.quiet,
                        if self.live.is_some() { 1 } else { 0 }, self.extra_live.len()));
                    let sn = self.snapshot();
                    out.push(format!("  measured: {} event lines ({} counter samples, {} kernel calls), {} descriptive lines",
                        sn.events, sn.samples, sn.calls, sn.descriptive));
                    if sn.events == 0 { out.push("  note: no runtime measurements yet -- the program is likely waiting for input".into()); }
                },
                "summary" => {
                    let sn = self.snapshot();
                    out.push("== Run summary ==".into());
                    out.push(format!("  elapsed          +{:.1}s", self.started.elapsed().as_millis() as f64 / 1000.0));
                    out.push(format!("  monitor log      {} lines ({} measured, {} descriptive, {} command results)",
                        sn.lines, sn.events, sn.descriptive, sn.responses));
                    out.push(format!("  counter samples  {}   kernel calls  {}   failed  {}", sn.samples, sn.calls, sn.failed));
                    out.push(format!("  I/O              {} ops, {} bytes", sn.io_ops, sn.io_bytes));
                    let mut top: Vec<(&String, &usize)> = sn.by_call.iter().collect();
                    top.sort_by(|a, b| b.1.cmp(a.1));
                    let tops: Vec<String> = top.iter().take(5).map(|(k, v)| format!("{} {}", k, v)).collect();
                    out.push(format!("  top calls        {}", if tops.is_empty() { "(none yet)".into() } else { tops.join(" | ") }));
                    out.push(format!("  evidence lines   {}   clipboard auto={}   realtime files={}",
                        sn.evidence.len(), self.clip, if self.live.is_some() { 1 } else { 0 } + self.extra_live.len()));
                    out.push("  next             ::stats (detail), ::calls, ::evidence, ::tail, ::log F, ::clip".into());
                },
                "stats" => {
                    let sn = self.snapshot();
                    out.push("== Observation statistics ==".into());
                    out.push(format!("  monitor log     {} lines  =  {} measured + {} descriptive/principle + {} command-result",
                        sn.lines, sn.events, sn.descriptive, sn.responses));
                    out.push(format!("  observation     +{:.1}s elapsed | {} OS counter samples | {} individual kernel calls | {} failed (-errno)",
                        self.started.elapsed().as_millis() as f64 / 1000.0, sn.samples, sn.calls, sn.failed));
                    let mut dom: Vec<(&String, &usize)> = sn.by_domain.iter().collect();
                    dom.sort_by(|a, b| b.1.cmp(a.1));
                    if dom.is_empty() { out.push("  by domain       (none yet: the target is blocked or has done no kernel I/O)".into()); }
                    else {
                        let total: usize = dom.iter().map(|x| *x.1).sum();
                        out.push(format!("  by domain       {} domains, {} counted operations/calls", dom.len(), total));
                        for (k, v) in dom.iter().take(13) {
                            out.push(format!("    {:<10} {:>8}  {:>6}", k, v, pct(**v, total)));
                        }
                    }
                    let mut top: Vec<(&String, &usize)> = sn.by_call.iter().collect();
                    top.sort_by(|a, b| b.1.cmp(a.1));
                    out.push("  top calls".into());
                    if top.is_empty() { out.push("    (none yet)".into()); }
                    else {
                        let total: usize = top.iter().map(|x| *x.1).sum();
                        for (k, v) in top.iter().take(10) {
                            out.push(format!("    {:<20} {:>8}  {:>6}", k, v, pct(**v, total)));
                        }
                    }
                    out.push(format!("  I/O totals      {} operations, {} bytes", sn.io_ops, sn.io_bytes));
                    out.push(format!("  evidence        {} lines (URLs / HTTP / modules / artifacts / endpoints)", sn.evidence.len()));
                    out.push(format!("  clipboard       auto={} | realtime files={} | echo={} | quiet={}",
                        self.clip, if self.live.is_some() { 1 } else { 0 } + self.extra_live.len(), self.echo, self.quiet));
                    out.push("  == How to read ==".into());
                    out.push("    Numbers come from [NNN] event lines in the monitor log only;".into());
                    out.push("    principle / description text is NOT counted as a measurement.".into());
                    out.push("    Counter samples are OS aggregates; kernel calls are ptrace entries.".into());
                    out.push("  == More detail ==".into());
                    out.push("    ::calls [N] ::errors ::evidence ::filter KEYWORD ::tail [N] ::log F ::clip".into());
                },
                "calls" => {
                    let n = arg.parse::<usize>().unwrap_or(15).min(60).max(1);
                    let sn = self.snapshot();
                    let mut top: Vec<(&String, &usize)> = sn.by_call.iter().collect();
                    top.sort_by(|a, b| b.1.cmp(a.1));
                    let total: usize = top.iter().map(|x| *x.1).sum();
                    out.push(format!("== Observed kernel calls ({} counted, top {}) ==", total, n));
                    out.push("     #      count    share   call".into());
                    for (i, (k, v)) in top.iter().take(n).enumerate() {
                        out.push(format!("  {:>4}  {:>9}   {:>6}   {}", i + 1, v, pct(**v, total.max(1)), k));
                    }
                    if top.is_empty() { out.push("  (no [NNN] call lines yet -- target waiting for input?)".into()); }
                    out.push("  source: [NNN] lines in the monitor log (::tail / ::log F)".into());
                },
                "errors" => {
                    let sn = self.snapshot();
                    out.push(format!("== Failed calls ({} -errno returns) ==", sn.errors.len()));
                    if sn.errors.is_empty() { out.push("  (none observed)".into()); }
                    for (i, l) in sn.errors.iter().take(40).enumerate() {
                        out.push(format!("  {:>3}| {}", i + 1, l));
                    }
                    out.push("  a -errno return means the kernel refused the operation; it is normal".into());
                    out.push("  for probes (missing files, absent symlinks, unsupported options).".into());
                },
                "evidence" => {
                    let sn = self.snapshot();
                    out.push(format!("== Evidence lines ({} found, showing up to 60) ==", sn.evidence.len()));
                    if sn.evidence.is_empty() { out.push("  (none yet: URLs / HTTP lines / modules / artifacts)".into()); }
                    for (i, l) in sn.evidence.iter().take(60).enumerate() {
                        out.push(format!("  {:>3}| {}", i + 1, l));
                    }
                    out.push("  inferred evidence (parsed from target output) is labelled INFERRED.".into());
                },
                "filter" => {
                    if arg.is_empty() { out.push("usage: ::filter <KEYWORD>".into()); }
                    else {
                        let kw = arg.to_ascii_lowercase();
                        let hits: Vec<&String> = self.monitor.iter()
                            .filter(|l| l.to_ascii_lowercase().contains(&kw)).collect();
                        out.push(format!("== Lines matching '{}' ({} hits, showing up to 60) ==", arg, hits.len()));
                        for (i, l) in hits.iter().take(60).enumerate() {
                            out.push(format!("  {:>3}| {}", i + 1, l));
                        }
                        if hits.is_empty() { out.push("  (no match; try ::tail or ::stats)".into()); }
                    }
                },
                "tail" => {
                    let n = arg.parse::<usize>().unwrap_or(20).min(200).max(1);
                    let start = self.monitor.len().saturating_sub(n);
                    out.push(format!("== Tail: {} of {} monitor lines (oldest first) ==", self.monitor.len() - start, self.monitor.len()));
                    for (i, l) in self.monitor[start..].iter().enumerate() {
                        out.push(format!("  {:>4}| {}", start + i + 1, l));
                    }
                },
                "log" | "write" => {
                    if arg.is_empty() { out.push("usage: ::log <FILE>".into()); }
                    else {
                        let p = PathBuf::from(arg);
                        let mut body = String::new();
                        for (i, l) in self.monitor.iter().enumerate() {
                            body.push_str(&format!("{:>6}| {}\n", i + 1, l));
                        }
                        match fs::write(&p, body) {
                            Ok(()) => out.push(format!("wrote {} numbered monitor lines to {}", self.monitor.len(), p.display())),
                            Err(e) => out.push(format!("::log {}: {}", p.display(), e)),
                        }
                    }
                },
                "live" => {
                    if arg.is_empty() { out.push("usage: ::live <FILE>".into()); }
                    else if self.extra_live.iter().any(|(p, _)| p == &PathBuf::from(arg)) {
                        out.push(format!("already live: {}", arg));
                    } else {
                        let p = PathBuf::from(arg);
                        match open_append(&p) {
                            Some(mut f) => {
                                for l in &self.monitor { let _ = writeln!(f, "{}", l); }
                                let _ = f.flush();
                                out.push(format!("realtime writing started: {} ({} lines backfilled)", p.display(), self.monitor.len()));
                                self.extra_live.push((p, f));
                            },
                            None => out.push(format!("cannot open live file {}", p.display())),
                        }
                    }
                },
                "unlive" | "stoplive" => {
                    if arg.is_empty() {
                        let n = self.extra_live.len();
                        self.extra_live.clear();
                        out.push(format!("stopped {} realtime files", n));
                    } else {
                        let p = PathBuf::from(arg);
                        let n = self.extra_live.len();
                        self.extra_live.retain(|(x, _)| x != &p);
                        out.push(format!("stopped {} realtime file(s)", n - self.extra_live.len()));
                    }
                },
                "clip" => {
                    match arg {
                        "on" => { self.clip = true; out.push("clipboard auto-refresh ON".into()); },
                        "off" => { self.clip = false; out.push("clipboard auto-refresh OFF".into()); },
                        "all" => {
                            let ok = clip::set(&self.clip_text(true));
                            out.push(format!("clipboard: {} ({} lines, full)", if ok { "ok" } else { "unavailable" }, self.monitor.len()));
                        },
                        _ => {
                            let ok = clip::set(&self.clip_text(false));
                            self.last_clip = Instant::now();
                            out.push(format!("clipboard: {} ({} lines, last {})",
                                if ok { "ok" } else { "unavailable" }, self.monitor.len(),
                                self.monitor.len().saturating_sub(CLIP_TAIL)));
                        },
                    }
                },
                "echo" => {
                    self.echo = match arg { "on" => true, "off" => false, _ => !self.echo };
                    out.push(format!("echo {} (foreground result block)", if self.echo { "ON" } else { "OFF" }));
                },
                "quiet" => {
                    self.quiet = match arg { "on" => true, "off" => false, _ => !self.quiet };
                    out.push(format!("quiet {}", if self.quiet { "ON" } else { "OFF" }));
                },
                "dbg" => {
                    match dbg {
                        Some(tx) => {
                            if arg.is_empty() { out.push("usage: ::dbg <debugger command>".into()); }
                            else {
                                let _ = tx.send(arg.to_string());
                                out.push(format!("debugger order sent: {}", arg));
                            }
                        },
                        None => out.push("no debugger session (use --debug)".into()),
                    }
                },
                "send" => {
                    let payload = if arg.is_empty() { String::new() } else { format!("{}\n", arg) };
                    let mut g = self.target_stdin.lock().unwrap();
                    let sent = match g.as_mut() {
                        Some(w) => { let _ = w.write_all(payload.as_bytes()); let _ = w.flush(); true },
                        None => false,
                    };
                    out.push(if sent { format!("forwarded to program stdin: '{}'", arg) }
                             else { "cannot forward: no stdin channel".into() });
                },
                "stop" | "quit" | "exit" => {
                    // Clean ending: give the program its own exit input (an empty
                    // line by default, e.g. "q" via ::stop q) instead of closing
                    // its stdin abruptly or broadcasting a Ctrl+C.
                    let payload = if arg.is_empty() { "\n".to_string() } else { format!("{}\n", arg) };
                    {
                        let mut g = self.target_stdin.lock().unwrap();
                        if let Some(ref mut w) = *g {
                            let _ = w.write_all(payload.as_bytes());
                            let _ = w.flush();
                        }
                    }
                    out.push("rvsite: stopping by ::stop (exit input sent; monitor flushing)".into());
                    // Let the monitor loops break on their own so pcap / json /
                    // -o finish normally; the common tail prints one result block.
                    request_stop();
                },
                _ => out.push(format!("unknown order '{}'; try ::help", cmd)),
            }
        }
        if out.is_empty() { out.push("(empty order; try ::help)".into()); }
        // Responses join the monitor log (and therefore clipboard / live files).
        for l in &out { self.push_response(l); }
        let no = self.take_order_no();
        self.print_block(text.trim(), no, &out);
        out
    }

    /// Foreground echo: one marked, selectable block printed AFTER a newline so
    /// it never splices into a half-printed line of the program's output.
    fn print_block(&self, order: &str, no: usize, lines: &[String]) {
        if !self.echo || PLAIN.load(Ordering::Relaxed) { return; }
        let mut w = io::stdout();
        let _ = writeln!(w);
        let _ = writeln!(w, "<<< rvsite monitor | order #{} ::{} | +{:.1}s | {} lines >>>",
            no, order, self.started.elapsed().as_millis() as f64 / 1000.0, lines.len());
        for l in lines { let _ = writeln!(w, "| {}", l); }
        let _ = writeln!(w, "<<< end rvsite | select block to copy, ::clip, ::log F | ::help for more >>>");
        let _ = writeln!(w);
        let _ = w.flush();
    }
}

/// Whether merged [TARGET]/[MONITOR] text should be printed in capture mode.
static PLAIN: AtomicBool = AtomicBool::new(false);

/// Foreground-only driver: owns the log sink, the :: channel and readers.
pub struct Front {
    pub bus: Arc<Mutex<View>>,
    target_stdin: Arc<Mutex<Option<ChildStdin>>>,
    pending_stdin: Arc<Mutex<Vec<String>>>,
    stdin_eof: Arc<AtomicBool>,
    debug_tx: Arc<Mutex<Option<Sender<String>>>>,
    stdin_thread: Option<thread::JoinHandle<()>>,
    readers: Vec<thread::JoinHandle<()>>,
    plain: bool,
    prefix: String,
    clip: bool,
    monitor_log: Option<PathBuf>,
    copy_log: Option<PathBuf>,
    target_log: Option<PathBuf>,
}

impl Front {
    pub fn new(c: &SinkConfig) -> Front {
        PLAIN.store(c.plain, Ordering::Relaxed);
        STOP.store(false, Ordering::Relaxed);
        CTRLS.store(0, Ordering::Relaxed);
        install_ctrl();
        let target_stdin = Arc::new(Mutex::new(None));
        let bus = Arc::new(Mutex::new(View {
            monitor: Vec::new(), target: Vec::new(),
            log_lines: 0, last_log: None, acc: Snapshot::default(),
            quiet: c.quiet, partial: false, clip: c.clip, echo: c.echo,
            last_clip: Instant::now() - Duration::from_secs(10),
            started: Instant::now(), order_no: 0,
            target_stdin: target_stdin.clone(),
            live: c.monitor_log.as_deref().and_then(open_append),
            extra_live: Vec::new(),
            copy_file: c.copy_log.as_deref().and_then(open_append),
            target_file: c.target_log.as_deref().and_then(open_append),
        }));
        if let Some(ref p) = c.monitor_log {
            if let Ok(f) = OpenOptions::new().create(true).append(true).open(p) {
                let _ = writeln!(&f, "# rvsite live monitor log");
            }
        }
        let front = Front {
            bus: bus.clone(),
            target_stdin: target_stdin,
            pending_stdin: Arc::new(Mutex::new(Vec::new())),
            stdin_eof: Arc::new(AtomicBool::new(false)),
            debug_tx: Arc::new(Mutex::new(None)),
            stdin_thread: None,
            readers: Vec::new(),
            plain: c.plain,
            prefix: if c.prefix.is_empty() { "::".to_string() } else { c.prefix.clone() },
            clip: c.clip,
            monitor_log: c.monitor_log.clone(),
            copy_log: c.copy_log.clone(),
            target_log: c.target_log.clone(),
        };
        // Command-line orders run before the target starts.
        for order in &c.cmds {
            let dbg = front.debug_tx.lock().unwrap().clone();
            front.bus.lock().unwrap().execute(order, &dbg);
        }
        front
    }

    pub fn view(&self) -> Arc<Mutex<View>> { self.bus.clone() }
    /// stdout/stderr inheritance: true in foreground mode, false in --plain.
    pub fn inherited(&self) -> bool { !self.plain }
    pub fn clip_enabled(&self) -> bool { self.clip }
    pub fn set_debug_tx(&self, tx: Sender<String>) {
        *self.debug_tx.lock().unwrap() = Some(tx);
    }

    /// Take over the child's stdin (always) and, in capture mode, its output.
    pub fn attach_child(&mut self, child: &mut Child) {
        if let Some(i) = child.stdin.take() {
            let mut g = self.target_stdin.lock().unwrap();
            *g = Some(i);
            if let Some(ref mut w) = *g {
                for l in self.pending_stdin.lock().unwrap().drain(..) {
                    let _ = w.write_all(l.as_bytes());
                }
                let _ = w.flush();
            }
            if self.stdin_eof.load(Ordering::Relaxed) { *g = None; } // EOF -> drop handle
        }
        if !self.inherited() {
            if let Some(o) = child.stdout.take() { self.spawn_reader(o); }
            if let Some(e) = child.stderr.take() { self.spawn_reader(e); }
        }
    }

    /// Start the foreground input channel. Lines beginning with the prefix are
    /// background orders; everything else is forwarded to the target's stdin.
    pub fn start_stdin(&mut self) {
        let bus = self.bus.clone();
        let sin = self.target_stdin.clone();
        let pend = self.pending_stdin.clone();
        let eof = self.stdin_eof.clone();
        let dbg = self.debug_tx.clone();
        let prefix = self.prefix.clone();
        let h = thread::spawn(move || {
            let stdin = io::stdin();
            let mut line = String::new();
            loop {
                line.clear();
                match stdin.read_line(&mut line) {
                    Ok(0) | Err(_) => {
                        if stdin_tty() {
                            // Interactive console: an empty read is not a real
                            // EOF for the target. Never close its stdin (that
                            // would raise EOFError and kill it). Keep forwarding
                            // alive; a short nap avoids a busy loop.
                            thread::sleep(Duration::from_millis(100));
                            continue;
                        }
                        // Pipe / redirect: real EOF. Flush buffered lines, then
                        // drop our handle so the child sees EOF and can finish.
                        eof.store(true, Ordering::Relaxed);
                        let mut g = sin.lock().unwrap();
                        if let Some(ref mut w) = *g {
                            for l in pend.lock().unwrap().drain(..) { let _ = w.write_all(l.as_bytes()); }
                            let _ = w.flush();
                        }
                        *g = None;
                        break;
                    },
                    Ok(_) => {
                        let trimmed = line.trim_end_matches(|c| c == '\n' || c == '\r');
                        if trimmed.starts_with(&prefix) {
                            let order = &trimmed[prefix.len()..];
                            let tx = dbg.lock().unwrap().clone();
                            bus.lock().unwrap().execute(order, &tx);
                        } else {
                            let mut g = sin.lock().unwrap();
                            if let Some(ref mut w) = *g {
                                let _ = w.write_all(line.as_bytes());
                                let _ = w.flush();
                            } else {
                                // Target not spawned yet: keep the input.
                                pend.lock().unwrap().push(line.clone());
                            }
                        }
                    }
                }
            }
        });
        // Detached on purpose: it blocks on the console stdin.
        self.stdin_thread = Some(h);
    }

    pub fn monitor_line(&self, s: &str) {
        self.bus.lock().unwrap().push_monitor(s);
    }
    pub fn monitor_text(&self, s: &str) {
        let mut g = self.bus.lock().unwrap();
        for l in s.lines() { g.push_monitor(l); }
    }

    /// Streaming reader: complete lines AND unterminated prompts.
    pub fn spawn_reader<R: io::Read + Send + 'static>(&mut self, mut r: R) {
        let v = self.bus.clone();
        let h = thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let mut pending: Vec<u8> = Vec::new();
            loop {
                match r.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        pending.extend_from_slice(&buf[..n]);
                        loop {
                            match pending.iter().position(|&c| c == b'\n') {
                                Some(p) => {
                                    let line: Vec<u8> = pending.drain(..=p).collect();
                                    let t = String::from_utf8_lossy(&line)
                                        .trim_end_matches(|c| c == '\n' || c == '\r').to_string();
                                    v.lock().unwrap().push_target(&t, false);
                                },
                                None => {
                                    if !pending.is_empty() {
                                        let t = String::from_utf8_lossy(&pending)
                                            .trim_end_matches('\r').to_string();
                                        v.lock().unwrap().push_target(&t, true);
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            if !pending.is_empty() {
                let t = String::from_utf8_lossy(&pending).to_string();
                v.lock().unwrap().push_target(&t, false);
            }
        });
        self.readers.push(h);
    }

    /// Kept for call-site compatibility; paths were opened in new().
    pub fn finish(&mut self, _copy_log: Option<&Path>, _target_log: Option<&Path>) {
        for h in self.readers.drain(..) { let _ = h.join(); }
        {
            let mut g = self.bus.lock().unwrap();
            g.finish_clip();
        }
        if let Some(ref p) = self.monitor_log {
            eprintln!("rvsite: live monitor log written to {}", p.display());
        }
        if let Some(ref p) = self.copy_log {
            eprintln!("rvsite: merged copy log written to {}", p.display());
        }
        if let Some(ref p) = self.target_log {
            if self.inherited() {
                eprintln!("rvsite: --target-log requires --plain (foreground mode has no captured output): {}", p.display());
            } else {
                eprintln!("rvsite: target output written to {}", p.display());
            }
        }
        let _ = (self.plain, self.clip);
    }
}
