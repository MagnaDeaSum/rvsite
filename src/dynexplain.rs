// dynexplain.rs -- narrated runs: execute a target and tell the story of every
// call, with full network / hardware / I/O domain coverage.
//
// --explain runs CMD under ptrace syscall interception (Linux x86-64) and
// prints a teaching-style walkthrough: every call with decoded arguments,
// return value, domain and lifetime stage, plus a plain-English note on what
// the kernel does and why the program needs it. The domain knowledge lives in
// dynfacts.rs and is shared with dyntrace.rs / dynreport.rs / the live GUI.
//
// Output goes to the background monitor sink (dynfront.rs): nothing is
// printed to the foreground console, which belongs to the target program.
// :: orders, --clip, --monitor-log, --copy-log and -o make it copyable.
// The same Event objects used by --capture / --debug / --gui are emitted (now
// with a domain tag), so --json / --pcap / -o and the live GUI session still
// work with --explain. std only, no crates, no helper programs.

use dynfacts;
use dynevent::{self, Event, EvKind};
use dynpcap;
use dynprobe;
use dynreport;
use dynfront::{self, Front};
use dyntrace::{self, CaptureConfig, Emitter};
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_CALLS: usize = 20000;

struct Story {
    em: Emitter,
    view: Arc<Mutex<dynfront::View>>,
    text: String,
    by_cat: BTreeMap<String, usize>,
    by_name: BTreeMap<String, usize>,
    calls: usize,
    start: Instant,
    quiet: bool,
    stages: Vec<String>,
    cfg2: CaptureConfig,   // emitter-side config: quiet, no -o (the story owns -o)
    endpoints: Vec<String>,
    protocols: Vec<String>,
    hw_paths: Vec<String>,
    io_bytes: u64,
    io_ops: usize,
}

impl Story {
    fn new(cfg: &CaptureConfig, view: Arc<Mutex<dynfront::View>>) -> Story {
        let mut cfg2 = cfg.clone();
        cfg2.quiet = true;        // narration is printed by Story, not by Emitter
        cfg2.output = None;       // -o receives the narrated story text
        cfg2.front = None;         // Story.line already owns the lower half
        Story { em: Emitter::new(&cfg2), view: view, text: String::new(),
            by_cat: BTreeMap::new(), by_name: BTreeMap::new(), calls: 0,
            start: Instant::now(), quiet: cfg.quiet, stages: Vec::new(), cfg2: cfg2,
            endpoints: Vec::new(), protocols: Vec::new(), hw_paths: Vec::new(),
            io_bytes: 0, io_ops: 0 }
    }
    fn line(&mut self, s: &str) {
        self.text.push_str(s); self.text.push('\n');
        self.view.lock().unwrap().push_monitor(s);
    }
    /// Screen-only note (not part of the -o narration text).
    fn status(&self, s: &str) {
        self.view.lock().unwrap().push_monitor(s);
    }
    /// Full detail goes to the -o file only; the screen gets the short summary.
    fn text_only(&mut self, s: &str) {
        self.text.push_str(s);
        if !s.ends_with('\n') { self.text.push('\n'); }
        self.view.lock().unwrap().push_log_only(s);
    }
    /// Register a measured process-level counter in the same statistics the
    /// ptrace path uses, so a non-ptrace run never prints "calls 0".
    fn stat(&mut self, pid: u32, domain: &str, name: &str, ops: u64, bytes: u64) {
        if ops == 0 && bytes == 0 { return; }
        self.calls += ops as usize;
        *self.by_cat.entry(domain.to_string()).or_insert(0) += ops as usize;
        *self.by_name.entry(name.to_string()).or_insert(0) += ops as usize;
        if domain == "io" { self.io_ops += ops as usize; self.io_bytes += bytes; }
        let mut e = Event::new(EvKind::Api, pid, name,
            &format!("ops={} bytes={} (OS process counter)", ops, bytes));
        e.tag = domain.to_string(); e.bytes = bytes as usize;
        self.em.emit(e);
    }
    fn note_event(&mut self, pid: u32, title: &str, body: &str) {
        let mut e = Event::new(EvKind::Note, pid, title, body);
        e.tag = "system".to_string();
        self.em.emit(e);
    }
    fn stage(&mut self, pid: u32, title: &str, why: &str) {
        if self.stages.iter().any(|s| s == title) { return; }
        self.stages.push(title.to_string());
        self.line("");
        self.line(&format!("== {} ==", title));
        self.line(&format!("  principle: {}", why));
        self.line("");
        self.note_event(pid, "stage", &format!("{}: {}", title, why));
    }
    fn module(&mut self, pid: u32, path: &str) {
        let mut e = Event::new(EvKind::Module, pid, "module", path);
        e.src = path.to_string();
        e.tag = dynfacts::path_domain(path).to_string();
        self.em.emit(e);
    }
    fn tag(&mut self, s: &str) {
        if !s.is_empty() && !self.hw_paths.contains(&s.to_string()) {
            self.hw_paths.push(s.to_string());
        }
    }
    fn endpoint(&mut self, s: &str) {
        if !s.is_empty() && !self.endpoints.contains(&s.to_string()) {
            self.endpoints.push(s.to_string());
        }
    }
    fn protocol(&mut self, s: &str) {
        if !s.is_empty() && !self.protocols.contains(&s.to_string()) {
            self.protocols.push(s.to_string());
        }
    }
    fn call(&mut self, pid: u32, nr: u64, decoded: &str, ret: i64) {
        let (nm, cat, what, why) = dynfacts::describe(nr);
        let name = if nm.is_empty() { format!("syscall_{}", nr) } else { nm.to_string() };
        self.calls += 1;
        *self.by_cat.entry(cat.to_string()).or_insert(0) += 1;
        *self.by_name.entry(name.clone()).or_insert(0) += 1;
        if let Some((t, w)) = dynfacts::stage_of(nr, decoded) { self.stage(pid, t, w); }
        // The first real I/O or network call opens the "program activity" stage.
        if nr == 1 || nr == 41 || nr == 42 || nr == 44 || nr == 46 || nr == 217 {
            self.stage(pid, "3. Program activity (I/O, files, network, hardware)",
                "Every observable effect of a program -- output, files, sockets, devices -- goes through a syscall: user space switches to kernel mode via syscall/sysenter, the kernel validates the six argument registers, performs the work and returns a value in rax. File descriptors are per-process indices into kernel objects; the domain tag says which subsystem did the work.");
        }
        // Track domain-specific evidence.
        let mut tag = cat.to_string();
        if cat == "file" || cat == "io" {
            for part in decoded.split('"') {
                if part.starts_with('/') {
                    let d = dynfacts::path_domain(part);
                    if d == "hardware" || d == "system" {
                        tag = d.to_string();
                        self.tag(&part.chars().take(120).collect::<String>());
                    }
                    break;
                }
            }
        }
        if cat == "network" {
            for tok in decoded.split(|c: char| c == ' ' || c == '=' || c == ',' || c == '(' || c == ')') {
                if tok.contains(':') && (tok.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
                    || tok.starts_with('[')) && tok.chars().filter(|&c| c == ':').count() >= 1 {
                    self.endpoint(&tok.chars().take(60).collect::<String>());
                }
            }
        }
        if cat == "io" || nr == 1 || nr == 0 || nr == 44 || nr == 45 {
            self.io_ops += 1;
            if ret > 0 { self.io_bytes += ret as u64; }
        }
        let dt = self.start.elapsed();
        let stamp = format!("{}.{:03}", dt.as_secs(), dt.subsec_millis());
        let rv = if ret < 0 { format!("-errno({})", -ret) } else { ret.to_string() };
        self.line(&format!("  [{:>5}] +{:<8} {:<9} {:<18}({}) = {}",
            self.calls, stamp, cat, name, decoded, rv));
        self.line(&format!("          what : {}", what));
        self.line(&format!("          why  : {}", why));
        let detail = format!("[{}] ret={} {} | why: {}", cat, rv, decoded, why);
        let mut e = Event::new(EvKind::Api, pid, &name, &detail);
        e.tag = cat.to_string();
        self.em.emit(e);
        if cat == "file" || cat == "io" {
            let mut f = Event::new(EvKind::File, pid, &name, decoded);
            f.src = decoded.to_string();
            f.tag = tag.clone();
            self.em.emit(f);
        }
    }
    fn finish(&mut self, cfg: &CaptureConfig, label: &str, code: i32) {
        let dt = self.start.elapsed();
        self.line("");
        self.line("== Call summary ==");
        self.line(&format!("  elapsed {}.{:03}s   calls {}   exit status {}",
            dt.as_secs(), dt.subsec_millis(), self.calls, code));
        self.line("  by domain (what part of the machine was involved):");
        let cats: Vec<(String, usize)> = self.by_cat.iter()
            .map(|(k, v)| (k.clone(), *v)).collect();
        for &(ref k, v) in &cats {
            self.line(&format!("    {:<12} {}  -- {}", k, v, dynfacts::domain_note(k)));
        }
        let mut top: Vec<(String, usize)> = self.by_name.iter()
            .map(|(k, v)| (k.clone(), *v)).collect();
        top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        self.line("  most frequent calls:");
        for &(ref k, v) in top.iter().take(12) { self.line(&format!("    {:<18} {}", k, v)); }

        self.line("");
        self.line("== Network / hardware / I/O evidence ==");
        self.line(&format!("  I/O operations {}   bytes moved {} (return-value sum)",
            self.io_ops, self.io_bytes));
        if self.endpoints.is_empty() { self.line("  network endpoints : (none)"); }
        else {
            self.line("  network endpoints (decoded sockaddr / peer):");
            let eps: Vec<String> = self.endpoints.iter().take(20).cloned().collect();
            for e in &eps { self.line(&format!("    {}", e)); }
        }
        if self.protocols.is_empty() { self.line("  dissected protocols: (none)"); }
        else {
            self.line("  dissected protocols:");
            let prs: Vec<String> = self.protocols.iter().take(20).cloned().collect();
            for p in &prs { self.line(&format!("    {}", p)); }
        }
        if self.hw_paths.is_empty() { self.line("  device / sysfs / procfs paths: (none)"); }
        else {
            self.line("  device / sysfs / procfs paths (hardware evidence):");
            let hws: Vec<String> = self.hw_paths.iter().take(20).cloned().collect();
            for p in &hws { self.line(&format!("    {}", p)); }
        }
        let net = self.by_cat.get("network").cloned().unwrap_or(0);
        let hw = self.by_cat.get("hardware").cloned().unwrap_or(0);
        let io = self.by_cat.get("io").cloned().unwrap_or(0);
        let file = self.by_cat.get("file").cloned().unwrap_or(0);
        self.line(&format!("  domain counts     : network={} hardware={} io={} file={}", net, hw, io, file));
        let children = self.by_name.get("clone").cloned().unwrap_or(0)
            + self.by_name.get("fork").cloned().unwrap_or(0)
            + self.by_name.get("vfork").cloned().unwrap_or(0);
        if children == 0 { self.line("  child tasks       : none (no clone/fork/vfork)"); }
        else { self.line(&format!("  child tasks       : {} via clone/fork/vfork", children)); }
        self.line("  principle: network calls are kernel socket objects, hardware calls");
        self.line("  reach real devices and CPU registers, and I/O calls move bytes");
        self.line("  between user buffers and the page cache. All three are visible");
        self.line("  because each of them crosses the same syscall boundary.");

        self.line("");
        self.line("  how to read this: every [NNN] block is one kernel entry; 'what' is the");
        self.line("  operation, 'why' is the mechanism, and the events above are the same");
        self.line("  ones consumed by --gui / --dyn-report / --pcap-read.");
        if let Some(ref p) = cfg.output {
            match dynevent::write_text(p, &self.text) {
                Ok(()) => self.status(&format!("rvsite: walkthrough written to {}", p.display())),
                Err(e) => self.status(&format!("rvsite: cannot write walkthrough: {}", e)),
            }
        }
        self.em.finish(&self.cfg2, label);
        if self.cfg2.pcap.is_some() || self.cfg2.json.is_some() {
            self.status("rvsite: pcap / json artifacts written (see --pcap / --json paths)");
        }
        let _ = std::io::stdout().flush();
    }
}

fn header(cmd: &[String], cfg: &CaptureConfig, story: &mut Story) {
    story.line("================================================================");
    story.line(&format!(" rvsite narrated run: {}", cmd.join(" ")));
    story.line("================================================================");
    story.line("");
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        story.line("== Runtime domains ==");
        for d in dynfacts::DOMAINS.iter() {
            story.line(&format!("  {:<10} {}", d, dynfacts::domain_note(d)));
        }
        story.line("");
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        story.line("== Measured domains ==");
        story.line("  io       read/write operation counts and transferred bytes");
        story.line("  file     other operations, created/changed files, loaded modules");
        story.line("  network  URLs / HTTP status inferred from target output");
        story.line("  process  handles, threads, user/kernel CPU time");
        story.line("  memory   working set (resident pages)");
        story.line("");
    }
    story.line("== Hardware environment (kernel-exported snapshot) ==");
    let facts = dynprobe::hardware();
    if facts.is_empty() { story.line("  (no system snapshot available on this platform)"); }
    for (k, v) in &facts {
        story.line(&format!("  {:<20} {}", k, v));
        story.note_event(0, "hardware", &format!("{}: {}", k, v));
    }
    #[cfg(windows)]
    story.line("  source: Win32 GetSystemInfo / GlobalMemoryStatusEx / GetLogicalDriveStringsW");
    #[cfg(not(windows))]
    story.line("  source: /proc and /sys kernel-exported tables");
    story.line("");
    if let Some(ref p) = cfg.link_static {
        match dynreport::static_profile(p) {
            Ok(pr) => {
                story.line(&format!("== Static -A profile linked: {} ({} APIs, {} dependencies) ==",
                    pr.path, pr.apis.len(), pr.deps.len()));
                for a in pr.apis.iter().take(20) { story.line(&format!("  api  {}", a)); }
                for d in pr.deps.iter().take(20) { story.line(&format!("  dep  {}", d)); }
                story.line("  principle: static import tables tell what a binary MAY call; the");
                story.line("  runtime trace below tells what it actually reached, which is why");
                story.line("  --link-static joins the two evidence chains.");
                story.line("");
            },
            Err(e) => story.line(&format!("  static profile skipped: {}", e)),
        }
    }
}

/// Entry point called by dynamic.rs for Mode::Explain.
pub fn run(cmd: &[String], cfg: &CaptureConfig, split: &mut Front) -> i32 {
    if cmd.is_empty() { eprintln!("rvsite: missing target command"); return 4; }
    let mut story = Story::new(cfg, split.view());
    header(cmd, cfg, &mut story);
    let code = trace(cmd, cfg, &mut story, split);
    story.finish(cfg, "walkthrough", code);
    code
}

// =========================================================================
// Linux x86-64: full ptrace syscall interception with narration
// =========================================================================
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn trace(cmd: &[String], cfg: &CaptureConfig, story: &mut Story, split: &mut Front) -> i32 {
    linux::trace(cmd, cfg, story, split)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux {
    use super::*;
    use std::io;
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    use std::thread;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Regs { r: [u64; 27] }

    extern "C" {
        fn ptrace(req: i32, pid: i32, addr: *mut u8, data: *mut u8) -> i64;
        fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
        fn kill(pid: i32, sig: i32) -> i32;
        fn __errno_location() -> *mut i32;
    }
    const TRACEME: i32 = 0;
    const PEEKDATA: i32 = 2;
    const CONT: i32 = 7;
    const GETREGS: i32 = 12;
    const SYSCALL: i32 = 24;
    const SETOPTIONS: i32 = 0x4200;
    const GETEVENTMSG: i32 = 0x4201;
    const O_TRACESYSGOOD: usize = 1;
    const O_TRACEFORK: usize = 2;
    const O_TRACEVFORK: usize = 4;
    const O_TRACECLONE: usize = 8;
    const O_TRACEEXEC: usize = 0x10;
    const O_TRACEEXIT: usize = 0x40;
    const O_EXITKILL: usize = 0x100000;
    const OPTIONS: usize = O_TRACESYSGOOD | O_TRACEFORK | O_TRACEVFORK | O_TRACECLONE |
        O_TRACEEXEC | O_TRACEEXIT | O_EXITKILL;
    const WNOHANG: i32 = 1;
    const WALL: i32 = 0x40000000;
    const SIGTRAP: i32 = 5;
    const SIGSTOP: i32 = 19;
    const SIGKILL: i32 = 9;
    const EV_FORK: u32 = 1;
    const EV_VFORK: u32 = 2;
    const EV_CLONE: u32 = 3;
    const EV_EXEC: u32 = 4;
    const EV_EXIT: u32 = 6;

    unsafe fn pt(req: i32, pid: i32, addr: usize, data: usize) -> i64 {
        ptrace(req, pid, addr as *mut u8, data as *mut u8)
    }
    fn errno() -> i32 { unsafe { *__errno_location() } }
    fn wifstopped(s: i32) -> bool { (s & 0xff) == 0x7f }
    fn wstopsig(s: i32) -> i32 { (s >> 8) & 0xff }
    fn wifexited(s: i32) -> bool { (s & 0x7f) == 0 }
    fn wexitstatus(s: i32) -> i32 { (s >> 8) & 0xff }
    fn pevent(s: i32) -> u32 { ((s >> 16) & 0xffff) as u32 }

    fn getregs(pid: i32) -> Option<Regs> {
        let mut r = Regs::default();
        if unsafe { pt(GETREGS, pid, 0, &mut r as *mut Regs as usize) } < 0 { None }
        else { Some(r) }
    }
    fn peek(pid: i32, addr: u64) -> Option<u64> {
        unsafe {
            *__errno_location() = 0;
            let v = pt(PEEKDATA, pid, addr as usize, 0);
            if v == -1 && errno() != 0 { None } else { Some(v as u64) }
        }
    }
    fn read_mem(pid: i32, addr: u64, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len.min(4096));
        let mut o = 0usize;
        while o < len.min(4096) {
            match peek(pid, addr + o as u64) {
                Some(w) => {
                    let b = w.to_le_bytes();
                    let n = (len.min(4096) - o).min(8);
                    out.extend_from_slice(&b[..n]);
                    o += n;
                },
                None => break,
            }
        }
        out
    }
    fn read_cstr(pid: i32, addr: u64, max: usize) -> String {
        let d = read_mem(pid, addr, max.min(512));
        let n = d.iter().position(|&c| c == 0).unwrap_or(d.len());
        String::from_utf8_lossy(&d[..n]).into_owned()
    }
    fn quote(s: &str) -> String {
        let t: String = s.chars().take(120).map(|c| if c == '\n' { '.' } else { c }).collect();
        format!("\"{}\"", t)
    }

    /// Decode the six syscall argument registers into something readable,
    /// including sockaddr, ioctl and setsockopt vocabulary.
    fn decode(pid: i32, nr: u64, a: &[u64; 6]) -> String {
        let path = |i: usize| quote(&read_cstr(pid, a[i], 256));
        let sockaddr = |i: usize, len: u64| {
            let d = read_mem(pid, a[i], (len as usize).min(128).max(8));
            dynfacts::sockaddr_text(&d).unwrap_or_else(|| format!("sockaddr@0x{:x}", a[i]))
        };
        match nr {
            2 | 21 | 4 | 6 | 89 | 87 | 80 | 83 | 84 | 85 | 90 | 92 => path(0),
            257 | 262 | 267 | 258 | 260 | 263 | 264 | 266 | 268 | 269 | 332 | 439 =>
                format!("dirfd={} {}", a[0] as i64, path(1)),
            59 => format!("{} argv=[..] envp=[..]", path(0)),
            322 => format!("{}", path(0)),
            0 | 1 => {
                let b = read_mem(pid, a[1], (a[2] as usize).min(64));
                let txt = dynevent::ascii(&b, 48);
                let p: String = txt.chars().map(|c| if c == '\n' { '.' } else { c }).collect();
                format!("fd={} len={} buf={}", a[0], a[2], quote(&p))
            },
            3 | 5 | 8 | 33 | 72 | 48 | 45 | 47 =>
                format!("fd={} arg=0x{:x}", a[0], a[1]),
            16 => {
                let n = dynfacts::ioctl_note(a[1]).unwrap_or("driver-specific request");
                format!("fd={} req=0x{:x} [{}] arg=0x{:x}", a[0], a[1], n, a[2])
            },
            54 | 55 => {
                let n = dynfacts::sockopt_note(a[1], a[2]).unwrap_or("option");
                format!("fd={} level={} opt={} [{}]", a[0], a[1], a[2], n)
            },
            44 | 46 => {
                let b = read_mem(pid, a[1], 48);
                format!("fd={} len={} buf={}", a[0], a[2], quote(&dynevent::ascii(&b, 40)))
            },
            19 | 20 | 295 | 296 => format!("fd={} iov=0x{:x} count={}", a[0], a[1], a[2]),
            242 => format!("ctx=0x{:x} nr={} iocbpp=0x{:x}", a[0], a[1], a[2]),
            17 | 18 | 40 | 187 | 221 | 277 | 326 => format!("fd={} offset/count=0x{:x} arg=0x{:x}", a[0], a[1], a[2]),
            9 | 10 | 11 | 25 => format!("addr=0x{:x} len=0x{:x} prot/flags=0x{:x} fd={}",
                a[0], a[1], a[2], a[4] as i64),
            12 => format!("break=0x{:x}", a[0]),
            41 => {
                let dom = if a[0] == 10 { "AF_INET6" } else if a[0] == 2 { "AF_INET" }
                    else { "AF_OTHER" };
                let typ = if (a[1] & 0xf) == 1 { "SOCK_STREAM" }
                    else if (a[1] & 0xf) == 2 { "SOCK_DGRAM" } else { "SOCK_OTHER" };
                format!("{} {} proto={}", dom, typ, a[2])
            },
            42 | 49 => format!("fd={} peer={} len={}", a[0], sockaddr(1, a[2]), a[2]),
            51 | 52 | 43 | 288 => format!("fd={} addr_ptr=0x{:x}", a[0], a[1]),
            50 => format!("fd={} backlog={}", a[0], a[1]),
            53 => format!("family={} type=0x{:x} sv=0x{:x}", a[0], a[1], a[2]),
            56 | 57 | 58 => format!("flags=0x{:x} stack=0x{:x}", a[0], a[1]),
            60 | 231 => format!("status={}", a[0]),
            62 => format!("pid={} sig={}", a[0], a[1]),
            217 => format!("fd={} buf=0x{:x} count={}", a[0], a[1], a[2]),
            202 => format!("uaddr=0x{:x} op={} val={}", a[0], a[1], a[2]),
            79 => format!("buf=0x{:x} size={}", a[0], a[1]),
            158 => format!("code={} addr=0x{:x}", a[0], a[1]),
            35 => format!("sec={} nsec={}", a[0], a[1] / 1_000_000_000),
            203 | 204 => format!("pid={} cpusetsize={} mask=0x{:x}", a[0], a[1], a[2]),
            232 | 281 => format!("epfd={} events=0x{:x} max={} timeout={}", a[0], a[1], a[2], a[3]),
            233 | 254 | 302 => format!("epfd={} op={} fd/arg=0x{:x}", a[0], a[1], a[2]),
            425 | 426 | 427 => format!("entries/flags=0x{:x} params=0x{:x}", a[0], a[1]),
            _ => format!("rdi=0x{:x} rsi=0x{:x} rdx=0x{:x} r10=0x{:x}",
                a[0], a[1], a[2], a[3]),
        }
    }

    /// Emit a packet event for socket payloads so --pcap / --gui see traffic,
    /// and record whatever protocol the payload dissects as.
    fn payload_event(story: &mut Story, pid: i32, nr: u64, a: &[u64; 6], ret: i64, tcp: bool) {
        if ret <= 0 { return; }
        let n = (ret as usize).min(4096);
        let buf = match nr { 44 | 45 | 1 | 0 => a[1], _ => return };
        let d = read_mem(pid, buf, n);
        if d.is_empty() { return; }
        if let Some(p) = dynfacts::protocol_of(&d) {
            story.protocol(&p);
            let mut e = Event::new(EvKind::Http, pid as u32, "protocol", &p);
            e.tag = "network".to_string();
            story.em.emit(e);
        }
        let seq = story.calls as u32 * 1000;
        let mut e = dynpcap::event_from_payload(pid as u32, "127.0.0.1:0", "0.0.0.0:0", tcp, &d, seq);
        e.tag = "network".to_string();
        story.em.emit(e);
    }

    pub fn trace(cmd: &[String], cfg: &CaptureConfig, story: &mut Story, split: &mut Front) -> i32 {
        let mut c = std::process::Command::new(&cmd[0]);
        c.args(&cmd[1..]);
        dynfront::child_no_ctrl_c(&mut c);
        // Default console layout: the target keeps the real console (upper
        // half) and stays interactive. Capture layouts pipe the streams.
        c.stdin(Stdio::piped());   // rvsite owns foreground input (:: orders)
        if !split.inherited() {
            c.stdout(Stdio::piped());
            c.stderr(Stdio::piped());
        }
        dyntrace::proxy_env(&mut c, cfg);
        unsafe {
            c.pre_exec(|| {
                if pt(TRACEME, 0, 0, 0) < 0 { return Err(io::Error::last_os_error()); }
                Ok(())
            });
        }
        let mut child = match c.spawn() {
            Ok(x) => x,
            Err(e) => { story.line(&format!("  cannot start '{}': {}", cmd[0], e)); return 4; }
        };
        split.attach_child(&mut child);
        let root = child.id() as i32;
        let mut status = 0i32;
        if unsafe { waitpid(root, &mut status, 0) } < 0 {
            story.line(&format!("  waitpid failed (errno {})", errno()));
            return 4;
        }
        unsafe { pt(SETOPTIONS, root, 0, OPTIONS); }
        story.line(&format!("== Target started (pid {}) ==", root));
        story.line("");
        for m in dyntrace::proc_maps(root as u32) {
            story.module(root as u32, &m);
        }
        story.line("== Loaded modules (/proc/<pid>/maps) ==");
        let mods: Vec<String> = story.em.events.iter()
            .filter(|e| e.kind == EvKind::Module)
            .map(|e| e.detail.clone()).collect();
        for m in &mods { story.line(&format!("  {}", m)); }
        story.line("  principle: each mapping is a VMA with permission bits; the kernel");
        story.line("  resolves the ELF interpreter and shared libraries into these ranges");
        story.line("  before the first instruction of main() executes.");
        story.line("");
        story.stage(root as u32, "1. Process creation / image replacement",
            "The kernel replaced this process image with the target ELF. PTRACE_TRACEME + PTRACE_SYSCALL make every following syscall raise a SIGTRAP|0x80 stop, where we read registers twice: once at entry (arguments) and once at exit (return value).");

        let mut procs: HashMap<i32, (bool, Option<([u64; 6], u64, String)>)> = HashMap::new();
        let mut fds: HashMap<(i32, u64), bool> = HashMap::new(); // (pid, fd) -> TCP?
        procs.insert(root, (false, None));
        unsafe { pt(SYSCALL, root, 0, 0); }
        let deadline = cfg.duration.map(|s| Instant::now() + Duration::from_secs(s));
        let mut code = 0;
        let mut truncated = false;
        loop {
            if dynfront::stop_requested() {
                for p in procs.keys() { unsafe { kill(*p, SIGKILL); } }
                break;
            }
            if let Some(d) = deadline {
                if Instant::now() >= d { for p in procs.keys() { unsafe { kill(*p, SIGKILL); } } }
            }
            if procs.is_empty() { break; }
            let mut st = 0i32;
            let pid = unsafe { waitpid(-1, &mut st, WALL | WNOHANG) };
            if pid <= 0 { thread::sleep(Duration::from_millis(2)); continue; }
            if wifexited(st) {
                procs.remove(&pid);
                if pid == root { code = wexitstatus(st); }
                continue;
            }
            if wifstopped(st) && pevent(st) == EV_EXIT {
                unsafe { pt(CONT, pid, 0, 0); }
                procs.remove(&pid);
                continue;
            }
            if !wifstopped(st) { continue; }
            let sig = wstopsig(st);
            let ev = pevent(st);
            if sig == (SIGTRAP | 0x80) {
                let r = match getregs(pid) { Some(x) => x, None => continue };
                let a = [r.r[14], r.r[13], r.r[12], r.r[7], r.r[9], r.r[8]];
                let nr = r.r[15];
                let entering = !procs.get(&pid).map(|x| x.0).unwrap_or(false);
                if let Some(v) = procs.get_mut(&pid) { v.0 = entering; }
                if entering {
                    let d = decode(pid, nr, &a);
                    if let Some(v) = procs.get_mut(&pid) { v.1 = Some((a, nr, d)); }
                } else {
                    let ret = r.r[10] as i64;
                    let pend = procs.get_mut(&pid).and_then(|v| v.1.take());
                    if let Some((args, snr, d)) = pend {
                        if story.calls >= MAX_CALLS {
                            truncated = true;
                            for p in procs.keys() { unsafe { kill(*p, SIGKILL); } }
                        }
                        if snr == 41 && ret >= 0 {
                            fds.insert((pid, ret as u64), (args[1] & 0xf) == 1);
                        }
                        story.call(pid as u32, snr, &d, ret);
                        if let Some(&tcp) = fds.get(&(pid, args[0])) {
                            payload_event(story, pid, snr, &args, ret, tcp);
                        }
                    }
                }
                unsafe { pt(SYSCALL, pid, 0, 0); }
            } else if ev == EV_FORK || ev == EV_VFORK || ev == EV_CLONE || ev == EV_EXEC {
                let mut msg: u64 = 0;
                unsafe { pt(GETEVENTMSG, pid, 0, &mut msg as *mut u64 as usize); }
                if ev != EV_EXEC && msg > 0 && msg < 1 << 30 {
                    let np = msg as i32;
                    if !procs.contains_key(&np) { procs.insert(np, (false, None)); }
                    story.note_event(np as u32, "clone",
                        &format!("new task {} from {} via {}", np, pid,
                            if ev == EV_CLONE { "clone" } else if ev == EV_FORK { "fork" } else { "vfork" }));
                }
                unsafe { pt(SYSCALL, pid, 0, 0); }
            } else {
                let s = if sig == SIGSTOP { 0 } else { sig };
                unsafe { pt(SYSCALL, pid, 0, s as usize); }
            }
            if truncated { break; }
        }
        if truncated { story.line(&format!("  narration capped at {} calls", MAX_CALLS)); }
        code
    }
}

// =========================================================================
// Portable fallback: run the target under a process monitor
// =========================================================================
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn trace(cmd: &[String], cfg: &CaptureConfig, story: &mut Story, split: &mut Front) -> i32 {
    use std::process::Stdio;
    use std::thread;
    let mut c = std::process::Command::new(&cmd[0]);
    c.args(&cmd[1..]);
    dynfront::child_no_ctrl_c(&mut c);
    // Default console layout: the target inherits stdin/stdout/stderr and
    // really runs in the upper half (GUI windows and prompts stay visible).
    // Capture layouts pipe stdout/stderr but keep stdin inherited, so input
    // still reaches the target directly.
    c.stdin(Stdio::piped());       // rvsite owns foreground input (:: orders)
    if !split.inherited() {
        c.stdout(Stdio::piped());
        c.stderr(Stdio::piped());
    }
    dyntrace::proxy_env(&mut c, cfg);
    let mut child = match c.spawn() {
        Ok(x) => x,
        Err(e) => { story.line(&format!("  cannot start '{}': {}", cmd[0], e)); return 4; }
    };
    split.attach_child(&mut child);
    let pid = child.id();
    story.line(&format!("== Target started (pid {}) ==", pid));
    story.line("");
    story.stage(pid, "3. Program activity",
        "The OS counts completed operations; the monitor below shows activity-aggregated updates, idle intervals stay silent.");
    story.note_event(pid, "observation",
        "non-ptrace host: process-level counters + module table + file diff + inferred network evidence");
    // Snapshot roots: the target's own folder (where a scraper writes results)
    // and the current working directory.
    let mut roots = Vec::new();
    if let Some(p) = std::path::Path::new(&cmd[0]).parent() {
        let pb = p.to_path_buf();
        if !roots.contains(&pb) { roots.push(pb); }
    }
    if let Ok(cwd) = std::env::current_dir() { if !roots.contains(&cwd) { roots.push(cwd); } }
    let mut rec = dynprobe::Recorder::new(pid, roots);
    let mut disp = dynprobe::DisplayThrottle::new();
    story.line("== Monitor (activity updates only; idle intervals silent) ==");
    let deadline = cfg.duration.map(|s| Instant::now() + Duration::from_secs(s));
    let mut seen_lines = 0usize;
    let mut alive = true;
    let mut code = 0;
    while alive {
        if dynfront::stop_requested() { alive = false; break; }
        // Decide liveness FIRST: never sample a dead / reused pid (that is
        // what produced the bogus "rss=20KB handles=-596" tail sample).
        match child.try_wait() {
            Ok(Some(st)) => { code = st.code().unwrap_or(0); alive = false; },
            Ok(None) => {},
            Err(_) => alive = false,
        }
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                let _ = child.kill();
                alive = false;
                story.line("  duration reached; stopping the monitor");
            }
        }
        if !alive { break; }
        // Feed target output (upper half) into the evidence parser.
        let tl: Vec<String> = { split.view().lock().unwrap().target.clone() };
        if tl.len() > seen_lines {
            for l in &tl[seen_lines..] { rec.note_target(l); }
            seen_lines = tl.len();
        }
        if let Some(d) = rec.tick() {
            // Full statistics stay exact at 250 ms granularity...
            story.stat(pid, "io", "io_read", d.r_ops, d.r_bytes);
            story.stat(pid, "io", "io_write", d.w_ops, d.w_bytes);
            story.stat(pid, "file", "file_control", d.o_ops, d.o_bytes);
            if d.cpu_user_ms > 0 || d.cpu_kernel_ms > 0 {
                story.stat(pid, "sched", "cpu_tick", 1, 0);
            }
            if d.handles != 0 || d.threads != 0 {
                story.stat(pid, "process", "object_delta", 1, 0);
            }
            // ...but the screen only sees merged, ~1 s activity updates.
            if let Some((_, line, why)) = disp.feed(&d) {
                story.line(&line);
                story.line(&format!("      why  : {}", why));
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    if let Some((_, line, why)) = disp.flush() {
        story.line(&line);
        story.line(&format!("      why  : {}", why));
    }
    // Drain the last target lines (reader threads may finish slightly later).
    let tl: Vec<String> = { split.view().lock().unwrap().target.clone() };
    for l in &tl[seen_lines..] { rec.note_target(l); }
    rec.finish();
    // Fold the observed evidence into the same summary the ptrace path uses,
    // keeping inferred network facts explicitly named "url_inferred".
    for u in &rec.out_ev.urls { story.endpoint(u); }
    for h in &rec.out_ev.http { story.protocol(h); }
    if !rec.out_ev.urls.is_empty() {
        story.stat(pid, "network", "url_inferred", rec.out_ev.urls.len() as u64,
            rec.out_ev.byte_counts.iter().sum::<u64>());
    }
    for c in &rec.changes { story.tag(&c.path); }
    for e in dynprobe::events(&rec) { story.em.emit(e); }
    for m in &rec.mods { story.module(pid, m); }
    for l in dynprobe::summary(&rec).lines() { story.line(l); }
    story.text_only("\n== Full observation report ==\n");
    story.text_only(&dynprobe::render(&rec));
    story.line("== End of process-level observation ==");
    code
}
