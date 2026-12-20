// dyntrace.rs -- dynamic debugger + packet capture engine (std only).
//
// Ideas absorbed from the tools named in the brief:
//   Radare2 / Ghidra : interactive debugger commands, breakpoints, maps, regs
//   Frida            : attach to a process, intercept API calls, list modules
//   Wireshark        : per-buffer dissection and a valid libpcap export
//   mitmproxy        : companion HTTP(S) proxy injected into the target env
//   dnSpy / JADX /   : the resulting runtime facts are joined to the existing
//   Apktool            static -A API / dependency / container scanners.
//
// No crates, no helper programs: ptrace, /proc, std::net and std::process.

use dynfacts;
use dynprobe;
use dynevent;
use dynpcap;
use dynreport;
use dynfront;
use dynsession;
use dynevent::{ascii, Event, EvKind};
use dynsession::Session;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Default, Clone)]
pub struct CaptureConfig {
    pub session: Option<Session>,
    pub pcap: Option<PathBuf>,
    pub json: Option<PathBuf>,
    pub output: Option<PathBuf>,
    pub link_static: Option<PathBuf>,
    pub duration: Option<u64>,
    pub quiet: bool,
    pub no_proxy: bool,
    // Shared foreground/background channel for all live modes.
    pub split: i8,
    pub copy_log: Option<PathBuf>,
    pub target_log: Option<PathBuf>,
    pub front: Option<Arc<Mutex<dynfront::Front>>>,
}

/// Collect, print, stream and persist events.
pub struct Emitter {
    pub events: Vec<Event>,
    pub session: Option<Session>,
    pub pending: Vec<Event>,
    pub base: u64,
    pub quiet: bool,
    pub seq: u64,
    pub last_push: Instant,
    pub meta: String,
    pub front: Option<Arc<Mutex<dynfront::Front>>>,
}

impl Emitter {
    pub fn new(cfg: &CaptureConfig) -> Emitter {
        let mut meta = String::new();
        if let Some(ref p) = cfg.link_static {
            match dynreport::static_profile(p) {
                Ok(pr) => {
                    meta = dynreport::profile_meta(&pr);
                    if let Some(ref s) = cfg.session {
                        for line in meta.lines() { let _ = dynsession::post_meta(s, line); }
                    }
                    let line = format!("rvsite: static -A profile linked: {} ({} APIs, {} dependencies)",
                        pr.path, pr.apis.len(), pr.deps.len());
                    if let Some(ref f) = cfg.front { f.lock().unwrap().monitor_line(&line); }
                    else { println!("{}", line); }
                },
                Err(e) => eprintln!("rvsite: static profile skipped: {}", e),
            }
        }
        Emitter { events: Vec::new(), session: cfg.session.clone(), pending: Vec::new(),
            base: dynevent::now_ms(), quiet: cfg.quiet, seq: 0,
            last_push: Instant::now(), meta: meta, front: cfg.front.clone() }
    }
    pub fn emit(&mut self, mut e: Event) {
        self.seq += 1;
        e.seq = self.seq;
        if !self.quiet {
            let line = e.line(self.base);
            if let Some(ref f) = self.front { f.lock().unwrap().monitor_line(&line); }
            else { println!("{}", line); }
        }
        self.pending.push(e.clone());
        self.events.push(e);
        if self.pending.len() >= 12 || self.last_push.elapsed() > Duration::from_millis(250) {
            self.flush();
        }
    }
    pub fn flush(&mut self) {
        if self.pending.is_empty() { return; }
        if let Some(ref s) = self.session {
            let _ = dynsession::post_events(s, &self.pending);
        }
        self.pending.clear();
        self.last_push = Instant::now();
    }
    /// One status line into whichever monitor channel is active.
    pub fn say(&self, s: &str) {
        if let Some(ref f) = self.front { f.lock().unwrap().monitor_line(s); }
        else { println!("{}", s); }
    }
    pub fn finish(&mut self, cfg: &CaptureConfig, label: &str) {
        self.flush();
        if let Some(ref p) = cfg.pcap {
            match dynpcap::write_pcap(p, &self.events) {
                Ok(n) => self.say(&format!("rvsite: pcap written to {} ({} packets)", p.display(), n)),
                Err(e) => eprintln!("rvsite: cannot write pcap: {}", e),
            }
        }
        if let Some(ref p) = cfg.json {
            if let Err(e) = dynevent::write_json(p, &self.events) {
                eprintln!("rvsite: cannot write event log: {}", e);
            } else { self.say(&format!("rvsite: event log written to {}", p.display())); }
        }
        let text = dynreport::render_report(&self.events, &self.meta);
        if let Some(ref p) = cfg.output {
            if let Err(e) = dynevent::write_text(p, &text) {
                eprintln!("rvsite: cannot write report: {}", e);
            } else { self.say(&format!("rvsite: dynamic report written to {}", p.display())); }
        }
        if !self.quiet {
            self.say(&format!("rvsite: {} finished: {} events ({} packets, {} API calls, {} modules)",
                label, self.events.len(),
                self.events.iter().filter(|e| e.kind == EvKind::Packet).count(),
                self.events.iter().filter(|e| e.kind == EvKind::Api).count(),
                self.events.iter().filter(|e| e.kind == EvKind::Module).count()));
        }
    }
}

/// Start a status pair for a capture/attach session (visible in the GUI).
pub fn status_start(em: &mut Emitter, name: &str, pid: u32, detail: &str) {
    let mut e = Event::new(EvKind::Status, pid, "capture", detail);
    e.name = name.to_string();
    em.emit(e);
}
pub fn status_stop(em: &mut Emitter, name: &str, pid: u32, detail: &str) {
    let mut e = Event::new(EvKind::Status, pid, "capture-stop", detail);
    e.name = name.to_string();
    em.emit(e);
}

/// Inject the companion proxy environment, so GUI applications launched from
/// the command line are captured exactly like command line programs.
pub fn proxy_env(cmd: &mut std::process::Command, cfg: &CaptureConfig) {
    if cfg.no_proxy { return; }
    if let Some(ref s) = cfg.session {
        let url = format!("http://127.0.0.1:{}", s.proxy);
        for k in &["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
            cmd.env(k, &url);
        }
        cmd.env("NO_PROXY", "127.0.0.1,localhost");
        cmd.env("no_proxy", "127.0.0.1,localhost");
    }
}

pub fn proc_maps(pid: u32) -> Vec<String> {
    let mut out = Vec::new();
    let p = format!("/proc/{}/maps", pid);
    if let Ok(s) = fs::read_to_string(&p) {
        for l in s.lines() {
            if let Some(i) = l.find('/') {
                let m = l[i..].trim().to_string();
                if !m.is_empty() && !out.contains(&m) { out.push(m); }
            }
        }
    }
    out
}

pub fn proc_threads(pid: u32) -> Vec<u32> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(format!("/proc/{}/task", pid)) {
        for e in rd.flatten() {
            if let Ok(v) = e.file_name().to_string_lossy().parse::<u32>() { out.push(v); }
        }
    }
    out.sort();
    out
}

pub fn emit_modules(em: &mut Emitter, pid: u32) {
    for m in proc_maps(pid) {
        let mut e = Event::new(EvKind::Module, pid, "module", &m);
        e.src = m.clone();
        em.emit(e);
    }
}

pub fn fmt_regs(r: &[u64; 27]) -> String {
    let n = ["r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8",
             "rax", "rcx", "rdx", "rsi", "rdi", "orig_rax", "rip", "cs", "eflags",
             "rsp", "ss", "fs_base", "gs_base", "ds", "es", "fs", "gs"];
    let mut s = String::new();
    for (i, k) in n.iter().enumerate() {
        s.push_str(&format!("  {:<9} 0x{:016x}", k, r[i]));
        if i % 3 == 2 { s.push('\n'); }
    }
    s
}

pub fn hexdump(d: &[u8], base: u64) -> String {
    let mut s = String::new();
    for (i, ch) in d.chunks(16).enumerate() {
        let a = base + (i * 16) as u64;
        let h: Vec<String> = ch.iter().map(|b| format!("{:02x}", b)).collect();
        s.push_str(&format!("  0x{:016x}  {:<47}  |{}|\n", a, h.join(" "), ascii(ch, 16)));
    }
    s
}

// =========================================================================
// Linux x86-64: full ptrace syscall interception + debugger
// =========================================================================
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux {
    fn status_say(cfg: &CaptureConfig, s: &str) {
        if let Some(ref f) = cfg.front { f.lock().unwrap().monitor_line(s); }
        else { println!("{}", s); }
    }

    use super::*;
    use std::os::unix::process::CommandExt;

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
    const POKEDATA: i32 = 5;
    const CONT: i32 = 7;
    const SINGLESTEP: i32 = 9;
    const GETREGS: i32 = 12;
    const SETREGS: i32 = 13;
    const ATTACH: i32 = 16;
    const DETACH: i32 = 17;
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
    const SIGTERM: i32 = 15;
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
        let v = unsafe { pt(GETREGS, pid, 0, &mut r as *mut Regs as usize) };
        if v < 0 { None } else { Some(r) }
    }
    fn setregs(pid: i32, r: &Regs) -> bool {
        unsafe { pt(SETREGS, pid, 0, r as *const Regs as usize) >= 0 }
    }
    fn peek(pid: i32, addr: u64) -> Option<u64> {
        unsafe {
            *__errno_location() = 0;
            let v = pt(PEEKDATA, pid, addr as usize, 0);
            if v == -1 && errno() != 0 { None } else { Some(v as u64) }
        }
    }
    fn read_mem(pid: i32, addr: u64, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len.min(65536));
        let mut o = 0usize;
        while o < len.min(65536) {
            match peek(pid, addr + o as u64) {
                Some(w) => {
                    let b = w.to_le_bytes();
                    let n = (len - o).min(8);
                    out.extend_from_slice(&b[..n]);
                    o += n;
                },
                None => break,
            }
        }
        out
    }
    fn read_cstr(pid: i32, addr: u64, max: usize) -> String {
        let d = read_mem(pid, addr, max.min(4096));
        let n = d.iter().position(|&c| c == 0).unwrap_or(d.len());
        String::from_utf8_lossy(&d[..n]).into_owned()
    }

    #[derive(Clone)]
    struct Fd { tcp: bool, local: String, remote: String }
    impl Fd {
        fn new(tcp: bool) -> Fd { Fd { tcp: tcp, local: "0.0.0.0:0".into(), remote: "0.0.0.0:0".into() } }
    }
    #[derive(Clone)]
    struct Pending {
        nr: u64, args: [u64; 6], buf: u64, len: usize,
        payload: Vec<u8>, sockaddr: Vec<u8>, fd: u64,
    }
    struct PState { in_syscall: bool, fds: HashMap<u64, Fd>, pending: Option<Pending>, name: String }

    /// All known syscalls come from the shared domain-knowledge table, so
    /// --capture / --debug / --gui cover the same set as --explain.
    fn nr_name(nr: u64) -> Option<&'static str> {
        let n = dynfacts::describe(nr).0;
        if n.is_empty() { None } else { Some(n) }
    }

    pub struct Trace {
        em: Emitter,
        procs: HashMap<i32, PState>,
        root: i32,
        seqno: u32,
        deadline: Option<Instant>,
        bps: HashMap<u64, u64>,
        cur: i32,
        stopped: bool,
        step_bp: Option<u64>,
        cmd_rx: Option<Receiver<String>>,
        resp_tx: Option<Sender<String>>,
        cfg: CaptureConfig,
    }

    impl Trace {
        fn new(cfg: &CaptureConfig, cmd_rx: Option<Receiver<String>>, resp_tx: Option<Sender<String>>) -> Trace {
            let deadline = cfg.duration.map(|s| Instant::now() + Duration::from_secs(s));
            Trace { em: Emitter::new(cfg), procs: HashMap::new(), root: 0, seqno: 1,
                deadline: deadline, bps: HashMap::new(), cur: 0, stopped: false,
                step_bp: None, cmd_rx: cmd_rx, resp_tx: resp_tx, cfg: cfg.clone() }
        }
        fn say(&self, s: String) {
            match self.resp_tx { Some(ref tx) => { let _ = tx.send(s); }, None => println!("{}", s) }
        }
        fn state(&mut self, pid: i32) -> &mut PState {
            self.procs.entry(pid).or_insert_with(|| PState {
                in_syscall: false, fds: HashMap::new(), pending: None, name: String::new() })
        }
        fn fd(&mut self, pid: i32, n: u64) -> Option<Fd> {
            self.state(pid).fds.get(&n).cloned()
        }
        fn sock_addr(&self, pid: i32, a: u64, len: u64) -> Vec<u8> {
            if a == 0 { return Vec::new(); }
            read_mem(pid, a, (len as usize).min(128).max(8))
        }
        /// Some syscalls pass socklen_t*, others a plain socklen_t value.
        fn len_at(&self, pid: i32, p: u64) -> u64 {
            let d = read_mem(pid, p, 8);
            if d.len() >= 4 {
                u32::from_le_bytes([d[0], d[1], d[2], d[3]]) as u64
            } else { 16 }
        }
        fn sockaddr_at(&self, pid: i32, addr: u64, lenptr: u64) -> Vec<u8> {
            let n = self.len_at(pid, lenptr);
            self.sock_addr(pid, addr, n.min(128))
        }
        fn endpoint(&self, d: &[u8]) -> String {
            match dynpcap::parse_sockaddr(d) {
                Some((_, ip, port)) => dynpcap::endpoint(&ip, port),
                None => "0.0.0.0:0".into(),
            }
        }
        fn api(&mut self, pid: i32, name: &str, ret: i64, detail: &str) {
            let mut e = Event::new(EvKind::Api, pid as u32, name,
                &format!("ret={} {}", ret, detail));
            e.tag = dynfacts::domain_by_name(name).to_string();
            self.em.emit(e);
        }
        fn packet(&mut self, pid: i32, src: &str, dst: &str, tcp: bool, payload: &[u8]) {
            if payload.is_empty() { return; }
            self.seqno += 1;
            let mut e = dynpcap::event_from_payload(pid as u32, src, dst, tcp, payload,
                self.seqno.wrapping_mul(1000));
            e.tag = "network".to_string();
            self.em.emit(e);
        }
        fn modules(&mut self, pid: i32) {
            let ms = proc_maps(pid as u32);
            for m in ms {
                let mut e = Event::new(EvKind::Module, pid as u32, "module", &m);
                e.tag = dynfacts::path_domain(&m).to_string();
                e.src = m;
                self.em.emit(e);
            }
        }
        fn resume(&mut self, pid: i32, sig: i32, syscall: bool) {
            unsafe {
                if syscall { pt(SYSCALL, pid, 0, sig as usize); }
                else { pt(CONT, pid, 0, sig as usize); }
            }
            self.stopped = false;
        }
        fn set_options(&self, pid: i32) {
            unsafe { pt(SETOPTIONS, pid, 0, OPTIONS); }
        }
        fn kill_all(&mut self) {
            for pid in self.procs.keys() { unsafe { kill(*pid, SIGKILL); } }
        }

        /// Called at every syscall enter/exit stop.
        fn syscall_stop(&mut self, pid: i32) {
            let r = match getregs(pid) { Some(x) => x, None => return };
            let regs = r.r;
            let nr = regs[15];
            let args = [regs[14], regs[13], regs[12], regs[7], regs[9], regs[8]];
            let entering = !self.state(pid).in_syscall;
            self.state(pid).in_syscall = entering;
            if entering { self.sys_enter(pid, nr, args); }
            else {
                let ret = regs[10] as i64;
                let pend = self.state(pid).pending.take();
                self.sys_exit(pid, nr, args, ret, pend);
            }
        }

        fn sys_enter(&mut self, pid: i32, nr: u64, a: [u64; 6]) {
            let mut p = Pending { nr: nr, args: a, buf: 0, len: 0,
                payload: Vec::new(), sockaddr: Vec::new(), fd: a[0] };
            match nr {
                44 | 46 => { // sendto / sendmsg
                    let (buf, len) = if nr == 44 { (a[1], a[2] as usize) }
                        else { self.msg_iov(pid, a[1]) };
                    p.buf = buf; p.len = len.min(65536);
                    p.payload = read_mem(pid, buf, p.len.min(4096));
                    if nr == 44 { p.sockaddr = self.sock_addr(pid, a[4], a[5]); }
                    else { p.sockaddr = self.msg_name(pid, a[1]); }
                },
                45 | 47 => { // recvfrom / recvmsg
                    let (buf, len) = if nr == 45 { (a[1], a[2] as usize) }
                        else { self.msg_iov(pid, a[1]) };
                    p.buf = buf; p.len = len.min(65536);
                    if nr == 47 { p.sockaddr = self.msg_name(pid, a[1]); }
                },
                1 | 0 => { // write / read (only interesting on socket fds)
                    if self.state(pid).fds.contains_key(&a[0]) {
                        p.buf = a[1]; p.len = (a[2] as usize).min(65536);
                        if nr == 1 { p.payload = read_mem(pid, p.buf, p.len.min(4096)); }
                    }
                },
                42 | 49 | 51 | 52 | 43 | 288 => { // connect/bind/getsockname/getpeername/accept*
                    p.sockaddr = if nr == 42 || nr == 49 {
                        self.sock_addr(pid, a[1], a[2])       // socklen_t value
                    } else {
                        self.sockaddr_at(pid, a[1], a[2])     // socklen_t*
                    };
                },
                2 | 59 | 257 | 89 | 267 | 262 | 4 | 6 | 21 | 80 | 83 | 84 | 85 |
                90 | 92 | 258 | 260 | 263 | 264 | 266 | 268 | 269 | 332 | 439 |
                322 | 319 => {
                    // Path-at-argument-0 and path-at-argument-1 (dirfd) families.
                    let ptr = match nr {
                        257 | 262 | 267 | 258 | 260 | 263 | 264 | 266 | 268 | 269 |
                        332 | 439 | 319 => a[1],
                        _ => a[0],
                    };
                    let s = read_cstr(pid, ptr, 1024);
                    if !s.is_empty() { p.payload = s.into_bytes(); }
                },
                16 | 54 | 55 | 203 | 204 | 425 | 426 | 427 => {
                    // Hardware / network / async-I/O control calls: record the
                    // request word so sys_exit can annotate them.
                    p.payload = format!("req=0x{:x} arg=0x{:x}", a[1], a[2]).into_bytes();
                },
                19 | 20 | 295 | 296 | 40 | 187 | 221 | 277 | 326 => {
                    // Vectored / positioned / spliced I/O: bounded buffer peek.
                    p.buf = a[1]; p.len = (a[2] as usize).min(65536);
                    p.payload = read_mem(pid, a[1], p.len.min(512));
                },
                _ => {}
            }
            self.state(pid).pending = Some(p);
        }

        fn msg_iov(&self, pid: i32, msg: u64) -> (u64, usize) {
            // struct msghdr on x86-64: name(8) namelen(8) iov(8) iovlen(8) ...
            let h = read_mem(pid, msg, 40);
            if h.len() < 32 { return (0, 0); }
            let p = |o: usize| u64::from_le_bytes([
                h[o], h[o + 1], h[o + 2], h[o + 3], h[o + 4], h[o + 5], h[o + 6], h[o + 7]]);
            let iov = p(16);
            let v = read_mem(pid, iov, 16);
            if v.len() < 16 { return (0, 0); }
            let base = u64::from_le_bytes([v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]]);
            let len = u64::from_le_bytes([v[8], v[9], v[10], v[11], v[12], v[13], v[14], v[15]]);
            (base, len as usize)
        }
        fn msg_name(&self, pid: i32, msg: u64) -> Vec<u8> {
            let h = read_mem(pid, msg, 24);
            if h.len() < 16 { return Vec::new(); }
            let p = |o: usize| u64::from_le_bytes([
                h[o], h[o + 1], h[o + 2], h[o + 3], h[o + 4], h[o + 5], h[o + 6], h[o + 7]]);
            self.sock_addr(pid, p(0), p(8))
        }

        fn sys_exit(&mut self, pid: i32, nr: u64, a: [u64; 6], ret: i64, pend: Option<Pending>) {
            let p = match pend { Some(x) => x, None => return };
            let name = nr_name(nr);
            let fdno = if nr == 43 || nr == 288 { ret as u64 } else { p.fd };
            match nr {
                41 => { // socket
                    if ret >= 0 {
                        let tcp = (a[1] & 0xf) == 1;
                        let mut fd = Fd::new(tcp);
                        if a[0] == 10 { fd.local = "[::]:0".into(); fd.remote = "[::]:0".into(); }
                        let dom = if a[0] == 10 { "AF_INET6" } else { "AF_INET" };
                        let typ = if tcp { "SOCK_STREAM" } else { "SOCK_DGRAM" };
                        self.api(pid, "socket", ret, &format!("{} {} -> fd {}", dom, typ, ret));
                        self.state(pid).fds.insert(ret as u64, fd);
                        let mut e = Event::new(EvKind::Note, pid as u32, "socket", &format!("fd={} {} {}", ret, dom, typ));
                        e.src = format!("fd:{}", ret);
                        self.em.emit(e);
                    }
                },
                42 | 49 | 51 | 52 => {
                    if ret >= 0 {
                        let sa = if nr == 42 || nr == 49 { p.sockaddr.clone() }
                            else { self.sockaddr_at(pid, a[1], a[2]) };
                        let ep = self.endpoint(&sa);
                        if nr == 42 || nr == 52 {
                            if let Some(f) = self.state(pid).fds.get_mut(&p.fd) { f.remote = ep.clone(); }
                        }
                        if nr == 49 || nr == 51 {
                            if let Some(f) = self.state(pid).fds.get_mut(&p.fd) { f.local = ep.clone(); }
                        }
                        self.api(pid, name.unwrap_or("?"), ret, &format!("fd={} {}", p.fd, ep));
                    }
                },
                43 | 288 => {
                    if ret >= 0 {
                        let ep = self.sockaddr_at(pid, a[1], a[2]);
                        let s = self.endpoint(&ep);
                        let parent = self.fd(pid, p.fd).unwrap_or_else(|| Fd::new(true));
                        let mut fd = Fd::new(parent.tcp);
                        fd.local = parent.local.clone(); fd.remote = s.clone();
                        self.state(pid).fds.insert(ret as u64, fd);
                        self.api(pid, name.unwrap_or("accept"), ret, &format!("fd={} peer={}", ret, s));
                    }
                },
                44 | 46 | 1 => {
                    // sendto / sendmsg / write on a socket
                    if let Some(f) = self.fd(pid, p.fd) {
                        let n = if ret > 0 { (ret as usize).min(p.payload.len()) } else { 0 };
                        let dst = if !p.sockaddr.is_empty() { self.endpoint(&p.sockaddr) }
                            else if f.remote != "0.0.0.0:0" { f.remote.clone() } else { "0.0.0.0:0".into() };
                        let src = if f.local != "0.0.0.0:0" { f.local.clone() } else { "127.0.0.1:0".into() };
                        self.api(pid, name.unwrap_or("send"), ret, &format!("fd={} {} -> {} ({} bytes)", p.fd, src, dst, n));
                        self.packet(pid, &src, &dst, f.tcp, &p.payload[..n]);
                    }
                },
                45 | 47 | 0 => {
                    // recvfrom / recvmsg / read on a socket
                    if let Some(f) = self.fd(pid, p.fd) {
                        let n = if ret > 0 { (ret as usize).min(p.len) } else { 0 };
                        let data = if n > 0 { read_mem(pid, p.buf, n.min(4096)) } else { Vec::new() };
                        let fresh = match nr {
                            45 => self.sockaddr_at(pid, a[4], a[5]),
                            47 => self.msg_name(pid, a[1]),
                            _ => Vec::new(),
                        };
                        let src = if !fresh.is_empty() { self.endpoint(&fresh) }
                            else if !p.sockaddr.is_empty() { self.endpoint(&p.sockaddr) }
                            else if f.remote != "0.0.0.0:0" { f.remote.clone() } else { "0.0.0.0:0".into() };
                        let dst = if f.local != "0.0.0.0:0" { f.local.clone() } else { "127.0.0.1:0".into() };
                        self.api(pid, name.unwrap_or("recv"), ret, &format!("fd={} {} <- {} ({} bytes)", p.fd, dst, src, n));
                        self.packet(pid, &src, &dst, f.tcp, &data);
                    }
                },
                50 | 3 | 9 | 10 | 60 | 231 => {
                    if let Some(n) = name { self.api(pid, n, ret, &format!("arg0=0x{:x}", a[0])); }
                },
                2 | 257 | 59 | 89 | 267 | 262 | 4 | 6 | 21 | 80 | 83 | 84 | 85 |
                90 | 92 | 258 | 260 | 263 | 264 | 266 | 268 | 269 | 332 | 439 |
                322 | 319 => {
                    let s = String::from_utf8_lossy(&p.payload).into_owned();
                    if !s.is_empty() {
                        let dom = dynfacts::path_domain(&s);
                        let low = s.to_ascii_lowercase();
                        let is_mod = low.ends_with(".so") || low.contains(".so.") ||
                            low.ends_with(".dll") || low.ends_with(".dylib") ||
                            low.ends_with(".jar") || low.ends_with(".dex") || low.ends_with(".apk");
                        if is_mod {
                            let mut e = Event::new(EvKind::Module, pid as u32, "dlopen", &s);
                            e.tag = dom.to_string();
                            e.src = s.clone();
                            self.em.emit(e);
                        }
                        let mut fe = Event::new(EvKind::File, pid as u32, name.unwrap_or("open"), &s);
                        fe.src = s.clone();
                        fe.tag = dom.to_string();
                        self.em.emit(fe);
                        if nr == 59 {
                            let mut pe = Event::new(EvKind::Process, pid as u32, "execve", &s);
                            pe.src = s.clone();
                            self.state(pid).name = s.clone();
                            self.em.emit(pe);
                        }
                        self.api(pid, name.unwrap_or("open"), ret, &s);
                    }
                },
                19 | 20 | 295 | 296 | 40 | 187 | 221 | 277 | 326 => {
                    // Vectored / async / splice I/O: dissect whatever crosses.
                    if let Some(n) = name {
                        self.api(pid, n, ret, &format!("fd={} bytes={} buf=0x{:x}", p.fd, ret, p.buf));
                        if let Some(info) = dynfacts::protocol_of(&p.payload) {
                            let mut e = Event::new(EvKind::Http, pid as u32, "protocol", &info);
                            e.tag = "network".to_string();
                            self.em.emit(e);
                        }
                    }
                },
                _ => {
                    // Any other known syscall still becomes a tagged event.
                    if let Some(n) = name {
                        let extra = if !p.payload.is_empty() && p.payload.len() < 128 &&
                            p.payload.iter().all(|&b| b >= 0x20 && b < 0x7f) {
                            format!(" {}", String::from_utf8_lossy(&p.payload))
                        } else { String::new() };
                        self.api(pid, n, ret, &format!("arg0=0x{:x}{}", a[0], extra));
                        if nr == 16 {
                            if let Some(note) = dynfacts::ioctl_note(a[1]) {
                                let mut e = Event::new(EvKind::Note, pid as u32, "ioctl", note);
                                e.tag = "hardware".to_string();
                                self.em.emit(e);
                            }
                        }
                        let s = String::from_utf8_lossy(&p.payload).into_owned();
                        if s.starts_with('/') {
                            let mut fe = Event::new(EvKind::File, pid as u32, n, &s);
                            fe.src = s.clone();
                            fe.tag = dynfacts::path_domain(&s).to_string();
                            self.em.emit(fe);
                        }
                    }
                }
            }
            if nr == 3 { self.state(pid).fds.remove(&p.fd); }
            let _ = fdno;
        }

        /// Interactive debugger command (Radare2 style).
        fn command(&mut self, line: &str) -> bool {
            let parts: Vec<&str> = line.trim().split_whitespace().collect();
            if parts.is_empty() { return true; }
            let c = parts[0].to_ascii_lowercase();
            match c.as_str() {
                "help" | "?" => self.say(vec![
                    "debugger commands:",
                    "  regs                 dump registers of the stopped thread",
                    "  px <addr> [len]      hexdump process memory",
                    "  bp <addr>            set software breakpoint (int3)",
                    "  bl                   list breakpoints",
                    "  bc <n>               clear breakpoint n",
                    "  step                 single step",
                    "  cont                 continue (syscall tracing stays on)",
                    "  maps                 list loaded modules (/proc/pid/maps)",
                    "  threads              list thread ids",
                    "  packets / apis / deps / status   runtime summaries",
                    "  detach / quit        restore breakpoints and detach",
                    "  kill                 terminate the target",
                ].join("\n")),
                "regs" => {
                    if !self.stopped { self.say("target is running".into()); }
                    else if let Some(r) = getregs(self.cur) { self.say(fmt_regs(&r.r)); }
                    else { self.say("cannot read registers".into()); }
                },
                "px" => {
                    let addr = parts.get(1).and_then(|x| parse_num(x));
                    let len = parts.get(2).and_then(|x| x.parse::<usize>().ok()).unwrap_or(128).min(4096);
                    match addr {
                        Some(a) => self.say(hexdump(&read_mem(self.cur, a, len), a)),
                        _ => self.say("usage: px <addr> [len] (hex or decimal)".into()),
                    }
                },
                "bp" => {
                    match parts.get(1).and_then(|x| parse_num(x)) {
                        Some(a) => {
                            if !self.stopped { self.say("stop the target before setting a breakpoint".into()); }
                            else if let Some(w) = peek(self.cur, a) {
                                let patched = (w & !0xff) | 0xcc;
                                if unsafe { pt(POKEDATA, self.cur, a as usize, patched as usize) } >= 0 {
                                    self.bps.insert(a, w);
                                    self.say(format!("breakpoint {} at 0x{:x}", self.bps.len(), a));
                                    let mut e = Event::new(EvKind::Breakpoint, self.cur as u32, "bp-set",
                                        &format!("breakpoint set at 0x{:x}", a));
                                    e.src = format!("0x{:x}", a);
                                    self.em.emit(e);
                                } else { self.say("cannot write breakpoint".into()); }
                            } else { self.say("address not readable".into()); }
                        },
                        None => self.say("usage: bp <addr>".into()),
                    }
                },
                "bl" => {
                    let mut v: Vec<u64> = self.bps.keys().cloned().collect(); v.sort();
                    let s: Vec<String> = v.iter().enumerate().map(|(i, a)| format!("  {}  0x{:x}", i, a)).collect();
                    self.say(if s.is_empty() { "no breakpoints".into() } else { s.join("\n") });
                },
                "bc" => {
                    let i = parts.get(1).and_then(|x| x.parse::<usize>().ok()).unwrap_or(0);
                    let mut v: Vec<u64> = self.bps.keys().cloned().collect(); v.sort();
                    if let Some(a) = v.get(i) {
                        if let Some(w) = self.bps.remove(a) {
                            unsafe { pt(POKEDATA, self.cur, *a as usize, w as usize); }
                            self.say(format!("breakpoint {} cleared", i));
                        }
                    } else { self.say("no such breakpoint".into()); }
                },
                "step" => {
                    if !self.stopped { self.say("target is already running".into()); }
                    else { unsafe { pt(SINGLESTEP, self.cur, 0, 0); } self.stopped = false; }
                },
                "cont" => {
                    if self.stopped {
                        if let Some(a) = self.step_bp.take() {
                            // step over the restored instruction, then re-arm
                            unsafe { pt(SINGLESTEP, self.cur, 0, 0); }
                            self.step_bp = Some(a);
                        } else { self.resume(self.cur, 0, true); }
                        self.stopped = false;
                        self.say("continuing".into());
                    } else { self.say("target is already running".into()); }
                },
                "maps" => {
                    let v = proc_maps(self.cur as u32);
                    self.say(if v.is_empty() { "(no maps)".into() } else { v.join("\n") });
                },
                "threads" => {
                    let v: Vec<String> = proc_threads(self.cur as u32).iter().map(|x| x.to_string()).collect();
                    self.say(format!("threads: {}", v.join(", ")));
                },
                "packets" => {
                    let pk: Vec<String> = self.em.events.iter().filter(|e| e.kind == EvKind::Packet)
                        .map(|e| e.line(self.em.base)).collect();
                    self.say(if pk.is_empty() { "no packets yet".into() } else { pk.join("\n") });
                },
                "apis" => {
                    let mut m: BTreeMap<String, usize> = BTreeMap::new();
                    for e in &self.em.events { if e.kind == EvKind::Api { *m.entry(e.name.clone()).or_insert(0) += 1; } }
                    let mut v: Vec<String> = m.iter().map(|(k, n)| format!("  {:<20} {}", k, n)).collect();
                    v.sort();
                    self.say(if v.is_empty() { "no API calls yet".into() } else { v.join("\n") });
                },
                "deps" => {
                    let mut v = Vec::new();
                    for e in &self.em.events {
                        if e.kind == EvKind::Module || e.kind == EvKind::File {
                            let s = if !e.src.is_empty() { e.src.clone() } else { e.detail.clone() };
                            if !v.contains(&s) { v.push(s); }
                        }
                    }
                    self.say(if v.is_empty() { "no dependencies yet".into() } else { v.join("\n") });
                },
                "status" => self.say(format!("pid={} stopped={} procs={} events={} breakpoints={}",
                    self.cur, self.stopped, self.procs.len(), self.em.events.len(), self.bps.len())),
                "kill" => { self.kill_all(); return false; },
                "detach" | "quit" | "q" => {
                    self.detach_all();
                    self.say("detached".into());
                    return false;
                },
                _ => self.say(format!("unknown command '{}' (try help)", c)),
            }
            true
        }

        fn detach_all(&mut self) {
            let addrs: Vec<u64> = self.bps.keys().cloned().collect();
            for a in addrs {
                if let Some(w) = self.bps.get(&a) {
                    unsafe { pt(POKEDATA, self.cur, a as usize, *w as usize); }
                }
            }
            self.bps.clear();
            for pid in self.procs.keys() { unsafe { pt(DETACH, *pid, 0, 0); } }
        }

        /// Main ptrace event loop. Returns when the target tree is gone.
        fn run_loop(&mut self, root: i32, debug: bool, label: &str) -> i32 {
            self.root = root;
            self.cur = root;
            self.procs.insert(root, PState { in_syscall: false, fds: HashMap::new(),
                pending: None, name: label.to_string() });
            self.em.emit(Event::new(EvKind::Status, root as u32, "capture",
                &format!("{} started: {}", label, label)));
            self.modules(root);
            self.set_options(root);
            if debug { self.stopped = true; self.say("target stopped at entry; type help for commands".into()); }
            else { self.resume(root, 0, true); }
            let mut code = 0;
            loop {
                if dynfront::stop_requested() { self.kill_all(); break; }
                if let Some(d) = self.deadline {
                    if Instant::now() >= d { self.kill_all(); }
                }
                self.poll_commands();
                if self.procs.is_empty() { break; }
                let mut status = 0i32;
                let pid = unsafe { waitpid(-1, &mut status, WALL | WNOHANG) };
                if pid <= 0 {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                }
                if wifexited(status) {
                    self.procs.remove(&pid);
                    if pid == root { code = wexitstatus(status); }
                    continue;
                }
                if wifstopped(status) && pevent(status) == EV_EXIT {
                    unsafe { pt(CONT, pid, 0, 0); }
                    self.procs.remove(&pid);
                    if pid == root { code = 0; }
                    continue;
                }
                if !wifstopped(status) { continue; }
                let sig = wstopsig(status);
                let ev = pevent(status);
                self.cur = pid;
                if sig == (SIGTRAP | 0x80) {
                    self.syscall_stop(pid);
                    if !self.stopped { self.resume(pid, 0, true); }
                } else if ev == EV_FORK || ev == EV_VFORK || ev == EV_CLONE || ev == EV_EXEC {
                    let mut msg: u64 = 0;
                    unsafe { pt(GETEVENTMSG, pid, 0, &mut msg as *mut u64 as usize); }
                    if ev == EV_EXEC {
                        self.state(pid).fds.clear();
                        self.state(pid).pending = None;
                        self.state(pid).in_syscall = false;
                        let mut e = Event::new(EvKind::Process, pid as u32, "exec", "image replaced");
                        e.src = pid.to_string();
                        self.em.emit(e);
                        self.modules(pid);
                        self.set_options(pid);
                    } else if msg > 0 && msg < 1 << 30 {
                        let np = msg as i32;
                        let inherit = self.state(pid).fds.clone();
                        self.procs.insert(np, PState { in_syscall: false, fds: inherit,
                            pending: None, name: format!("child of {}", pid) });
                        let mut e = Event::new(EvKind::Process, np as u32, "fork",
                            &format!("new thread/process {} from {}", np, pid));
                        e.src = pid.to_string(); e.dst = np.to_string();
                        self.em.emit(e);
                    }
                    self.resume(pid, 0, true);
                } else if sig == SIGTRAP {
                    // breakpoint hit, single-step completion, or initial exec stop
                    let r = getregs(pid);
                    let rip = r.map(|x| x.r[16]).unwrap_or(0);
                    if let Some(a) = self.step_bp.take() {
                        if let Some(w) = self.bps.get(&a) {
                            let patched = (w & !0xff) | 0xcc;
                            unsafe { pt(POKEDATA, pid, a as usize, patched as usize); }
                        }
                        self.resume(pid, 0, true);
                        continue;
                    }
                    let hit = rip > 0 && self.bps.contains_key(&(rip - 1));
                    if hit {
                        let a = rip - 1;
                        if let Some(w) = self.bps.get(&a) {
                            unsafe { pt(POKEDATA, pid, a as usize, *w as usize); }
                        }
                        if let Some(mut x) = getregs(pid) { x.r[16] = a; setregs(pid, &x); }
                        let mut e = Event::new(EvKind::Breakpoint, pid as u32, "bp-hit",
                            &format!("hit breakpoint at 0x{:x}", a));
                        e.src = format!("0x{:x}", a);
                        self.em.emit(e);
                        self.stopped = true;
                        self.step_bp = Some(a);
                        self.say(format!("breakpoint hit at 0x{:x} (type cont to step over)", a));
                    } else if debug && !self.stopped {
                        self.stopped = true;
                        self.say("target stopped (SIGTRAP)".into());
                    } else {
                        self.resume(pid, 0, true);
                    }
                } else {
                    // deliver real signals, swallow our own SIGSTOP
                    let s = if sig == SIGSTOP { 0 } else { sig };
                    self.resume(pid, s, true);
                }
            }
            self.em.emit(Event::new(EvKind::Status, root as u32, "capture-stop",
                &format!("{} exited with {}", label, code)));
            self.em.finish(&self.cfg, label);
            code
        }

        fn poll_commands(&mut self) {
            let mut lines = Vec::new();
            if let Some(ref rx) = self.cmd_rx {
                while let Ok(l) = rx.try_recv() { lines.push(l); }
            }
            for l in lines {
                if !self.command(&l) { self.procs.clear(); return; }
            }
        }
    }

    fn parse_num(s: &str) -> Option<u64> {
        let t = s.trim().trim_start_matches("0x").trim_start_matches("0X");
        u64::from_str_radix(t, 16).ok().or_else(|| s.parse::<u64>().ok())
    }

    fn spawn_traced(cmd: &[String], cfg: &CaptureConfig, debug: bool) -> Result<i32, String> {
        if cmd.is_empty() { return Err("missing target command".into()); }
        let mut c = std::process::Command::new(&cmd[0]);
        c.args(&cmd[1..]);
        dynfront::child_no_ctrl_c(&mut c);
        proxy_env(&mut c, cfg);
        let inherit = cfg.front.as_ref().map(|s| s.lock().unwrap().inherited()).unwrap_or(true);
        // stdin is always piped: rvsite owns the console input, forwards
        // normal lines and consumes :: orders itself.
        if cfg.front.is_some() { c.stdin(std::process::Stdio::piped()); }
        else if debug { c.stdin(std::process::Stdio::null()); }
        if !inherit {
            c.stdout(std::process::Stdio::piped());
            c.stderr(std::process::Stdio::piped());
        }
        unsafe {
            c.pre_exec(|| {
                if pt(TRACEME, 0, 0, 0) < 0 { return Err(io::Error::last_os_error()); }
                Ok(())
            });
        }
        let mut child = c.spawn().map_err(|e| format!("cannot start '{}': {}", cmd[0], e))?;
        if let Some(ref sp) = cfg.front { sp.lock().unwrap().attach_child(&mut child); }
        let pid = child.id() as i32;
        // Wait for the exec SIGTRAP and put the child into syscall tracing.
        let mut st = 0i32;
        let r = unsafe { waitpid(pid, &mut st, 0) };
        if r < 0 { return Err(format!("waitpid failed: {}", errno())); }
        unsafe { pt(SETOPTIONS, pid, 0, OPTIONS); }
        Ok(pid)
    }

    pub fn capture_command(cmd: &[String], cfg: &CaptureConfig) -> i32 {
        match spawn_traced(cmd, cfg, false) {
            Ok(pid) => {
                status_say(cfg, &format!("rvsite: tracing '{}' (pid {})", cmd.join(" "), pid));
                let mut t = Trace::new(cfg, None, None);
                t.run_loop(pid, false, "capture")
            },
            Err(e) => { eprintln!("rvsite: {}", e); 4 }
        }
    }

    pub fn capture_pid(pid: u32, cfg: &CaptureConfig) -> i32 {
        let p = pid as i32;
        if unsafe { pt(ATTACH, p, 0, 0) } < 0 {
            eprintln!("rvsite: cannot attach to pid {} (errno {}); launch the program with --capture instead", pid, errno());
            return 4;
        }
        let mut st = 0i32;
        unsafe { waitpid(p, &mut st, 0); }
        unsafe { pt(SETOPTIONS, p, 0, OPTIONS); }
        status_say(cfg, &format!("rvsite: attached to pid {}", pid));
        let mut t = Trace::new(cfg, None, None);
        t.run_loop(p, false, &format!("pid:{}", pid))
    }

    pub fn debug_command(cmd: &[String], cfg: &CaptureConfig,
                         rx: Receiver<String>, tx: Sender<String>) -> i32 {
        match spawn_traced(cmd, cfg, true) {
            Ok(pid) => {
                status_say(cfg, &format!("rvsite: debugger tracing '{}' (pid {})", cmd.join(" "), pid));
                let mut t = Trace::new(cfg, Some(rx), Some(tx));
                t.run_loop(pid, true, "debug")
            },
            Err(e) => { eprintln!("rvsite: {}", e); 4 }
        }
    }

    pub fn debug_pid(pid: u32, cfg: &CaptureConfig,
                     rx: Receiver<String>, tx: Sender<String>) -> i32 {
        let p = pid as i32;
        if unsafe { pt(ATTACH, p, 0, 0) } < 0 {
            eprintln!("rvsite: cannot attach to pid {} (errno {})", pid, errno());
            return 4;
        }
        let mut st = 0i32;
        unsafe { waitpid(p, &mut st, 0); }
        unsafe { pt(SETOPTIONS, p, 0, OPTIONS); }
        let mut t = Trace::new(cfg, Some(rx), Some(tx));
        t.run_loop(p, true, &format!("pid:{}", pid))
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use self::linux::{capture_command, capture_pid, debug_command, debug_pid};

// =========================================================================
// Portable fallback: process monitor + proxy (no ptrace on this target)
// =========================================================================
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
mod fallback {
    use super::*;

    /// Print / route one line of monitor text to the shared lower half.
    fn say_monitor(cfg: &CaptureConfig, s: &str) {
        if let Some(ref sp) = cfg.front { sp.lock().unwrap().monitor_line(s); }
        else if !cfg.quiet { println!("{}", s); }
    }

    /// Emit measured counter deltas as the same tagged events the ptrace
    /// tracer emits, so --json / --dyn-report / --gui are all upgraded too.
    fn emit_delta(em: &mut Emitter, pid: u32, d: &dynprobe::Delta, n: usize) {
        let mut mk = |name: &str, tag: &str, detail: String, bytes: usize| {
            let mut x = Event::new(EvKind::Api, pid, name, &detail);
            x.tag = tag.to_string(); x.bytes = bytes;
            em.emit(x);
        };
        if d.r_ops > 0 || d.r_bytes > 0 {
            mk("io_read", "io", format!("ops={} bytes={} (OS read counter delta)", d.r_ops, d.r_bytes), d.r_bytes as usize);
        }
        if d.w_ops > 0 || d.w_bytes > 0 {
            mk("io_write", "io", format!("ops={} bytes={} (OS write counter delta)", d.w_ops, d.w_bytes), d.w_bytes as usize);
        }
        if d.o_ops > 0 || d.o_bytes > 0 {
            mk("file_control", "file", format!("ops={} bytes={} (OS other-op counter delta)", d.o_ops, d.o_bytes), d.o_bytes as usize);
        }
        if d.cpu_user_ms > 0 || d.cpu_kernel_ms > 0 {
            mk("cpu_tick", "sched", format!("user={}ms kernel={}ms", d.cpu_user_ms, d.cpu_kernel_ms), 0);
        }
        if n % 10 == 0 {
            let mut x = Event::new(EvKind::Note, pid, "counter_sample", &dynprobe::delta_line(d, n));
            x.tag = "system".to_string();
            em.emit(x);
        }
    }

    fn monitor(pid: u32, cfg: &CaptureConfig, label: &str, mut child: Option<&mut std::process::Child>) -> i32 {
        let mut cfg2 = cfg.clone();
        cfg2.quiet = true;   // monitor text goes through the view, not raw stdout
        let mut em = Emitter::new(&cfg2);
        status_start(&mut em, "capture", pid, label);
        let mut e = Event::new(EvKind::Note, pid, "observation",
            "non-ptrace host: OS per-process counters + module table + file diff + inferred network evidence");
        e.tag = "process".to_string();
        em.emit(e);
        let mut roots = Vec::new();
        if let Ok(cwd) = std::env::current_dir() { roots.push(cwd); }
        let mut rec = dynprobe::Recorder::new(pid, roots);
        let mut disp = dynprobe::DisplayThrottle::new();
        say_monitor(cfg, "== Monitor (activity updates only; idle intervals silent) ==");
        let deadline = cfg.duration.map(|s| Instant::now() + Duration::from_secs(s));
        let mut alive = true;
        let mut code = 0;
        // Collect the upper-half lines as evidence too.
        let mut seen_lines = 0usize;
        while alive {
            if dynfront::stop_requested() { alive = false; break; }
            // Liveness first: never sample a dead / reused pid.
            match child {
                Some(ref mut c) => match c.try_wait() {
                    Ok(Some(st)) => { code = st.code().unwrap_or(0); alive = false; },
                    Ok(None) => {},
                    Err(_) => alive = false,
                },
                None => alive = dynprobe::alive(pid),
            }
            if let Some(d) = deadline { if Instant::now() >= d {
                if let Some(ref mut c) = child { let _ = c.kill(); }
                #[cfg(unix)] { unsafe { libc_kill(pid as i32, 9); } }
                alive = false;
                say_monitor(cfg, "  duration reached; stopping the monitor");
            } }
            if !alive { break; }
            if let Some(ref sp) = cfg.front {
                let v = sp.lock().unwrap().view();
                let tl: Vec<String> = { v.lock().unwrap().target.clone() };
                if tl.len() > seen_lines {
                    for l in &tl[seen_lines..] { rec.note_target(l); }
                    seen_lines = tl.len();
                }
            }
            if let Some(d) = rec.tick() {
                let n = rec.deltas.len();
                emit_delta(&mut em, pid, &d, n);
                if let Some((_, line, why)) = disp.feed(&d) {
                    say_monitor(cfg, &line);
                    say_monitor(cfg, &format!("      why  : {}", why));
                }
            }
            thread::sleep(Duration::from_millis(250));
        }
        if let Some((_, line, why)) = disp.flush() {
            say_monitor(cfg, &line);
            say_monitor(cfg, &format!("      why  : {}", why));
        }
        rec.finish();
        for ev in dynprobe::events(&rec) { em.emit(ev); }
        for l in dynprobe::summary(&rec).lines() { say_monitor(cfg, l); }
        status_stop(&mut em, "capture-stop", pid, label);
        em.finish(&cfg2, label);
        if let Some(ref p) = cfg.output {
            use std::io::Write;
            if let Ok(mut f) = fs::OpenOptions::new().append(true).open(p) {
                let _ = writeln!(f, "\n== Full observation report ==\n{}", dynprobe::render(&rec));
            }
        }
        code
    }
    #[cfg(unix)]
    extern "C" { fn kill(pid: i32, sig: i32) -> i32; }
    #[cfg(unix)]
    unsafe fn libc_kill(pid: i32, sig: i32) { kill(pid, sig); }
    pub fn capture_command(cmd: &[String], cfg: &CaptureConfig) -> i32 {
        if cmd.is_empty() { eprintln!("rvsite: missing target command"); return 4; }
        let mut c = std::process::Command::new(&cmd[0]);
        c.args(&cmd[1..]);
        dynfront::child_no_ctrl_c(&mut c);
        let inherit = cfg.front.as_ref().map(|s| s.lock().unwrap().inherited()).unwrap_or(true);
        if cfg.front.is_some() { c.stdin(std::process::Stdio::piped()); }
        if !inherit {
            c.stdout(std::process::Stdio::piped());
            c.stderr(std::process::Stdio::piped());
        }
        proxy_env(&mut c, cfg);
        match c.spawn() {
            Ok(mut ch) => {
                if let Some(ref sp) = cfg.front { sp.lock().unwrap().attach_child(&mut ch); }
                monitor(ch.id(), cfg, &cmd.join(" "), Some(&mut ch))
            },
            Err(e) => { eprintln!("rvsite: cannot start '{}': {}", cmd[0], e); 4 }
        }
    }
    pub fn capture_pid(pid: u32, cfg: &CaptureConfig) -> i32 {
        monitor(pid, cfg, &format!("pid:{}", pid), None)
    }
    pub fn debug_command(cmd: &[String], cfg: &CaptureConfig,
                         _rx: Receiver<String>, tx: Sender<String>) -> i32 {
        let _ = tx.send("interactive debugger requires Linux x86-64 ptrace; running the measured process monitor".into());
        capture_command(cmd, cfg)
    }
    pub fn debug_pid(pid: u32, cfg: &CaptureConfig,
                     _rx: Receiver<String>, tx: Sender<String>) -> i32 {
        let _ = tx.send("interactive debugger requires Linux x86-64 ptrace; running the measured process monitor".into());
        capture_pid(pid, cfg)
    }
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub use self::fallback::{capture_command, capture_pid, debug_command, debug_pid};

/// Run an interactive debugger session. Orders arrive from the foreground
/// :: channel (::dbg TEXT); responses go into the background monitor log.
pub fn interactive_debug(cmd: &[String], cfg: &CaptureConfig) -> i32 {
    let (cmd_tx, cmd_rx) = std::sync::mpsc::channel::<String>();
    let (resp_tx, resp_rx) = std::sync::mpsc::channel::<String>();
    if let Some(ref f) = cfg.front { f.lock().unwrap().set_debug_tx(cmd_tx); }
    let sink = cfg.front.clone();
    let printer = thread::spawn(move || {
        for r in resp_rx {
            if let Some(ref f) = sink { f.lock().unwrap().monitor_line(&r); }
            else { println!("{}", r); }
        }
    });
    let code = debug_command(cmd, cfg, cmd_rx, resp_tx);
    let _ = printer.join();
    code
}

pub fn interactive_debug_pid(pid: u32, cfg: &CaptureConfig) -> i32 {
    let (cmd_tx, cmd_rx) = std::sync::mpsc::channel::<String>();
    let (resp_tx, resp_rx) = std::sync::mpsc::channel::<String>();
    if let Some(ref f) = cfg.front { f.lock().unwrap().set_debug_tx(cmd_tx); }
    let sink = cfg.front.clone();
    let printer = thread::spawn(move || {
        for r in resp_rx {
            if let Some(ref f) = sink { f.lock().unwrap().monitor_line(&r); }
            else { println!("{}", r); }
        }
    });
    let code = debug_pid(pid, cfg, cmd_rx, resp_tx);
    let _ = printer.join();
    code
}

/// Helper used by --dyn-report: fetch events and meta from a live GUI.
pub fn session_events(s: &Session) -> Option<(Vec<Event>, String)> {
    let evs = dynsession::fetch_events(s, 0);
    let meta = dynsession::fetch_status(s)
        .and_then(|j| extract_meta(&j)).unwrap_or_default();
    Some((evs, meta))
}

fn extract_meta(status_json: &str) -> Option<String> {
    let p = "\"meta\":\"";
    let i = status_json.find(p)?;
    let rest = &status_json[i + p.len()..];
    let mut out = String::new();
    let mut it = rest.chars();
    while let Some(c) = it.next() {
        if c == '"' { break; }
        if c == '\\' { match it.next() { Some('n') => out.push('\n'), Some(x) => out.push(x), None => break } }
        else { out.push(c); }
    }
    Some(out)
}
