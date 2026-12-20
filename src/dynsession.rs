// dynsession.rs -- live GUI server, session discovery and CLI <-> GUI IPC.
//
// The whole interface is embedded with include_str! at compile time: the
// shipped binary is still one self-contained executable with no data files,
// no web framework and no external crates. std::net serves HTTP/1.0 on
// 127.0.0.1 only; the CLI capture process discovers the session through a
// small file in the system temp directory and pushes events over loopback.

use dynevent;
use dynpcap;
use dynreport;
use dynevent::{Event, EventStore, EvKind};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, Shutdown};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const DEFAULT_PORT: u16 = 17860;

pub const GUI_HTML: &str = include_str!("dyn_gui.html");

#[derive(Clone, Debug)]
pub struct Session {
    pub port: u16,
    pub proxy: u16,
    pub pid: u32,
    pub token: String,
    pub started: u64,
}

pub struct Shared {
    pub store: Mutex<EventStore>,
    pub meta: Mutex<Vec<String>>,
    pub token: String,
    pub port: u16,
    pub proxy: u16,
    pub pid: u32,
    pub started: Instant,
}

#[cfg(unix)]
extern "C" { fn getuid() -> u32; }
#[cfg(not(unix))]
unsafe fn getuid() -> u32 { 0 }

pub fn session_path() -> PathBuf {
    let uid = unsafe { getuid() };
    env::temp_dir().join(format!("rvsite-{}.session", uid))
}

impl Session {
    pub fn to_json(&self) -> String {
        format!("{{\"port\":{},\"proxy\":{},\"pid\":{},\"token\":\"{}\",\"started\":{}}}",
            self.port, self.proxy, self.pid, dynevent::json_escape(&self.token), self.started)
    }
    pub fn from_json(s: &str) -> Option<Session> {
        let get = |k: &str| -> String {
            let p = format!("\"{}\":\"", k);
            if let Some(i) = s.find(&p) {
                let r = &s[i + p.len()..];
                return r.chars().take_while(|c| *c != '"').collect();
            }
            let p2 = format!("\"{}\":", k);
            if let Some(i) = s.find(&p2) {
                let r = &s[i + p2.len()..];
                return r.chars().take_while(|c| c.is_ascii_digit()).collect();
            }
            String::new()
        };
        let port = get("port").parse::<u16>().ok()?;
        Some(Session { port: port, proxy: get("proxy").parse().unwrap_or(port + 1),
            pid: get("pid").parse().unwrap_or(0), token: get("token"),
            started: get("started").parse().unwrap_or(0) })
    }
}

pub fn write_session(s: &Session) -> std::io::Result<()> {
    fs::write(session_path(), s.to_json())
}
pub fn read_session() -> Option<Session> {
    let s = fs::read_to_string(session_path()).ok()?;
    Session::from_json(&s)
}
pub fn remove_session() { let _ = fs::remove_file(session_path()); }

fn http_get(port: u16, path: &str, body: Option<&str>, timeout_ms: u64) -> Option<String> {
    let addr = format!("127.0.0.1:{}", port);
    let mut st = TcpStream::connect_timeout(&addr.parse().ok()?, Duration::from_millis(timeout_ms)).ok()?;
    let _ = st.set_read_timeout(Some(Duration::from_millis(timeout_ms)));
    let _ = st.set_write_timeout(Some(Duration::from_millis(timeout_ms)));
    let req = match body {
        Some(b) => format!("POST {} HTTP/1.0\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            path, b.as_bytes().len(), b),
        None => format!("GET {} HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", path),
    };
    st.write_all(req.as_bytes()).ok()?;
    let mut raw = Vec::new();
    st.read_to_end(&mut raw).ok()?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let k = text.find("\r\n\r\n")?;
    if !text.starts_with("HTTP/1.0 200") && !text.starts_with("HTTP/1.1 200") { return None; }
    Some(text[k + 4..].to_string())
}

/// Is a live GUI reachable on the session port?
pub fn alive(s: &Session) -> bool {
    http_get(s.port, "/api/status", None, 400).is_some()
}

/// Push a batch of events into the live GUI (used by --capture / --debug).
pub fn post_events(s: &Session, events: &[Event]) -> bool {
    if events.is_empty() { return true; }
    http_get(s.port, "/api/events", Some(&dynevent::to_json_array(events)), 1200).is_some()
}

pub fn fetch_events(s: &Session, since: u64) -> Vec<Event> {
    match http_get(s.port, &format!("/api/events?since={}", since), None, 1500) {
        Some(b) => dynevent::from_json_array(&b),
        None => Vec::new(),
    }
}

pub fn fetch_status(s: &Session) -> Option<String> {
    http_get(s.port, "/api/status", None, 1500)
}

pub fn fetch_profile(s: &Session) -> Option<String> {
    http_get(s.port, "/api/profile", None, 1500)
}

pub fn post_meta(s: &Session, line: &str) -> bool {
    http_get(s.port, "/api/meta", Some(line), 1200).is_some()
}

/// Start the GUI (and its companion proxy) in the current process.
pub fn serve(port: u16, proxy_port: u16, token: String, profile: &str) -> i32 {
    let shared = Arc::new(Shared {
        store: Mutex::new(EventStore::new(20000)),
        meta: Mutex::new(Vec::new()),
        token: token.clone(), port: port, proxy: proxy_port,
        pid: std::process::id(), started: Instant::now(),
    });
    let sess = Session { port: port, proxy: proxy_port, pid: std::process::id(),
        token: token.clone(), started: 0 };
    if let Err(e) = write_session(&sess) {
        eprintln!("rvsite: cannot write session file: {}", e);
        return 4;
    }
    // The GUI starts its own mitmproxy-style companion on port+1.
    let px = shared.clone();
    thread::spawn(move || { ::dynproxy::serve(proxy_port, px); });
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => { eprintln!("rvsite: cannot bind GUI port {}: {}", port, e); remove_session(); return 4; }
    };
    if !profile.is_empty() {
        for line in profile.lines() { let _ = post_meta_local(&shared, line); }
    }
    let mut boot = Event::new(EvKind::Status, std::process::id(), "gui", "live interface ready");
    boot.detail = format!("http://127.0.0.1:{}/ | proxy 127.0.0.1:{}", port, proxy_port);
    push_local(&shared, boot);
    println!("rvsite: live GUI ready at http://127.0.0.1:{}/", port);
    println!("rvsite: HTTP(S) capture proxy at 127.0.0.1:{}", proxy_port);
    println!("rvsite: attach from the command line, e.g. rvsite --capture -- /path/to/program");
    println!("rvsite: press Ctrl+C to stop");
    for conn in listener.incoming() {
        match conn {
            Ok(st) => {
                let sh = shared.clone();
                thread::spawn(move || { handle(st, sh); });
            },
            Err(_) => break,
        }
    }
    remove_session();
    0
}

fn post_meta_local(sh: &Arc<Shared>, line: &str) -> bool {
    if let Ok(mut m) = sh.meta.lock() {
        if !m.contains(&line.to_string()) { m.push(line.to_string()); }
        return true;
    }
    false
}

/// Append events from the in-process proxy / bootstrap.
pub fn push_local(sh: &Arc<Shared>, e: Event) {
    if let Ok(mut s) = sh.store.lock() { s.push(e); }
}

pub fn push_many_local(sh: &Arc<Shared>, evs: Vec<Event>) {
    if let Ok(mut s) = sh.store.lock() { for e in evs { s.push(e); } }
}

struct Req {
    method: String,
    path: String,
    body: String,
}

fn read_request(st: &mut TcpStream) -> Option<Req> {
    let _ = st.set_read_timeout(Some(Duration::from_millis(3000)));
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 1024];
    let head_end;
    loop {
        match st.read(&mut tmp) {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return None,
        }
        if let Some(k) = buf.windows(4).position(|w| w == b"\r\n\r\n") { head_end = k; break; }
        if buf.len() > 1 << 20 { return None; }
    }
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("");
    let mut it = first.split_whitespace();
    let method = it.next().unwrap_or("GET").to_string();
    let path = it.next().unwrap_or("/").to_string();
    let mut len = 0usize;
    for l in lines {
        if l.to_ascii_lowercase().starts_with("content-length:") {
            len = l[15..].trim().parse().unwrap_or(0);
        }
    }
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < len {
        match st.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
            Err(_) => break,
        }
    }
    body.truncate(len);
    Some(Req { method: method, path: path, body: String::from_utf8_lossy(&body).into_owned() })
}

fn reply(st: &mut TcpStream, code: &str, ctype: &str, body: &[u8]) {
    let h = format!("HTTP/1.0 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n",
        code, ctype, body.len());
    let _ = st.write_all(h.as_bytes());
    let _ = st.write_all(body);
    let _ = st.flush();
    let _ = st.shutdown(Shutdown::Both);
}

fn handle(mut st: TcpStream, sh: Arc<Shared>) {
    let req = match read_request(&mut st) { Some(r) => r, None => return };
    let (path, query) = match req.path.find('?') {
        Some(i) => (req.path[..i].to_string(), req.path[i + 1..].to_string()),
        None => (req.path.clone(), String::new()),
    };
    if path == "/" || path == "/index.html" {
        reply(&mut st, "200 OK", "text/html; charset=utf-8", GUI_HTML.as_bytes());
        return;
    }
    if path == "/api/events" && req.method == "POST" {
        let evs = dynevent::from_json_array(&req.body);
        let n = evs.len();
        push_many_local(&sh, evs);
        reply(&mut st, "200 OK", "application/json", format!("{{\"accepted\":{}}}", n).as_bytes());
        return;
    }
    if path == "/api/meta" && req.method == "POST" {
        let ok = post_meta_local(&sh, req.body.trim());
        reply(&mut st, "200 OK", "application/json", format!("{{\"ok\":{}}}", ok).as_bytes());
        return;
    }
    if path == "/api/status" {
        let (total, packets, apis, modules, http, captures, up) = {
            let s = sh.store.lock().unwrap();
            (s.events.len(), s.count(EvKind::Packet), s.count(EvKind::Api),
             s.count(EvKind::Module), s.count(EvKind::Http),
             s.events.iter().filter(|e| e.kind == EvKind::Status && e.name == "capture").count(),
             sh.started.elapsed().as_millis())
        };
        let meta = sh.meta.lock().map(|m| m.join(" | ")).unwrap_or_default();
        let body = format!("{{\"ok\":true,\"pid\":{},\"port\":{},\"proxy\":{},\"uptime_ms\":{},\"events\":{},\"packets\":{},\"apis\":{},\"modules\":{},\"http\":{},\"captures\":{},\"meta\":\"{}\"}}",
            sh.pid, sh.port, sh.proxy, up, total, packets, apis, modules, http, captures,
            dynevent::json_escape(&meta));
        reply(&mut st, "200 OK", "application/json", body.as_bytes());
        return;
    }
    if path == "/api/events" {
        let since = query.strip_prefix("since=").unwrap_or("0").parse::<u64>().unwrap_or(0);
        let evs = { sh.store.lock().unwrap().since(since) };
        reply(&mut st, "200 OK", "application/json", dynevent::to_json_array(&evs).as_bytes());
        return;
    }
    if path == "/api/report" {
        let evs = { sh.store.lock().unwrap().events.clone() };
        let meta = sh.meta.lock().map(|m| m.join("\n")).unwrap_or_default();
        let text = dynreport::render_report(&evs, &meta);
        reply(&mut st, "200 OK", "text/plain; charset=utf-8", text.as_bytes());
        return;
    }
    if path == "/api/pcap" {
        let evs = { sh.store.lock().unwrap().events.clone() };
        let tmp = env::temp_dir().join(format!("rvsite-gui-{}.pcap", sh.pid));
        let n = dynpcap::write_pcap(&tmp, &evs).unwrap_or(0);
        let data = fs::read(&tmp).unwrap_or_default();
        let _ = fs::remove_file(&tmp);
        if n == 0 { reply(&mut st, "200 OK", "application/octet-stream", &[]); }
        else { reply(&mut st, "200 OK", "application/vnd.tcpdump.pcap", &data); }
        return;
    }
    if path == "/api/profile" {
        let meta = sh.meta.lock().map(|m| m.join("\n")).unwrap_or_default();
        reply(&mut st, "200 OK", "text/plain; charset=utf-8", meta.as_bytes());
        return;
    }
    reply(&mut st, "404 Not Found", "text/plain", b"rvsite: unknown endpoint\n");
}
