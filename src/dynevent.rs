// dynevent.rs -- shared event model for dynamic analysis (std only).
//
// Inspired by the event buses of Ghidra (program database), Frida
// (interceptor events) and Wireshark (packet list). Every dynamic backend
// (ptrace tracer, HTTP proxy, debugger) emits the same Event objects, so the
// live GUI, the text report, the JSON stream and the pcap export all agree.

use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EvKind {
    Packet, Api, Module, File, Process, Http, Tls, Breakpoint, Status, Note,
}

impl EvKind {
    pub fn tag(self) -> &'static str {
        match self {
            EvKind::Packet => "packet", EvKind::Api => "api",
            EvKind::Module => "module", EvKind::File => "file",
            EvKind::Process => "process", EvKind::Http => "http",
            EvKind::Tls => "tls", EvKind::Breakpoint => "breakpoint",
            EvKind::Status => "status", EvKind::Note => "note",
        }
    }
    pub fn from_tag(s: &str) -> EvKind {
        match s {
            "packet" => EvKind::Packet, "api" => EvKind::Api,
            "module" => EvKind::Module, "file" => EvKind::File,
            "process" => EvKind::Process, "http" => EvKind::Http,
            "tls" => EvKind::Tls, "breakpoint" => EvKind::Breakpoint,
            "status" => EvKind::Status, _ => EvKind::Note,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Event {
    pub seq: u64,
    pub t: u64,             // epoch milliseconds
    pub kind: EvKind,
    pub pid: u32,
    pub name: String,       // API name, protocol, or short label
    pub detail: String,     // one-line human readable info
    pub src: String,        // src endpoint, or file path
    pub dst: String,        // dst endpoint
    pub bytes: usize,
    pub payload: Vec<u8>,   // bounded payload copy
    pub frame: Vec<u8>,     // synthetic Ethernet frame (pcap only, not JSON)
    pub tag: String,        // runtime domain: network / hardware / io / ...
}

pub fn now_ms() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() * 1000 + (d.subsec_millis() as u64),
        Err(_) => 0,
    }
}

pub fn hex(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for &b in data { s.push_str(&format!("{:02x}", b)); }
    s
}

pub fn unhex(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut v = Vec::with_capacity(b.len() / 2);
    let mut i = 0;
    while i + 1 < b.len() {
        let h = (b[i] as char).to_digit(16);
        let l = (b[i + 1] as char).to_digit(16);
        if let (Some(a), Some(c)) = (h, l) { v.push((a * 16 + c) as u8); }
        i += 2;
    }
    v
}

pub fn ascii(data: &[u8], limit: usize) -> String {
    let mut s = String::new();
    for &b in data.iter().take(limit) {
        if b >= 0x20 && b < 0x7f { s.push(b as char); } else { s.push('.'); }
    }
    s
}

pub fn json_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""), '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"), '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                if (c as u32) <= 0xffff { o.push_str(&format!("\\u{:04x}", c as u32)); }
                else { o.push_str("\\ufffd"); }
            }
            c => o.push(c),
        }
    }
    o
}

impl Event {
    pub fn new(kind: EvKind, pid: u32, name: &str, detail: &str) -> Event {
        Event { seq: 0, t: now_ms(), kind: kind, pid: pid, name: name.to_string(),
            detail: detail.to_string(), src: String::new(), dst: String::new(),
            bytes: 0, payload: Vec::new(), frame: Vec::new(), tag: String::new() }
    }
    pub fn packet(pid: u32, proto: &str, src: &str, dst: &str,
                  payload: Vec<u8>, frame: Vec<u8>, info: &str) -> Event {
        let mut e = Event::new(EvKind::Packet, pid, proto, info);
        e.src = src.to_string(); e.dst = dst.to_string();
        e.bytes = payload.len(); e.payload = payload; e.frame = frame;
        e
    }
    /// JSON without the (possibly large) synthetic frame.
    pub fn to_json(&self) -> String {
        format!("{{\"seq\":{},\"t\":{},\"k\":\"{}\",\"pid\":{},\"name\":\"{}\",\"detail\":\"{}\",\"src\":\"{}\",\"dst\":\"{}\",\"bytes\":{},\"tag\":\"{}\",\"payload\":\"{}\"}}",
            self.seq, self.t, self.kind.tag(), self.pid,
            json_escape(&self.name), json_escape(&self.detail),
            json_escape(&self.src), json_escape(&self.dst), self.bytes,
            json_escape(&self.tag),
            hex(&self.payload[..self.payload.len().min(512)]))
    }
    /// Wireshark-style one line packet/API summary.
    pub fn line(&self, base: u64) -> String {
        let dt = self.t.saturating_sub(base);
        let stamp = format!("{}.{:03}", dt / 1000, dt % 1000);
        match self.kind {
            EvKind::Packet => format!("{:>6} {:>9} {:>22} -> {:<22} {:<6} {:>5} {}",
                self.seq, stamp, self.src, self.dst, self.name, self.bytes, self.detail),
            _ => format!("{:>6} {:>9} [{:<9}] pid={:<6} {:<24} {}",
                self.seq, stamp, self.kind.tag(), self.pid, self.name, self.detail),
        }
    }
}

/// Minimal JSON field extractor for our own flat event objects.
fn field(obj: &str, key: &str) -> String {
    let pat = format!("\"{}\":\"", key);
    if let Some(i) = obj.find(&pat) {
        let rest = &obj[i + pat.len()..];
        let mut out = String::new();
        let mut it = rest.chars();
        while let Some(c) = it.next() {
            if c == '"' { break; }
            if c == '\\' {
                match it.next() {
                    Some('n') => out.push('\n'), Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'), Some('u') => {
                        let h: String = it.by_ref().take(4).collect();
                        if let Ok(v) = u32::from_str_radix(&h, 16) {
                            out.push(char::from_u32(v).unwrap_or('?'));
                        }
                    },
                    Some(x) => out.push(x), None => break,
                }
            } else { out.push(c); }
        }
        return out;
    }
    let pat2 = format!("\"{}\":", key);
    if let Some(i) = obj.find(&pat2) {
        let rest = &obj[i + pat2.len()..];
        return rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    }
    String::new()
}

pub fn to_json_array(events: &[Event]) -> String {
    let mut s = String::from("[");
    for (i, e) in events.iter().enumerate() {
        if i > 0 { s.push(','); }
        s.push_str(&e.to_json());
    }
    s.push(']');
    s
}

/// Parse an array of our flat JSON event objects (no external JSON crate).
pub fn from_json_array(text: &str) -> Vec<Event> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    let mut quoted = false;
    let mut esc = false;
    let b = text.as_bytes();
    for i in 0..b.len() {
        let c = b[i] as char;
        if quoted {
            if esc { esc = false; } else if c == '\\' { esc = true; }
            else if c == '"' { quoted = false; }
            continue;
        }
        match c {
            '"' => quoted = true,
            '{' => { if depth == 0 { start = i; } depth += 1; },
            '}' => {
                depth -= 1;
                if depth == 0 {
                    let obj = &text[start..=i];
                    let num = |k: &str| -> u64 { field(obj, k).parse::<u64>().unwrap_or(0) };
                    let mut e = Event::new(EvKind::from_tag(&field(obj, "k")),
                        num("pid") as u32, &field(obj, "name"), &field(obj, "detail"));
                    e.seq = num("seq"); e.t = num("t");
                    e.src = field(obj, "src"); e.dst = field(obj, "dst");
                    e.bytes = num("bytes") as usize;
                    e.tag = field(obj, "tag");
                    e.payload = unhex(&field(obj, "payload"));
                    out.push(e);
                }
            },
            _ => {}
        }
    }
    out
}

pub fn write_json(path: &Path, events: &[Event]) -> io::Result<()> {
    let mut f = fs::File::create(path)?;
    f.write_all(to_json_array(events).as_bytes())
}

pub fn read_json(path: &Path) -> io::Result<Vec<Event>> {
    let s = fs::read_to_string(path)?;
    Ok(from_json_array(&s))
}

pub fn write_text(path: &Path, text: &str) -> io::Result<()> {
    let mut f = fs::File::create(path)?;
    f.write_all(text.as_bytes())
}

/// A bounded, shared-friendly event collection.
pub struct EventStore {
    pub events: Vec<Event>,
    pub cap: usize,
}

impl EventStore {
    pub fn new(cap: usize) -> EventStore { EventStore { events: Vec::new(), cap: cap } }
    pub fn push(&mut self, mut e: Event) {
        if self.events.len() >= self.cap { self.events.remove(0); }
        e.seq = self.events.last().map(|x| x.seq + 1).unwrap_or(1);
        self.events.push(e);
    }
    pub fn since(&self, seq: u64) -> Vec<Event> {
        self.events.iter().filter(|e| e.seq > seq).cloned().collect()
    }
    pub fn packets(&self) -> Vec<Event> {
        self.events.iter().filter(|e| e.kind == EvKind::Packet).cloned().collect()
    }
    pub fn apis(&self) -> Vec<Event> {
        self.events.iter().filter(|e| e.kind == EvKind::Api).cloned().collect()
    }
    pub fn modules(&self) -> Vec<Event> {
        self.events.iter().filter(|e| e.kind == EvKind::Module).cloned().collect()
    }
    pub fn count(&self, kind: EvKind) -> usize {
        self.events.iter().filter(|e| e.kind == kind).count()
    }
}
