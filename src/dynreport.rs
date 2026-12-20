// dynreport.rs -- join the STATIC -A API/dependency scan with DYNAMIC hits.
//
// Ghidra-style database view: static imports and DT_NEEDED entries come from
// the existing disassembler image; Frida/Wireshark-style runtime events come
// from the tracer and proxy. This module renders the combined report that the
// GUI (/api/report), --dyn-report and --capture all share.

use detect;
use dynfacts;
use detect::{rd, Kind, Probe};
use disasm;
use dynevent::{ascii, Event, EvKind};
use dynpcap;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Clone, Debug, Default)]
pub struct StaticProfile {
    pub path: String,
    pub format: String,
    pub arch: String,
    pub apis: Vec<String>,
    pub deps: Vec<String>,
    pub symbols: Vec<String>,
}

/// Read a binary and extract exactly the facts -A works with.
pub fn static_profile(path: &Path) -> Result<StaticProfile, String> {
    let d = fs::read(path).map_err(|e| format!("cannot read '{}': {}", path.display(), e))?;
    let p: Probe = detect::probe(&d).ok_or_else(|| "unrecognized file (no static profile)".to_string())?;
    let im = disasm::image(&d, &p);
    let mut out = StaticProfile { path: path.display().to_string(), format: p.name.to_string(),
        arch: im.arch.to_string(), ..StaticProfile::default() };
    let mut ap = Vec::new();
    let mut dp = Vec::new();
    for s in im.imports.values() {
        if let Some(i) = s.find('!') {
            let a = s[i + 1..].to_string(); let f = s[..i].to_string();
            if !ap.contains(&a) { ap.push(a); }
            if !dp.contains(&f) { dp.push(f); }
        } else if !ap.contains(s) { ap.push(s.clone()); }
    }
    if p.kind == Kind::Elf {
        for s in elf_needed(&d) { if !dp.contains(&s) { dp.push(s); } }
    }
    ap.sort(); dp.sort();
    out.apis = ap;
    out.deps = dp;
    out.symbols = im.syms.values().map(|s| s.name.clone()).take(200).collect();
    Ok(out)
}

/// ELF DT_NEEDED, same rule as the static -A report (kept local so the
/// 32-bit source tree, which has no decomp module, can use this file too).
fn elf_needed(d: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let is64 = d.get(4) == Some(&2);
    let (phoff, phentsz, phnum, shoff, shentsz, shnum) = if is64 {
        (rd::u64le(d, 0x20) as usize, rd::u16le(d, 0x36) as usize, rd::u16le(d, 0x38) as usize,
         rd::u64le(d, 0x28) as usize, rd::u16le(d, 0x3a) as usize, rd::u16le(d, 0x3c) as usize)
    } else {
        (rd::u32le(d, 0x1c) as usize, rd::u16le(d, 0x2a) as usize, rd::u16le(d, 0x2c) as usize,
         rd::u32le(d, 0x20) as usize, rd::u16le(d, 0x32) as usize, rd::u16le(d, 0x30) as usize)
    };
    if phoff == 0 || phentsz == 0 || shoff == 0 || shentsz == 0 { return out; }
    let mut dynoff = 0usize; let mut dynsz = 0usize;
    let mut stroff = 0usize; let mut strsz = 0usize;
    for i in 0..phnum.min(128) {
        let o = phoff + i * phentsz;
        if o + phentsz > d.len() { break; }
        if rd::u32le(d, o) == 2 {
            dynoff = if is64 { rd::u64le(d, o + 8) as usize } else { rd::u32le(d, o + 4) as usize };
            dynsz = if is64 { rd::u64le(d, o + 32) as usize } else { rd::u32le(d, o + 16) as usize };
        }
    }
    for i in 0..shnum.min(256) {
        let o = shoff + i * shentsz;
        if o + shentsz > d.len() { break; }
        if rd::u32le(d, o + 4) == 3 {
            let off = if is64 { rd::u64le(d, o + 24) as usize } else { rd::u32le(d, o + 16) as usize };
            let sz = if is64 { rd::u64le(d, o + 32) as usize } else { rd::u32le(d, o + 20) as usize };
            if sz > 0 && off < d.len() && (stroff == 0 || sz < strsz) { stroff = off; strsz = sz; }
        }
    }
    if dynoff == 0 || stroff == 0 { return out; }
    let step = if is64 { 16 } else { 8 };
    let mut i = dynoff;
    while i + step <= d.len().min(dynoff + dynsz.min(1 << 20)) {
        let tag = if is64 { rd::u64le(d, i) } else { rd::u32le(d, i) as u64 };
        let val = if is64 { rd::u64le(d, i + 8) } else { rd::u32le(d, i + 4) as u64 };
        if tag == 0 { break; }
        if tag == 1 {
            let s = stroff + val as usize;
            if s < d.len() {
                let e = d[s..].iter().position(|&c| c == 0).unwrap_or(0) + s;
                let t = String::from_utf8_lossy(&d[s..e.min(d.len())]).into_owned();
                if !t.is_empty() && !out.contains(&t) { out.push(t); }
            }
        }
        i += step;
    }
    out
}

/// Lines stored in the GUI meta channel (also parsed by the HTML correlation pane).
pub fn profile_meta(p: &StaticProfile) -> String {
    let mut l = vec![format!("profile={}", p.path),
        format!("format={}", p.format), format!("arch={}", p.arch)];
    for a in &p.apis { l.push(format!("static-api={}", a)); }
    for d in &p.deps { l.push(format!("static-dep={}", d)); }
    l.join("\n")
}

pub fn meta_profile(meta: &str) -> StaticProfile {
    let mut p = StaticProfile::default();
    for l in meta.lines() {
        if let Some(v) = l.strip_prefix("profile=") { p.path = v.to_string(); }
        else if let Some(v) = l.strip_prefix("format=") { p.format = v.to_string(); }
        else if let Some(v) = l.strip_prefix("arch=") { p.arch = v.to_string(); }
        else if let Some(v) = l.strip_prefix("static-api=") { p.apis.push(v.to_string()); }
        else if let Some(v) = l.strip_prefix("static-dep=") { p.deps.push(v.to_string()); }
        else if let Some(v) = l.strip_prefix("api=") { p.apis.push(v.to_string()); }
        else if let Some(v) = l.strip_prefix("dep=") { p.deps.push(v.to_string()); }
    }
    p
}

/// Map Linux syscall/intercept names to the API names seen in PE/ELF imports.
pub fn aliases(name: &str) -> Vec<String> {
    let n = name.to_ascii_lowercase();
    let v: Vec<&str> = match n.as_str() {
        "openat" | "open" => vec!["CreateFileA", "CreateFileW", "fopen", "open", "openat"],
        "read" | "readv" => vec!["ReadFile", "read", "fread"],
        "write" | "writev" => vec!["WriteFile", "write", "fwrite"],
        "connect" => vec!["connect", "WSAConnect"],
        "socket" => vec!["socket", "WSASocketA", "WSASocketW"],
        "send" | "sendto" => vec!["send", "sendto", "WSASend", "WSASendTo"],
        "recv" | "recvfrom" => vec!["recv", "recvfrom", "WSARecv", "WSARecvFrom"],
        "bind" => vec!["bind"], "listen" => vec!["listen"], "accept" | "accept4" => vec!["accept", "WSAAccept"],
        "execve" => vec!["CreateProcessA", "CreateProcessW", "ShellExecuteA", "execve"],
        "dlopen" => vec!["LoadLibraryA", "LoadLibraryW", "dlopen"],
        "mmap" => vec!["VirtualAlloc", "mmap"],
        "close" => vec!["CloseHandle", "close"],
        _ => vec![],
    };
    v.into_iter().map(|x| x.to_string()).collect()
}

fn confirmed(api: &str, hits: &BTreeMap<String, usize>) -> bool {
    let n = api.to_ascii_lowercase();
    let short = n.rsplit('!').next().unwrap_or(&n);
    if hits.contains_key(short) { return true; }
    for k in hits.keys() {
        for a in aliases(k) { if a.to_ascii_lowercase() == short { return true; } }
        if short.contains(k) || k.contains(short) { return true; }
    }
    false
}

fn loaded(dep: &str, modules: &[String]) -> bool {
    let d = dep.to_ascii_lowercase();
    let base = d.rsplit(|c| c == '/' || c == '\\').next().unwrap_or(&d);
    modules.iter().any(|m| {
        let x = m.to_ascii_lowercase();
        x.contains(base) || base.contains(x.rsplit('/').next().unwrap_or(&x))
    })
}

pub fn correlation(p: &StaticProfile, events: &[Event]) -> String {
    let mut hits: BTreeMap<String, usize> = BTreeMap::new();
    let mut mods: Vec<String> = Vec::new();
    for e in events {
        if e.kind == EvKind::Api { *hits.entry(e.name.to_ascii_lowercase()).or_insert(0) += 1; }
        if e.kind == EvKind::Module {
            let m = if !e.src.is_empty() { e.src.clone() } else { e.detail.clone() };
            let b = m.rsplit('/').next().unwrap_or(&m).to_string();
            if !mods.contains(&b) { mods.push(b); }
        }
    }
    let mut s = String::new();
    s.push_str(&format!("  static profile          {}\n", p.path));
    s.push_str(&format!("  format / architecture   {} / {}\n", p.format, p.arch));
    s.push_str(&format!("  imported APIs           {}\n", p.apis.len()));
    s.push_str(&format!("  dependent files         {}\n", p.deps.len()));
    s.push_str(&format!("  runtime API names       {}\n", hits.len()));
    s.push_str(&format!("  loaded modules          {}\n", mods.len()));
    if p.apis.is_empty() && p.deps.is_empty() {
        s.push_str("  (no -A facts in this binary; dynamic events are still listed below)\n");
        return s;
    }
    s.push_str("\n  Imported APIs confirmed at runtime:\n");
    let mut nc = 0;
    for a in &p.apis {
        let ok = confirmed(a, &hits);
        if ok { nc += 1; }
        s.push_str(&format!("    [{}] {}\n", if ok { "CONFIRMED" } else { "         " }, a));
    }
    s.push_str(&format!("    => {} of {} static imports hit\n", nc, p.apis.len()));
    s.push_str("\n  Static dependencies loaded at runtime:\n");
    let mut nl = 0;
    for d in &p.deps {
        let ok = loaded(d, &mods);
        if ok { nl += 1; }
        s.push_str(&format!("    [{}] {}\n", if ok { "LOADED  " } else { "        " }, d));
    }
    s.push_str(&format!("    => {} of {} static dependencies loaded\n", nl, p.deps.len()));
    let runtime_only: Vec<String> = hits.keys()
        .filter(|k| !p.apis.iter().any(|a| a.to_ascii_lowercase().contains(k.as_str())))
        .cloned().collect();
    s.push_str("\n  Runtime-only calls (Frida-style interception):\n");
    if runtime_only.is_empty() { s.push_str("    (none)\n"); }
    else { for r in runtime_only.iter().take(60) { s.push_str(&format!("    {} ({} hits)\n", r, hits[r])); } }
    s
}

/// Full combined text report used by the GUI, --dyn-report and --capture -o.
pub fn render_report(events: &[Event], meta: &str) -> String {
    let mut s = String::new();
    s.push_str("================================================================\n");
    s.push_str(" rvsite 1.1 -- dynamic analysis report (static -A + runtime)\n");
    s.push_str("================================================================\n");
    let base = events.first().map(|e| e.t).unwrap_or(0);
    let count = |k| events.iter().filter(|e| e.kind == k).count();
    s.push_str(&format!("  events                  {}\n", events.len()));
    s.push_str(&format!("  packets                 {}\n", count(EvKind::Packet)));
    s.push_str(&format!("  intercepted API calls   {}\n", count(EvKind::Api)));
    s.push_str(&format!("  loaded modules          {}\n", count(EvKind::Module)));
    s.push_str(&format!("  opened files            {}\n", count(EvKind::File)));
    s.push_str(&format!("  HTTP / TLS flows        {}\n", count(EvKind::Http) + count(EvKind::Tls)));
    s.push_str(&format!("  debugger breakpoints    {}\n", count(EvKind::Breakpoint)));
    s.push_str("\n== Capture / debugger sessions ==\n");
    let st: Vec<&Event> = events.iter().filter(|e| e.kind == EvKind::Status || e.kind == EvKind::Breakpoint).collect();
    if st.is_empty() { s.push_str("  (none)\n"); }
    for e in st { s.push_str(&format!("  {} pid={} {}\n", e.name, e.pid, e.detail)); }
    s.push_str("\n== Packet list (Wireshark-style dissection) ==\n");
    s.push_str("  No.    Time       Source                  Destination             Protocol  Length  Info\n");
    let pk: Vec<&Event> = events.iter().filter(|e| e.kind == EvKind::Packet).collect();
    if pk.is_empty() { s.push_str("  (no packets; launch a network target with --capture)\n"); }
    for (i, e) in pk.iter().enumerate() {
        let dt = e.t.saturating_sub(base);
        let info = if !e.frame.is_empty() { dynpcap::dissect(&e.frame).info.clone() }
            else if !e.detail.is_empty() { e.detail.clone() }
            else { dynpcap::http_info(&e.payload).or_else(|| dynpcap::dns_info(&e.payload))
                .or_else(|| dynpcap::tls_info(&e.payload)).unwrap_or_default() };
        s.push_str(&format!("  {:>5} {:>6}.{:03} {:>22} -> {:<22} {:<8} {:>6}  {}\n",
            i + 1, dt / 1000, dt % 1000, e.src, e.dst, e.name, e.bytes, info));
    }
    let mut proto: BTreeMap<String, usize> = BTreeMap::new();
    let mut apicount: BTreeMap<String, usize> = BTreeMap::new();
    for e in events {
        if e.kind == EvKind::Packet { *proto.entry(e.name.clone()).or_insert(0) += 1; }
        if e.kind == EvKind::Api { *apicount.entry(e.name.clone()).or_insert(0) += 1; }
    }
    s.push_str("\n== Protocol summary ==\n");
    if proto.is_empty() { s.push_str("  (none)\n"); }
    for (k, v) in &proto { s.push_str(&format!("  {:<12} {}\n", k, v)); }
    s.push_str("\n== Intercepted APIs (Frida-style) ==\n");
    if apicount.is_empty() { s.push_str("  (none)\n"); }
    let mut av: Vec<(&String, &usize)> = apicount.iter().collect();
    av.sort_by(|a, b| b.1.cmp(a.1));
    for (k, v) in av { s.push_str(&format!("  {:<24} {:<6} aliases: {}\n", k, v, aliases(k).join(", "))); }
    s.push_str("\n== Loaded modules / dependency files ==\n");
    let md: Vec<&Event> = events.iter().filter(|e| e.kind == EvKind::Module).collect();
    let fl: Vec<&Event> = events.iter().filter(|e| e.kind == EvKind::File).collect();
    if md.is_empty() && fl.is_empty() { s.push_str("  (none)\n"); }
    let mut seen = Vec::new();
    for e in md {
        let m = if !e.src.is_empty() { e.src.clone() } else { e.detail.clone() };
        if !seen.contains(&m) { seen.push(m.clone()); s.push_str(&format!("  module  {}\n", m)); }
    }
    let mut seenf = Vec::new();
    for e in fl {
        let m = if !e.src.is_empty() { e.src.clone() } else { e.detail.clone() };
        if !seenf.contains(&m) && seenf.len() < 80 { seenf.push(m.clone()); s.push_str(&format!("  file    {}\n", m)); }
    }
    s.push_str("\n== HTTP / TLS flows (mitmproxy-style) ==\n");
    let flows: Vec<&Event> = events.iter().filter(|e| e.kind == EvKind::Http || e.kind == EvKind::Tls).collect();
    if flows.is_empty() { s.push_str("  (none)\n"); }
    for e in flows.iter().take(200) { s.push_str(&format!("  {:<10} {} -> {} | {}\n", e.name, e.src, e.dst, e.detail)); }
    s.push_str("\n== Runtime domains (network / hardware / I/O / ...) ==\n");
    let mut dom: BTreeMap<String, usize> = BTreeMap::new();
    let mut dev: Vec<String> = Vec::new();
    for e in events {
        let t = if !e.tag.is_empty() { e.tag.clone() }
            else { "untagged".to_string() };
        *dom.entry(t).or_insert(0) += 1;
        if (e.kind == EvKind::File || e.kind == EvKind::Module) &&
            (e.tag == "hardware" || e.tag == "system") {
            let p = if !e.src.is_empty() { e.src.clone() } else { e.detail.clone() };
            if !dev.contains(&p) && dev.len() < 40 { dev.push(p); }
        }
    }
    if dom.is_empty() { s.push_str("  (none)\n"); }
    for (k, v) in &dom {
        s.push_str(&format!("  {:<12} {:<7} -- {}\n", k, v,
            if *k == "untagged" { "events without a domain tag" } else { dynfacts::domain_note(k) }));
    }
    if !dev.is_empty() {
        s.push_str("\n  device / sysfs / procfs paths seen:\n");
        for p in &dev { s.push_str(&format!("    {}\n", p)); }
    }
    s.push_str("\n== Static -A scan vs dynamic hits (Ghidra-style database view) ==\n");
    if meta.trim().is_empty() {
        s.push_str("  (no static profile linked: use --link-static FILE)\n");
    } else {
        let p = meta_profile(meta);
        s.push_str(&correlation(&p, events));
    }
    s.push_str("\n== Raw event stream (last 40) ==\n");
    for e in events.iter().rev().take(40).rev() {
        let dt = e.t.saturating_sub(base);
        let prev = if e.payload.is_empty() { String::new() }
            else { format!(" | {}", ascii(&e.payload, 48)) };
        s.push_str(&format!("  {:>6} {:>6}.{:03} [{}] pid={} {:<20} {}{}\n",
            e.seq, dt / 1000, dt % 1000, e.kind.tag(), e.pid, e.name, e.detail, prev));
    }
    s.push_str("\n== end of dynamic report ==\n");
    s
}
