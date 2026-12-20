// hexdata.rs -- reverse a hex dump / Intel HEX / raw data file back into code.
//
// Ghidra imports raw binary and lets the analyst pick a language; here we do
// the same: decode the text into a flat byte image, guess (or accept -r) the
// ISA, emit a byte-exact assembly listing with decoded mnemonics as comments,
// and surface strings / API names as "data relationships".

use detect::{self, Kind, Probe};
use disasm_x86;
use output::crc32;
use std::io::{self, Write};
use std::path::Path;

pub struct HexImage {
    pub bytes: Vec<u8>,
    pub base: u64,
    pub origin: &'static str,
    pub records: usize,
    pub holes: usize,
}

fn hv(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Intel HEX: :LLAAAATT[DD...]CC, type 00 data / 01 EOF / 02 ext seg / 04 ext lin.
fn intel_hex(d: &[u8]) -> Option<HexImage> {
    let text = String::from_utf8_lossy(d);
    let mut map: Vec<(u64, u8)> = Vec::new();
    let mut upper = 0u64;
    let mut nrec = 0usize;
    for line in text.lines() {
        let l = line.trim();
        if l.len() < 11 || !l.starts_with(':') { continue; }
        let b = l.as_bytes();
        let mut vals: Vec<u8> = Vec::new();
        let mut i = 1usize;
        while i + 1 < b.len() {
            let (a, c) = match (hv(b[i]), hv(b[i + 1])) {
                (Some(x), Some(y)) => (x, y), _ => break,
            };
            vals.push((a << 4) | c);
            i += 2;
        }
        if vals.len() < 5 { continue; }
        let len = vals[0] as usize;
        if vals.len() < 5 + len { continue; }
        let addr = ((vals[1] as u64) << 8) | vals[2] as u64;
        let ty = vals[3];
        nrec += 1;
        match ty {
            0x00 => for k in 0..len { map.push((upper + addr + k as u64, vals[4 + k])); },
            0x02 => upper = (((vals[4] as u64) << 8) | vals[5] as u64) << 4,
            0x04 => if vals.len() >= 6 { upper = (((vals[4] as u64) << 8) | vals[5] as u64) << 16; },
            0x01 => break,
            0x03 | 0x05 => {}, // start segment / linear address: entry hint only
            _ => {},
        }
    }
    if map.is_empty() { return None; }
    map.sort_by_key(|x| x.0);
    map.dedup_by_key(|x| x.0);
    let base = map[0].0;
    let end = map[map.len() - 1].0 + 1;
    let mut bytes = vec![0u8; (end - base) as usize];
    let mut filled = vec![false; bytes.len()];
    for (a, v) in &map {
        let i = (a - base) as usize;
        if i < bytes.len() { bytes[i] = *v; filled[i] = true; }
    }
    let holes = filled.iter().filter(|&&x| !x).count();
    Some(HexImage { bytes: bytes, base: base, origin: "Intel HEX records", records: nrec, holes: holes })
}

/// Plain hex text: "48 8B 05 ...", "0x48, 0x8b", "488B05...", with comments.
fn hex_text(d: &[u8]) -> Option<HexImage> {
    let text = String::from_utf8_lossy(d);
    let mut out: Vec<u8> = Vec::new();
    let mut lines = 0usize;
    for line in text.lines() {
        let mut l = line;
        // strip common comment styles
        for pat in &[";", "#", "//", "|"] {
            if let Some(k) = l.find(pat) { l = &l[..k]; }
        }
        // strip a leading address like "00000000:" or "0x0000 "
        let t = l.trim();
        let body = if let Some(k) = t.find(':') {
            let h = &t[..k];
            if h.chars().all(|c| c.is_ascii_hexdigit() || c == 'x' || c == 'X') { &t[k + 1..] } else { t }
        } else { t };
        let mut digits: Vec<u8> = Vec::new();
        let mut i = 0usize;
        let bb = body.as_bytes();
        while i < bb.len() {
            if i == 0 && body.starts_with("0x") { i += 2; continue; }
            if i + 3 < bb.len() && bb[i] == b'0' && (bb[i + 1] == b'x' || bb[i + 1] == b'X') {
                i += 2;
                continue;
            }
            if let (Some(a), Some(c)) = (hv(bb[i]), bb.get(i + 1).and_then(|&x| hv(x))) {
                digits.push((a << 4) | c);
                i += 2;
            } else { i += 1; }
        }
        if digits.len() % 2 != 0 { digits.pop(); }
        // "488B05..." without spaces is a hex byte stream, not ASCII hex chars
        if !digits.is_empty() { out.extend_from_slice(&digits); lines += 1; }
    }
    if out.len() < 4 { return None; }
    Some(HexImage { bytes: out, base: 0, origin: "hex text / dump", records: lines, holes: 0 })
}

pub fn decode(data: &[u8]) -> Option<HexImage> {
    if data.first() == Some(&b':') { if let Some(x) = intel_hex(data) { return Some(x); } }
    if let Some(x) = hex_text(data) { return Some(x); }
    None
}

pub fn parse_isa(s: &str) -> Option<&'static str> {
    match s.to_ascii_lowercase().as_str() {
        "x86" | "i386" | "x86-32" | "32" => Some("x86 (I386)"),
        "x64" | "x86-64" | "amd64" | "64" => Some("x86-64 (AMD64)"),
        "arm" | "arm32" => Some("ARM (AArch32)"),
        "arm64" | "aarch64" => Some("ARM64 (AArch64)"),
        "jvm" | "java" | "class" => Some("JVM bytecode"),
        "dex" | "dalvik" => Some("Dalvik/ART bytecode"),
        "wasm" => Some("WASM bytecode"),
        "lua" | "luac" => Some("Lua VM bytecode"),
        "pyc" | "python" => Some("Python bytecode"),
        "mips" => Some("MIPS"), "riscv" | "riscv64" => Some("RISC-V"),
        _ => None,
    }
}

/// Guess the ISA from byte statistics when -r has no argument.
pub fn guess_isa(b: &[u8]) -> &'static str {
    if let Some(q) = detect::probe(b) {
        if q.kind != Kind::HexText && q.kind != Kind::IntelHex && q.kind != Kind::Raw {
            return match q.kind {
                Kind::Wasm => "WASM bytecode", Kind::Dex => "Dalvik/ART bytecode",
                Kind::JavaClass => "JVM bytecode", Kind::Luac => "Lua VM bytecode",
                Kind::Pyc => "Python bytecode", Kind::Elf => if q.bits == 32 { "x86 (I386)" } else { "x86-64 (AMD64)" },
                _ => "x86-64 (AMD64)",
            };
        }
    }
    // x86-64 prologue / REX / common opcode census
    let mut rex = 0usize; let mut pro = 0usize; let mut ret = 0usize;
    for w in b.windows(3) {
        if (0x40..=0x4f).contains(&w[0]) { rex += 1; }
        if w[0] == 0x48 && (w[1] == 0x89 || w[1] == 0x83 || w[1] == 0x8b) { pro += 1; }
        if w[0] == 0xc3 { ret += 1; }
    }
    // AArch64: many 4-byte words with high bits 0xd1/0xa9/0x91/0xb4...
    let mut arm = 0usize;
    for c in b.chunks_exact(4) {
        let v = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        let op = v >> 24;
        if (0x10..=0x1f).contains(&op) || (0x90..=0x9f).contains(&op)
            || (0xa8..=0xaf).contains(&op) || (0xd0..=0xd7).contains(&op)
            || (0xb0..=0xbf).contains(&op) || (0x54..=0x57).contains(&op) { arm += 1; }
    }
    if arm * 4 > b.len() / 8 && arm > rex + pro { return "ARM64 (AArch64)"; }
    if rex + pro > 0 { return "x86-64 (AMD64)"; }
    if ret > 0 { return "x86 (I386)"; }
    "x86 (I386)"
}

pub fn strings(b: &[u8]) -> Vec<(usize, String)> {
    let mut v = Vec::new();
    let mut s = 0usize;
    for i in 0..=b.len() {
        if i == b.len() || !(0x20..=0x7e).contains(&b[i]) {
            if i - s >= 5 { v.push((s, String::from_utf8_lossy(&b[s..i]).to_string())); }
            s = i + 1;
        }
    }
    v
}

const APIS: &[&str] = &[
    "CreateFile", "ReadFile", "WriteFile", "GetProcAddress", "LoadLibrary", "VirtualAlloc",
    "malloc", "calloc", "realloc", "free", "printf", "fprintf", "sprintf", "puts", "fgets",
    "memcpy", "memset", "strlen", "strcmp", "strcpy", "exit", "abort", "GetStdHandle",
    "MessageBox", "RegOpenKey", "socket", "connect", "recv", "send", "pthread_create",
    "__libc_start_main", "java/lang/System", "java/io/", "java/net/", "android/", "kotlin/",
    "System.out", "StringConcatFactory", "fd_write", "wasi_snapshot_preview1",
    "Py_Initialize", "luaL_", "sqlite3_", "SSL_", "EVP_", "curl_", "http",
];

/// -r / -d on a hex or raw data file.
pub fn report(data: &[u8], p: &Probe, path: &Path, hint: Option<&str>,
              out: &mut dyn Write) -> io::Result<()> {
    let img = match decode(data) {
        Some(x) => x,
        None => HexImage { bytes: data.to_vec(), base: 0, origin: "raw binary", records: 0, holes: 0 },
    };
    let isa = match hint { Some(x) => x, None => guess_isa(&img.bytes) };
    let b = &img.bytes;

    writeln!(out, "; rvsite 2asm - hex / raw data -> code")?;
    writeln!(out, "; input: {}", path.display())?;
    writeln!(out, "; size: {} bytes  crc32: {:08x}  recognized as: {}", data.len(), crc32(data), p.name)?;
    writeln!(out, "; decoded from: {}   records/lines={}   holes={}", img.origin, img.records, img.holes)?;
    writeln!(out, "; image base: 0x{:x}   decoded bytes: {} (0x{:x})", img.base, b.len(), b.len())?;
    writeln!(out, "; instruction set: {}  {}", isa,
        if hint.is_some() { "(set by -r)" } else { "(guessed; use -r <ISA> to override)" })?;
    writeln!(out, "; likely source: {}", source_lang(isa))?;
    writeln!(out, ";")?;
    writeln!(out, "; db lines are byte-exact; mnemonic is a hint, not a re-encoding.")?;
    writeln!(out, "; nasm -f bin out.asm -o out.bin reproduces the decoded image.")?;
    writeln!(out)?;

    // Strings / API relationships (Ghidra's "defined strings" + "symbol table").
    let strs = strings(b);
    // This whole listing is NASM input, so the clue block is comments only.
    writeln!(out, "; ==== Strings / API clues in the decoded image ====")?;
    writeln!(out, "; --------------------------------------------------")?;
    let mut api_hits = 0usize;
    for (off, s) in &strs {
        let mut tags: Vec<&str> = Vec::new();
        for a in APIS { if s.contains(a) { tags.push(*a); } }
        if !tags.is_empty() {
            api_hits += 1;
            writeln!(out, ";  0x{:08x}  {:<70}  [API: {}]", img.base + *off as u64,
                s.chars().take(70).collect::<String>(), tags.join(", "))?;
        }
    }
    writeln!(out, "; strings (>=5 chars): {}   API-like: {}", strs.len(), api_hits)?;
    writeln!(out, "; first strings:")?;
    for (off, s) in strs.iter().take(12) {
        writeln!(out, ";   0x{:08x}  {}", img.base + *off as u64, s.chars().take(90).collect::<String>())?;
    }
    writeln!(out)?;

    // Assembly listing.
    writeln!(out, "bits {}", if isa == "x86-64 (AMD64)" || isa == "ARM64 (AArch64)" { 64 } else { 32 })?;
    writeln!(out, "org 0x{:x}", img.base)?;
    writeln!(out)?;
    if isa == "x86 (I386)" || isa == "x86-64 (AMD64)" {
        let mut o = 0usize;
        let mut n = 0usize;
        while o < b.len() && n < 50000 {
            let ins = disasm_x86::decode(&b[o..], img.base + o as u64);
            let len = ins.len.max(1).min(b.len() - o);
            let mut hx = String::new();
            for (k, &x) in b[o..o + len].iter().enumerate() {
                if k > 0 { hx.push_str(", "); }
                hx.push_str(&format!("0x{:02x}", x));
            }
            let mut note = format!("{} {}", ins.mn, ins.ops);
            if isa == "x86 (I386)" { note = demote64(&note); }
            if let Some(t) = ins.target { note.push_str(&format!("  -> L_{:x}", t)); }
            if let Some(m) = ins.mem { note.push_str(&format!("  -> data 0x{:x}", m)); }
            writeln!(out, "L_{:08x}:  db {:<34} ; {}", img.base + o as u64, hx, note)?;
            o += len; n += 1;
        }
        writeln!(out, "; {} decoded instructions", n)?;
    } else {
        // 4-byte or byte-exact listing for other ISAs.
        let step = if isa == "ARM64 (AArch64)" || isa == "ARM (AArch32)" { 4 } else { 1 };
        let mut o = 0usize;
        while o + step <= b.len() && o < 256 * 1024 {
            let mut hx = String::new();
            for (k, &x) in b[o..o + step].iter().enumerate() {
                if k > 0 { hx.push_str(", "); }
                hx.push_str(&format!("0x{:02x}", x));
            }
            let hint = if step == 4 {
                let v = u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
                aarch64_hint(v)
            } else { "" };
            writeln!(out, "L_{:08x}:  db {:<34} ; {}", img.base + o as u64, hx, hint)?;
            o += step;
        }
    }
    writeln!(out)?;
    writeln!(out, "; end of 2asm output")?;
    Ok(())
}

fn aarch64_hint(v: u32) -> &'static str {
    let op = v >> 24;
    if (0xd0..=0xd7).contains(&op) { return "ADRP/ADD immediate (AArch64)"; }
    if (0xa8..=0xaf).contains(&op) || (0xa0..=0xa7).contains(&op) { return "load/store pair"; }
    if (0x90..=0x9f).contains(&op) || (0x10..=0x1f).contains(&op) { return "ADD/SUB immediate"; }
    if (0xb0..=0xbf).contains(&op) { return "ADD (shifted) / logic"; }
    if (0x54..=0x57).contains(&op) { return "conditional branch"; }
    if v & 0xfc000000 == 0x94000000 { return "BL (call)"; }
    if v & 0xfc000000 == 0x14000000 { return "B (branch)"; }
    if v == 0xd65f03c0 { return "RET"; }
    ""
}

fn source_lang(isa: &str) -> &'static str {
    match isa {
        "JVM bytecode" => "Java / Kotlin / Scala",
        "Dalvik/ART bytecode" => "Java / Kotlin (Android)",
        "WASM bytecode" => "Rust / C/C++ (wasm target)",
        "Lua VM bytecode" => "Lua",
        "Python bytecode" => "Python",
        "ARM64 (AArch64)" | "ARM (AArch32)" => "C/C++/Rust (cross-compiled)",
        _ => "C/C++/asm (native)",
    }
}

/// 32-bit hint: the shared decoder names 64-bit registers; show 32-bit names.
fn demote64(s: &str) -> String {
    let pairs = [("rbp","ebp"),("rsp","esp"),("rax","eax"),("rbx","ebx"),
        ("rcx","ecx"),("rdx","edx"),("rsi","esi"),("rdi","edi"),
        ("rip","eip")];
    let mut out = String::new();
    let mut rest = s;
    while !rest.is_empty() {
        let mut hit = None;
        for (a, b) in pairs.iter() {
            if rest.starts_with(a) {
                let after = &rest[a.len()..];
                if after.is_empty() || !after.chars().next().unwrap().is_ascii_alphanumeric() {
                    hit = Some((*a, *b)); break;
                }
            }
        }
        match hit {
            Some((a, b)) => { out.push_str(b); rest = &rest[a.len()..]; }
            None => { let c = rest.chars().next().unwrap(); out.push(c); rest = &rest[c.len_utf8()..]; }
        }
    }
    out
}
