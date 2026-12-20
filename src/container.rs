// container.rs -- ZIP / APK / JAR / ar / COFF containers.
//
// Ghidra's "file system" view of a container is the starting point for any
// reverse engineering job: list the entries, then decode the executable ones.
// std-only, so a minimal raw-DEFLATE decoder is included (no zlib crate).

use asm_bc;
use asm_jvm;
use detect::{self, Kind, Probe};
use isa;
use output::{crc32, section, kv};
use pyi;
use std::io::{self, Write};
use std::path::Path;

#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    pub method: u16,
    pub csize: usize,
    pub size: usize,
    pub data: Vec<u8>,
    pub crc: u32,
}

fn u16le(d: &[u8], o: usize) -> u16 {
    if o + 2 > d.len() { return 0; }
    (d[o] as u16) | ((d[o + 1] as u16) << 8)
}
fn u32le(d: &[u8], o: usize) -> u32 {
    if o + 4 > d.len() { return 0; }
    (u16le(d, o) as u32) | ((u16le(d, o + 2) as u32) << 16)
}

// ---------------------------------------------------------------------------
// raw DEFLATE (RFC 1951)
// ---------------------------------------------------------------------------

struct Bits<'a> { d: &'a [u8], p: usize, b: u32, n: u32 }
impl<'a> Bits<'a> {
    fn new(d: &'a [u8]) -> Bits<'a> { Bits { d: d, p: 0, b: 0, n: 0 } }
    fn get(&mut self, k: u32) -> Option<u32> {
        while self.n < k {
            if self.p >= self.d.len() { return None; }
            self.b |= (self.d[self.p] as u32) << self.n;
            self.n += 8; self.p += 1;
        }
        let v = self.b & ((1u32 << k) - 1);
        self.b >>= k; self.n -= k;
        Some(v)
    }
    fn align(&mut self) { let k = self.n % 8; self.b >>= k; self.n -= k; }
}

type Table = Vec<(u32, u32, u16)>; // (reversed canonical code, len, symbol)

fn table(lengths: &[u8]) -> Option<Table> {
    let mut count = [0u32; 16];
    for &l in lengths { if l as usize > 15 { return None; } count[l as usize] += 1; }
    if count[0] as usize == lengths.len() { return Some(Vec::new()); }
    let mut next = [0u32; 16];
    let mut code = 0u32;
    for i in 1..16 {
        code = (code + count[i - 1]) << 1;
        next[i] = code;
    }
    let mut t: Table = Vec::new();
    for (sym, &l) in lengths.iter().enumerate() {
        if l == 0 { continue; }
        let c = next[l as usize]; next[l as usize] += 1;
        // reverse the low l bits
        let mut r = 0u32;
        for k in 0..l { r |= ((c >> k) & 1) << (l - 1 - k); }
        t.push((r, l as u32, sym as u16));
    }
    Some(t)
}

fn sym(br: &mut Bits, t: &Table) -> Option<u16> {
    let mut code = 0u32;
    for len in 1..=15u32 {
        code |= br.get(1)? << (len - 1);
        for &(c, l, s) in t { if l == len && c == code { return Some(s); } }
    }
    None
}

const LBASE: [u32; 29] = [3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258];
const LEXT: [u32; 29]  = [0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0];
const DBASE: [u32; 30] = [1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577];
const DEXT: [u32; 30]  = [0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13];

/// Raw DEFLATE decoder (stored / fixed / dynamic Huffman blocks).
pub fn inflate(d: &[u8]) -> Option<Vec<u8>> {
    let mut br = Bits::new(d);
    let mut out: Vec<u8> = Vec::new();
    loop {
        let final_ = br.get(1)?;
        let ty = br.get(2)?;
        if ty == 0 {
            br.align();
            let len = br.get(16)? as usize;
            let _nlen = br.get(16)?;
            for _ in 0..len { out.push(br.get(8)? as u8); }
        } else if ty == 1 || ty == 2 {
            let (lt, dt) = if ty == 1 {
                let mut l = vec![0u8; 288];
                for i in 0..144 { l[i] = 8; }
                for i in 144..256 { l[i] = 9; }
                for i in 256..280 { l[i] = 7; }
                for i in 280..288 { l[i] = 8; }
                (table(&l)?, table(&vec![5u8; 30])?)
            } else {
                let hlit = br.get(5)? as usize + 257;
                let hdist = br.get(5)? as usize + 1;
                let hclen = br.get(4)? as usize + 4;
                const ORDER: [usize; 19] = [16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15];
                let mut cl = [0u8; 19];
                for i in 0..hclen { cl[ORDER[i]] = br.get(3)? as u8; }
                let ct = table(&cl)?;
                let mut lens: Vec<u8> = Vec::with_capacity(hlit + hdist);
                while lens.len() < hlit + hdist {
                    let s = sym(&mut br, &ct)?;
                    if s < 16 { lens.push(s as u8); }
                    else if s == 16 {
                        if lens.is_empty() { return None; }
                        let prev = *lens.last().unwrap();
                        let n = br.get(2)? as usize + 3;
                        for _ in 0..n { lens.push(prev); }
                    } else if s == 17 {
                        let n = br.get(3)? as usize + 3;
                        for _ in 0..n { lens.push(0); }
                    } else {
                        let n = br.get(7)? as usize + 11;
                        for _ in 0..n { lens.push(0); }
                    }
                }
                lens.truncate(hlit + hdist);
                (table(&lens[..hlit])?, table(&lens[hlit..])?)
            };
            loop {
                let s = sym(&mut br, &lt)? as usize;
                if s < 256 { out.push(s as u8); }
                else if s == 256 { break; }
                else {
                    let i = s - 257;
                    if i >= 29 { return None; }
                    let len = LBASE[i] + br.get(LEXT[i])?;
                    let ds = sym(&mut br, &dt)? as usize;
                    if ds >= 30 { return None; }
                    let dist = (DBASE[ds] + br.get(DEXT[ds])?) as usize;
                    if dist == 0 || dist > out.len() { return None; }
                    for _ in 0..len {
                        let v = out[out.len() - dist];
                        out.push(v);
                    }
                }
                if out.len() > 64 * 1024 * 1024 { return None; }
            }
        } else { return None; }
        if final_ != 0 { break; }
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// ZIP central directory
// ---------------------------------------------------------------------------

pub fn zip_entries(data: &[u8]) -> Vec<Entry> {
    let mut out = Vec::new();
    // find EOCD
    let mut eocd = None;
    let lo = data.len().saturating_sub(66000);
    let mut i = data.len().saturating_sub(22);
    while i >= lo {
        if i + 4 <= data.len() && &data[i..i + 4] == b"PK\x05\x06" { eocd = Some(i); break; }
        if i == 0 { break; }
        i -= 1;
    }
    let e = match eocd { Some(x) => x, None => return local_fallback(data) };
    let n = u16le(data, e + 10) as usize;
    let mut p = u32le(data, e + 16) as usize;
    for _ in 0..n.min(20000) {
        if p + 46 > data.len() || &data[p..p + 4] != b"PK\x01\x02" { break; }
        let method = u16le(data, p + 10);
        let crc = u32le(data, p + 16);
        let csize = u32le(data, p + 20) as usize;
        let size = u32le(data, p + 24) as usize;
        let nl = u16le(data, p + 28) as usize;
        let xl = u16le(data, p + 30) as usize;
        let cl = u16le(data, p + 32) as usize;
        let lho = u32le(data, p + 42) as usize;
        let name = String::from_utf8_lossy(
            &data[(p + 46).min(data.len())..(p + 46 + nl).min(data.len())]).to_string();
        let mut body: Vec<u8> = Vec::new();
        if lho + 30 <= data.len() && &data[lho..lho + 4] == b"PK\x03\x04" {
            let lnl = u16le(data, lho + 26) as usize;
            let lxl = u16le(data, lho + 28) as usize;
            let s = lho + 30 + lnl + lxl;
            let z = (s + csize).min(data.len());
            if s < z {
                let raw = &data[s..z];
                body = match method {
                    0 => raw.to_vec(),
                    8 => inflate(raw).unwrap_or_default(),
                    _ => Vec::new(),
                };
            }
        }
        out.push(Entry { name: name, method: method, csize: csize,
                         size: size, data: body, crc: crc });
        p += 46 + nl + xl + cl;
    }
    out
}

fn local_fallback(data: &[u8]) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while p + 30 <= data.len() && &data[p..p + 4] == b"PK\x03\x04" {
        let method = u16le(data, p + 8);
        let crc = u32le(data, p + 14);
        let csize = u32le(data, p + 18) as usize;
        let size = u32le(data, p + 22) as usize;
        let nl = u16le(data, p + 26) as usize;
        let xl = u16le(data, p + 28) as usize;
        let s = p + 30 + nl + xl;
        let z = (s + csize).min(data.len());
        let name = String::from_utf8_lossy(&data[(p + 30).min(data.len())..(p + 30 + nl).min(data.len())]).to_string();
        let body = if method == 0 && s < z { data[s..z].to_vec() }
                   else if method == 8 && s < z { inflate(&data[s..z]).unwrap_or_default() }
                   else { Vec::new() };
        out.push(Entry { name: name, method: method, csize: csize, size: size, data: body, crc: crc });
        p = z;
    }
    out
}

pub fn ar_entries(data: &[u8]) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut p = 8usize;
    while p + 60 <= data.len() {
        if &data[p + 58..p + 60] != b"`\n" { break; }
        let name = String::from_utf8_lossy(&data[p..p + 16]).trim().to_string();
        let sz = match String::from_utf8_lossy(&data[p + 48..p + 58]).trim().parse::<usize>() {
            Ok(x) => x, Err(_) => break,
        };
        let s = p + 60; let e = (s + sz).min(data.len());
        out.push(Entry { name: name, method: 0, csize: sz, size: sz,
                         data: data[s..e].to_vec(), crc: crc32(&data[s..e]) });
        p = e + (e % 2);
    }
    out
}

pub fn entries(data: &[u8], p: &Probe) -> Vec<Entry> {
    match p.kind {
        Kind::Zip => zip_entries(data),
        Kind::Ar => ar_entries(data),
        Kind::Pyi => pyi_entries(data),
        _ => Vec::new(),
    }
}

/// PyInstaller CArchive: expose the TOC as ordinary container entries so that
/// -C / -d / -v all work on it without a special-case report.
fn pyi_entries(data: &[u8]) -> Vec<Entry> {
    let a = match pyi::detect(data) { Some(x) => x, None => return Vec::new() };
    let mut out = Vec::new();
    for e in &a.toc {
        let b = match pyi::entry_data(data, &a, e) { Ok(x) => x, Err(_) => continue };
        let crc = crc32(&b);
        let size = b.len();
        out.push(Entry { name: e.name.clone(), method: if e.cmpr { 8 } else { 0 },
                         csize: e.csize as usize, size: size, data: b, crc: crc });
    }
    out
}

// ---------------------------------------------------------------------------
// reports
// ---------------------------------------------------------------------------

fn kind_of(name: &str, d: &[u8]) -> &'static str {
    let n = name.to_lowercase();
    if n.ends_with(".dex") { return "DEX (Android bytecode)"; }
    if n.ends_with(".class") { return "Java class"; }
    if n.ends_with(".so") || n.ends_with(".dll") || n.ends_with(".exe") { return "native library / executable"; }
    if n.ends_with(".wasm") { return "WASM module"; }
    if n.ends_with(".pyc") { return "Python bytecode"; }
    if n.ends_with(".lua") || n.ends_with(".luac") { return "Lua source / bytecode"; }
    if n == "androidmanifest.xml" && !d.is_empty() && d[0] == 0x03 { return "Android binary XML"; }
    if let Some(q) = detect::probe(d) { return q.name; }
    "data"
}

pub fn report_contents(data: &[u8], p: &Probe, path: &Path,
                       out: &mut dyn Write) -> io::Result<()> {
    let es = entries(data, p);
    section(out, "Container contents")?;
    kv(out, "file", &path.display().to_string())?;
    kv(out, "recognized as", p.name)?;
    kv(out, "entries", &format!("{}", es.len()))?;
    writeln!(out)?;
    for (i, e) in es.iter().enumerate() {
        writeln!(out, "  {:>4}  {:<52} {:>9} -> {:>9} bytes  crc32={:08x}  {}  [{}]",
            i, e.name.chars().take(52).collect::<String>(), e.csize, e.size, e.crc,
            match e.method { 0 => "stored", 8 => "deflate", _ => "other" },
            kind_of(&e.name, &e.data))?;
    }
    writeln!(out)?;
    Ok(())
}

/// -d on a container: list entries then emit asm for the executable ones.
pub fn report_container_asm(data: &[u8], p: &Probe, path: &Path,
                            out: &mut dyn Write) -> io::Result<()> {
    let es = entries(data, p);
    writeln!(out, "; rvsite 2asm - container: {} ({} entries)", p.name, es.len())?;
    writeln!(out, "; input: {}", path.display())?;
    writeln!(out, "; each entry is decoded with the backend for its own instruction set")?;
    writeln!(out)?;
    report_contents(data, p, path, out)?;
    for e in &es {
        let k = kind_of(&e.name, &e.data);
        if e.data.is_empty() { continue; }
        writeln!(out, "; ==================== entry: {} ====================", e.name)?;
        writeln!(out, "; kind: {}", k)?;
        let q = match detect::probe(&e.data) { Some(x) => x, None => continue };
        let ep = Path::new(&e.name);
        match q.kind {
            Kind::Dex => asm_bc::report_dex(&e.data, &q, ep, out)?,
            Kind::JavaClass => asm_jvm::report_jvm(&e.data, &q, ep, out, false)?,
            Kind::Wasm => asm_bc::report_wasm(&e.data, &q, ep, out)?,
            Kind::Luac => asm_bc::report_luac(&e.data, &q, ep, out)?,
            _ => {
                let isa = isa::identify(&e.data, &q);
                writeln!(out, "; instruction set: {}", isa.name)?;
                writeln!(out, "; likely source: {}", isa.language)?;
                writeln!(out, "; {} bytes; no decoder for this entry, byte-exact db follows", e.data.len())?;
                asm_bc::db_lines_pub(out, &e.data[..e.data.len().min(4096)], "", "D")?;
            }
        }
    }
    Ok(())
}

/// Used by xrefs: strings + imports visible inside every container entry.
pub fn entry_strings(e: &Entry) -> Vec<String> {
    let mut v = Vec::new();
    let mut s = 0usize;
    for i in 0..=e.data.len() {
        if i == e.data.len() || !(0x20..=0x7e).contains(&e.data[i]) {
            if i - s >= 5 { v.push(String::from_utf8_lossy(&e.data[s..i]).to_string()); }
            s = i + 1;
        }
    }
    v.truncate(200);
    v
}

/// Minimal "which ISA is inside this entry" for the xrefs report.
pub fn entry_isa(e: &Entry) -> String {
    match detect::probe(&e.data) {
        Some(q) => isa::identify(&e.data, &q).name.to_string(),
        None => kind_of(&e.name, &e.data).to_string(),
    }
}

