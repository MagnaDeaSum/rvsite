// pyi.rs -- PyInstaller executable support.
//
// A PyInstaller one-file executable appends a CArchive: entry data, a TOC,
// and an 88-byte cookie (or the older 24-byte cookie) ending in the magic
// "MEI\014\013\012\013\016" (searched in the last 8 KiB). The CArchive TOC
// lists scripts ('s'), CArchive modules ('m'/'M'), binaries ('b'), data
// ('x'/'d'), runtime options ('o') and PYZ archives ('z'/'Z'). A PYZ holds
// zlib-compressed marshaled Python code objects for bundled modules.
//
// std only: this file carries a small zlib/DEFLATE inflater and a minimal
// marshal reader (enough for the PYZ table of contents).

use output::{kv, section};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"MEI\x0c\x0b\x0a\x0b\x0e";

#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    pub tc: u8,          // 's' script, 'm' module, 'b' binary, 'x' data, 'z' PYZ, ...
    pub pos: u32,        // offset from the archive base
    pub csize: u32,      // stored size
    pub usize_: u32,     // unpacked size
    pub cmpr: bool,      // zlib-compressed?
}

pub struct Archive {
    pub cookie_pos: usize,
    pub base: usize,
    pub cookie_len: usize,
    pub pyvers: u32,
    pub pylib: String,
    pub toc: Vec<Entry>,
}

pub struct ExtractStats {
    pub files: usize,
    pub bytes: u64,
    pub modules: usize,
    pub skipped: usize,
    pub pyz_archives: usize,
}

fn be32(d: &[u8], o: usize) -> u32 {
    ((d[o] as u32) << 24) | ((d[o + 1] as u32) << 16) | ((d[o + 2] as u32) << 8) | d[o + 3] as u32
}

pub fn pyver_text(v: u32) -> String {
    if v >= 100 { format!("{}.{}", v / 100, v % 100) }
    else if v >= 10 { format!("{}.{}", v / 10, v % 10) }
    else { format!("{}", v) }
}

fn parse_toc(data: &[u8], base: usize, off: u32, len: u32) -> Option<Vec<Entry>> {
    if len == 0 { return None; }
    let start = base.checked_add(off as usize)?;
    let end = start.checked_add(len as usize)?;
    if end > data.len() { return None; }
    let mut o = start;
    let mut out: Vec<Entry> = Vec::new();
    while o + 4 <= end {
        let elen = be32(data, o) as usize;
        if elen == 0 { break; }
        if elen < 18 || o + elen > end { return None; }
        let pos = be32(data, o + 4);
        let csize = be32(data, o + 8);
        let usize_ = be32(data, o + 12);
        let cf = data[o + 16];
        let tc = data[o + 17];
        let mut name_end = o + elen;
        while name_end > o + 18 && data[name_end - 1] == 0 { name_end -= 1; }
        let name = String::from_utf8_lossy(&data[o + 18..name_end]).into_owned();
        out.push(Entry { name: name, tc: tc, pos: pos, csize: csize, usize_: usize_, cmpr: cf != 0 });
        o += elen;
    }
    if out.is_empty() { None } else { Some(out) }
}

/// Find and parse the PyInstaller CArchive appended to `data`.
pub fn detect(data: &[u8]) -> Option<Archive> {
    if data.len() < 24 { return None; }
    let start = if data.len() > 8192 { data.len() - 8192 } else { 0 };
    let mut pos: Option<usize> = None;
    let mut i = data.len() - 8;
    loop {
        if &data[i..i + 8] == &MAGIC[..] { pos = Some(i); break; }
        if i == start { break; }
        i -= 1;
    }
    let pos = pos?;
    if pos + 24 > data.len() { return None; }
    let pkg = be32(data, pos + 8);
    let tocoff = be32(data, pos + 12);
    let toclen = be32(data, pos + 16);
    let pyvers = be32(data, pos + 20);
    let mut clens: Vec<usize> = Vec::new();
    if pos + 88 <= data.len() { clens.push(88); }
    clens.push(24);
    for cl in clens {
        if (pkg as usize) < cl { continue; }
        let base_i = (pos + cl) as i64 - pkg as i64;
        if base_i < 0 { continue; }
        let base = base_i as usize;
        let toc = match parse_toc(data, base, tocoff, toclen) { Some(t) => t, None => continue };
        let mut ok = true;
        for e in &toc {
            let s = base.saturating_add(e.pos as usize);
            if s > data.len() || s.saturating_add(e.csize as usize) > data.len() { ok = false; break; }
        }
        if !ok { continue; }
        let pylib = if cl >= 88 {
            let raw = &data[pos + 24..pos + 88];
            let mut end = raw.len();
            for (k, &b) in raw.iter().enumerate() { if b == 0 { end = k; break; } }
            String::from_utf8_lossy(&raw[..end]).trim().to_string()
        } else { String::new() };
        return Some(Archive { cookie_pos: pos, base: base, cookie_len: cl,
            pyvers: pyvers, pylib: pylib, toc: toc });
    }
    None
}

// ---------------------------------------------------------------------------
// header report
// ---------------------------------------------------------------------------

fn type_name(tc: u8) -> &'static str {
    match tc {
        b's' => "script", b'm' | b'M' => "module", b'b' => "binary", b'x' => "data",
        b'd' => "dependency", b'z' | b'Z' => "PYZ archive", b'o' => "runtime option",
        b'n' => "runtime hook", b'l' => "pyd library", _ => "other",
    }
}

pub fn header_report(a: &Archive, data: &[u8], out: &mut dyn Write) -> io::Result<()> {
    section(out, "PyInstaller archive")?;
    kv(out, "cookie", &format!("0x{:x} ({} bytes)", a.cookie_pos, a.cookie_len))?;
    kv(out, "archive base", &format!("0x{:x}", a.base))?;
    kv(out, "python version", &pyver_text(a.pyvers))?;
    if !a.pylib.is_empty() { kv(out, "python library", &a.pylib)?; }
    let mut counts: BTreeMap<u8, usize> = BTreeMap::new();
    let mut packed: u64 = 0;
    let mut unpacked: u64 = 0;
    for e in &a.toc {
        *counts.entry(e.tc).or_insert(0) += 1;
        packed += e.csize as u64;
        unpacked += e.usize_ as u64;
    }
    let mut parts: Vec<String> = Vec::new();
    for (tc, n) in &counts {
        parts.push(format!("{} x{} ({})", type_name(*tc), n, *tc as char));
    }
    kv(out, "entries", &format!("{}  [{}]", a.toc.len(), parts.join(", ")))?;
    kv(out, "payload", &format!("{} bytes stored -> {} bytes unpacked", packed, unpacked))?;
    let _ = data;
    writeln!(out, "  table of contents (first 120 entries):")?;
    let mut shown = 0usize;
    for e in &a.toc {
        if shown >= 120 { break; }
        writeln!(out, "    {:<14} {:<46} {:>9} -> {:>9} bytes{}",
            format!("{} '{}'", type_name(e.tc), e.tc as char), e.name, e.csize, e.usize_,
            if e.cmpr { "  zlib" } else { "" })?;
        shown += 1;
    }
    if a.toc.len() > shown {
        writeln!(out, "    ... {} more entries (use --extract DIR to unpack all)", a.toc.len() - shown)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// zlib / DEFLATE inflater (RFC 1950 + RFC 1951)
// ---------------------------------------------------------------------------

struct BitIn<'a> { d: &'a [u8], pos: usize, buf: u32, n: u32 }

impl<'a> BitIn<'a> {
    fn new(d: &'a [u8]) -> BitIn<'a> { BitIn { d: d, pos: 0, buf: 0, n: 0 } }
    fn bits(&mut self, need: u32) -> Option<u32> {
        while self.n < need {
            if self.pos >= self.d.len() { return None; }
            self.buf |= (self.d[self.pos] as u32) << self.n;
            self.pos += 1;
            self.n += 8;
        }
        let mask: u32 = if need >= 32 { 0xffff_ffff } else { (1u32 << need) - 1 };
        let v = self.buf & mask;
        self.buf >>= need;
        self.n -= need;
        Some(v)
    }
    fn align(&mut self) {
        let drop = self.n % 8;
        if drop != 0 { self.buf >>= drop; self.n -= drop; }
    }
}

struct Huff { counts: [u16; 16], symbols: Vec<u16> }

impl Huff {
    fn build(lengths: &[u8]) -> Option<Huff> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l > 15 { return None; }
            counts[l as usize] = counts[l as usize].wrapping_add(1);
        }
        counts[0] = 0;
        let mut offs = [0u16; 16];
        let mut sum = 0usize;
        let mut len = 1usize;
        while len < 16 {
            offs[len] = sum as u16;
            sum += counts[len] as usize;
            len += 1;
        }
        let mut symbols = vec![0u16; sum];
        let mut offs2 = offs;
        let mut sym = 0usize;
        while sym < lengths.len() {
            let l = lengths[sym];
            if l > 0 {
                let o = offs2[l as usize] as usize;
                if o < symbols.len() { symbols[o] = sym as u16; }
                offs2[l as usize] += 1;
            }
            sym += 1;
        }
        Some(Huff { counts: counts, symbols: symbols })
    }
    fn decode(&self, br: &mut BitIn) -> Option<u16> {
        let mut code: u32 = 0;
        let mut first: u32 = 0;
        let mut index: u32 = 0;
        let mut len = 1usize;
        while len <= 15 {
            code |= br.bits(1)?;
            let count = self.counts[len] as u32;
            if (code as i64) - (count as i64) < first as i64 {
                let p = index as i64 + code as i64 - first as i64;
                if p < 0 { return None; }
                return self.symbols.get(p as usize).cloned();
            }
            index = index.wrapping_add(count);
            first = first.wrapping_add(count) << 1;
            code <<= 1;
            len += 1;
        }
        None
    }
}

const LEN_BASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
    35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEN_EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
    3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DIST_BASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
    257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DIST_EXTRA: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
    7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

fn fixed_tables() -> Option<(Huff, Huff)> {
    let mut lens = [0u8; 288];
    let mut i = 0usize;
    while i < 288 {
        lens[i] = if i < 144 { 8 } else if i < 256 { 9 } else if i < 280 { 7 } else { 8 };
        i += 1;
    }
    let dl = [5u8; 32];
    Some((Huff::build(&lens)?, Huff::build(&dl)?))
}

fn dynamic_tables(br: &mut BitIn) -> Option<(Huff, Huff)> {
    let hlit = br.bits(5)? as usize + 257;
    let hdist = br.bits(5)? as usize + 1;
    let hclen = br.bits(4)? as usize + 4;
    const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    let mut cl = [0u8; 19];
    let mut i = 0usize;
    while i < hclen {
        cl[ORDER[i]] = br.bits(3)? as u8;
        i += 1;
    }
    let clh = Huff::build(&cl)?;
    let mut lengths: Vec<u8> = Vec::with_capacity(hlit + hdist);
    while lengths.len() < hlit + hdist {
        let sym = clh.decode(br)?;
        if sym < 16 {
            lengths.push(sym as u8);
        } else if sym == 16 {
            let prev = match lengths.last() { Some(&p) => p, None => return None };
            let rep = 3 + br.bits(2)? as usize;
            let mut k = 0usize;
            while k < rep { lengths.push(prev); k += 1; }
        } else if sym == 17 {
            let rep = 3 + br.bits(3)? as usize;
            let mut k = 0usize;
            while k < rep { lengths.push(0); k += 1; }
        } else if sym == 18 {
            let rep = 11 + br.bits(7)? as usize;
            let mut k = 0usize;
            while k < rep { lengths.push(0); k += 1; }
        } else { return None; }
        if lengths.len() > hlit + hdist { return None; }
    }
    let lit = Huff::build(&lengths[..hlit])?;
    let dist = Huff::build(&lengths[hlit..hlit + hdist])?;
    Some((lit, dist))
}

fn inflate_raw(data: &[u8]) -> Option<Vec<u8>> {
    let mut br = BitIn::new(data);
    let mut out: Vec<u8> = Vec::new();
    loop {
        let last = br.bits(1)?;
        let btype = br.bits(2)?;
        if btype == 0 {
            br.align();
            let len = br.bits(16)? as usize;
            let nlen = br.bits(16)? as usize;
            if (len ^ 0xffff) != nlen { return None; }
            let mut i = 0usize;
            while i < len {
                out.push(br.bits(8)? as u8);
                i += 1;
            }
        } else if btype == 1 || btype == 2 {
            let (lit, dist) = if btype == 1 {
                match fixed_tables() { Some(t) => t, None => return None }
            } else {
                match dynamic_tables(&mut br) { Some(t) => t, None => return None }
            };
            loop {
                let sym = lit.decode(&mut br)? as usize;
                if sym < 256 {
                    out.push(sym as u8);
                } else if sym == 256 {
                    break;
                } else {
                    let li = sym - 257;
                    if li >= 29 { return None; }
                    let len = LEN_BASE[li] as usize + br.bits(LEN_EXTRA[li] as u32)? as usize;
                    let ds = dist.decode(&mut br)? as usize;
                    if ds >= 30 { return None; }
                    let d = DIST_BASE[ds] as usize + br.bits(DIST_EXTRA[ds] as u32)? as usize;
                    if d == 0 || d > out.len() { return None; }
                    let mut k = 0usize;
                    while k < len {
                        let b = out[out.len() - d];
                        out.push(b);
                        k += 1;
                    }
                }
            }
        } else {
            return None;
        }
        if last != 0 { break; }
    }
    Some(out)
}

pub fn zlib_inflate(d: &[u8]) -> Option<Vec<u8>> {
    if d.len() < 6 { return None; }
    let cmf = d[0];
    let flg = d[1];
    if (cmf & 0x0f) != 8 { return None; }
    if (((cmf as u16) << 8) | flg as u16) % 31 != 0 { return None; }
    let mut start = 2usize;
    if flg & 0x20 != 0 { start += 4; }
    if start >= d.len() { return None; }
    inflate_raw(&d[start..])
}

// ---------------------------------------------------------------------------
// minimal marshal reader (TOC values only)
// ---------------------------------------------------------------------------

// marshal 'T'/'F' values are decoded for completeness; the PYZ TOC reader
// only needs strings, ints, tuples, lists and dicts.
#[allow(dead_code)]
#[derive(Clone, Debug)]
enum MVal {
    None,
    Bool(bool),
    Int(i64),
    Str(String),
    Bytes(Vec<u8>),
    Tuple(Vec<MVal>),
    List(Vec<MVal>),
    Dict(Vec<(MVal, MVal)>),
    Other,
}

struct Mr<'a> { d: &'a [u8], o: usize, refs: Vec<MVal> }

impl<'a> Mr<'a> {
    fn u8(&mut self) -> Option<u8> {
        if self.o < self.d.len() { let v = self.d[self.o]; self.o += 1; Some(v) } else { None }
    }
    fn peek(&self) -> Option<u8> {
        if self.o < self.d.len() { Some(self.d[self.o]) } else { None }
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.o + n <= self.d.len() {
            let s = &self.d[self.o..self.o + n];
            self.o += n;
            Some(s)
        } else { None }
    }
    fn u16le(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some((b[0] as u16) | ((b[1] as u16) << 8))
    }
    fn u32le(&mut self) -> Option<u32> {
        let b = self.take(4)?;
        Some((b[0] as u32) | ((b[1] as u32) << 8) | ((b[2] as u32) << 16) | ((b[3] as u32) << 24))
    }
    fn i32le(&mut self) -> Option<i32> { Some(self.u32le()? as i32) }
    fn i64le(&mut self) -> Option<i64> {
        let lo = self.u32le()? as u64;
        let hi = self.u32le()? as u64;
        Some(((hi << 32) | lo) as i64)
    }
    fn vals(&mut self, n: usize) -> Option<Vec<MVal>> {
        let mut v = Vec::new();
        let mut i = 0usize;
        while i < n { v.push(self.val()?); i += 1; }
        Some(v)
    }
    fn val(&mut self) -> Option<MVal> {
        let b = self.u8()?;
        let flag = b & 0x80 != 0;
        let code = b & 0x7f;
        let v = match code {
            b'0' | b'N' => MVal::None,
            b'F' => MVal::Bool(false),
            b'T' => MVal::Bool(true),
            b'S' | b'.' => MVal::Other,
            b'i' => MVal::Int(self.i32le()? as i64),
            b'I' => MVal::Int(self.i64le()?),
            b'l' => {
                let n = self.i32le()?;
                let neg = n < 0;
                let count = if neg { -(n as i64) } else { n as i64 } as usize;
                let mut acc: i64 = 0;
                let mut i = 0usize;
                while i < count {
                    let d = self.u16le()? as i64;
                    if i < 5 { acc |= d << (15 * i); }
                    i += 1;
                }
                MVal::Int(if neg { -acc } else { acc })
            }
            b'g' => { self.take(8)?; MVal::Other }
            b'y' => { self.take(16)?; MVal::Other }
            b'f' => { let n = self.u8()? as usize; self.take(n)?; MVal::Other }
            b's' | b't' => {
                let n = self.u32le()? as usize;
                MVal::Bytes(self.take(n)?.to_vec())
            }
            b'u' | b'a' | b'A' => {
                let n = self.u32le()? as usize;
                let raw = self.take(n)?;
                MVal::Str(String::from_utf8_lossy(raw).into_owned())
            }
            b'z' | b'Z' => {
                let n = self.u8()? as usize;
                let raw = self.take(n)?;
                MVal::Str(String::from_utf8_lossy(raw).into_owned())
            }
            b'(' => { let n = self.u32le()? as usize; MVal::Tuple(self.vals(n)?) }
            b')' => { let n = self.u8()? as usize; MVal::Tuple(self.vals(n)?) }
            b'[' => { let n = self.u32le()? as usize; MVal::List(self.vals(n)?) }
            b'{' => {
                let mut pairs: Vec<(MVal, MVal)> = Vec::new();
                loop {
                    let p = self.peek()?;
                    if p == b'0' { self.o += 1; break; }
                    let k = self.val()?;
                    let v = self.val()?;
                    pairs.push((k, v));
                }
                MVal::Dict(pairs)
            }
            b'<' | b'>' => { let n = self.u32le()? as usize; self.vals(n)?; MVal::Other }
            b'r' => {
                let i = self.u32le()? as usize;
                self.refs.get(i).cloned().unwrap_or(MVal::Other)
            }
            _ => return None,
        };
        if flag { self.refs.push(v.clone()); }
        Some(v)
    }
}

fn mstr(v: &MVal) -> Option<String> {
    match v {
        &MVal::Str(ref s) => Some(s.clone()),
        &MVal::Bytes(ref b) => Some(String::from_utf8_lossy(b).into_owned()),
        _ => None,
    }
}

struct PyzItem { name: String, kind: i64, off: usize, len: usize }

fn pyz_entry(name: &str, meta: &MVal) -> Option<PyzItem> {
    match meta {
        &MVal::Tuple(ref t) => {
            if t.len() >= 3 {
                let kind = match t[0] { MVal::Int(v) => v, _ => return None };
                let off = match t[1] { MVal::Int(v) => v as usize, _ => return None };
                let len = match t[2] { MVal::Int(v) => v as usize, _ => return None };
                Some(PyzItem { name: name.to_string(), kind: kind, off: off, len: len })
            } else { None }
        }
        _ => None,
    }
}

/// Parse a PYZ archive (old: zlib-compressed marshal dict TOC; new PyInstaller
/// 6: uncompressed marshaled list TOC). Returns (pyc magic, module items).
fn parse_pyz(pyz: &[u8]) -> Result<(Vec<u8>, Vec<PyzItem>), String> {
    if pyz.len() < 16 || &pyz[..4] != b"PYZ\0" { return Err("bad PYZ magic".to_string()); }
    let pyc_magic = pyz[4..8].to_vec();
    let toc_off = be32(pyz, 8) as usize;
    if toc_off >= pyz.len() { return Err("PYZ TOC offset out of range".to_string()); }
    let tail = &pyz[toc_off..];
    let mut root: Option<MVal>;
    {
        let mut mr = Mr { d: tail, o: 0, refs: Vec::new() };
        root = mr.val();
    }
    if root.is_none() {
        if let Some(raw) = zlib_inflate(tail) {
            let mut mr = Mr { d: &raw, o: 0, refs: Vec::new() };
            root = mr.val();
        }
    }
    let root = root.ok_or_else(|| "PYZ TOC is not readable marshal data".to_string())?;
    let mut items: Vec<PyzItem> = Vec::new();
    match root {
        MVal::List(ls) => {
            for it in ls {
                let pair = match it { MVal::Tuple(ref t) => t, _ => continue };
                if pair.len() < 2 { continue; }
                let name = match mstr(&pair[0]) { Some(s) => s, None => continue };
                if let Some(e) = pyz_entry(&name, &pair[1]) { items.push(e); }
            }
        }
        MVal::Dict(ds) => {
            for (k, v) in ds {
                let name = match mstr(&k) { Some(s) => s, None => continue };
                if let Some(e) = pyz_entry(&name, &v) { items.push(e); }
            }
        }
        _ => return Err("unexpected PYZ TOC container".to_string()),
    }
    Ok((pyc_magic, items))
    // note: module bytes are addressed relative to the PYZ entry start by the caller
}

// ---------------------------------------------------------------------------
// extraction
// ---------------------------------------------------------------------------

/// Turn an archive-internal name into a safe relative path below the target
/// directory: '/' separators, no drive letters, no '..', no reserved chars.
fn sanitize_rel(name: &str) -> Option<PathBuf> {
    let mut p = PathBuf::new();
    let norm = name.replace('\\', "/");
    for comp in norm.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." { continue; }
        let clean: String = comp.chars().filter(|&c| {
            c != '\0' && c != ':' && c != '<' && c != '>' && c != '"' && c != '|'
                && c != '?' && c != '*' && (c as u32) >= 0x20
        }).collect();
        let trimmed = clean.trim_end_matches('.');
        if !trimmed.is_empty() { p.push(trimmed); }
    }
    if p.as_os_str().is_empty() { None } else { Some(p) }
}

fn write_rel(dest: &Path, rel: &Path, data: &[u8], st: &mut ExtractStats) -> Result<(), String> {
    let p = dest.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("cannot create '{}': {}", parent.display(), e))?;
    }
    fs::write(&p, data).map_err(|e| format!("cannot write '{}': {}", p.display(), e))?;
    st.files += 1;
    st.bytes += data.len() as u64;
    Ok(())
}

pub fn entry_data(data: &[u8], a: &Archive, e: &Entry) -> Result<Vec<u8>, String> {
    let s = a.base.checked_add(e.pos as usize).ok_or_else(|| "entry offset overflow".to_string())?;
    let end = s.checked_add(e.csize as usize).ok_or_else(|| "entry size overflow".to_string())?;
    if end > data.len() { return Err(format!("entry '{}' data is out of range", e.name)); }
    let raw = &data[s..end];
    if e.cmpr {
        match zlib_inflate(raw) {
            Some(v) => Ok(v),
            None => Err(format!("entry '{}': zlib inflate failed", e.name)),
        }
    } else {
        Ok(raw.to_vec())
    }
}

pub fn extract(data: &[u8], dest: &Path) -> Result<ExtractStats, String> {
    let a = detect(data).ok_or_else(|| "no PyInstaller CArchive found in this file".to_string())?;
    fs::create_dir_all(dest).map_err(|e| format!("cannot create '{}': {}", dest.display(), e))?;

    // Pass 1: locate PYZ archives (they carry the pyc magic for Python files).
    let mut pyc_magic: Option<Vec<u8>> = None;
    for e in &a.toc {
        if e.tc == b'z' || e.tc == b'Z' {
            let raw = entry_data(data, &a, e)?;
            let (magic, _) = parse_pyz(&raw)
                .map_err(|x| format!("PYZ entry '{}': {}", e.name, x))?;
            if pyc_magic.is_none() { pyc_magic = Some(magic); }
        }
    }
    let magic = pyc_magic.unwrap_or_else(|| vec![0, 0, 0, 0]);

    let mut st = ExtractStats { files: 0, bytes: 0, modules: 0, skipped: 0, pyz_archives: 0 };

    for e in &a.toc {
        match e.tc {
            b'o' => { st.skipped += 1; }
            b'z' | b'Z' => {
                let pyz = entry_data(data, &a, e)?;
                let (pmagic, items) = parse_pyz(&pyz)
                    .map_err(|x| format!("PYZ entry '{}': {}", e.name, x))?;
                st.pyz_archives += 1;
                for it in &items {
                    if it.off.saturating_add(it.len) > pyz.len() {
                        return Err(format!("PYZ item '{}' is out of range", it.name));
                    }
                    let raw = &pyz[it.off..it.off + it.len];
                    let body: Vec<u8> = match zlib_inflate(raw) {
                        Some(v) => v,
                        None => raw.to_vec(),
                    };
                    if it.kind == 2 {
                        let rel = match sanitize_rel(&it.name) {
                            Some(r) => PathBuf::from("PYZ").join(r),
                            None => continue,
                        };
                        write_rel(dest, &rel, &body, &mut st)?;
                    } else {
                        let mut rel_s = it.name.replace('.', "/");
                        if it.kind == 1 || it.kind == 3 {
                            rel_s.push_str("/__init__.pyc");
                        } else {
                            rel_s.push_str(".pyc");
                        }
                        let rel = match sanitize_rel(&rel_s) {
                            Some(r) => PathBuf::from("PYZ").join(r),
                            None => continue,
                        };
                        let mut outb = pmagic.clone();
                        outb.resize(4, 0);
                        outb.extend_from_slice(&[0u8; 12]);
                        outb.extend_from_slice(&body);
                        write_rel(dest, &rel, &outb, &mut st)?;
                        st.modules += 1;
                    }
                }
            }
            b's' | b'm' | b'M' => {
                // Marshaled code objects: prepend a synthetic 16-byte pyc header.
                let body = entry_data(data, &a, e)?;
                let rel0 = match sanitize_rel(&e.name) { Some(r) => r, None => continue };
                let mut os = rel0.into_os_string();
                os.push(".pyc");
                let rel = PathBuf::from(os);
                let mut outb = magic.clone();
                outb.resize(4, 0);
                outb.extend_from_slice(&[0u8; 12]);
                outb.extend_from_slice(&body);
                write_rel(dest, &rel, &outb, &mut st)?;
                st.modules += 1;
            }
            _ => {
                let body = entry_data(data, &a, e)?;
                let rel = match sanitize_rel(&e.name) {
                    Some(r) => r,
                    None => { st.skipped += 1; continue; }
                };
                write_rel(dest, &rel, &body, &mut st)?;
            }
        }
    }
    Ok(st)
}
