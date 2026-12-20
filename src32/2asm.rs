// 2asm.rs -- disassembly driver (module "2asm", step 2 of rvsite).
// Extracts executable sections from PE / ELF / Mach-O, resolves function
// names, imports and branch targets, then emits linear x86-64 Intel assembly
// text. The decoder itself lives in 2asm_x86.rs.
//
// Note: Rust identifiers cannot start with a digit, so main.rs binds this
// file as `mod disasm` through #[path = "2asm.rs"].

use asm_bc;
use asm_jvm;
use detect::{rd, Kind, Probe};
use disasm_x86;
use isa;
use output::crc32;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Write};

#[derive(Clone, Debug)]
pub struct Seg { pub name: String, pub va: u64, pub off: usize, pub size: usize }

#[derive(Clone, Debug)]
pub struct Symbol { pub name: String }

pub struct Image {
    pub base: u64,
    pub entry: u64,
    pub arch: &'static str,
    pub segs: Vec<Seg>,
    pub syms: BTreeMap<u64, Symbol>,
    pub imports: HashMap<u64, String>,
    pub fn_count: usize,
    pub dll_count: usize,
}

/// Public image view for the xrefs report (symbols, imports, exec segments).
pub fn image(data: &[u8], p: &Probe) -> Image {
    match p.kind {
        Kind::Pe => pe_image(data),
        Kind::Elf => elf_image(data, p),
        Kind::MachO32 | Kind::MachO64 => macho_image(data, p),
        _ => Image { base: 0, entry: 0, arch: "unknown", segs: Vec::new(),
            syms: BTreeMap::new(), imports: HashMap::new(), fn_count: 0, dll_count: 0 },
    }
}

fn rva2off(data: &[u8], rva: u64) -> Option<usize> {
    let e = rd::u32le(data, 0x3c) as usize;
    let c = e + 4;
    let nsec = rd::u16le(data, c + 2) as usize;
    let optsz = rd::u16le(data, c + 16) as usize;
    let so = c + 20 + optsz;
    let mut i = 0usize;
    while i < nsec.min(128) {
        let s = so + i * 40;
        if !rd::has(data, s, 40) { break; }
        let va = rd::u32le(data, s + 12) as u64;
        let vs = rd::u32le(data, s + 8) as u64;
        let raw = rd::u32le(data, s + 16) as u64;
        let ro = rd::u32le(data, s + 20) as usize;
        if rva >= va && rva < va + vs.max(raw) {
            let d = (rva - va) as usize;
            if ro.checked_add(d).map_or(false, |x| x < data.len()) { return Some(ro + d); }
            return None;
        }
        i += 1;
    }
    None
}

fn cstr(data: &[u8], o: usize, max: usize) -> String {
    rd::cstr(data, o, max)
}

fn pe_image(data: &[u8]) -> Image {
    let mut im = Image { base: 0, entry: 0, arch: "unknown", segs: Vec::new(),
        syms: BTreeMap::new(), imports: HashMap::new(), fn_count: 0, dll_count: 0 };
    let e = rd::u32le(data, 0x3c) as usize;
    let c = e + 4;
    let nsec = rd::u16le(data, c + 2) as usize;
    let optsz = rd::u16le(data, c + 16) as usize;
    let o = c + 20;
    im.arch = match rd::u16le(data, c) { 0x8664 => "x86-64 (AMD64)", 0x014c => "x86 (I386)",
        0xaa64 => "ARM64", 0x01c0 | 0x01c4 => "ARM", _ => "unknown" };
    let plus = rd::u16le(data, o) == 0x20b;
    im.base = if plus { rd::u64le(data, o + 24) } else { rd::u32le(data, o + 28) as u64 };
    im.entry = im.base + rd::u32le(data, o + 16) as u64;
    let so = o + optsz;
    let nrva_o = if plus { o + 108 } else { o + 92 };
    let dd_o = if plus { o + 112 } else { o + 96 };
    let nrva = rd::u32le(data, nrva_o) as usize;
    let dir = |i: usize| -> (u64, u64) {
        if i < nrva.min(16) { (rd::u32le(data, dd_o + i * 8) as u64,
                               rd::u32le(data, dd_o + i * 8 + 4) as u64) }
        else { (0, 0) }
    };

    // executable sections
    let mut sec_va = Vec::new();
    let mut sec_raw = Vec::new();
    let mut i = 0usize;
    while i < nsec.min(128) {
        let s = so + i * 40;
        if !rd::has(data, s, 40) { break; }
        let name = rd::fixed(data, s, 8);
        let vs = rd::u32le(data, s + 8) as usize;
        let va = rd::u32le(data, s + 12) as u64;
        let raw = rd::u32le(data, s + 16) as usize;
        let ro = rd::u32le(data, s + 20) as usize;
        let ch = rd::u32le(data, s + 36);
        sec_va.push(va); sec_raw.push(ro);
        if ch & 0x2000_0000 != 0 || ch & 0x0000_0020 != 0 {
            let size = raw.min(vs).min(data.len().saturating_sub(ro));
            if size > 0 {
                im.segs.push(Seg { name: name.clone(), va: im.base + va, off: ro, size });
            }
        }
        i += 1;
    }

    // .pdata exception directory: 12-byte RUNTIME_FUNCTION entries
    let (exc, excsz) = dir(3);
    if exc != 0 {
        if let Some(xo) = rva2off(data, exc) {
            let n = (excsz as usize / 12).min(4096);
            let mut j = 0usize;
            while j < n {
                let b = rd::u32le(data, xo + j * 12) as u64;
                if b == 0 { break; }
                let a = im.base + b;
                if !im.syms.contains_key(&a) {
                    im.syms.insert(a, Symbol { name: format!("fn_{:x}", a) });
                }
                im.fn_count += 1;
                j += 1;
            }
        }
    }

    // COFF symbol table (MinGW/GCC keeps real function names here)
    let psym = rd::u32le(data, c + 8) as usize;
    let nsym = rd::u32le(data, c + 12) as usize;
    let stroff = psym.saturating_add(nsym.saturating_mul(18));
    if psym > 0 && nsym > 0 && stroff < data.len() {
        let mut k = 0usize;
        while k < nsym.min(20000) {
            let s = psym + k * 18;
            if !rd::has(data, s, 18) { break; }
            let aux = rd::u8(data, s + 17) as usize;
            let secnum = rd::u16le(data, s + 12) as i16;
            let cls = rd::u8(data, s + 16);
            let ty = rd::u16le(data, s + 14);
            let val = rd::u32le(data, s + 8) as u64;
            let name = if rd::u32le(data, s) == 0 {
                let q = rd::u32le(data, s + 4) as usize;
                cstr(data, stroff.saturating_add(q), 256)
            } else { rd::fixed(data, s, 8) };
            if secnum > 0 && (secnum as usize) <= sec_va.len() && (cls == 2 || cls == 3) && !name.is_empty()
                && (ty & 0x20 != 0 || (val > 0 && val < 0x100000)) {
                let a = im.base + sec_va[(secnum - 1) as usize] + val;
                if !name.starts_with('.') || name.contains("startup") || name.len() > 2 {
                    im.syms.insert(a, Symbol { name: name.clone() });
                }
            }
            k += 1 + aux;
        }
    }

    // import directory -> IAT slot VA = "dll!function"
    let (imp, _impsz) = dir(1);
    if imp != 0 {
        if let Some(io) = rva2off(data, imp) {
            let mut j = 0usize;
            let mut dlls = HashMap::new();
            while j < 512 {
                let d = io + j * 20;
                if !rd::has(data, d, 20) { break; }
                let oft = rd::u32le(data, d) as u64;
                let nm = rd::u32le(data, d + 12) as u64;
                let ft = rd::u32le(data, d + 16) as u64;
                if oft == 0 && nm == 0 && ft == 0 { break; }
                let dll = if nm != 0 {
                    match rva2off(data, nm) { Some(x) => cstr(data, x, 128), None => String::from("?") }
                } else { String::from("?") };
                dlls.insert(dll.clone(), true);
                let thunk = if oft != 0 { oft } else { ft };
                if let Some(to) = rva2off(data, thunk) {
                    let mut q = 0usize;
                    while q < 1024 {
                        let v = rd::u64le(data, to + q * 8);
                        if v == 0 { break; }
                        let fname = if v & (1u64 << 63) != 0 {
                            format!("#{}", v & 0xffff)
                        } else if let Some(bo) = rva2off(data, v & 0x7fff_ffff) {
                            cstr(data, bo + 2, 256)
                        } else { String::from("?") };
                        im.imports.insert(im.base + ft + (q * 8) as u64,
                            format!("{}!{}", dll, fname));
                        q += 1;
                    }
                }
                j += 1;
            }
            im.dll_count = dlls.len();
        }
    }
    im
}

fn elf_image(data: &[u8], p: &Probe) -> Image {
    let mut im = Image { base: 0, entry: 0, arch: "unknown", segs: Vec::new(),
        syms: BTreeMap::new(), imports: HashMap::new(), fn_count: 0, dll_count: 0 };
    let le = p.le;
    let is64 = p.bits == 64;
    let em = rd::u16(data, 18, le);
    im.arch = match em { 62 => "x86-64 (AMD64)", 3 => "x86 (I386)", 183 => "ARM64",
        40 => "ARM", 243 => "RISCV", _ => "unknown" };
    let (entry, shoff, shentsize, shnum, shstrndx) = if is64 {
        (rd::u64(data, 24, le), rd::u64(data, 40, le) as usize, rd::u16(data, 58, le) as usize,
         rd::u16(data, 60, le) as usize, rd::u16(data, 62, le) as usize)
    } else {
        (rd::u32(data, 24, le) as u64, rd::u32(data, 32, le) as usize,
         rd::u16(data, 46, le) as usize, rd::u16(data, 48, le) as usize,
         rd::u16(data, 50, le) as usize)
    };
    im.entry = entry;
    if shoff == 0 || shentsize < 40 { return im; }
    let mut stroff = 0usize; let mut strsz = 0usize;
    if shstrndx < shnum {
        let h = shoff + shstrndx * shentsize;
        if rd::has(data, h, 40) {
            if is64 { stroff = rd::u64(data, h + 24, le) as usize; strsz = rd::u64(data, h + 32, le) as usize; }
            else { stroff = rd::u32(data, h + 16, le) as usize; strsz = rd::u32(data, h + 20, le) as usize; }
        }
    }
    let mut i = 0usize;
    while i < shnum.min(256) {
        let h = shoff + i * shentsize;
        if !rd::has(data, h, 40) { break; }
        let nmo = rd::u32(data, h, le) as usize;
        let name = if stroff > 0 && nmo < strsz {
            match stroff.checked_add(nmo) { Some(q) => cstr(data, q, 64), None => String::from("?") }
        } else { String::from("?") };
        let (addr, off, size, flags) = if is64 {
            (rd::u64(data, h + 16, le), rd::u64(data, h + 24, le) as usize,
             rd::u64(data, h + 32, le) as usize, rd::u64(data, h + 8, le))
        } else {
            (rd::u32(data, h + 12, le) as u64, rd::u32(data, h + 16, le) as usize,
             rd::u32(data, h + 20, le) as usize, rd::u32(data, h + 8, le) as u64)
        };
        if flags & 4 != 0 && size > 0 {
            let sz = size.min(data.len().saturating_sub(off));
            im.segs.push(Seg { name: name.clone(), va: if addr == 0 { off as u64 } else { addr },
                               off, size: sz });
        }
        i += 1;
    }
    // ELF symbol tables: STT_FUNC entries -> real names
    let mut j = 0usize;
    while j < shnum.min(256) {
        let h = shoff + j * shentsize;
        if !rd::has(data, h, 40) { break; }
        let stype = rd::u32(data, h + 4, le);
        let (soff, ssize, esz) = if is64 {
            (rd::u64(data, h + 24, le) as usize, rd::u64(data, h + 32, le) as usize, 24usize)
        } else {
            (rd::u32(data, h + 16, le) as usize, rd::u32(data, h + 20, le) as usize, 16usize)
        };
        if stype == 2 || stype == 11 { // SYMTAB / DYNSYM
            let link = rd::u32(data, h + if is64 { 40 } else { 24 }, le) as usize; // sh_link
            let stro = if link < shnum {
                let sh = shoff + link * shentsize;
                if is64 { rd::u64(data, sh + 24, le) as usize } else { rd::u32(data, sh + 16, le) as usize }
            } else { 0 };
            let n = (ssize / esz).min(20000);
            let mut q = 0usize;
            while q < n {
                let s = soff + q * esz;
                if !rd::has(data, s, esz) { break; }
                let (nmo, info, val) = if is64 {
                    (rd::u32(data, s, le) as usize, rd::u8(data, s + 4), rd::u64(data, s + 8, le))
                } else {
                    (rd::u32(data, s, le) as usize, rd::u8(data, s + 12), rd::u32(data, s + 4, le) as u64)
                };
                if info & 0xf == 2 && val != 0 {
                    let nm = cstr(data, stro.saturating_add(nmo), 128);
                    if !nm.is_empty() {
                        im.syms.insert(val, Symbol { name: nm });
                        im.fn_count += 1;
                    }
                }
                q += 1;
            }
        }
        j += 1;
    }
    im
}

fn macho_image(data: &[u8], p: &Probe) -> Image {
    let mut im = Image { base: 0, entry: 0, arch: "unknown", segs: Vec::new(),
        syms: BTreeMap::new(), imports: HashMap::new(), fn_count: 0, dll_count: 0 };
    let le = p.le;
    let is64 = p.bits == 64;
    let cpu = rd::u32(data, 4, le);
    im.arch = match cpu { 0x0100_0007 => "x86-64 (AMD64)", 7 => "x86 (I386)",
        0x0100_000c => "ARM64", 12 => "ARM", _ => "unknown" };
    let ncmds = rd::u32(data, 16, le) as usize;
    let mut o = if is64 { 32usize } else { 28usize };
    let mut i = 0usize;
    while i < ncmds.min(256) {
        if !rd::has(data, o, 8) { break; }
        let cmd = rd::u32(data, o, le);
        let sz = rd::u32(data, o + 4, le) as usize;
        if sz < 8 || !rd::has(data, o, sz) { break; }
        if cmd == 0x19 || cmd == 0x1 {
            let seg64 = cmd == 0x19;
            let nsects = rd::u32(data, o + if seg64 { 64 } else { 48 }, le) as usize;
            let so = o + if seg64 { 72 } else { 56 };
            let esz = if seg64 { 80 } else { 68 };
            let mut k = 0usize;
            while k < nsects.min(64) {
                let s = so + k * esz;
                if !rd::has(data, s, esz) { break; }
                let nm = rd::fixed(data, s, 16);
                let (addr, off, size) = if seg64 {
                    (rd::u64(data, s + 32, le), rd::u32(data, s + 48, le) as usize,
                     rd::u64(data, s + 40, le) as usize)
                } else {
                    (rd::u32(data, s + 24, le) as u64, rd::u32(data, s + 36, le) as usize,
                     rd::u32(data, s + 28, le) as usize)
                };
                if nm == "__text" || nm.contains("text") {
                    let z = size.min(data.len().saturating_sub(off));
                    if z > 0 { im.segs.push(Seg { name: nm, va: addr, off, size: z }); }
                }
                k += 1;
            }
        }
        if cmd == 0x2 { // LC_SYMTAB
            let symoff = rd::u32(data, o + 8, le) as usize;
            let nsyms = rd::u32(data, o + 12, le) as usize;
            let stroff = rd::u32(data, o + 16, le) as usize;
            let mut q = 0usize;
            while q < nsyms.min(20000) {
                let s = symoff + q * (if is64 { 16 } else { 12 });
                if !rd::has(data, s, 16) { break; }
                let nmo = rd::u32(data, s, le) as usize;
                let val = if is64 { rd::u64(data, s + 8, le) } else { rd::u32(data, s + 4, le) as u64 };
                let ty = rd::u8(data, s + 4);
                if val != 0 && ty & 0x0e != 0 {
                    let nm = cstr(data, stroff.saturating_add(nmo), 128);
                    if !nm.is_empty() {
                        let clean = if nm.starts_with('_') { nm[1..].to_string() } else { nm };
                        im.syms.insert(val, Symbol { name: clean });
                        im.fn_count += 1;
                    }
                }
                q += 1;
            }
        }
        o += sz;
        i += 1;
    }
    im
}

// ---------------------------------------------------------------------------
// -d / --disasm : pure NASM-ready assembly output.
// No address column, no section banners, no report headers. All explanatory
// text (input file, image base, entry, functions, imports, per-line VAs) is
// written as `;` comments. The result compiles with: nasm -f bin file.asm
// ---------------------------------------------------------------------------

fn nasm_label(s: &str, used: &mut HashSet<String>) -> String {
    let mut t = String::new();
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() || "_$?@~".contains(ch) { t.push(ch); }
        else { t.push('_'); }
    }
    let first = t.chars().next();
    if t.is_empty() || first.map_or(false, |c| c.is_ascii_digit() || c == '.') {
        t = format!("L_{}", t);
    }
    let base = t.clone();
    let mut k = 1u32;
    while used.contains(&t) { t = format!("{}_{}", base, k); k += 1; }
    used.insert(t.clone());
    t
}

fn info_for(a: u64, im: &Image) -> Option<String> {
    if let Some(s) = im.imports.get(&a) { return Some(s.clone()); }
    if let Some(s) = im.syms.get(&a) { return Some(format!("<{}>", s.name)); }
    None // never emit "<.text+0x...>" in NASM mode: no section offsets
}

fn nasm_note(ins: &disasm_x86::Insn, im: &Image) -> String {
    let mut s = format!("; 0x{:x}", ins.addr);
    if let Some(t) = ins.target {
        if let Some(i) = info_for(t, im) { s.push_str(&format!(" -> {}", i)); }
    } else if let Some(m) = ins.mem {
        if let Some(i) = info_for(m, im) { s.push_str(&format!(" # {}", i)); }
    }
    s
}

fn db_line(ins: &disasm_x86::Insn) -> String {
    let mut s = String::new();
    for (i, b) in ins.bytes.iter().enumerate() {
        if i > 0 { s.push_str(", "); }
        s.push_str(&format!("0x{:02x}", b));
    }
    s
}

fn ops_has_abs(ops: &str) -> bool {
    // decoder prints absolute memory operands as `[0x...]` (possibly after a
    // segment prefix, which was already handled); any base/index has a name.
    let b = ops.as_bytes();
    let mut i = 0usize;
    while i + 1 < b.len() {
        if b[i] == b'[' && b[i + 1] == b'0' && i + 2 < b.len() && b[i + 2] == b'x' {
            return true;
        }
        i += 1;
    }
    false
}

fn prefix_lost(ins: &disasm_x86::Insn) -> bool {
    let b = &ins.bytes;
    if b.is_empty() { return true; }
    let mut i = 0usize;
    let mut rex = 0u8;
    let mut has66 = false;
    let mut has67 = false;
    let mut seg: Option<u8> = None;
    let mut rep = 0u8;
    let mut has_lock = false;
    while i < b.len() {
        let c = b[i];
        match c {
            0xf0 => {
                if has_lock || rex != 0 { return true; }
                has_lock = true; i += 1;
            }
            0xf2 | 0xf3 => {
                if rep != 0 || rex != 0 { return true; }
                rep = c; i += 1;
            }
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 => {
                if seg.is_some() || rex != 0 { return true; }
                seg = Some(c); i += 1;
            }
            0x66 => {
                if has66 || rex != 0 { return true; }
                has66 = true; i += 1;
            }
            0x67 => {
                if has67 || rex != 0 { return true; }
                has67 = true; i += 1;
            }
            0x40..=0x4f => {
                if rex != 0 { return true; }
                rex = c; i += 1;
            }
            _ => break,
        }
    }
    if has67 { return true; }
    if let Some(s) = seg {
        let sn = match s { 0x26 => "es", 0x2e => "cs", 0x36 => "ss",
                           0x3e => "ds", 0x64 => "fs", _ => "gs" };
        if !ins.ops.contains(&format!("[{}:", sn)) { return true; }
    }
    if has_lock && !ins.mn.starts_with("lock ") { return true; }
    if ins.mn.starts_with("lock ") {
        // NASM warns "instruction is not lockable" and still emits prefix+
        // instruction; keep raw bytes for non-lockable / register-only forms.
        let core = &ins.mn[5..];
        let lockable = ["add", "adc", "and", "btc", "btr", "bts", "cmpxchg",
                        "cmpxchg8b", "cmpxchg16b", "dec", "inc", "neg", "not",
                        "or", "sbb", "sub", "xor", "xadd", "xchg"].iter()
                        .any(|m| core == *m);
        if !lockable || !ins.ops.contains('[') { return true; }
    }
    if rep != 0 {
        let ok = ins.mn.starts_with("rep ") || ins.mn.starts_with("repne ")
            || ins.mn == "pause" || ins.ops.contains("xmm");
        if !ok { return true; }
    }
    if has66 {
        if ins.mn == "nop" || ins.mn == "push" || ins.mn == "pop"
            || ins.mn == "ret" || ins.mn == "leave" || ins.mn == "hlt"
            || ins.mn == "jmp" || ins.mn == "call" || ins.mn.starts_with("j") {
            return true;
        }
    }
    if rex != 0 {
        // push/pop only use REX.B; every other REX bit is ignored.
        if (ins.mn == "push" || ins.mn == "pop") && rex != 0x41 { return true; }
        // jmp/call direct ignore REX completely; indirect only uses REX.B.
        if ins.mn == "jmp" || ins.mn == "call" {
            if ins.target.is_some() || rex != 0x41 { return true; }
        }
        if ins.mn == "nop" || ins.mn == "ret" || ins.mn == "leave"
            || ins.mn == "hlt" || ins.mn == "int3" {
            return true;
        }
        // REX.W selects the 64-bit forms of these; any other REX bits are lost.
        if ins.mn == "cdqe" || ins.mn == "cqo" {
            if rex != 0x48 { return true; }
        }
        if ins.mn == "cwde" || ins.mn == "cdq" || ins.mn == "cbw" || ins.mn == "cwd" {
            return true;
        }
        if rex == 0x40 {
            let low_byte = ["spl", "bpl", "sil", "dil"].iter().any(|r| {
                ins.ops.split(|c: char| !c.is_ascii_alphanumeric()).any(|t| t == *r)
            });
            if !low_byte { return true; }
        }
    }
    false
}

fn nasmize(ins: &disasm_x86::Insn, labels: &HashMap<u64, String>) -> (String, String) {
    let db = || (String::from("db"), db_line(ins));
    let mut mn = ins.mn.clone();
    if mn == "movabs" { mn = String::from("mov"); }
    // Placeholder mnemonics from the decoder are not NASM instructions.
    // Preserve the exact bytes as db instead, so the file still assembles.
    if mn == "fpu" || mn == "io" || mn == "str" || mn == "in" || mn == "out"
        || mn.starts_with("sse")
        || mn.contains(' ') && !mn.starts_with("lock ") && !mn.starts_with("rep ")
        && !mn.starts_with("repne ") {
        return db();
    }
    // A redundant zero displacement (disp8/disp32 = 0) is shortened by NASM
    // the instruction length and shifting every following address.
    if ins.disp0 || ins.force_db { return db(); }
    // NASM drops cs/ds/ss/es segment overrides in 64-bit mode (with a warning)
    // and would emit different bytes. fs:/gs: are valid and must be kept.
    if ins.ops.contains("[cs:") || ins.ops.contains("[ds:")
        || ins.ops.contains("[ss:") || ins.ops.contains("[es:") {
        return db();
    }
    // NASM optimizes `movsxd rax, eax` to the shorter `cdqe` (48 98),
    // changing the original 48 63 C0 encoding; keep those bytes raw.
    if mn == "movsxd" && ins.ops == "rax, eax" { return db(); }
    // xchg r8, r8 is commutative; NASM canonicalizes the operand order and
    // may pick the other ModRM encoding (bytes differ). Keep raw for this form.
    if mn == "xchg" && !ins.ops.contains('[') { return db(); }
    // Absolute [disp32] memory operands (SIB no-base form) trigger NASM's
    // deprecated implicit-DEFAULT-ABS warning and may be re-encoded; keep raw.
    if ops_has_abs(&ins.ops) { return db(); }
    // Any prefix/encoding NASM would drop or shorten -> keep exact bytes.
    if mn == "nop" {
        let one_byte = ins.bytes.len() == 1 && ins.bytes[0] == 0x90;
        let multi_nop = ins.bytes.get(0) == Some(&0x0f);
        if !one_byte && !multi_nop { return db(); }
    }
    if prefix_lost(ins) { return db(); }
    // A direct branch without a real instruction-start label cannot be
    // represented by a symbol; keep the raw bytes instead of emitting an
    // absolute operand that NASM would mis-encode.
    if let Some(t) = ins.target {
        if !labels.contains_key(&t) { return db(); }
    }
    let mut ops = ins.ops
        .replace("qword ptr ", "qword ")
        .replace("dword ptr ", "dword ")
        .replace("word ptr ", "word ")
        .replace("byte ptr ", "byte ");
    // RIP-relative -> NASM `[rel $ + K]`. NASM has no `rip` symbol and a
    // bare 0x... address would be encoded as an *absolute* disp32 (truncated
    // above 4GB, with "dword displacement exceeds bounds" warnings and wrong
    // bytes). K = target - instruction_start = insn_len + disp32, so NASM
    // computes disp32 = K - insn_len, exactly the original displacement.
    if let Some(abs) = ins.mem {
        if let Some(st) = ops.find("[rip") {
            if let Some(rel_end) = ops[st..].find(']') {
                let en = st + rel_end + 1;
                let k = abs as i128 - ins.addr as i128;
                let expr = if k >= 0 { format!("[rel $ + 0x{:x}]", k) }
                           else { format!("[rel $ - 0x{:x}]", -k) };
                ops = format!("{}{}{}", &ops[..st], expr, &ops[en..]);
            }
        }
    }
    // A sign-extended imm32 shown as unsigned 0xffffXXXX must be written as
    // a negative number, otherwise NASM widens it to imm64 / warns about a
    // signed dword immediate exceeding bounds and emits different bytes.
    if mn != "mov" && mn != "movabs" {
        let parts: Vec<String> = ops.split(", ").map(|x| x.to_string()).collect();
        if parts.len() == 2 && parts[1].starts_with("0x") {
            if let Ok(v) = u64::from_str_radix(&parts[1][2..], 16) {
                if (0x8000_0000..=0xffff_ffff).contains(&v) {
                    ops = format!("{}, -0x{:x}", parts[0], 0x1_0000_0000u64 - v);
                }
            }
        }
    }
    // Branch operand -> label, with an explicit encoding-size keyword so
    // NASM does not relax `jmp/jcc rel32` to rel8 or widen `jcc rel8` to rel32.
    // Either change shifts every following address and corrupts all
    // RIP-relative operands (the original code used the wrong ones silently).
    if let Some(t) = ins.target {
        if let Some(l) = labels.get(&t) {
            let mut qual = "";
            if mn == "jmp" {
                if ins.len == 2 { qual = "short "; }
                else if ins.len == 5 { qual = "strict near "; }
            } else if mn.starts_with('j') && mn != "jmp" && mn != "jrcxz" {
                if ins.len == 2 { qual = "short "; }
                else if ins.len == 6 { qual = "strict near "; }
            }
            if mn == "jmp" || mn.starts_with('j') {
                ops = format!("{}{}", qual, l);
            } else {
                ops = ops.replace(&format!("0x{:x}", t), l);
            }
        }
    }
    (mn, ops)
}

fn emit_raw(out: &mut dyn Write, b: &[u8]) -> io::Result<()> {
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == 0 {
            let mut j = i + 1;
            while j < b.len() && b[j] == 0 { j += 1; }
            if j - i >= 16 {
                writeln!(out, "    times 0x{:x} db 0", j - i)?;
                i = j;
                continue;
            }
        }
        let n = 16usize.min(b.len() - i);
        write!(out, "    db ")?;
        let mut k = 0usize;
        while k < n {
            if k > 0 { write!(out, ", ")?; }
            write!(out, "0x{:02x}", b[i + k])?;
            k += 1;
        }
        writeln!(out)?;
        i += n;
    }
    Ok(())
}

// Full-image mode: keep the original bytes verbatim and put the readable
// disassembly in a comment. Re-encoding mnemonics is inherently lossy (NASM
// may choose another equivalent encoding for mov/add/imm forms), and a single
// length change shifts the rest of the flat image and produces the
// 0xc000007b "not a valid PE" popup. db of ins.bytes is byte-exact by design.
fn emit_code_bytes(out: &mut dyn Write, data: &[u8], g: &Seg,
                   labels: &HashMap<u64, String>, im: &Image) -> io::Result<()> {
    let code = &data[g.off..g.off + g.size.min(data.len().saturating_sub(g.off))];
    let mut q = 0usize;
    while q < code.len() {
        let ins = disasm_x86::decode(&code[q..], g.va + q as u64);
        let n = ins.len.max(1).min(code.len() - q);
        if let Some(l) = labels.get(&ins.addr) {
            let extra = info_for(ins.addr, im).unwrap_or_default();
            writeln!(out, "{}:  ; 0x{:x} {}", l, ins.addr, extra)?;
        }
        let (mn, ops) = nasmize(&ins, labels);
        let mut bytes = String::new();
        for k in 0..n {
            if k > 0 { bytes.push_str(", "); }
            bytes.push_str(&format!("0x{:02x}", code[q + k]));
        }
        write!(out, "    db {}", bytes)?;
        if mn == "db" {
            write!(out, "  ; {}", nasm_note(&ins, im))?;
        } else {
            write!(out, "  ; {} {}  {}", mn, ops, nasm_note(&ins, im))?;
        }
        writeln!(out)?;
        q += n;
    }
    Ok(())
}

fn emit_code(out: &mut dyn Write, data: &[u8], g: &Seg,
             labels: &HashMap<u64, String>, im: &Image) -> io::Result<()> {
    let code = &data[g.off..g.off + g.size.min(data.len().saturating_sub(g.off))];
    let mut q = 0usize;
    while q < code.len() {
        let ins = disasm_x86::decode(&code[q..], g.va + q as u64);
        if let Some(l) = labels.get(&ins.addr) {
            let extra = info_for(ins.addr, im).unwrap_or_default();
            writeln!(out, "{}:  ; 0x{:x} {}", l, ins.addr, extra)?;
        }
        let (mn, ops) = nasmize(&ins, labels);
        let note = nasm_note(&ins, im);
        writeln!(out, "    {:<9} {:<52} {}", mn, ops, note)?;
        q += ins.len;
    }
    Ok(())
}

pub fn report_nasm(data: &[u8], p: &Probe, path: &std::path::Path,
                   out: &mut dyn Write, asm_only: bool, jasmin: bool) -> io::Result<()> {
    // One switch per instruction set / VM. Every backend emits an asm-style
    // listing whose header states the ISA and the inferred source language.
    match p.kind {
        Kind::JavaClass => return asm_jvm::report_jvm(data, p, path, out, jasmin),
        Kind::Wasm => return asm_bc::report_wasm(data, p, path, out),
        Kind::Dex => return asm_bc::report_dex(data, p, path, out),
        Kind::Luac => return asm_bc::report_luac(data, p, path, out),
        Kind::Script => {
            let isa = isa::identify(data, p);
            writeln!(out, "; rvsite 2asm - shebang script (no machine code)")?;
            writeln!(out, "; input: {}", path.display())?;
            writeln!(out, "; instruction set: {}", isa.name)?;
            writeln!(out, "; likely source: {}", isa.language)?;
            writeln!(out, "; evidence: {}", isa.evidence)?;
            writeln!(out, "; interpreter line: {}", String::from_utf8_lossy(
                &data[..data.len().min(120)]).lines().next().unwrap_or(""))?;
            writeln!(out, "; nothing to disassemble: a script is source, not machine code")?;
            return Ok(());
        }
        _ => {}
    }
    let im = match p.kind {
        Kind::Pe => pe_image(data),
        Kind::Elf => elf_image(data, p),
        Kind::MachO32 | Kind::MachO64 => macho_image(data, p),
        _ => Image { base: 0, entry: 0, arch: "unknown", segs: Vec::new(),
            syms: BTreeMap::new(), imports: HashMap::new(), fn_count: 0, dll_count: 0 },
    };
    let x86_32 = im.arch == "x86 (I386)";
    if (im.arch != "x86-64 (AMD64)" && !x86_32) || im.segs.is_empty() {
        let a = if im.arch == "unknown" { p.name } else { im.arch };
        return asm_bc::report_native_db(data, p, path, out, a);
    }
    let isa = isa::identify(data, p);
    writeln!(out, "; rvsite 2asm - NASM-ready x86/x86-64 assembly (Intel/NASM syntax)")?;
    writeln!(out, "; input: {}", path.display())?;
    writeln!(out, "; size: {} bytes (0x{:x})  crc32: {:08x}", data.len(), data.len(), crc32(data))?;
    writeln!(out, "; instruction set: {}  ({})", isa.name, isa.evidence)?;
    writeln!(out, "; likely source language: {}", isa.language)?;
    writeln!(out, "; also possible: {}", isa.also)?;
    writeln!(out, "; how: {}", isa.note)?;
    if im.arch != "unknown" {
        writeln!(out, "; architecture: {}", im.arch)?;
        writeln!(out, "; image base: 0x{:x}", im.base)?;
        if im.entry != 0 {
            writeln!(out, "; entry: 0x{:x} {}", im.entry,
                info_for(im.entry, &im).unwrap_or_default())?;
        }
    }
    for g in &im.segs {
        writeln!(out, "; exec section: {} VA 0x{:x}..0x{:x} file 0x{:x}..0x{:x}",
            g.name, g.va, g.va + g.size as u64, g.off, g.off + g.size)?;
    }
    writeln!(out, "; functions: {}  named symbols: {}  imports: {} slots from {} DLLs",
        im.fn_count, im.syms.len(), im.imports.len(), im.dll_count)?;
    writeln!(out, "; labels: function names from symbol tables; L_<va> for branch targets")?;
    writeln!(out, "; notes are `;` comments; `[rel $ + K]` reproduces the original")?;
    writeln!(out, "; RIP-relative disp32 exactly; branch size is forced to the original")?;
    writeln!(out, "; encoding so NASM cannot shift any following address")?;
    writeln!(out, "; linear sweep: code and data are not separated")?;
    if asm_only {
        writeln!(out, "; asm-only mode: outputs executable sections only")?;
        writeln!(out, "; compile: nasm -f bin out.asm -o out.bin  (flat code, no PE header)")?;
        writeln!(out, "; nasm -f {} out.asm -o out.obj  (COFF object, needs a linker)",
            if x86_32 { "win32" } else { "win64" })?;
        writeln!(out, ";")?;
    } else {
        writeln!(out, "; FULL-IMAGE mode: every byte (headers, data AND code) is emitted")?;
        writeln!(out, "; verbatim as db; the disassembly is shown in comments. Emitting")?;
        writeln!(out, "; code as mnemonics lets NASM pick a different (but equivalent)")?;
        writeln!(out, "; encoding, which shifts every following address and breaks the PE.")?;
        writeln!(out, "; Unmodified output rebuilds to a byte-identical runnable exe with:")?;
        writeln!(out, ";     nasm -f bin out.asm -o rebuilt.exe")?;
        writeln!(out, "; A 0xc000007b popup means Windows could not load the result: the")?;
        writeln!(out, "; output is not a valid PE image (missing -f bin, stripped db header,")?;
        writeln!(out, "; or a non-x86-64 input). Check this header before running it.")?;
        writeln!(out, "; Do NOT use `nasm -f win64` + rename: that produces a COFF object")?;
        writeln!(out, "; (`not a valid application` on Windows). Use --asm-only for a")?;
        writeln!(out, "; linkable object without the original image.")?;
        writeln!(out, ";")?;
    }

    // Pass 1: instruction starts and in-section branch targets.
    let mut starts: HashSet<u64> = HashSet::new();
    let mut targets: Vec<u64> = Vec::new();
    for g in &im.segs {
        let code = &data[g.off..g.off + g.size.min(data.len().saturating_sub(g.off))];
        let mut q = 0usize;
        while q < code.len() {
            let ins = disasm_x86::decode(&code[q..], g.va + q as u64);
            starts.insert(ins.addr);
            if let Some(t) = ins.target {
                if im.segs.iter().any(|s| t >= s.va && t < s.va + s.size as u64) {
                    targets.push(t);
                }
            }
            q += ins.len;
        }
    }
    // Pass 2: build labels only for addresses that are real instruction starts.
    let mut used: HashSet<String> = HashSet::new();
    let mut labels: HashMap<u64, String> = HashMap::new();
    for (a, s) in &im.syms {
        if starts.contains(a) { labels.insert(*a, nasm_label(&s.name, &mut used)); }
    }
    for t in &targets {
        if starts.contains(t) && !labels.contains_key(t) {
            labels.insert(*t, nasm_label(&format!("L_{:x}", t), &mut used));
        }
    }

    writeln!(out, "bits {}", if x86_32 { 32 } else { 64 })?;
    if x86_32 {
        writeln!(out, "; 32-bit image: mnemonics in comments are long-mode decoder hints;")?;
        writeln!(out, "; the db bytes are authoritative and reassemble byte-for-byte.")?;
    }
    if asm_only {
        writeln!(out, "%ifidn __OUTPUT_FORMAT__, bin")?;
        writeln!(out, "org 0x{:x}", im.segs[0].va)?;
        writeln!(out, "%endif")?;
        writeln!(out, "section .text")?;
        writeln!(out)?;
        let mut cursor = im.segs[0].va;
        for g in &im.segs {
            if g.va > cursor {
                writeln!(out, "; gap 0x{:x}..0x{:x} ({} bytes)", cursor, g.va, g.va - cursor)?;
                writeln!(out, "times 0x{:x} db 0", g.va - cursor)?;
                cursor = g.va;
            }
            writeln!(out, "; section {} at 0x{:x}", g.name, g.va)?;
            emit_code(out, data, g, &labels, &im)?;
            cursor = cursor.saturating_add(g.size as u64);
        }
    } else {
        // Whole-image layout: emit raw bytes around each executable section so
        // the final flat binary is the original file with .text disassembled.
        writeln!(out, "%ifnidn __OUTPUT_FORMAT__, bin")?;
        writeln!(out, "%error \"rvsite -d emits a complete flat image; use nasm -f bin out.asm -o out.exe (or --asm-only for an object)\"")?;
        writeln!(out, "%endif")?;
        let mut segs: Vec<&Seg> = im.segs.iter()
            .filter(|g| g.size > 0 && g.off < data.len()).collect();
        segs.sort_by_key(|g| g.off);
        let mut cursor = 0usize;
        let mut raw_no = 0usize;
        let mut code_no = 0usize;
        for g in segs {
            let end = g.off.saturating_add(g.size).min(data.len());
            if g.off < cursor || end <= g.off { continue; }
            if g.off > cursor {
                writeln!(out)?;
                writeln!(out, "; raw image bytes 0x{:x}..0x{:x}", cursor, g.off)?;
                writeln!(out, "section .raw{} align=1", raw_no)?;
                emit_raw(out, &data[cursor..g.off])?;
                raw_no += 1;
            }
            writeln!(out)?;
            writeln!(out, "; section {} at 0x{:x}", g.name, g.va)?;
            writeln!(out, "section .code{} align=1 vstart=0x{:x}", code_no, g.va)?;
            emit_code_bytes(out, data, g, &labels, &im)?;
            code_no += 1;
            cursor = end;
        }
        if cursor < data.len() {
            writeln!(out)?;
            writeln!(out, "; raw image bytes 0x{:x}..0x{:x}", cursor, data.len())?;
            writeln!(out, "section .raw{} align=1", raw_no)?;
            emit_raw(out, &data[cursor..])?;
        }
    }
    writeln!(out)?;
    writeln!(out, "; end of 2asm output")?;
    Ok(())
}

// Extension points: report_nasm() dispatches on detect::Kind to a backend per
// instruction set (2asm_x86.rs / 2asm_jvm.rs / 2asm_bc.rs); isa.rs maps the
// ISA/VM to a source-language family. x86 32-bit and x86-64 share the linear
// sweep decoder; other native ISAs get byte-exact db listings.
