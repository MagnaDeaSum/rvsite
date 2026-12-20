// detect.rs -- magic-number probe: "is this an executable / bytecode file?"
// Nothing is executed or loaded; we only look at bytes.

pub mod rd {
    // Bounds-safe readers. Out-of-range reads return 0; callers that care
    // about truncation should use has() first.
    pub fn has(d: &[u8], o: usize, n: usize) -> bool {
        o.checked_add(n).map_or(false, |e| e <= d.len())
    }
    pub fn u8(d: &[u8], o: usize) -> u8 {
        if o < d.len() { d[o] } else { 0 }
    }
    pub fn u16le(d: &[u8], o: usize) -> u16 {
        (u8(d, o) as u16) | ((u8(d, o + 1) as u16) << 8)
    }
    pub fn u16be(d: &[u8], o: usize) -> u16 {
        ((u8(d, o) as u16) << 8) | (u8(d, o + 1) as u16)
    }
    pub fn u32le(d: &[u8], o: usize) -> u32 {
        (u16le(d, o) as u32) | ((u16le(d, o + 2) as u32) << 16)
    }
    pub fn u32be(d: &[u8], o: usize) -> u32 {
        ((u16be(d, o) as u32) << 16) | (u16be(d, o + 2) as u32)
    }
    pub fn u64le(d: &[u8], o: usize) -> u64 {
        (u32le(d, o) as u64) | ((u32le(d, o + 4) as u64) << 32)
    }
    pub fn u64be(d: &[u8], o: usize) -> u64 {
        ((u32be(d, o) as u64) << 32) | (u32be(d, o + 4) as u64)
    }
    pub fn u16(d: &[u8], o: usize, le: bool) -> u16 {
        if le { u16le(d, o) } else { u16be(d, o) }
    }
    pub fn u32(d: &[u8], o: usize, le: bool) -> u32 {
        if le { u32le(d, o) } else { u32be(d, o) }
    }
    pub fn u64(d: &[u8], o: usize, le: bool) -> u64 {
        if le { u64le(d, o) } else { u64be(d, o) }
    }
    pub fn fixed(d: &[u8], o: usize, n: usize) -> String {
        let mut s = String::new();
        let mut i = 0usize;
        while i < n {
            let b = u8(d, o + i);
            if b == 0 {
                break;
            }
            if (0x20..=0x7e).contains(&b) {
                s.push(b as char);
            } else {
                s.push('.');
            }
            i += 1;
        }
        s
    }
    pub fn cstr(d: &[u8], o: usize, max: usize) -> String {
        let mut s = String::new();
        let mut i = 0usize;
        while i < max {
            let b = u8(d, o + i);
            if b == 0 {
                break;
            }
            if (0x20..=0x7e).contains(&b) {
                s.push(b as char);
            } else {
                s.push('.');
            }
            i += 1;
        }
        s
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Pe,
    Elf,
    MachO32,
    MachO64,
    MachOFat,
    JavaClass,
    Wasm,
    Dex,
    Luac,
    Script,
    Zip,        // ZIP / APK / JAR / docx ... container
    Pyc,        // Python bytecode .pyc
    Coff,       // COFF object / .obj / .lib short member
    Ar,         // !<arch> static library / .a / .deb
    IntelHex,   // :LLAAAATT... records
    HexText,    // "48 8b 05 ..." / "488B05..." hex dump text
    Pyi,        // PyInstaller CArchive (MEI cookie in the last 8 KiB)
    Raw,        // -r only: arbitrary data treated as machine code
}

#[derive(Debug)]
pub struct Probe {
    pub kind: Kind,
    pub name: &'static str,
    /// "native", "bytecode", "container" or "script"
    pub class: &'static str,
    /// true = little endian
    pub le: bool,
    /// 0, 32 or 64
    pub bits: u8,
    pub note: &'static str,
}

fn starts(d: &[u8], m: &[u8]) -> bool {
    rd::has(d, 0, m.len()) && &d[..m.len()] == m
}

/// Walk a Java class constant pool; returns the offset just past it.
/// Doubles as a structural validity check used to disambiguate CAFEBABE.
pub fn class_cp_end(d: &[u8]) -> Option<usize> {
    let count = rd::u16be(d, 8) as usize;
    if count < 1 {
        return None;
    }
    let mut o = 10usize;
    let mut idx = 1usize;
    while idx < count {
        if o >= d.len() {
            return None;
        }
        let tag = rd::u8(d, o);
        let size = match tag {
            1 => 3 + rd::u16be(d, o + 1) as usize, // Utf8
            3 | 4 => 5,                            // Integer, Float
            5 | 6 => 9,                            // Long, Double (2 slots)
            7 | 8 | 16 | 19 | 20 => 3,             // Class, String, MethodType, Module, Package
            9 | 10 | 11 | 12 | 17 | 18 => 5,       // ref / NameAndType / Dynamic / InvokeDynamic
            15 => 4,                               // MethodHandle
            _ => return None,
        };
        o += size;
        idx += if tag == 5 || tag == 6 { 2 } else { 1 };
        if o > d.len() {
            return None;
        }
    }
    Some(o)
}

fn class_looks_valid(d: &[u8]) -> bool {
    let major = rd::u16be(d, 6);
    let cp_count = rd::u16be(d, 8);
    if !(45..=80).contains(&major) || cp_count < 2 {
        return false;
    }
    match class_cp_end(d) {
        Some(o) => {
            if !rd::has(d, o, 8) {
                return false;
            }
            let this_class = rd::u16be(d, o + 2);
            let super_class = rd::u16be(d, o + 4);
            this_class > 0 && this_class < cp_count && super_class < cp_count
        }
        None => false,
    }
}

fn fat_looks_valid(d: &[u8], nfat: usize, is64: bool) -> bool {
    let esz = if is64 { 32 } else { 20 };
    if nfat == 0 || nfat > 64 || !rd::has(d, 8, nfat * esz) {
        return false;
    }
    let mut ok = 0usize;
    let mut i = 0usize;
    while i < nfat {
        let o = 8 + i * esz;
        let cputype = rd::u32be(d, o);
        let off = if is64 { rd::u64be(d, o + 16) as usize } else { rd::u32be(d, o + 8) as usize };
        if (cputype & 0xff00_0000) == 0x0100_0000 || (cputype & 0xff00_0000) == 0x0200_0000 {
            if off < d.len() { ok += 1; }
        }
        i += 1;
    }
    ok > 0
}

// CAFEBABE is shared by Java .class and Mach-O fat binaries.
fn cafebabe(d: &[u8]) -> Probe {
    let nfat = rd::u32be(d, 4) as usize;
    let major = rd::u16be(d, 6);
    let cls = class_looks_valid(d);
    let fat = fat_looks_valid(d, nfat, false);
    if cls && !fat {
        return Probe { kind: Kind::JavaClass, name: "Java class (bytecode)", class: "bytecode",
            le: false, bits: 0, note: "CAFEBABE; validated constant pool, minor/major version" };
    }
    if fat && !cls {
        return Probe { kind: Kind::MachOFat, name: "Mach-O universal (fat) binary", class: "container",
            le: false, bits: 0, note: "CAFEBABE; big-endian arch table (not a Java class)" };
    }
    if cls && fat {
        // Both structurally plausible: class version range wins for typical JDKs.
        if (45..=70).contains(&major) {
            return Probe { kind: Kind::JavaClass, name: "Java class (bytecode)", class: "bytecode",
                le: false, bits: 0, note: "CAFEBABE; ambiguous with fat Mach-O, resolved as class by version" };
        }
        return Probe { kind: Kind::MachOFat, name: "Mach-O universal (fat) binary", class: "container",
            le: false, bits: 0, note: "CAFEBABE; ambiguous with Java class, resolved as fat by arch table" };
    }
    // Still readable, just report it honestly.
    Probe { kind: Kind::JavaClass, name: "CAFEBABE (unverified class/fat)", class: "bytecode",
        le: false, bits: 0, note: "magic recognized but structure could not be fully validated" }
}

pub fn probe(d: &[u8]) -> Option<Probe> {
    if starts(d, b"MZ") {
        let e_lfanew = rd::u32le(d, 0x3c) as usize;
        let has_pe = rd::has(d, e_lfanew, 4) && &d[e_lfanew..e_lfanew + 4] == b"PE\0\0";
        return Some(Probe {
            kind: Kind::Pe,
            name: if has_pe { "PE (Windows executable)" } else { "DOS MZ executable (16-bit)" },
            class: "native", le: true,
            bits: if has_pe { 0 } else { 16 },
            note: if has_pe { "MZ stub + PE\\0\\0 signature" } else { "MZ only, no PE signature" },
        });
    }
    if starts(d, b"\x7fELF") {
        let bits = match rd::u8(d, 4) { 1 => 32, 2 => 64, _ => 0 };
        let le = match rd::u8(d, 5) { 1 => true, 2 => false, _ => true };
        return Some(Probe { kind: Kind::Elf, name: "ELF executable/object", class: "native",
            le, bits, note: "\\x7fELF + EI_CLASS/EI_DATA" });
    }
    // Mach-O thin, 32/64 x little/big endian
    match (rd::u8(d, 0), rd::u8(d, 1), rd::u8(d, 2), rd::u8(d, 3)) {
        (0xce, 0xfa, 0xed, 0xfe) => return Some(Probe { kind: Kind::MachO32,
            name: "Mach-O 32-bit (little endian)", class: "native", le: true, bits: 32, note: "MH_CIGAM" }),
        (0xfe, 0xed, 0xfa, 0xce) => return Some(Probe { kind: Kind::MachO32,
            name: "Mach-O 32-bit (big endian)", class: "native", le: false, bits: 32, note: "MH_MAGIC" }),
        (0xcf, 0xfa, 0xed, 0xfe) => return Some(Probe { kind: Kind::MachO64,
            name: "Mach-O 64-bit (little endian)", class: "native", le: true, bits: 64, note: "MH_CIGAM_64" }),
        (0xfe, 0xed, 0xfa, 0xcf) => return Some(Probe { kind: Kind::MachO64,
            name: "Mach-O 64-bit (big endian)", class: "native", le: false, bits: 64, note: "MH_MAGIC_64" }),
        _ => {}
    }
    if starts(d, &[0xca, 0xfe, 0xba, 0xbe]) || starts(d, &[0xbe, 0xba, 0xfe, 0xca]) {
        return Some(cafebabe(d));
    }
    if starts(d, &[0xca, 0xfe, 0xba, 0xbf]) || starts(d, &[0xbf, 0xba, 0xfe, 0xca]) {
        return Some(Probe { kind: Kind::MachOFat, name: "Mach-O universal (fat64) binary",
            class: "container", le: false, bits: 0, note: "FAT_MAGIC_64 / FAT_CIGAM_64" });
    }
    if starts(d, b"\0asm") {
        return Some(Probe { kind: Kind::Wasm, name: "WebAssembly module", class: "bytecode",
            le: true, bits: 0, note: "\\0asm magic + version" });
    }
    if starts(d, b"dex\n") && rd::u8(d, 7) == 0 {
        return Some(Probe { kind: Kind::Dex, name: "Dalvik DEX (Android bytecode)", class: "bytecode",
            le: true, bits: 0, note: "dex\\n0NN\\0" });
    }
    if starts(d, &[0x1b, b'L', b'u', b'a']) {
        return Some(Probe { kind: Kind::Luac, name: "Lua precompiled bytecode (luac)", class: "bytecode",
            le: true, bits: 0, note: "\\x1bLua signature" });
    }
    if starts(d, b"#!") {
        return Some(Probe { kind: Kind::Script, name: "Shebang script", class: "script",
            le: true, bits: 0, note: "#! interpreter line; readable but not a binary executable" });
    }
    if starts(d, b"PK\x03\x04") || starts(d, b"PK\x05\x06") || starts(d, b"PK\x07\x08") {
        let mut nm = "ZIP archive";
        if d.windows(19).any(|w| w == b"AndroidManifest.xml") { nm = "APK (Android package)"; }
        else if d.windows(17).any(|w| w == b"META-INF/MANIFEST") { nm = "JAR (Java archive)"; }
        return Some(Probe { kind: Kind::Zip, name: if nm == "APK (Android package)" {
                "APK (Android package)" } else if nm == "JAR (Java archive)" {
                "JAR (Java archive)" } else { "ZIP archive" },
            class: "container", le: true, bits: 0,
            note: "PK local-file / central-directory signature; entries are listed and decoded" });
    }
    if d.len() >= 4 && d[2] == 0x0d && d[3] == 0x0a {
        return Some(Probe { kind: Kind::Pyc, name: "Python bytecode (.pyc)", class: "bytecode",
            le: true, bits: 0, note: "pyc magic 0x0d0a + header; code objects are disassembled" });
    }
    if starts(d, b"!<arch>\n") {
        return Some(Probe { kind: Kind::Ar, name: "ar archive / static library", class: "container",
            le: true, bits: 0, note: "!<arch> magic; members are listed and scanned" });
    }
    // Intel HEX / plain hex text (printable ASCII dumps only).
    if !d.is_empty() {
        let sample = &d[..d.len().min(4096)];
        let ascii = sample.iter().all(|&b| b == b'\n' || b == b'\r' || b == b'\t'
            || (0x20..=0x7e).contains(&b));
        if ascii {
            let hexn = sample.iter().filter(|&&b| b.is_ascii_hexdigit()).count();
            if hexn >= 16 && hexn * 3 >= sample.len() {
                if sample[0] == b':' && sample.windows(3).any(|w|
                        w[0] == b':' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit()) {
                    return Some(Probe { kind: Kind::IntelHex, name: "Intel HEX records", class: "data",
                        le: true, bits: 0, note: ":LLAAAATT record format; decoded into a flat code image" });
                }
                return Some(Probe { kind: Kind::HexText, name: "hex text / dump", class: "data",
                    le: true, bits: 0, note: "printable hex digits; decoded into a flat code image" });
            }
        }
    }
    // COFF object: known machine word + plausible section count / symbol ptr.
    let m = rd::u16le(d, 0);
    if [0x014cu16, 0x8664, 0xaa64, 0x01c0, 0x01c4].contains(&m) && d.len() >= 20 {
        let nsec = rd::u16le(d, 2);
        let sym = rd::u32le(d, 8) as usize;
        let nsym = rd::u32le(d, 12) as usize;
        let opt = rd::u16le(d, 16);
        if nsec > 0 && nsec < 256 && opt == 0 && sym <= d.len() && nsym < 1000000 {
            return Some(Probe { kind: Kind::Coff, name: "COFF object (.obj)", class: "object",
                le: true, bits: if m == 0x8664 || m == 0xaa64 { 64 } else { 32 },
                note: "COFF machine + section header; sections become asm listings" });
        }
    }
    // PyInstaller CArchive: an MZ/PE prefix normally wins above, but a bare
    // CArchive (or an ELF/Mach-O onefile with an unrecognised stub) must still
    // be recognised so -e / -H / -C can work on it.
    if pyi_cookie(d) {
        return Some(Probe { kind: Kind::Pyi, name: "PyInstaller CArchive", class: "container",
            le: true, bits: 0,
            note: "MEI cookie in the last 8 KiB; use -e <DIR> to unpack" });
    }
    None
}

/// Cheap structural check for the PyInstaller cookie (the real parser lives in
/// pyi.rs, which also validates the TOC; keeping this here avoids a module cycle).
fn pyi_cookie(d: &[u8]) -> bool {
    const MAGIC: &[u8; 8] = b"MEI\x0c\x0b\x0a\x0b\x0e";
    if d.len() < 24 { return false; }
    let start = d.len().saturating_sub(8192);
    let mut i = d.len() - 8;
    loop {
        if &d[i..i + 8] == &MAGIC[..] {
            // cookie: magic(8) + pkg_len + toc_off + toc_len + pyvers
            if i + 24 <= d.len() {
                let pkg = rd::u32be(d, i + 8) as usize;
                let toc = rd::u32be(d, i + 12) as usize;
                let tl = rd::u32be(d, i + 16) as usize;
                if pkg >= 24 && pkg <= d.len() + 88 && tl > 0 && tl < 1 << 24
                    && toc < pkg { return true; }
            }
            return false;
        }
        if i == start { break; }
        i -= 1;
    }
    false
}
