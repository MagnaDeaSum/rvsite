// headers.rs -- header parsing for PE / ELF / Mach-O / Java class / WASM /
// DEX / LUAC / fat binaries / shebang scripts. Step-1 scope: fields and
// tables, no import/export resolution yet (see TODO at the bottom).

use detect::{self, rd, Kind, Probe};
use output;
use container;
use hexdata;
use xrefs;
use output::{kv, section, hex_bytes};
use pyi;
use std::io::{self, Write};

pub fn report(data: &[u8], p: &Probe, out: &mut dyn Write) -> io::Result<()> {
    section(out, "File header")?;
    kv(out, "format", p.name)?;
    kv(out, "class", p.class)?;
    kv(out, "endian", if p.le { "little" } else { "big" })?;
    kv(out, "bits", match p.bits { 16 => "16", 32 => "32", 64 => "64", _ => "n/a" })?;
    kv(out, "probe note", p.note)?;
    match p.kind {
        Kind::Pe => pe(data, out),
        Kind::Elf => elf(data, p, out),
        Kind::MachO32 => macho(data, p.le, 32, out),
        Kind::MachO64 => macho(data, p.le, 64, out),
        Kind::MachOFat => fat(data, out),
        Kind::JavaClass => jclass(data, out),
        Kind::Wasm => wasm(data, out),
        Kind::Dex => dex(data, out),
        Kind::Luac => luac(data, out),
        Kind::Script => script(data, out),
        Kind::Zip | Kind::Ar => container_header(data, p, out),
        Kind::Pyc => pyc(data, out),
        Kind::Coff => coff(data, out),
        Kind::Pyi => Ok(()),   // pyi::header_report below handles this kind
        Kind::IntelHex | Kind::HexText | Kind::Raw => hexfile(data, p, out),
    }?;
    if let Some(a) = pyi::detect(data) {
        pyi::header_report(&a, data, out)?;
    }
    Ok(())
}

fn pe_machine(m: u16) -> &'static str {
    match m {
        0x014c => "I386 (x86)",
        0x8664 => "AMD64 (x86-64)",
        0x01c0 | 0x01c4 => "ARM",
        0xaa64 => "ARM64",
        0x01f0 => "POWERPC",
        0x0200 => "IA64",
        0x5032 => "RISCV32",
        0x5064 => "RISCV64",
        0x5128 => "RISCV128",
        0x0ebc => "EBC (EFI byte code)",
        0x0166 => "MIPS R4000",
        0x0000 => "UNKNOWN",
        _ => "unknown",
    }
}

fn pe_subsystem(s: u16) -> &'static str {
    match s {
        0 => "UNKNOWN", 1 => "NATIVE", 2 => "WINDOWS_GUI", 3 => "WINDOWS_CUI",
        5 => "OS2_CUI", 7 => "POSIX_CUI", 9 => "WINDOWS_CE_GUI",
        10 => "EFI_APPLICATION", 11 => "EFI_BOOT_SERVICE_DRIVER",
        12 => "EFI_RUNTIME_DRIVER", 13 => "EFI_ROM", 14 => "XBOX",
        16 => "WINDOWS_BOOT_APPLICATION",
        _ => "unknown",
    }
}

fn pe(data: &[u8], out: &mut dyn Write) -> io::Result<()> {
    let e_lfanew = rd::u32le(data, 0x3c) as usize;
    kv(out, "e_lfanew (PE offset)", &format!("0x{:x} ({})", e_lfanew, e_lfanew))?;
    if !rd::has(data, e_lfanew, 24) || &data[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        kv(out, "DOS header", "MZ only, no PE signature (plain DOS executable)")?;
        return Ok(());
    }
    // MSVC "Rich" stamp in the DOS stub is a strong toolchain hint.
    let hi = if e_lfanew < data.len() { e_lfanew } else { data.len() };
    let mut rich = false;
    let mut i = 0x40usize;
    while i + 8 <= hi {
        if &data[i..i + 4] == b"Rich" { rich = true; break; }
        i += 1;
    }
    kv(out, "MSVC Rich stamp", if rich { "present" } else { "absent" })?;

    let c = e_lfanew + 4; // COFF file header
    let machine = rd::u16le(data, c);
    let nsec = rd::u16le(data, c + 2);
    let tds = rd::u32le(data, c + 4);
    let opt_sz = rd::u16le(data, c + 16);
    let chars = rd::u16le(data, c + 18);
    kv(out, "Machine", &format!("0x{:04x} {}", machine, pe_machine(machine)))?;
    kv(out, "NumberOfSections", &format!("{}", nsec))?;
    kv(out, "TimeDateStamp", &format!("0x{:08x}", tds))?;
    kv(out, "SizeOfOptionalHeader", &format!("{} (0x{:x})", opt_sz, opt_sz))?;
    let mut cf = String::new();
    if chars & 0x0002 != 0 { cf.push_str("EXECUTABLE_IMAGE "); }
    if chars & 0x0020 != 0 { cf.push_str("LARGE_ADDRESS_AWARE "); }
    if chars & 0x0100 != 0 { cf.push_str("32BIT_MACHINE "); }
    if chars & 0x0200 != 0 { cf.push_str("DLL "); }
    if chars & 0x2000 != 0 { cf.push_str("DEBUG_STRIPPED "); }
    kv(out, "Characteristics", &format!("0x{:04x} [{}]", chars, cf.trim()))?;

    let o = c + 20; // optional header
    let magic = rd::u16le(data, o);
    let plus = magic == 0x20b;
    kv(out, "Optional magic", &format!("0x{:x} ({})", magic,
        match magic { 0x10b => "PE32", 0x20b => "PE32+", 0x107 => "ROM", _ => "unknown" }))?;
    kv(out, "AddressOfEntryPoint", &format!("0x{:08x}", rd::u32le(data, o + 16)))?;
    let image_base = if plus { rd::u64le(data, o + 24) } else { rd::u32le(data, o + 28) as u64 };
    kv(out, "ImageBase", &format!("0x{:x}", image_base))?;
    kv(out, "SectionAlignment", &format!("0x{:x}", rd::u32le(data, o + 32)))?;
    kv(out, "FileAlignment", &format!("0x{:x}", rd::u32le(data, o + 36)))?;
    kv(out, "SizeOfImage", &format!("0x{:x}", rd::u32le(data, o + 56)))?;
    kv(out, "SizeOfHeaders", &format!("0x{:x}", rd::u32le(data, o + 60)))?;
    kv(out, "Subsystem", &format!("{} {}", rd::u16le(data, o + 68), pe_subsystem(rd::u16le(data, o + 68))))?;
    kv(out, "DllCharacteristics", &format!("0x{:04x}", rd::u16le(data, o + 70)))?;
    let nrva_o = if plus { o + 108 } else { o + 92 };
    let dd_o = if plus { o + 112 } else { o + 96 };
    let nrva = rd::u32le(data, nrva_o) as usize;
    let dd_names = ["EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "CERTIFICATE",
        "BASE_RELOC", "DEBUG", "ARCHITECTURE", "GLOBAL_PTR", "TLS",
        "LOAD_CONFIG", "BOUND_IMPORT", "IAT", "DELAY_IMPORT", "CLR_RUNTIME", "RESERVED"];
    let mut dirs = String::new();
    let mut k = 0usize;
    while k < nrva.min(16) {
        let a = rd::u32le(data, dd_o + k * 8);
        let b = rd::u32le(data, dd_o + k * 8 + 4);
        if a != 0 || b != 0 {
            if !dirs.is_empty() { dirs.push_str(", "); }
            dirs.push_str(&format!("{}=0x{:x}/0x{:x}", dd_names[k], a, b));
        }
        k += 1;
    }
    kv(out, "NumberOfRvaAndSizes", &format!("{}", nrva))?;
    if dirs.is_empty() { kv(out, "DataDirectory", "all empty")?; }
    else { kv(out, "DataDirectory", &dirs)?; }

    // Section table
    let so = o + opt_sz as usize;
    let count = (nsec as usize).min(96);
    writeln!(out)?;
    writeln!(out, "  Sections ({} of {}):", count, nsec)?;
    writeln!(out, "  {:<10} {:>10} {:>10} {:>10} {:>10}  {}", "name", "VirtSize", "VirtAddr", "RawSize", "RawPtr", "flags")?;
    let mut j = 0usize;
    while j < count {
        let s = so + j * 40;
        if !rd::has(data, s, 40) { break; }
        let name = rd::fixed(data, s, 8);
        let ch = rd::u32le(data, s + 36);
        let mut f = String::new();
        if ch & 0x0000_0020 != 0 { f.push('C'); } else { f.push('-'); }
        if ch & 0x2000_0000 != 0 { f.push('X'); } else { f.push('-'); }
        if ch & 0x4000_0000 != 0 { f.push('R'); } else { f.push('-'); }
        if ch & 0x8000_0000 != 0 { f.push('W'); } else { f.push('-'); }
        writeln!(out, "  {:<10} {:>10x} {:>10x} {:>10x} {:>10x}  {} (0x{:08x})",
            name, rd::u32le(data, s + 8), rd::u32le(data, s + 12),
            rd::u32le(data, s + 16), rd::u32le(data, s + 20), f, ch)?;
        j += 1;
    }
    Ok(())
}

fn elf_type(t: u16) -> &'static str {
    match t { 0 => "NONE", 1 => "REL", 2 => "EXEC", 3 => "DYN (PIE/shared)",
        4 => "CORE", _ => "unknown/OS-specific" }
}
fn elf_machine(m: u16) -> &'static str {
    match m {
        0 => "NONE", 3 => "EM_386", 8 => "EM_MIPS", 20 => "EM_PPC",
        21 => "EM_PPC64", 40 => "EM_ARM", 42 => "EM_SH", 50 => "EM_IA_64",
        62 => "EM_X86_64", 183 => "EM_AARCH64", 243 => "EM_RISCV",
        258 => "EM_LOONGARCH", _ => "unknown",
    }
}
fn elf_osabi(a: u8) -> &'static str {
    match a { 0 => "SYSV", 1 => "HPUX", 2 => "NETBSD", 3 => "LINUX",
        6 => "SOLARIS", 9 => "FREEBSD", 12 => "OPENBSD", 13 => "ARM",
        0x40 => "ARM_AEABI", 0xff => "STANDALONE", _ => "unknown/ABI-specific" }
}
fn sh_type(t: u32) -> &'static str {
    match t {
        0 => "NULL", 1 => "PROGBITS", 2 => "SYMTAB", 3 => "STRTAB", 4 => "RELA",
        5 => "HASH", 6 => "DYNAMIC", 7 => "NOTE", 8 => "NOBITS", 9 => "REL",
        10 => "SHLIB", 11 => "DYNSYM", 14 => "INIT_ARRAY", 15 => "FINI_ARRAY",
        16 => "PREINIT_ARRAY", 17 => "GROUP", 18 => "SYMTAB_SHNDX",
        0x6fff_fff6 => "GNU_HASH", 0x6fff_fffd => "GNU_verdef",
        0x6fff_fffe => "GNU_verneed", 0x6fff_ffff => "GNU_versym",
        _ => "unknown",
    }
}

fn elf(data: &[u8], p: &Probe, out: &mut dyn Write) -> io::Result<()> {
    let le = p.le;
    let is64 = p.bits == 64;
    kv(out, "EI_CLASS", if is64 { "ELFCLASS64" } else { "ELFCLASS32" })?;
    kv(out, "EI_DATA", if le { "ELFDATA2LSB" } else { "ELFDATA2MSB" })?;
    kv(out, "EI_VERSION", &format!("{}", rd::u8(data, 6)))?;
    kv(out, "EI_OSABI", &format!("{} {}", rd::u8(data, 7), elf_osabi(rd::u8(data, 7))))?;
    let et = rd::u16(data, 16, le);
    let em = rd::u16(data, 18, le);
    kv(out, "e_type", &format!("{} {}", et, elf_type(et)))?;
    kv(out, "e_machine", &format!("{} {}", em, elf_machine(em)))?;
    kv(out, "e_version", &format!("{}", rd::u32(data, 20, le)))?;
    let (entry, phoff, shoff, flags, ehsize, phentsize, phnum, shentsize, shnum, shstrndx) =
        if is64 {
            (rd::u64(data, 24, le), rd::u64(data, 32, le) as usize, rd::u64(data, 40, le) as usize,
             rd::u32(data, 48, le), rd::u16(data, 52, le), rd::u16(data, 54, le),
             rd::u16(data, 56, le), rd::u16(data, 58, le), rd::u16(data, 60, le),
             rd::u16(data, 62, le))
        } else {
            (rd::u32(data, 24, le) as u64, rd::u32(data, 28, le) as usize, rd::u32(data, 32, le) as usize,
             rd::u32(data, 36, le), rd::u16(data, 40, le), rd::u16(data, 42, le),
             rd::u16(data, 44, le), rd::u16(data, 46, le), rd::u16(data, 48, le),
             rd::u16(data, 50, le))
        };
    kv(out, "e_entry", &format!("0x{:x}", entry))?;
    kv(out, "e_phoff / e_shoff", &format!("0x{:x} / 0x{:x}", phoff, shoff))?;
    kv(out, "e_flags", &format!("0x{:x}", flags))?;
    kv(out, "e_ehsize", &format!("{}", ehsize))?;
    kv(out, "ph: ent/num", &format!("{} / {}", phentsize, phnum))?;
    kv(out, "sh: ent/num/strndx", &format!("{} / {} / {}", shentsize, shnum, shstrndx))?;

    // Program headers
    if phoff > 0 && phentsize >= 32 {
        let n = (phnum as usize).min(32);
        writeln!(out)?;
        writeln!(out, "  Program headers ({}):", n)?;
        let mut i = 0usize;
        while i < n {
            let h = phoff + i * phentsize as usize;
            if !rd::has(data, h, 32) { break; }
            let pt = rd::u32(data, h, le);
            let (off, vaddr, filesz, fl) = if is64 {
                (rd::u64(data, h + 8, le), rd::u64(data, h + 16, le),
                 rd::u64(data, h + 32, le), rd::u32(data, h + 4, le))
            } else {
                (rd::u32(data, h + 4, le) as u64, rd::u32(data, h + 8, le) as u64,
                 rd::u32(data, h + 16, le) as u64, rd::u32(data, h + 24, le))
            };
            let tn = match pt { 1 => "LOAD", 2 => "DYNAMIC", 3 => "INTERP", 4 => "NOTE",
                6 => "PHDR", 7 => "TLS", 0x6474_e550 => "GNU_EH_FRAME",
                0x6474_e551 => "GNU_STACK", 0x6474_e552 => "GNU_RELRO", _ => "?" };
            writeln!(out, "    {:>2} type={:<12} off=0x{:x} vaddr=0x{:x} filesz=0x{:x} flags=0x{:x}",
                i, tn, off, vaddr, filesz, fl)?;
            i += 1;
        }
    }

    // Section headers, with names from .shstrtab
    if shoff > 0 && shentsize >= 40 {
        let n = (shnum as usize).min(64);
        let mut strtab = 0usize;
        let mut strsz = 0usize;
        if (shstrndx as usize) < n {
            let h = shoff + shstrndx as usize * shentsize as usize;
            if rd::has(data, h, 40) {
                if is64 { strtab = rd::u64(data, h + 24, le) as usize; strsz = rd::u64(data, h + 32, le) as usize; }
                else { strtab = rd::u32(data, h + 16, le) as usize; strsz = rd::u32(data, h + 20, le) as usize; }
            }
        }
        writeln!(out)?;
        writeln!(out, "  Section headers ({}):", n)?;
        let mut i = 0usize;
        while i < n {
            let h = shoff + i * shentsize as usize;
            if !rd::has(data, h, 40) { break; }
            let nm = rd::u32(data, h, le) as usize;
            let name = if strtab > 0 && nm < strsz {
                match strtab.checked_add(nm) {
                    Some(q) => rd::cstr(data, q, 64),
                    None => String::from("?"),
                }
            } else { String::from("?") };
            let st = rd::u32(data, h + 4, le);
            let (addr, off, size, fl) = if is64 {
                (rd::u64(data, h + 16, le), rd::u64(data, h + 24, le),
                 rd::u64(data, h + 32, le), rd::u64(data, h + 8, le))
            } else {
                (rd::u32(data, h + 12, le) as u64, rd::u32(data, h + 16, le) as u64,
                 rd::u32(data, h + 20, le) as u64, rd::u32(data, h + 8, le) as u64)
            };
            let mut f = String::new();
            if fl & 0x2 != 0 { f.push('A'); } else { f.push('-'); }
            if fl & 0x4 != 0 { f.push('X'); } else { f.push('-'); }
            if fl & 0x1 != 0 { f.push('W'); } else { f.push('-'); }
            writeln!(out, "    {:>2} {:<24} {:<14} addr=0x{:x} off=0x{:x} size=0x{:x} {}",
                i, name, sh_type(st), addr, off, size, f)?;
            i += 1;
        }
    }
    Ok(())
}

fn macho_cputype(c: u32) -> &'static str {
    match c {
        7 => "CPU_TYPE_X86", 0x0100_0007 => "CPU_TYPE_X86_64",
        12 => "CPU_TYPE_ARM", 0x0100_000c => "CPU_TYPE_ARM64",
        0x0200_000c => "CPU_TYPE_ARM64_32", 18 => "CPU_TYPE_POWERPC",
        0x0100_0012 => "CPU_TYPE_POWERPC64", _ => "unknown",
    }
}
fn macho_filetype(f: u32) -> &'static str {
    match f {
        1 => "MH_OBJECT", 2 => "MH_EXECUTE", 3 => "MH_FVMLIB", 4 => "MH_CORE",
        5 => "MH_PRELOAD", 6 => "MH_DYLIB", 7 => "MH_DYLINKER", 8 => "MH_BUNDLE",
        9 => "MH_DYLIB_STUB", 10 => "MH_DSYM", 11 => "MH_KEXT_BUNDLE",
        12 => "MH_FILESET", _ => "unknown",
    }
}
fn lc_name(c: u32) -> &'static str {
    match c {
        0x1 => "LC_SEGMENT", 0x2 => "LC_SYMTAB", 0xb => "LC_DYSYMTAB",
        0xc => "LC_LOAD_DYLIB", 0xd => "LC_ID_DYLIB", 0xe => "LC_LOAD_DYLINKER",
        0xf => "LC_ID_DYLINKER", 0x18 => "LC_LOAD_WEAK_DYLIB",
        0x19 => "LC_SEGMENT_64", 0x1a => "LC_ROUTINES_64", 0x1b => "LC_UUID",
        0x1c => "LC_REEXPORT_DYLIB", 0x1d => "LC_CODE_SIGNATURE",
        0x1e => "LC_SEGMENT_SPLIT_INFO", 0x1f => "LC_LAZY_LOAD_DYLIB",
        0x21 => "LC_ENCRYPTION_INFO", 0x22 => "LC_DYLD_INFO",
        0x8000_0018 => "LC_LOAD_UPWARD_DYLIB", 0x8000_0022 => "LC_DYLD_INFO_ONLY",
        0x24 => "LC_VERSION_MIN_MACOSX", 0x25 => "LC_VERSION_MIN_IPHONEOS",
        0x26 => "LC_FUNCTION_STARTS", 0x28 => "LC_MAIN",
        0x29 => "LC_DATA_IN_CODE", 0x2a => "LC_SOURCE_VERSION",
        0x2b => "LC_DYLIB_CODE_SIGN_DRS", 0x2c => "LC_ENCRYPTION_INFO_64",
        0x32 => "LC_BUILD_VERSION", 0x8000_0028 => "LC_MAIN (REQ_DYLD)",
        _ => "?",
    }
}

fn macho(data: &[u8], le: bool, bits: u8, out: &mut dyn Write) -> io::Result<()> {
    let is64 = bits == 64;
    let cpu = rd::u32(data, 4, le);
    let sub = rd::u32(data, 8, le);
    let ft = rd::u32(data, 12, le);
    let ncmds = rd::u32(data, 16, le);
    let sizeofcmds = rd::u32(data, 20, le);
    let flags = rd::u32(data, 24, le);
    kv(out, "cputype", &format!("0x{:08x} {}", cpu, macho_cputype(cpu)))?;
    kv(out, "cpusubtype", &format!("0x{:08x}", sub))?;
    kv(out, "filetype", &format!("{} {}", ft, macho_filetype(ft)))?;
    kv(out, "ncmds / sizeofcmds", &format!("{} / {} (0x{:x})", ncmds, sizeofcmds, sizeofcmds))?;
    kv(out, "flags", &format!("0x{:08x}", flags))?;
    let mut o = if is64 { 32usize } else { 28usize };
    let limit = (ncmds as usize).min(128);
    writeln!(out)?;
    writeln!(out, "  Load commands ({} of {}):", limit, ncmds)?;
    let mut i = 0usize;
    while i < limit {
        if !rd::has(data, o, 8) { break; }
        let cmd = rd::u32(data, o, le);
        let sz = rd::u32(data, o + 4, le) as usize;
        if sz < 8 || !rd::has(data, o, sz) { break; }
        let mut extra = String::new();
        match cmd {
            0x1 | 0x19 => {
                let seg = rd::fixed(data, o + 8, 16);
                let nsects = if cmd == 0x19 { rd::u32(data, o + 64, le) } else { rd::u32(data, o + 48, le) };
                extra = format!("segname={} nsects={}", seg, nsects);
            }
            0xc | 0xd | 0x18 | 0x1c | 0x1f | 0x8000_0018 => {
                let no = rd::u32(data, o + 8, le) as usize;
                if no < sz { extra = format!("dylib={}", rd::cstr(data, o + no, 120)); }
            }
            0xe | 0xf => {
                let no = rd::u32(data, o + 8, le) as usize;
                if no < sz { extra = format!("linker={}", rd::cstr(data, o + no, 120)); }
            }
            0x1b => {
                extra = format!("uuid={}", output::hex_bytes(&data[o + 8..(o + 24).min(data.len())]));
            }
            0x8000_0028 | 0x28 => {
                extra = format!("entryoff=0x{:x}", rd::u64(data, o + 8, le));
            }
            0x2 => {
                extra = format!("symoff=0x{:x} nsyms={} stroff=0x{:x} strsize=0x{:x}",
                    rd::u32(data, o + 8, le), rd::u32(data, o + 12, le),
                    rd::u32(data, o + 16, le), rd::u32(data, o + 20, le));
            }
            0x32 => {
                extra = format!("platform={} minos=0x{:x} sdk=0x{:x}",
                    rd::u32(data, o + 8, le), rd::u32(data, o + 12, le), rd::u32(data, o + 16, le));
            }
            _ => {}
        }
        writeln!(out, "    {:>3} cmd=0x{:08x} {:<24} cmdsize={:<6} {}",
            i, cmd, lc_name(cmd), sz, extra)?;
        o += sz;
        i += 1;
    }
    Ok(())
}

fn thin_magic(d: &[u8]) -> Option<(bool, u8)> {
    if !rd::has(d, 0, 4) { return None; }
    match (d[0], d[1], d[2], d[3]) {
        (0xce, 0xfa, 0xed, 0xfe) => Some((true, 32)),
        (0xfe, 0xed, 0xfa, 0xce) => Some((false, 32)),
        (0xcf, 0xfa, 0xed, 0xfe) => Some((true, 64)),
        (0xfe, 0xed, 0xfa, 0xcf) => Some((false, 64)),
        _ => None,
    }
}

fn fat(data: &[u8], out: &mut dyn Write) -> io::Result<()> {
    let le = rd::has(data, 0, 4) && &data[..4] == &[0xbe, 0xba, 0xfe, 0xca];
    let is64 = rd::has(data, 0, 4) &&
        (&data[..4] == &[0xca, 0xfe, 0xba, 0xbf] || &data[..4] == &[0xbf, 0xba, 0xfe, 0xca]);
    let nfat = rd::u32(data, 4, le) as usize;
    let esz = if is64 { 32usize } else { 20usize };
    kv(out, "nfat_arch", &format!("{}", nfat))?;
    kv(out, "arch entry size", &format!("{} (fat{})", esz, if is64 { "64" } else { "32" }))?;
    let n = nfat.min(32);
    writeln!(out)?;
    let mut first: Option<(usize, usize)> = None;
    let mut i = 0usize;
    while i < n {
        let o = 8 + i * esz;
        if !rd::has(data, o, esz) { break; }
        // arch table is big-endian except for the FAT_CIGAM variant
        let cpu = rd::u32(data, o, le);
        let (off, size) = if is64 {
            (rd::u64(data, o + 16, le) as usize, rd::u64(data, o + 24, le) as usize)
        } else {
            (rd::u32(data, o + 8, le) as usize, rd::u32(data, o + 12, le) as usize)
        };
        writeln!(out, "    arch {}: cputype=0x{:08x} {:<18} offset=0x{:x} size=0x{:x}",
            i, cpu, macho_cputype(cpu), off, size)?;
        if first.is_none() && off < data.len() { first = Some((off, size)); }
        i += 1;
    }
    if let Some((off, size)) = first {
        let end = off.saturating_add(size).min(data.len());
        if let Some((mle, mbits)) = thin_magic(&data[off..end]) {
            writeln!(out)?;
            writeln!(out, "  First slice Mach-O header (offset 0x{:x}):", off)?;
            macho(&data[off..end], mle, mbits, out)?;
        }
    }
    Ok(())
}

fn java_version(major: u16) -> &'static str {
    match major {
        45 => "JDK 1.1", 46 => "JDK 1.2", 47 => "JDK 1.3", 48 => "JDK 1.4",
        49 => "Java 5", 50 => "Java 6", 51 => "Java 7", 52 => "Java 8",
        53 => "Java 9", 54 => "Java 10", 55 => "Java 11", 56 => "Java 12",
        57 => "Java 13", 58 => "Java 14", 59 => "Java 15", 60 => "Java 16",
        61 => "Java 17", 62 => "Java 18", 63 => "Java 19", 64 => "Java 20",
        65 => "Java 21", 66 => "Java 22", 67 => "Java 23", 68 => "Java 24",
        69 => "Java 25", 70 => "Java 26", _ => "unknown/other",
    }
}

enum Cp { Utf8(String), Class(u16), Other }

fn cp_table(data: &[u8]) -> Vec<Cp> {
    let count = rd::u16be(data, 8) as usize;
    let mut v = Vec::with_capacity(count.max(1));
    v.push(Cp::Other);
    let mut o = 10usize;
    let mut idx = 1usize;
    while idx < count && o < data.len() {
        let tag = rd::u8(data, o);
        match tag {
            1 => {
                let l = rd::u16be(data, o + 1) as usize;
                let mut s = String::new();
                let mut k = 0usize;
                while k < l {
                    let b = rd::u8(data, o + 3 + k);
                    if (0x20..=0x7e).contains(&b) { s.push(b as char); }
                    else { s.push('.'); }
                    k += 1;
                }
                v.push(Cp::Utf8(s));
                o += 3 + l;
                idx += 1;
            }
            5 | 6 => { v.push(Cp::Other); v.push(Cp::Other); o += 9; idx += 2; }
            7 => { v.push(Cp::Class(rd::u16be(data, o + 1))); o += 3; idx += 1; }
            3 | 4 => { v.push(Cp::Other); o += 5; idx += 1; }
            9 | 10 | 11 | 12 | 17 | 18 => { v.push(Cp::Other); o += 5; idx += 1; }
            8 | 16 | 19 | 20 => { v.push(Cp::Other); o += 3; idx += 1; }
            15 => { v.push(Cp::Other); o += 4; idx += 1; }
            _ => break,
        }
    }
    v
}

fn cp_class_name(cp: &[Cp], idx: u16) -> Option<String> {
    let e = cp.get(idx as usize)?;
    match e {
        Cp::Class(n) => match cp.get(*n as usize) {
            Some(Cp::Utf8(s)) => Some(s.clone()),
            _ => None,
        },
        _ => None,
    }
}

fn jclass(data: &[u8], out: &mut dyn Write) -> io::Result<()> {
    let minor = rd::u16be(data, 4);
    let major = rd::u16be(data, 6);
    let cp_count = rd::u16be(data, 8);
    kv(out, "magic", "0xCAFEBABE")?;
    kv(out, "minor / major", &format!("{} / {} ({})", minor, major, java_version(major)))?;
    kv(out, "constant_pool_count", &format!("{}", cp_count))?;
    match detect::class_cp_end(data) {
        None => {
            kv(out, "constant pool", "could not be walked (truncated or invalid class)")?;
            return Ok(());
        }
        Some(e) => {
            kv(out, "constant pool ends at", &format!("0x{:x} ({})", e, e))?;
            if rd::has(data, e, 8) {
                let af = rd::u16be(data, e);
                let this_c = rd::u16be(data, e + 2);
                let super_c = rd::u16be(data, e + 4);
                let iface = rd::u16be(data, e + 6);
                let mut af_s = String::new();
                if af & 0x0001 != 0 { af_s.push_str("PUBLIC "); }
                if af & 0x0010 != 0 { af_s.push_str("FINAL "); }
                if af & 0x0020 != 0 { af_s.push_str("SUPER "); }
                if af & 0x0200 != 0 { af_s.push_str("INTERFACE "); }
                if af & 0x0400 != 0 { af_s.push_str("ABSTRACT "); }
                if af & 0x1000 != 0 { af_s.push_str("SYNTHETIC "); }
                if af & 0x2000 != 0 { af_s.push_str("ANNOTATION "); }
                if af & 0x4000 != 0 { af_s.push_str("ENUM "); }
                if af & 0x8000 != 0 { af_s.push_str("MODULE "); }
                kv(out, "access_flags", &format!("0x{:04x} [{}]", af, af_s.trim()))?;
                let cp = cp_table(data);
                kv(out, "this_class", &format!("#{} -> {}", this_c, cp_class_name(&cp, this_c).unwrap_or_else(|| "?".to_string())))?;
                kv(out, "super_class", &format!("#{} -> {}", super_c, cp_class_name(&cp, super_c).unwrap_or_else(|| "?".to_string())))?;
                kv(out, "interfaces_count", &format!("{}", iface))?;
            }
        }
    }
    Ok(())
}

fn leb(d: &[u8], o: &mut usize) -> u64 {
    let mut v = 0u64;
    let mut shift = 0;
    let mut n = 0;
    while n < 10 {
        let b = rd::u8(d, *o);
        *o += 1;
        v |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 { break; }
        shift += 7;
        n += 1;
    }
    v
}

fn wasm_sec(id: u8) -> &'static str {
    match id {
        0 => "CUSTOM", 1 => "TYPE", 2 => "IMPORT", 3 => "FUNCTION", 4 => "TABLE",
        5 => "MEMORY", 6 => "GLOBAL", 7 => "EXPORT", 8 => "START", 9 => "ELEMENT",
        10 => "CODE", 11 => "DATA", 12 => "DATA_COUNT", _ => "?",
    }
}

fn wasm(data: &[u8], out: &mut dyn Write) -> io::Result<()> {
    kv(out, "magic", "\\0asm")?;
    kv(out, "version", &format!("{}", rd::u32le(data, 4)))?;
    let mut o = 8usize;
    let mut i = 0usize;
    while o < data.len() && i < 64 {
        let id = rd::u8(data, o);
        o += 1;
        let sz = leb(data, &mut o) as usize;
        let body = o;
        let mut extra = String::new();
        if id == 0 && body < data.len() {
            let mut q = body;
            let nl = leb(data, &mut q) as usize;
            extra = format!("name={}", rd::cstr(data, q, nl.min(120)));
        }
        writeln!(out, "    section {:<2} id={:<2} {:<11} size={} {}", i, id, wasm_sec(id), sz, extra)?;
        o = match o.checked_add(sz) { Some(x) if x <= data.len() => x, _ => break };
        i += 1;
    }
    Ok(())
}

fn dex(data: &[u8], out: &mut dyn Write) -> io::Result<()> {
    kv(out, "magic", &rd::fixed(data, 0, 8))?;
    kv(out, "checksum", &format!("0x{:08x}", rd::u32le(data, 8)))?;
    let sig_end = 32usize.min(data.len());
    let sig: &[u8] = if sig_end > 12 { &data[12..sig_end] } else { &[] };
    kv(out, "signature", &output::hex_bytes(sig))?;
    kv(out, "file_size / header_size", &format!("0x{:x} / 0x{:x}", rd::u32le(data, 32), rd::u32le(data, 36)))?;
    kv(out, "endian_tag", &format!("0x{:08x}", rd::u32le(data, 40)))?;
    kv(out, "map_off", &format!("0x{:x}", rd::u32le(data, 52)))?;
    kv(out, "string_ids", &format!("{} @0x{:x}", rd::u32le(data, 56), rd::u32le(data, 60)))?;
    kv(out, "type_ids", &format!("{} @0x{:x}", rd::u32le(data, 64), rd::u32le(data, 68)))?;
    kv(out, "proto_ids", &format!("{} @0x{:x}", rd::u32le(data, 72), rd::u32le(data, 76)))?;
    kv(out, "field_ids", &format!("{} @0x{:x}", rd::u32le(data, 80), rd::u32le(data, 84)))?;
    kv(out, "method_ids", &format!("{} @0x{:x}", rd::u32le(data, 88), rd::u32le(data, 92)))?;
    kv(out, "class_defs", &format!("{} @0x{:x}", rd::u32le(data, 96), rd::u32le(data, 100)))?;
    kv(out, "data_size / data_off", &format!("0x{:x} / 0x{:x}", rd::u32le(data, 104), rd::u32le(data, 108)))?;
    Ok(())
}

fn luac(data: &[u8], out: &mut dyn Write) -> io::Result<()> {
    kv(out, "signature", "1b 4c 75 61 (ESC Lua)")?;
    kv(out, "version byte", &format!("0x{:02x}", rd::u8(data, 4)))?;
    kv(out, "format byte", &format!("0x{:02x}", rd::u8(data, 5)))?;
    let d_end = 12usize.min(data.len());
    let d: &[u8] = if d_end > 6 { &data[6..d_end] } else { &[] };
    kv(out, "LUAC_DATA", &output::hex_bytes(d))?;
    kv(out, "first 32 bytes", &output::hex_bytes(&data[..32.min(data.len())]))?;
    kv(out, "note", "header layout differs between Lua 5.1 / 5.2 / 5.3 / 5.4")?;
    Ok(())
}

fn script(data: &[u8], out: &mut dyn Write) -> io::Result<()> {
    let mut end = 0usize;
    while end < data.len().min(256) && data[end] != b'\n' && data[end] != b'\r' { end += 1; }
    let line = String::from_utf8_lossy(&data[..end]).into_owned();
    kv(out, "shebang", &line)?;
    Ok(())
}

// TODO(step2): PE import/export tables, ELF .dynsym, Mach-O symbol table,
// embedded string extraction with offsets, entropy / packing heuristics,
// .NET metadata (BSJB) and Go pclntab parsing.


fn container_header(data: &[u8], p: &Probe, out: &mut dyn Write) -> io::Result<()> {
    let es = container::entries(data, p);
    kv(out, "entries", &format!("{}", es.len()))?;
    let mut deflated = 0usize; let mut stored = 0usize; let mut bytes = 0usize;
    for e in &es {
        if e.method == 8 { deflated += 1; } else if e.method == 0 { stored += 1; }
        bytes += e.size;
    }
    kv(out, "entry bytes (uncompressed)", &format!("{}", bytes))?;
    kv(out, "stored / deflated", &format!("{} / {}", stored, deflated))?;
    for e in es.iter().take(12) {
        writeln!(out, "  {:<48} {:>9} bytes  {}", e.name.chars().take(48).collect::<String>(),
            e.size, container::entry_isa(e))?;
    }
    if es.len() > 12 { writeln!(out, "  ... {} more (rvsite -C <FILE>)", es.len() - 12)?; }
    Ok(())
}

fn pyc(data: &[u8], out: &mut dyn Write) -> io::Result<()> {
    kv(out, "magic", &format!("0x{:08x}", rd::u32le(data, 0)))?;
    kv(out, "python version", "pyc magic identifies the CPython VM")?;
    kv(out, "object", "marshalled code object follows the header")?;
    if data.len() >= 16 { kv(out, "flags / fields", &hex_bytes(&data[4..16]))?; }
    Ok(())
}

fn coff(data: &[u8], out: &mut dyn Write) -> io::Result<()> {
    let m = rd::u16le(data, 0);
    kv(out, "Machine", &format!("0x{:04x}", m))?;
    kv(out, "NumberOfSections", &format!("{}", rd::u16le(data, 2)))?;
    kv(out, "TimeDateStamp", &format!("0x{:08x}", rd::u32le(data, 4)))?;
    kv(out, "PointerToSymbolTable", &format!("0x{:x}", rd::u32le(data, 8)))?;
    kv(out, "NumberOfSymbols", &format!("{}", rd::u32le(data, 12)))?;
    kv(out, "SizeOfOptionalHeader", &format!("{}", rd::u16le(data, 16)))?;
    Ok(())
}

fn hexfile(data: &[u8], p: &Probe, out: &mut dyn Write) -> io::Result<()> {
    match hexdata::decode(data) {
        Some(x) => {
            kv(out, "decoded from", x.origin)?;
            kv(out, "records / lines", &format!("{}", x.records))?;
            kv(out, "image base", &format!("0x{:x}", x.base))?;
            kv(out, "decoded bytes", &format!("{} (0x{:x})", x.bytes.len(), x.bytes.len()))?;
            kv(out, "holes (unfilled)", &format!("{}", x.holes))?;
            kv(out, "guessed ISA", hexdata::guess_isa(&x.bytes))?;
            let (s, a) = xrefs::clues(&x.bytes);
            kv(out, "strings / API clues", &format!("{} / {}", s, a))?;
        }
        None => { kv(out, "note", p.note)?; kv(out, "hint", "use -r <ISA> to disassemble as code")?; }
    }
    Ok(())
}
