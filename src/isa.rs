// isa.rs -- "look at the instruction set, decide the language".
//
// Static only: magic numbers, ELF/PE/Mach-O header fields and constant-pool /
// section names are examined, nothing is ever executed. The result is used to
// annotate -d assembly headers and to feed the -l language report with an
// independent "format/ISA prior" in addition to string signatures.

use detect::{Kind, Probe};
use std::io::{self, Write};

#[derive(Clone, Debug)]
pub struct Isa {
    /// Instruction set / virtual machine, e.g. "x86-64 (AMD64)", "JVM bytecode".
    pub name: &'static str,
    /// 0 if not applicable (bytecode / container).
    pub bits: u8,
    /// Most likely source language family for this ISA / container.
    pub language: &'static str,
    /// Other plausible source languages for the same target.
    pub also: &'static str,
    /// What the identification is based on.
    pub evidence: String,
    /// Human-readable "ISA -> language" reasoning, one line.
    pub note: &'static str,
}

fn jdk_version(major: u16) -> &'static str {
    match major {
        45 => "Java 1.1", 46 => "Java 1.2", 47 => "Java 1.3", 48 => "Java 1.4",
        49 => "Java 5", 50 => "Java 6", 51 => "Java 7", 52 => "Java 8",
        53 => "Java 9", 54 => "Java 10", 55 => "Java 11", 56 => "Java 12",
        57 => "Java 13", 58 => "Java 14", 59 => "Java 15", 60 => "Java 16",
        61 => "Java 17", 62 => "Java 18", 63 => "Java 19", 64 => "Java 20",
        65 => "Java 21", 66 => "Java 22", 67 => "Java 23", 68 => "Java 24",
        69 => "Java 25", _ => "unknown JDK",
    }
}

fn elf_isa(data: &[u8], p: &Probe) -> (&'static str, u8, String) {
    use detect::rd;
    let bits = p.bits;
    // e_machine is at offset 18 for both ELF32 and ELF64.
    let em = if p.le { rd::u16le(data, 18) } else { rd::u16be(data, 18) };
    let name = match em {
        3 => "x86 (I386)", 62 => "x86-64 (AMD64)", 40 => "ARM (AArch32)",
        183 => "ARM64 (AArch64)", 243 => "RISC-V", 258 => "LoongArch",
        8 => "MIPS", 20 | 21 => "PowerPC", 50 => "IA-64 (Itanium)",
        _ => "unknown ELF machine",
    };
    (name, bits, format!("ELF e_machine=0x{:x} ({})", em, name))
}

fn pe_isa(data: &[u8]) -> (&'static str, u8, String) {
    use detect::rd;
    let e = rd::u32le(data, 0x3c) as usize;
    if !rd::has(data, e, 24) || &data[e..e + 4] != b"PE\0\0" {
        return ("x86 (I386, DOS MZ)", 16, "DOS MZ stub, no PE signature".to_string());
    }
    let m = rd::u16le(data, e + 4);
    let magic = rd::u16le(data, e + 24);
    let bits = if magic == 0x20b { 64 } else if magic == 0x10b { 32 } else { 0 };
    let name = match m {
        0x8664 => "x86-64 (AMD64)", 0x014c => "x86 (I386)",
        0xaa64 => "ARM64 (AArch64)", 0x01c0 | 0x01c4 => "ARM (AArch32)",
        0x0200 => "IA-64 (Itanium)", _ => "unknown PE machine",
    };
    (name, bits, format!("PE Machine=0x{:04x}, OptionalHeader magic=0x{:04x}", m, magic))
}

fn macho_isa(data: &[u8], p: &Probe) -> (&'static str, u8, String) {
    use detect::rd;
    let cpu = if p.le { rd::u32le(data, 4) } else { rd::u32be(data, 4) };
    let name = match cpu {
        7 => "x86 (I386)", 0x0100_0007 => "x86-64 (AMD64)",
        12 => "ARM (AArch32)", 0x0100_000c => "ARM64 (AArch64)",
        0x0200_000c => "ARM64_32", 18 => "PowerPC", 0x0100_0012 => "PowerPC64",
        _ => "unknown Mach-O cputype",
    };
    let bits = if cpu & 0x0100_0000 != 0 || cpu == 0x0200_000c { 64 } else { 32 };
    (name, bits, format!("Mach-O cputype=0x{:08x}", cpu))
}

fn fat_isa(data: &[u8]) -> (&'static str, u8, String) {
    use detect::rd;
    let n = rd::u32be(data, 4) as usize;
    let mut v: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < n.min(8) {
        let cpu = rd::u32be(data, 8 + i * 20);
        v.push(format!("0x{:08x}", cpu));
        i += 1;
    }
    ("multiple (fat container)", 0, format!("fat arch table ({} entries): {}", n, v.join(", ")))
}

/// Identify the ISA / VM and infer the most likely source language family.
pub fn identify(data: &[u8], p: &Probe) -> Isa {
    let (name, bits, evidence, language, also, note): (&str, u8, String, &str, &str, &str) =
        match p.kind {
            Kind::Pe => {
                let (n, b, e) = pe_isa(data);
                (n, b, e, "C/C++ (MSVC/MinGW)",
                 "Rust, Go, Delphi, C#/.NET (mixed mode), assembly",
                 "Native PE: language is inferred from CRT/import signatures, not the ISA alone")
            }
            Kind::Elf => {
                let (n, b, e) = elf_isa(data, p);
                (n, b, e, "C/C++ (GCC/Clang)",
                 "Rust, Go, Zig, assembly, Fortran",
                 "Native ELF: ISA is exact from e_machine; toolchain comes from strings")
            }
            Kind::MachO32 | Kind::MachO64 => {
                let (n, b, e) = macho_isa(data, p);
                (n, b, e, "C/C++/Objective-C (Xcode/Clang)",
                 "Swift, Rust, Go, assembly",
                 "Native Mach-O: cputype fixes the ISA; framework imports refine the language")
            }
            Kind::MachOFat => {
                let (n, b, e) = fat_isa(data);
                (n, b, e, "C/C++/Objective-C (universal binary)",
                 "Swift, Rust, Go",
                 "Fat container: each arch slice has its own ISA")
            }
            Kind::JavaClass => {
                use detect::rd;
                let major = rd::u16be(data, 6);
                let ver = jdk_version(major);
                ( "JVM bytecode", 0,
                  format!("CAFEBABE class major={} ({}) + validated constant pool", major, ver),
                  "Java", "Kotlin, Scala, Groovy, Clojure, JRuby, Kotlin/JS-style JVM targets",
                  "JVM bytecode: .class is the ISA; JDK API calls in the constant pool are the 'system calls'")
            }
            Kind::Wasm => {
                use detect::rd;
                let ver = rd::u32le(data, 4);
                ("WASM bytecode", 0, format!("\\0asm magic, version {}", ver),
                 "Rust / C/C++ (wasm target)", "AssemblyScript, Go (tinygo), Zig",
                 "WASM module: import section names reveal the host API ('system calls')")
            }
            Kind::Dex => {
                ("Dalvik/ART bytecode", 0, "dex\\n<version>\\0 magic + header".to_string(),
                 "Java / Kotlin (Android)", "Scala, Groovy, C++ (native libs)",
                 "DEX: Android VM bytecode; type/method ids are the API surface")
            }
            Kind::Luac => {
                ("Lua VM bytecode", 0, "\\x1bLua signature".to_string(),
                 "Lua", "Luau, MoonScript, Teal (compiled to Lua bytecode)",
                 "luac: precompiled Lua VM bytecode, source language is Lua")
            }
            Kind::Script => {
                ("interpreter script (no ISA)", 0, "#! shebang line".to_string(),
                 "scripting language", "Python, Perl, Ruby, shell, Node.js",
                 "Shebang script: interpreter path decides the language")
            }
            Kind::Zip => {
                ("container (members have their own ISA)", 0,
                 "PK\x03\x04 / central directory".to_string(),
                 "mixed (APK: Java/Kotlin + C/C++ .so; JAR: Java)",
                 "C/C++, Kotlin, Java, any bundled native code",
                 "Container: list members and decode each one by its own instruction set")
            }
            Kind::Pyc => {
                ("CPython bytecode", 0, "pyc magic 0x0d0a + header".to_string(),
                 "Python", "Cython-generated extensions may accompany it",
                 "pyc: CPython VM bytecode; magic word fixes the Python version")
            }
            Kind::Coff => {
                use detect::rd;
                let m = rd::u16le(data, 0);
                let n = match m { 0x8664 => "x86-64 (AMD64)", 0x014c => "x86 (I386)",
                    0xaa64 => "ARM64 (AArch64)", _ => "ARM (AArch32)" };
                (n, if m == 0x8664 || m == 0xaa64 { 64 } else { 32 },
                 format!("COFF machine=0x{:04x}", m),
                 "C/C++ (MSVC / MinGW object)", "Rust, assembly",
                 "COFF object: relocatable code, imports appear as external symbols")
            }
            Kind::Ar => {
                ("archive (members have their own ISA)", 0, "!<arch>\n".to_string(),
                 "C/C++ (static library)", "Rust, Fortran, assembly",
                 "ar archive: each member is decoded by its own format")
            }
            Kind::Pyi => {
                ("container (bundled CPython bytecode)", 0,
                 "MEI cookie + CArchive TOC".to_string(),
                 "Python (frozen)", "C/C++ (bootloader), any bundled native code",
                 "PyInstaller CArchive: Python modules live in the PYZ archive")
            }
            Kind::IntelHex | Kind::HexText | Kind::Raw => {
                let nm = match p.kind { Kind::IntelHex => "Intel HEX",
                    Kind::HexText => "hex text", _ => "raw data" };
                ("undetermined until -r <ISA> is given", 0,
                 format!("{} data file ({} bytes)", nm, data.len()),
                 "unknown (use -r <ISA> to disassemble)", "any compiled language",
                 "Hex / raw data: no header exists, so the instruction set must be told or guessed")
            }
        };
    Isa { name: name, bits: bits, language: language, also: also,
          evidence: evidence, note: note }
}

/// Extra language votes derived from the ISA / format, used by -l.
/// (label, weight, evidence)
pub fn language_votes(p: &Probe, isa: &Isa) -> Vec<(&'static str, u32, String)> {
    let mut v: Vec<(&'static str, u32, String)> = Vec::new();
    match p.kind {
        Kind::JavaClass => {
            v.push(("Java", 14, format!("{}: class file, JVM bytecode", isa.evidence)));
            // Kotlin/Scala markers are checked separately in language.rs.
        }
        Kind::Dex => v.push(("Java / Kotlin (Android)", 12, "DEX bytecode".to_string())),
        Kind::Luac => v.push(("Lua", 14, "luac bytecode".to_string())),
        Kind::Wasm => v.push(("Rust / C/C++ (WASM)", 10, "WebAssembly module".to_string())),
        Kind::Script => v.push(("Scripting language", 8, "#! shebang".to_string())),
        Kind::Pyc => v.push(("Python", 14, "pyc magic".to_string())),
        Kind::Pyi => v.push(("Python (frozen)", 14, "PyInstaller CArchive / PYZ".to_string())),
        Kind::Zip => v.push(("Java / Kotlin (Android or JAR)", 6, "ZIP container".to_string())),
        _ => {
            // A native ISA alone is weak evidence: it says 'compiled language',
            // the string signatures in language.rs do the real work.
            v.push(("C/C++ (native compiler)", 2,
                    format!("{}; {} is a native compiled target", isa.name, isa.evidence)));
        }
    }
    v
}

/// Print the ISA/VM identification block into any report (used by -l and -d).
pub fn report(out: &mut dyn Write, p: &Probe, isa: &Isa) -> io::Result<()> {
    use output::{kv, section};
    section(out, "Instruction set / VM -> source language")?;
    kv(out, "recognized as", p.name)?;
    kv(out, "instruction set", isa.name)?;
    if isa.bits != 0 { kv(out, "word size", &format!("{}-bit", isa.bits))?; }
    kv(out, "evidence", &isa.evidence)?;
    kv(out, "likely source", isa.language)?;
    kv(out, "also possible", isa.also)?;
    kv(out, "how", isa.note)?;
    writeln!(out)?;
    Ok(())
}
