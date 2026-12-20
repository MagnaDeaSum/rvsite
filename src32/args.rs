// args.rs -- long/short option parser with short-option clustering.
// No external crates: everything here is std only.

use std::env;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

pub const VERSION: &str = "rvsite 1.0";

pub const HELP: &str = r#"rvsite 1.0 -- static reverse-engineering triage (never runs the file)

Usage: rvsite [options] <FILE>

Copy & paste:
  rvsite app.exe                        format, ISA, language
  rvsite -d -o app.asm app.exe          NASM assembly listing
  nasm -f bin app.asm -o app2.exe       rebuild the original file from app.asm
  rvsite -v app.exe                     APIs, call graph, string / data references
  rvsite -d app.apk                     APK entry list + per-entry disassembly
  rvsite -C app.apk                     container entry list only
  rvsite -d -o x.asm UDP.class          Java class -> byte-exact NASM db
  rvsite -J -d -o x.j UDP.class         Java class -> Jasmin syntax
  rvsite -r x86 -o code.asm dump.hex    hex data file disassembled as code
  rvsite -r x64 dump.bin                raw binary as x86-64 code
  rvsite -a -o report.txt app.exe       full report
  rvsite -e out frozen.exe              unpack PyInstaller

Options (one per line; short options cluster, e.g. -xHl):
  -d, --disasm      disassembly / bytecode listing
  -v, --xrefs       APIs, call graph, string & data references
  -r, --raw [ISA]   hex / raw data as machine code (guess if omitted)
                    x86 x64 arm arm64 jvm dex wasm
  -C, --contents    APK/ZIP/JAR/ar entry listing
  -H, --header      file header
  -l, --lang        language / toolchain
  -x, --hex         full hex dump
  -a, --all         everything above
  -o, --output <F>  write to file
  -e, --extract <D> unpack PyInstaller
      --asm-only    executable segments only
  -J, --jasmin      Java class -> Jasmin syntax (default: NASM db)
  -h, --help        this help
  -V, --version     version

Output kinds -- do not feed them to the wrong tool:
  [NASM]  x86/x86-64 native images, -r hex / raw data -> nasm -f bin
  [LIST]  dex/apk/wasm/luac/container -> read-only report, not for nasm
          use smali/baksmali to rebuild dex
  [BOTH]  Java class: NASM db by default; -J gives Jasmin (assemble with jasmin)
  [TEXT]  -v/-a/-H/-l/-x/-C -> read or grep

Formats: PE32/PE32+ · ELF32/64 · Mach-O/fat · Java class · WASM · DEX/APK ·
         LUAC · PYC · COFF/OBJ · ar · Intel HEX / hex text · shebang ·
         PyInstaller · ZIP/JAR · raw data (-r)

Hints: put value options (-o/-e/-r) at the end of a cluster, e.g. -xHlo out.txt.
       -C and -d can be combined: list the entries first, then disassemble the executable ones.
       nasm only accepts [NASM] output; feeding it [LIST] reports "instruction expected".
"#;


#[derive(Default, Debug)]
pub struct Options {
    pub input: Option<PathBuf>,
    pub output: Option<PathBuf>,
    pub hex: bool,
    pub header: bool,
    pub lang: bool,
    pub disasm: bool,
    pub asm_only: bool,
    pub all: bool,
    pub xrefs: bool,
    pub raw: Option<String>,
    pub contents: bool,
    pub extract: Option<PathBuf>,
    pub help: bool,
    pub jasmin: bool,
    pub version: bool,
}

impl Options {
    fn no_analysis_switch(&self) -> bool {
        !self.hex && !self.header && !self.lang && !self.disasm
            && !self.xrefs && !self.contents && self.raw.is_none() && !self.all
    }
    pub fn want_header(&self) -> bool {
        self.all || self.header || self.no_analysis_switch()
    }
    pub fn want_lang(&self) -> bool {
        self.all || self.lang || self.no_analysis_switch()
    }
    pub fn want_hex(&self) -> bool {
        self.all || self.hex
    }
    pub fn want_disasm(&self) -> bool {
        // -r on a hex/raw data file implies "disassemble it".
        self.all || self.disasm || self.raw.is_some()
    }
    pub fn want_xrefs(&self) -> bool {
        self.all || self.xrefs
    }
    pub fn want_contents(&self) -> bool {
        self.contents || self.all
    }
}

fn eq(a: &OsStr, b: &str) -> bool {
    a == OsStr::new(b)
}

fn need_value(raw: &[OsString], i: &mut usize, opt: &str) -> Result<PathBuf, String> {
    *i += 1;
    if *i >= raw.len() {
        return Err(format!("option {} requires a file path", opt));
    }
    Ok(PathBuf::from(raw[*i].as_os_str()))
}

// Parses a cluster like "-xHl" or "-xHoout.txt"; may consume the next argv
// when -o has no inline value.
fn cluster(t: &str, raw: &[OsString], i: &mut usize, o: &mut Options) -> Result<(), String> {
    let cs: Vec<char> = t[1..].chars().collect();
    let mut j = 0usize;
    while j < cs.len() {
        match cs[j] {
            'x' => o.hex = true,
            'H' => o.header = true,
            'l' => o.lang = true,
            'd' => o.disasm = true,
            'v' => o.xrefs = true,
            'C' => o.contents = true,
            'a' => o.all = true,
            'h' => o.help = true,
            'J' => o.jasmin = true,
            'V' => o.version = true,
            'o' => {
                let rest: String = cs[j + 1..].iter().collect();
                if !rest.is_empty() {
                    o.output = Some(PathBuf::from(rest));
                } else {
                    o.output = Some(need_value(raw, i, "-o")?);
                }
                return Ok(()); // -o must be last in the cluster
            }
            'r' => {
                let rest: String = cs[j + 1..].iter().collect();
                if !rest.is_empty() {
                    o.raw = Some(rest);
                } else {
                    // Optional value: only consume the next argv when it is a
                    // known ISA keyword, so "-r dump.hex" still works.
                    let nxt = raw.get(*i + 1).and_then(|x| x.to_str()).unwrap_or("");
                    let known = ["x86","x64","x86-64","x86-32","i386","amd64","arm",
                                 "arm32","arm64","aarch64","jvm","java","dex","wasm",
                                 "lua","pyc","mips","riscv","32","64"];
                    if known.contains(&nxt.to_ascii_lowercase().as_str()) {
                        *i += 1; o.raw = Some(nxt.to_string());
                    } else { o.raw = Some("auto".to_string()); }
                }
                return Ok(()); // -r must be last in the cluster
            }
            'e' => {
                let rest: String = cs[j + 1..].iter().collect();
                if !rest.is_empty() {
                    o.extract = Some(PathBuf::from(rest));
                } else {
                    o.extract = Some(need_value(raw, i, "-e")?);
                }
                return Ok(()); // -e must be last in the cluster
            }
            c => return Err(format!("unknown short option '-{}' (try --help)", c)),
        }
        j += 1;
    }
    Ok(())
}

fn long(t: &str, raw: &[OsString], i: &mut usize, o: &mut Options) -> Result<(), String> {
    let mut parts = t.splitn(2, '=');
    let name = parts.next().unwrap_or("");
    let inline = parts.next();
    match name {
        "--hex" => o.hex = true,
        "--header" => o.header = true,
        "--lang" => o.lang = true,
        // One switch, one long name. --2asm / --diasm stay as silent
        // compatibility aliases so older command lines still work.
        "--disasm" | "--2asm" | "--diasm" => o.disasm = true,
        "--asm-only" => o.asm_only = true,
        "--jasmin" => o.jasmin = true,
        "--xrefs" => o.xrefs = true,
        "--contents" => o.contents = true,
        "--raw" => {
            o.raw = Some(match inline {
                Some(v) if !v.is_empty() => v.to_string(),
                _ => {
                    // Optional value: only consume the next argv if it is a
                    // known ISA keyword, otherwise default to "auto".
                    let nxt = raw.get(*i + 1).and_then(|x| x.to_str()).unwrap_or("");
                    let known = ["x86","x64","x86-64","i386","amd64","arm","arm64",
                                 "aarch64","jvm","java","dex","wasm","mips","riscv"];
                    if known.contains(&nxt.to_ascii_lowercase().as_str()) {
                        *i += 1; nxt.to_string()
                    } else { "auto".to_string() }
                }
            });
        },
        "--all" => o.all = true,
        "--help" => o.help = true,
        "--version" => o.version = true,
        "--output" => {
            o.output = Some(match inline {
                Some(v) if !v.is_empty() => PathBuf::from(v),
                _ => need_value(raw, i, "--output")?,
            });
        }
        "--extract" | "--unpack" => {
            o.extract = Some(match inline {
                Some(v) if !v.is_empty() => PathBuf::from(v),
                _ => need_value(raw, i, "--extract")?,
            });
        }
        _ => {
            if inline.is_some() {
                return Err(format!("unknown option '{}' (try --help)", name));
            }
            return Err(format!("unknown option '{}' (try --help)", name));
        }
    }
    Ok(())
}

pub fn parse() -> Result<Options, String> {
    let raw: Vec<OsString> = env::args_os().skip(1).collect();
    let mut o = Options::default();
    let mut i = 0usize;
    let mut end_of_opts = false;

    while i < raw.len() {
        let os = raw[i].as_os_str();
        if !end_of_opts && eq(os, "--") {
            end_of_opts = true;
            i += 1;
            continue;
        }
        match os.to_str() {
            // Non-UTF-8 argv entries can only be paths on Windows.
            Some(t) if !end_of_opts && t.starts_with("--") && t.len() > 2 => {
                long(t, &raw, &mut i, &mut o)?;
            }
            Some(t) if !end_of_opts && t.starts_with('-') && t.len() > 1 => {
                cluster(t, &raw, &mut i, &mut o)?;
            }
            _ => {
                if o.input.is_none() {
                    o.input = Some(PathBuf::from(os));
                } else {
                    return Err("too many input files (exactly one <FILE> is accepted)".to_string());
                }
            }
        }
        i += 1;
    }
    Ok(o)
}
