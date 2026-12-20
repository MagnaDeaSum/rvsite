// main.rs -- rvsite: static reverse-engineering triage.
// std only, no cargo, no crates, no data files.

mod args;
mod container;
mod detect;
mod headers;
mod hexdata;
mod hexdump;
mod isa;
mod language;
mod output;
mod pyi;
mod xrefs;
#[path = "2asm.rs"] mod disasm;
#[path = "2asm_x86.rs"] mod disasm_x86;
#[path = "2asm_jvm.rs"] mod asm_jvm;
#[path = "2asm_bc.rs"] mod asm_bc;

use args::Options;
use detect::{Kind, Probe};
use output::{crc32, hex_bytes, kv, section, Sink};
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process;

fn main() {
    let code = run();
    process::exit(code);
}

fn run() -> i32 {
    let o: Options = match args::parse() {
        Ok(x) => x,
        Err(e) => {
            eprintln!("rvsite: {}", e);
            eprintln!("Try 'rvsite --help' for usage.");
            return 2;
        }
    };
    if o.help { print!("{}", args::HELP); return 0; }
    if o.version { println!("{}", args::VERSION); return 0; }
    let path = match o.input {
        Some(ref x) => x.clone(),
        None => {
            eprintln!("rvsite: missing <FILE>");
            eprintln!("Try 'rvsite --help' for usage.");
            return 2;
        }
    };
    let data = match fs::read(&path) {
        Ok(x) => x,
        Err(e) => { eprintln!("rvsite: cannot read '{}': {}", path.display(), e); return 4; }
    };
    let probe: Probe = match detect::probe(&data) {
        Some(x) => x,
        None => {
            // -r explicitly treats unrecognized bytes as raw code.
            if o.raw.is_some() {
                Probe { kind: Kind::Raw, name: "raw data (no recognized header)",
                    class: "data", le: true, bits: 0,
                    note: "unrecognized bytes; disassemble with -r <ISA>" }
            } else {
                let n = 16usize.min(data.len());
                eprintln!("rvsite: '{}' is not a recognized executable / bytecode file", path.display());
                eprintln!("        first bytes: {}", hex_bytes(&data[..n]));
                eprintln!("        hint: hex / raw data files need -r <ISA>, e.g. -r x86 dump.hex");
                return 3;
            }
        }
    };
    let mut sink = match Sink::new(o.output.as_ref().map(|x| x.as_path())) {
        Ok(x) => x,
        Err(e) => { eprintln!("rvsite: cannot open output file: {}", e); return 4; }
    };
    if let Some(ref dir) = o.extract {
        let st = match pyi::extract(&data, dir) {
            Ok(x) => x,
            Err(e) => { eprintln!("rvsite: {}", e); return 2; }
        };
        let summary = format!(
            "rvsite: extracted {} files ({} bytes, {} Python modules, {} PYZ archive(s), {} entries skipped) to '{}'",
            st.files, st.bytes, st.modules, st.pyz_archives, st.skipped, dir.display());
        if sink.is_file() {
            if let Err(e) = writeln!(sink, "{}", summary) { eprintln!("rvsite: write error: {}", e); return 4; }
            if let Err(e) = sink.flush() { eprintln!("rvsite: flush error: {}", e); return 4; }
            if let Some(ref x) = o.output { println!("rvsite: report written to '{}'", x.display()); }
        }
        println!("{}", summary);
        return 0;
    }
    if let Err(e) = write_report(&data, &probe, &path, &o, &mut sink) {
        eprintln!("rvsite: write error: {}", e);
        return 4;
    }
    if let Err(e) = sink.flush() { eprintln!("rvsite: flush error: {}", e); return 4; }
    if sink.is_file() {
        if let Some(ref x) = o.output { println!("rvsite: report written to '{}'", x.display()); }
    }
    0
}

fn is_container(k: Kind) -> bool { k == Kind::Zip || k == Kind::Ar }
fn is_hexfile(k: Kind) -> bool {
    k == Kind::IntelHex || k == Kind::HexText || k == Kind::Raw
}

fn write_report(data: &[u8], p: &Probe, path: &Path, o: &Options,
                out: &mut dyn Write) -> io::Result<()> {
    // Relationships first: they are the Ghidra-style "database" view.
    if o.want_xrefs() { xrefs::report(data, p, path, out)?; }
    if o.want_contents() && is_container(p.kind) && !o.want_disasm() {
        container::report_contents(data, p, path, out)?;
        // "-C" alone means "just list the contents".
        if !o.want_disasm() && !o.want_xrefs() && !o.hex && !o.header
            && !o.lang && !o.all { return Ok(()); }
    }
    // -a means "everything": normal triage + xrefs + contents + asm.
    if o.all { write_triage(data, p, path, o, out)?; }
    if o.want_disasm() {
        if o.want_xrefs() && !o.all { xrefs::report_asm_header(data, p, path, out)?; }
        let hex = is_hexfile(p.kind) || o.raw.is_some();
        if hex {
            let hint = match o.raw.as_ref() {
                Some(x) if x != "auto" => hexdata::parse_isa(x),
                _ => None,
            };
            return hexdata::report(data, p, path, hint, out);
        }
        if is_container(p.kind) { return container::report_container_asm(data, p, path, out); }
        return disasm::report_nasm(data, p, path, out, o.asm_only, o.jasmin);
    }
    write_triage(data, p, path, o, out)
}

fn write_triage(data: &[u8], p: &Probe, path: &Path, o: &Options,
                out: &mut dyn Write) -> io::Result<()> {
    writeln!(out, "{}", "=".repeat(64))?;
    writeln!(out, " rvsite 1.0 -- static reverse-engineering triage")?;
    writeln!(out, "{}", "=".repeat(64))?;
    section(out, "File")?;
    kv(out, "path", &path.display().to_string())?;
    kv(out, "size", &format!("{} bytes (0x{:x})", data.len(), data.len()))?;
    kv(out, "crc32", &format!("{:08x}", crc32(data)))?;
    let n = 16usize.min(data.len());
    kv(out, "first 16 bytes", &hex_bytes(&data[..n]))?;
    kv(out, "recognized as", p.name)?;
    kv(out, "acceptance", match p.class {
        "native" => "native executable",
        "data" => "hex / raw data (use -r <ISA> to disassemble as code)",
        "container" => "container (members are decoded individually)",
        _ => "readable bytecode / object (half-compiled input is allowed)",
    })?;
    if o.want_header() { headers::report(data, p, out)?; }
    if o.want_lang() { language::report(data, p, out)?; }
    if o.want_hex() {
        section(out, "Full hex dump")?;
        hexdump::report(data, out)?;
    }
    writeln!(out)?;
    writeln!(out, "== end of report ==")?;
    Ok(())
}
