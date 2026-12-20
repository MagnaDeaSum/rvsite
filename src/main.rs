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
mod source;
mod decomp;
mod reportdata;
mod toolchain;
mod crossbuild;
mod xrefs;
mod dynevent;
mod dynpcap;
mod dynreport;
mod dynsession;
mod dynproxy;
mod dynfacts;
mod dynprobe;
mod dynfront;
mod dyntrace;
mod dynexplain;
mod dynamic;
#[path = "2asm.rs"] mod disasm;
#[path = "2asm_x86.rs"] mod disasm_x86;
#[path = "2asm_jvm.rs"] mod asm_jvm;
#[path = "2asm_bc.rs"] mod asm_bc;

use args::Options;
use detect::{Kind, Probe};
use output::{crc32, hex_bytes, kv, section, Sink};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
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
    if o.mode != args::Mode::Static { return dynamic::run(&o); }
    // --list-tools: show the full argument collection (no input file needed).
    if o.list_tools {
        let conf = toolchain::load_conf(None);
        match toolchain::list_tools(&conf, &mut io::stdout()) {
            Ok(()) => return 0,
            Err(e) => { eprintln!("rvsite: {}", e); return 4; }
        }
    }
    // --cross: compile a NEW source file for all supported targets.
    if let Some(ref t) = o.cross {
        let root = crossbuild::root();
        let src: PathBuf = match o.input.as_ref() {
            Some(x) if x.extension().and_then(|e| e.to_str()) == Some("rs") => x.clone(),
            _ => root.join("src/main.rs"),
        };
        let outdir = o.output.clone().unwrap_or_else(|| root.join("bin"));
        match crossbuild::build(&src, &outdir, Some(t)) {
            Ok(v) => {
                println!("rvsite: cross-compiled {} targets into {}", v.len(), outdir.display());
                for r in &v { println!("  {:<12} {}  ({})", r.name, r.path.display(), r.triple); }
                return 0;
            }
            Err(e) => { eprintln!("rvsite: {}", e); return 2; }
        }
    }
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
    // --fix-source: a generated source file was renamed; force its suffix back
    // from the marker written at generation time. No scan / no probe needed.
    if o.fix_source {
        match source::fix_suffix(&path) {
            Ok(msg) => { println!("rvsite: {}", msg); return 0; }
            Err(e) => { eprintln!("rvsite: {}", e); return 2; }
        }
    }
    // -T on an actual source file: no format probe needed, go straight to
    // compiler auto-detection (env var -> PATH -> ask the user).
    if o.test_source {
        if let Some(dot) = source_ext(&path) {
            return check_source_file(&path, &dot, &o);
        }
    }
    let probe: Probe = match detect::probe(&data) {
        Some(x) => x,
        None => {
            // -r explicitly treats unrecognized bytes as raw code.
            if o.raw.is_some() || ((o.decompile || o.api || o.test_source) && !data.is_empty()) {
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
    // -A: "what other files / APIs does this executable talk to".
    if o.api {
        let mut s2 = match Sink::new(o.output.as_ref().map(|x| x.as_path())) {
            Ok(x) => x, Err(e) => { eprintln!("rvsite: cannot open output file: {}", e); return 4; }
        };
        if let Err(e) = decomp::api_report(&data, &probe, &mut s2) {
            if broken_pipe(&e) { return 0; }
            eprintln!("rvsite: write error: {}", e); return 4;
        }
        if let Err(e) = s2.flush() {
            if broken_pipe(&e) { return 0; }
            eprintln!("rvsite: flush error: {}", e); return 4;
        }
        if s2.is_file() { if let Some(ref x) = o.output { println!("rvsite: report written to '{}'", x.display()); } }
        return 0;
    }
    // -D: true decompilation. Language + suffix come ONLY from the scan.
    if o.decompile {
        match decompile_file(&data, &probe, &path, &o) {
            Ok(p) => {
                println!("rvsite: decompiled source -> {}", p.display());
                if o.do_compile { compile_generated(&p, &o); }
                return 0;
            }
            Err(e) => { eprintln!("rvsite: {}", e); return 4; }
        }
    }
    // -T: verify generated (or given) source with a real compiler/interpreter.
    if o.test_source {
        match decompile_file(&data, &probe, &path, &o) {
            Ok(t) => {
                let dot = source_ext(&t).unwrap_or_else(|| ".c".to_string());
                return check_source_file(&t, &dot, &o);
            }
            Err(e) => { eprintln!("rvsite: cannot generate source: {}", e); return 4; }
        }
    }
    // -S: assembly -> source code. Only the language detected by THIS scan is
    // allowed, and its canonical suffix is forced onto the output path.
    if o.source {
        let label = language::detected(&data, &probe);
        let info = source::classify(label);
        let wanted = match o.output.as_ref() {
            Some(p) => source::force_ext(p, info.ext),
            None => source::default_path(&path, info.ext),
        };
        if let Some(d) = wanted.parent() {
            if !d.as_os_str().is_empty() {
                if let Err(e) = fs::create_dir_all(d) {
                    eprintln!("rvsite: cannot create '{}': {}", d.display(), e);
                    return 4;
                }
            }
        }
        match o.output.as_ref() {
            Some(p) if *p != wanted =>
                println!("rvsite: output suffix forced to {} (detected language: {})", info.ext, label),
            _ => {}
        }
        let mut sink = match Sink::new(Some(&wanted)) {
            Ok(x) => x,
            Err(e) => { eprintln!("rvsite: cannot open '{}': {}", wanted.display(), e); return 4; }
        };
        let rep = reportdata::build(&data, &probe);
        if let Err(e) = source::generate(&data, &probe, label, &info, &mut sink, &rep) {
            if broken_pipe(&e) { return 0; }
            eprintln!("rvsite: write error: {}", e); return 4;
        }
        if let Err(e) = sink.flush() {
            if broken_pipe(&e) { return 0; }
            eprintln!("rvsite: flush error: {}", e); return 4;
        }
        println!("rvsite: language {} -> {} ({})", label, wanted.display(), info.ext);
        return 0;
    }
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
            if let Err(e) = writeln!(sink, "{}", summary) {
                if broken_pipe(&e) { return 0; }
                eprintln!("rvsite: write error: {}", e); return 4;
            }
            if let Err(e) = sink.flush() {
                if broken_pipe(&e) { return 0; }
                eprintln!("rvsite: flush error: {}", e); return 4;
            }
            if let Some(ref x) = o.output { println!("rvsite: report written to '{}'", x.display()); }
        }
        println!("{}", summary);
        return 0;
    }
    if let Err(e) = write_report(&data, &probe, &path, &o, &mut sink) {
        if broken_pipe(&e) { return 0; }
        eprintln!("rvsite: write error: {}", e);
        return 4;
    }
    if let Err(e) = sink.flush() {
        if broken_pipe(&e) { return 0; }
        eprintln!("rvsite: flush error: {}", e); return 4;
    }
    if sink.is_file() {
        if let Some(ref x) = o.output { println!("rvsite: report written to '{}'", x.display()); }
    }
    0
}


/// Language + forced suffix for decompiled source (same rule as -S).
fn source_target(path: &Path, o: &Options, label: &'static str) -> (source::Info, PathBuf) {
    let info = source::classify(label);
    let wanted = match o.output.as_ref() {
        Some(p) => source::force_ext(p, info.ext),
        None => source::default_path(path, info.ext),
    };
    (info, wanted)
}

fn ensure_parent(p: &Path) -> Result<(), String> {
    match p.parent() {
        Some(d) if !d.as_os_str().is_empty() =>
            fs::create_dir_all(d).map_err(|e| format!("cannot create '{}': {}", d.display(), e)),
        _ => Ok(()),
    }
}

/// -D: native x86 -> lifted C; Java class -> lifted Java; any format also gets
/// the full static disassembly as readable comments at the end of the file.
fn decompile_file(data: &[u8], p: &Probe, path: &Path, o: &Options)
        -> Result<PathBuf, String> {
    let label = language::detected(data, p);
    let (info, wanted) = source_target(path, o, label);
    if let Err(e) = ensure_parent(&wanted) { return Err(e); }
    if let Some(x) = o.output.as_ref() {
        if *x != wanted { println!("rvsite: output suffix forced to {} (detected language: {})", info.ext, label); }
    }
    let mut f = fs::File::create(&wanted)
        .map_err(|e| format!("cannot create '{}': {}", wanted.display(), e))?;
    let mut buf: Vec<u8> = Vec::new();
    // Static facts of THIS scan are embedded into the generated source so the
    // rebuilt executable can answer -A / -d / -v on its own.
    let rep = reportdata::build(data, p);
    // The scan decides the language: emit ONLY that language's source.
    if p.kind == Kind::JavaClass && info.id == source::Lang::Java {
        asm_jvm::decompile(data, &mut buf, &rep).map_err(|e| e.to_string())?;
    } else if info.id == source::Lang::C {
        decomp::generate(data, p, &mut buf, &rep).map_err(|e| e.to_string())?;
    } else {
        source::generate(data, p, label, &info, &mut buf, &rep).map_err(|e| e.to_string())?;
    }
    // Append the static disassembly listing as readable comments.
    let mut listing: Vec<u8> = Vec::new();
    if is_hexfile(p.kind) || o.raw.is_some() {
        let hint = o.raw.as_ref().and_then(|x| if x == "auto" { None } else { hexdata::parse_isa(x) });
        let _ = hexdata::report(data, p, path, hint, &mut listing);
    } else if is_container(p.kind) {
        let _ = container::report_container_asm(data, p, path, &mut listing);
    } else {
        let _ = disasm::report_nasm(data, p, path, &mut listing, false, false);
    }
    if !listing.is_empty() {
        buf.extend_from_slice(format!("\n{} ---- static disassembly ({} bytes of listing) ----\n",
            info.cm, listing.len()).as_bytes());
        for line in String::from_utf8_lossy(&listing).lines() {
            let safe = line.chars().filter(|&c| c != '\r' && c != '\n').collect::<String>();
            buf.extend_from_slice(format!("{} | {}\n", info.cm, safe).as_bytes());
        }
    }
    f.write_all(&buf).map_err(|e| format!("write error: {}", e))?;
    f.flush().map_err(|e| format!("flush error: {}", e))?;
    println!("rvsite: language {} -> {}  suffix {}", label, wanted.display(), info.ext);
    Ok(wanted)
}

/// Run the compiler/interpreter argument collection on a generated source.
fn compile_generated(src: &Path, o: &Options) {
    let ext = src.extension().and_then(|x| x.to_str()).unwrap_or("");
    let dot = format!(".{}", ext);
    let conf = toolchain::load_conf(None);
    match toolchain::check(src, &dot, o.tool.as_deref(), &conf, o.do_compile) {
        Ok(r) => {
            println!("rvsite: tool {} (source: {})", r.tool.name, r.tool.from);
            println!("rvsite: command {}", r.cmdline);
            if r.ok { println!("rvsite: compile check passed"); }
            else { println!("rvsite: compile check failed: {}", r.message); }
            // Close the loop: C decompilation -> a new native executable.
            if r.ok && dot == ".c" { link_c_executable(src, &r.tool); }
        }
        Err(e) => println!("rvsite: compile check could not run: {}", e),
    }
}

/// Generate stubs for external interfaces and link the lifted C into an exe.
fn link_c_executable(src: &Path, tool: &toolchain::Tool) {
    let text = match fs::read_to_string(src) { Ok(x) => x, Err(_) => return };
    let mut names: Vec<String> = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("static int64_t extern_call_") {
            if let Some(i) = rest.find("(") {
                let n = rest[..i].to_string();
                if !names.contains(&n) { names.push(n); }
            }
        }
    }
    let stem = src.file_stem().and_then(|x| x.to_str()).unwrap_or("rvsite_out");
    let out = src.with_file_name(format!("{}_rebuilt", stem));
    let mut combined = String::new();
    combined.push_str("#include <stdint.h>\n");
    combined.push_str("#include <stddef.h>\n");
    combined.push_str(&text);
    // Interface stubs are already embedded in the decompiled source.
    if !names.is_empty() {
        combined.push_str(&format!("\n/* ---- {} embedded interface stubs ---- */\n", names.len()));
    }
    if !text.contains("int main(") { combined.push_str("int main(void) { return 0; }\n"); }
    let stub = src.with_extension("rvsite_stub.c");
    if fs::write(&stub, &combined).is_err() { return; }
    let mut c = std::process::Command::new(&tool.path);
    c.arg(&stub).arg("-o").arg(&out);
    match c.output() {
        Ok(r) if r.status.success() => println!("rvsite: rebuilt executable -> {} ({} embedded interface stubs)",
            out.display(), names.len()),
        Ok(r) => println!("rvsite: link failed: {}",
            String::from_utf8_lossy(&r.stderr).chars().take(300).collect::<String>()),
        Err(e) => println!("rvsite: cannot start linker: {}", e),
    }
}

/// -T: source file -> check; executable -> decompile first, then check.
fn source_ext(path: &Path) -> Option<String> {
    let ext = path.extension().and_then(|x| x.to_str()).unwrap_or("").to_ascii_lowercase();
    let known = ["c","cpp","cc","rs","java","py","sh","lua","asm","j","wat","go","cs",
                 "pas","f90","zig","swift"];
    if known.contains(&ext.as_str()) { Some(format!(".{}", ext)) } else { None }
}

/// Check a source file with the auto-detected tool (or the user's absolute path).
fn check_source_file(target: &Path, dot: &str, o: &Options) -> i32 {
    let conf = toolchain::load_conf(None);
    match toolchain::check(target, dot, o.tool.as_deref(), &conf, o.do_compile) {
        Ok(r) => {
            println!("rvsite: source {}", target.display());
            println!("rvsite: compiler/interpreter {} ({}, source: {})", r.tool.name, r.tool.path, r.tool.from);
            println!("rvsite: arguments check[{}] compile[{}]", r.tool.check.join(" "), r.tool.compile.join(" "));
            println!("rvsite: running {}", r.cmdline);
            if r.ok { println!("rvsite: passed"); if o.do_compile && dot == ".c" { link_c_executable(target, &r.tool); } 0 }
            else { eprintln!("rvsite: failed: {}", r.message); 2 }
        }
        Err(e) => { eprintln!("rvsite: {}", e); 2 }
    }
}

/// Piping into `head` / `grep -m1` closes stdout early; that is normal, not an error.
fn broken_pipe(e: &io::Error) -> bool { e.kind() == io::ErrorKind::BrokenPipe }

fn is_container(k: Kind) -> bool { k == Kind::Zip || k == Kind::Ar || k == Kind::Pyi }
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
    writeln!(out, " rvsite 1.1 -- static reverse-engineering triage")?;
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
