// source.rs -- "-S": turn the assembly view into source code in the ONE
// language the language scan selected.
//
// This is a static reverse-engineering *triage* tool, not a decompiler. The
// emitted file is valid source in the detected language: it reconstructs the
// function/import/string skeleton and carries the decoded instructions as
// comments, so it can be opened, searched and edited in that language's tools.
//
// Hard rules (requested behaviour):
//   * Only language::detected() may pick the language. No flag can override it.
//   * The output suffix is forced from that language, whatever -o says.
//   * A marker line records the required suffix so --fix-source can correct a
//     file that was renamed afterwards.

use container;
use detect::{Kind, Probe};
use reportdata;
use disasm;
use disasm_x86;
use isa;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub const MARK_LANG: &str = "rvsite-source-language:";
pub const MARK_EXT: &str = "rvsite-required-ext:";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    C, Rust, Go, Java, CSharp, Python, Lua, Shell, Wat, Js, Swift, Zig,
    Pascal, Vb6, AutoIt, Fortran, Asm, Unknown,
}

pub struct Info {
    pub id: Lang,
    /// forced file suffix, dot included
    pub ext: &'static str,
    /// line comment prefix of that language
    pub cm: &'static str,
}

/// Map a scan label to (language, forced suffix, comment prefix).
/// Order matters: check the specific families before the generic "C/C++".
pub fn classify(label: &'static str) -> Info {
    let l = label.to_ascii_lowercase();
    let (id, ext, cm) = if l.contains("rust") { (Lang::Rust, ".rs", "//") }
    else if l.contains("tinygo") || l.contains("go (") || l == "go"
        || l.contains("golang") { (Lang::Go, ".go", "//") }
    else if l.contains("c#") || l.contains(".net") { (Lang::CSharp, ".cs", "//") }
    else if l.contains("kotlin") { (Lang::Java, ".java", "//") }
    else if l.contains("java") || l.contains("clojure") || l.contains("groovy")
        || l.contains("scala") { (Lang::Java, ".java", "//") }
    else if l.contains("python") || l.contains("frozen") { (Lang::Python, ".py", "#") }
    else if l.contains("lua") { (Lang::Lua, ".lua", "--") }
    else if l.contains("webassembly") || l.contains("assemblyscript") { (Lang::Wat, ".wat", ";;") }
    else if l.contains("node") || l.contains("electron") { (Lang::Js, ".js", "//") }
    else if l.contains("swift") { (Lang::Swift, ".swift", "//") }
    else if l.contains("zig") { (Lang::Zig, ".zig", "//") }
    else if l.contains("pascal") || l.contains("delphi") { (Lang::Pascal, ".pas", "//") }
    else if l.contains("vb6") || l.contains("visual basic") { (Lang::Vb6, ".bas", "'") }
    else if l.contains("autoit") { (Lang::AutoIt, ".au3", ";") }
    else if l.contains("fortran") { (Lang::Fortran, ".f90", "!") }
    else if l.contains("script") || l.contains("shell") { (Lang::Shell, ".sh", "#") }
    else if l.contains("assembly") || l.contains("asm") { (Lang::Asm, ".asm", ";") }
    else if l.contains("c/c++") || l.contains("c++") || l.contains("gcc")
        || l.contains("clang") || l.contains("msvc") || l.contains("native")
        || l.contains("compiled") { (Lang::C, ".c", "//") }
    else { (Lang::Unknown, ".txt", "//") };
    Info { id: id, ext: ext, cm: cm }
}

/// Replace ANY existing suffix (or a missing one) with the language's own.
/// `report.txt` -> `report.rs`, `out.WRONG` -> `out.rs`, `out` -> `out.rs`.
pub fn force_ext(p: &Path, ext: &str) -> PathBuf {
    let parent = p.parent().unwrap_or_else(|| Path::new(""));
    let name = p.file_name().and_then(|x| x.to_str()).unwrap_or("rvsite-source");
    let base = match name.rfind('.') {
        Some(i) if i > 0 => &name[..i],
        _ => name,
    };
    let clean = base.trim();
    let stem = if clean.is_empty() { "rvsite-source" } else { clean };
    parent.join(format!("{}{}", stem, ext))
}

/// Derive the default output path from the input file name, in the current dir.
pub fn default_path(input: &Path, ext: &str) -> PathBuf {
    let name = input.file_name().and_then(|x| x.to_str()).unwrap_or("rvsite-source");
    let base = match name.rfind('.') { Some(i) if i > 0 => &name[..i], _ => name };
    PathBuf::from(format!("{}_src{}", base, ext))
}

// ---------------------------------------------------------------------------
// Facts collected from the assembly view
// ---------------------------------------------------------------------------

struct Function {
    name: String,
    va: u64,
    lines: Vec<String>,   // decoded instructions, already comment-safe
}

struct Facts {
    isa_name: String,
    evidence: String,
    arch: String,
    entry: u64,
    n_insn: usize,
    funcs: Vec<Function>,
    imports: Vec<String>,
    strings: Vec<String>,
    entries: Vec<String>,
    mn: BTreeMap<String, usize>,
}

fn ident(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || c == '_' { out.push(c); }
        else if !out.ends_with('_') { out.push('_'); }
    }
    if out.is_empty() { return "sub_unknown".to_string(); }
    if out.chars().next().unwrap().is_ascii_digit() { out.insert(0, '_'); }
    out.chars().take(64).collect()
}

/// Any text that goes inside a comment must not contain a line break, or the
/// generated source would stop being valid source in the detected language.
fn ctext(s: &str) -> String {
    s.chars().map(|c| if c == '\n' || c == '\r' || c == '\t' { ' ' } else { c })
        .filter(|&c| (c as u32) >= 0x20 || c == ' ')
        .collect::<String>()
        .chars().take(200).collect()
}

fn esc(s: &str) -> String {    let mut o = String::new();
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""), '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"), '\r' => o.push_str("\\r"), '\t' => o.push_str("\\t"),
            c if (c as u32) >= 0x20 && (c as u32) < 0x7f => o.push(c),
            _ => o.push('.'),
        }
    }
    o.chars().take(120).collect()
}

/// Printable ASCII runs, same spirit as the rest of the tool's string scans.
fn strings(data: &[u8], minlen: usize, cap: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for &b in data {
        if (0x20..=0x7e).contains(&b) {
            cur.push(b as char);
        } else {
            if cur.len() >= minlen { out.push(cur.clone()); }
            cur.clear();
            if out.len() >= cap { break; }
        }
    }
    if cur.len() >= minlen && out.len() < cap { out.push(cur); }
    out.truncate(cap);
    out
}

fn collect(data: &[u8], p: &Probe) -> Facts {
    let isa = isa::identify(data, p);
    let im = disasm::image(data, p);
    let mut facts = Facts {
        isa_name: isa.name.to_string(), evidence: isa.evidence.clone(),
        arch: im.arch.to_string(), entry: im.entry, n_insn: 0,
        funcs: Vec::new(), imports: Vec::new(), strings: strings(data, 5, 40),
        entries: Vec::new(), mn: BTreeMap::new(),
    };
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for v in im.imports.values() {
        let s = ident(v);
        if seen.insert(s.clone()) { facts.imports.push(s); }
    }
    facts.imports.sort();
    facts.imports.truncate(80);

    // Decode every executable segment with the same decoder the asm report uses.
    let mut all: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    let mut targets: BTreeSet<u64> = BTreeSet::new();
    for g in &im.segs {
        let end = g.off.saturating_add(g.size).min(data.len());
        if g.off >= end { continue; }
        let code = &data[g.off..end];
        let mut lines: Vec<String> = Vec::new();
        let mut q = 0usize;
        while q < code.len() {
            let ins = disasm_x86::decode(&code[q..], g.va + q as u64);
            let mut s = format!("0x{:x}: {} {}", ins.addr, ins.mn, ins.ops);
            s = s.replace('\r', " ").replace('\n', " ");
            lines.push(s);
            *facts.mn.entry(ins.mn.clone()).or_insert(0) += 1;
            if ins.mn == "call" {
                if let Some(t) = ins.target { targets.insert(t); }
            }
            q += ins.len;
            if lines.len() >= 20000 { break; }
        }
        facts.n_insn += lines.len();
        all.insert(g.va, lines);
    }

    // Function names: real symbols first, then call targets, then entry point.
    let mut names: Vec<(u64, String)> = Vec::new();
    for (va, sym) in &im.syms {
        names.push((*va, ident(&sym.name)));
    }
    for t in &targets {
        let n = im.syms.get(t).map(|s| ident(&s.name))
            .or_else(|| im.imports.get(t).map(|s| ident(s)))
            .unwrap_or_else(|| format!("sub_{:x}", t));
        names.push((*t, n));
    }
    if im.entry != 0 {
        let n = im.syms.get(&im.entry).map(|s| ident(&s.name))
            .unwrap_or_else(|| format!("entry_{:x}", im.entry));
        names.push((im.entry, n));
    }
    names.sort_by_key(|x| x.0);
    names.dedup_by(|a, b| a.0 == b.0);
    let mut used: BTreeSet<String> = BTreeSet::new();
    for (va, n0) in names.into_iter().take(200) {
        let mut n = n0.clone();
        // The generated reporter has its own main(); a symbol named main must be
        // renamed, otherwise Rust/Go outputs define main twice.
        if n == "main" || n == "Main" { n = format!("rv_{}", n); }
        let mut k = 2;
        while !used.insert(n.clone()) { n = format!("{}_{}", n0, k); k += 1; }
        // Attach up to 24 decoded lines starting at the function address.
        let mut lines = Vec::new();
        if let Some((_, v)) = all.range(..=va).next_back() {
            for s in v {
                if let Some(hex) = s.strip_prefix("0x") {
                    let a = u64::from_str_radix(hex.split(':').next().unwrap_or("0"), 16)
                        .unwrap_or(0);
                    if a >= va && lines.len() < 24 { lines.push(s.clone()); }
                }
            }
        }
        facts.funcs.push(Function { name: n, va: va, lines: lines });
    }

    // Containers: list members so their source skeletons are discoverable.
    if p.kind == Kind::Zip || p.kind == Kind::Ar || p.kind == Kind::Pyi {
        for e in container::entries(data, p) {
            facts.entries.push(format!("{} ({} bytes)", e.name, e.size));
        }
        facts.entries.truncate(60);
    }
    if facts.funcs.is_empty() {
        // Non-x86 / bytecode / hex data: still give the source a real body.
        let body = if p.kind == Kind::IntelHex || p.kind == Kind::HexText || p.kind == Kind::Raw {
            format!("image base 0x{:x}, {} bytes of decoded data", im.base, data.len())
        } else {
            format!("{} / {}", p.name, isa.name)
        };
        let mut lines = Vec::new();
        for (i, s) in facts.strings.iter().take(24).enumerate() {
            lines.push(format!("string[{}]: {}", i, esc(s)));
        }
        facts.funcs.push(Function { name: "rvsite_entry".to_string(), va: im.entry,
            lines: { let mut v = vec![body]; v.extend(lines); v } });
    }
    facts
}

// ---------------------------------------------------------------------------
// Emitters: one per language family; all driven by the same Facts
// ---------------------------------------------------------------------------

fn header(out: &mut dyn Write, info: &Info, label: &str, f: &Facts) -> io::Result<()> {
    let c = info.cm;
    writeln!(out, "{} rvsite -S : assembly -> source code in the DETECTED language", c)?;
    writeln!(out, "{} {} {}", c, MARK_LANG, label)?;
    writeln!(out, "{} {} {}", c, MARK_EXT, info.ext)?;
    writeln!(out, "{} instruction set: {} ({})", c, ctext(&f.isa_name), ctext(&f.evidence))?;
    writeln!(out, "{} architecture: {}   entry: 0x{:x}   decoded instructions: {}",
        c, ctext(&f.arch), f.entry, f.n_insn)?;
    writeln!(out, "{} NOTE: skeleton only. Instructions are kept as comments;", c)?;
    writeln!(out, "{}       this is static triage output, not a decompiler.", c)?;
    writeln!(out)?;
    Ok(())
}

fn imports_block(out: &mut dyn Write, info: &Info, f: &Facts) -> io::Result<()> {
    let c = info.cm;
    if !f.imports.is_empty() {
        writeln!(out, "{} Imports / API surface ({}):", c, f.imports.len())?;
        for s in f.imports.iter().take(40) { writeln!(out, "{}   {}", c, s)?; }
    }
    if !f.entries.is_empty() {
        writeln!(out, "{} Container members ({}):", c, f.entries.len())?;
        for s in f.entries.iter().take(30) { writeln!(out, "{}   {}", c, ctext(s))?; }
    }
    if !f.strings.is_empty() {
        writeln!(out, "{} Embedded strings ({} shown):", c, f.strings.len())?;
        for s in f.strings.iter().take(20) { writeln!(out, "{}   \"{}\"", c, esc(s))?; }
    }
    if !f.mn.is_empty() {
        let mut v: Vec<(&String, &usize)> = f.mn.iter().collect();
        v.sort_by(|a, b| b.1.cmp(a.1));
        let top: Vec<String> = v.iter().take(12)
            .map(|(m, n)| format!("{} x{}", m, n)).collect();
        writeln!(out, "{} Top mnemonics: {}", c, top.join(", "))?;
    }
    writeln!(out)?;
    Ok(())
}

/// Write the assembly lines using the language's comment syntax.
fn body_lines(out: &mut dyn Write, info: &Info, f: &Function) -> io::Result<()> {
    let c = info.cm;
    for s in f.lines.iter() { writeln!(out, "    {} {}", c, ctext(s))?; }
    Ok(())
}

fn emit(out: &mut dyn Write, info: &Info, label: &str, f: &Facts,
        rep: &reportdata::Report) -> io::Result<()> {
    header(out, info, label, f)?;
    match info.id {
        Lang::C => {
            writeln!(out, "#include <stdint.h>")?;
            writeln!(out)?;
            imports_block(out, info, f)?;
            for fn_ in &f.funcs {
                writeln!(out, "/* 0x{:x} */", fn_.va)?;
                writeln!(out, "void {}(void) {{", fn_.name)?;
                body_lines(out, info, fn_)?;
                writeln!(out, "}}")?;
                writeln!(out)?;
            }
        }
        Lang::Rust => {
            writeln!(out, "#![allow(non_snake_case, unused, dead_code)]")?;
            writeln!(out, "// rvsite: linkable entry point (rustc file.rs -o file.exe)")?;
            writeln!(out)?;
            imports_block(out, info, f)?;
            for fn_ in &f.funcs {
                writeln!(out, "// 0x{:x}", fn_.va)?;
                writeln!(out, "fn {}() {{", fn_.name)?;
                body_lines(out, info, fn_)?;
                writeln!(out, "}}")?;
                writeln!(out)?;
            }
        }
        Lang::Go => {
            writeln!(out, "package main")?;
            writeln!(out, "import (")?;
            writeln!(out, "    \"fmt\"")?;
            writeln!(out, "    \"os\"")?;
            writeln!(out, ")")?;
            writeln!(out)?;
            imports_block(out, info, f)?;
            for fn_ in &f.funcs {
                writeln!(out, "// 0x{:x}", fn_.va)?;
                writeln!(out, "func {}() {{", fn_.name)?;
                body_lines(out, info, fn_)?;
                writeln!(out, "}}")?;
                writeln!(out)?;
            }
        }
        Lang::Java => {
            // Non-public on purpose: javac requires a public class name to
            // match the FILE name, but -o lets the user choose any name.
            writeln!(out, "class RvsiteSource {{")?;
            imports_block(out, info, f)?;
            for fn_ in &f.funcs {
                writeln!(out, "    // 0x{:x}", fn_.va)?;
                writeln!(out, "    static void {}() {{", fn_.name)?;
                body_lines(out, info, fn_)?;
                writeln!(out, "    }}")?;
                writeln!(out)?;
            }
            write!(out, "{}", report_tail(info, rep))?;
            writeln!(out, "}}")?;
        }
        Lang::CSharp => {
            writeln!(out, "using System;")?;
            writeln!(out, "public static class RvsiteSource {{")?;
            imports_block(out, info, f)?;
            for fn_ in &f.funcs {
                writeln!(out, "    // 0x{:x}", fn_.va)?;
                writeln!(out, "    public static void {}() {{", fn_.name)?;
                body_lines(out, info, fn_)?;
                writeln!(out, "    }}")?;
                writeln!(out)?;
            }
            write!(out, "{}", report_tail(info, rep))?;
            writeln!(out, "}}")?;
        }
        Lang::Python => {
            imports_block(out, info, f)?;
            for fn_ in &f.funcs {
                writeln!(out, "# 0x{:x}", fn_.va)?;
                writeln!(out, "def {}():", fn_.name)?;
                body_lines(out, info, fn_)?;
                writeln!(out, "    pass")?;
                writeln!(out)?;
            }
        }
        Lang::Lua => {
            imports_block(out, info, f)?;
            for fn_ in &f.funcs {
                writeln!(out, "-- 0x{:x}", fn_.va)?;
                writeln!(out, "local function {}()", fn_.name)?;
                body_lines(out, info, fn_)?;
                writeln!(out, "end")?;
                writeln!(out)?;
            }
        }
        Lang::Shell => {
            writeln!(out, "#!/bin/sh")?;
            imports_block(out, info, f)?;
            for fn_ in &f.funcs {
                writeln!(out, "# 0x{:x}", fn_.va)?;
                writeln!(out, "{}() {{", fn_.name)?;
                body_lines(out, info, fn_)?;
                writeln!(out, "    :")?;
                writeln!(out, "}}")?;
                writeln!(out)?;
            }
        }
        Lang::Wat => {
            writeln!(out, "(module")?;
            imports_block(out, info, f)?;
            for fn_ in &f.funcs {
                writeln!(out, "  ;; 0x{:x}", fn_.va)?;
                writeln!(out, "  (func ${} )", fn_.name)?;
                body_lines(out, info, fn_)?;
            }
            write!(out, "{}", report_tail(info, rep))?;
            writeln!(out, ")")?;
        }
        Lang::Js => {
            imports_block(out, info, f)?;
            for fn_ in &f.funcs {
                writeln!(out, "// 0x{:x}", fn_.va)?;
                writeln!(out, "function {}() {{", fn_.name)?;
                body_lines(out, info, fn_)?;
                writeln!(out, "}}")?;
                writeln!(out)?;
            }
        }
        Lang::Swift => {
            writeln!(out, "import Foundation")?;
            imports_block(out, info, f)?;
            for fn_ in &f.funcs {
                writeln!(out, "// 0x{:x}", fn_.va)?;
                writeln!(out, "func {}() {{", fn_.name)?;
                body_lines(out, info, fn_)?;
                writeln!(out, "}}")?;
                writeln!(out)?;
            }
        }
        Lang::Zig => {
            writeln!(out, "const std = @import(\"std\");")?;
            imports_block(out, info, f)?;
            for fn_ in &f.funcs {
                writeln!(out, "// 0x{:x}", fn_.va)?;
                writeln!(out, "fn {}() void {{", fn_.name)?;
                body_lines(out, info, fn_)?;
                writeln!(out, "}}")?;
                writeln!(out)?;
            }
        }
        Lang::Pascal => {
            writeln!(out, "unit RvsiteSource;")?;
            writeln!(out, "interface")?;
            imports_block(out, info, f)?;
            writeln!(out, "implementation")?;
            for fn_ in &f.funcs {
                writeln!(out, "// 0x{:x}", fn_.va)?;
                writeln!(out, "procedure {};", fn_.name)?;
                writeln!(out, "begin")?;
                body_lines(out, info, fn_)?;
                writeln!(out, "end;")?;
                writeln!(out)?;
            }
            writeln!(out, "end.")?;
        }
        Lang::Vb6 | Lang::AutoIt | Lang::Fortran | Lang::Asm | Lang::Unknown => {
            imports_block(out, info, f)?;
            for fn_ in &f.funcs {
                writeln!(out, "{} 0x{:x}  {}", info.cm, fn_.va, fn_.name)?;
                body_lines(out, info, fn_)?;
                writeln!(out)?;
            }
        }
    }
    // Languages without a class/module wrapper get the reporter appended.
    match info.id {
        Lang::Java | Lang::CSharp | Lang::Wat => {}
        _ => { write!(out, "{}", report_tail(info, rep))?; }
    }
    Ok(())
}

/// Public entry: generate source for exactly the language found by the scan.
pub fn generate(data: &[u8], p: &Probe, label: &str, info: &Info,
                out: &mut dyn Write, rep: &reportdata::Report) -> io::Result<()> {
    let f = collect(data, p);
    emit(out, info, label, &f, rep)
}

/// `--fix-source`: a generated file may have been renamed afterwards; read the
/// embedded required-suffix marker and force the name back. Returns a message.
pub fn fix_suffix(path: &Path) -> Result<String, String> {
    let data = fs::read(path).map_err(|e| format!("cannot read '{}': {}", path.display(), e))?;
    let text = String::from_utf8_lossy(&data);
    let mut ext: Option<String> = None;
    let mut lang: Option<String> = None;
    for line in text.lines().take(40) {
        if let Some(i) = line.find(MARK_EXT) {
            ext = Some(line[i + MARK_EXT.len()..].trim().to_string());
        }
        if let Some(i) = line.find(MARK_LANG) {
            lang = Some(line[i + MARK_LANG.len()..].trim().to_string());
        }
    }
    let ext = ext.ok_or_else(|| "no rvsite-required-ext marker in this file".to_string())?;
    if !ext.starts_with('.') || ext.len() > 8 || ext.contains('/') {
        return Err("invalid required-ext marker".to_string());
    }
    let want = force_ext(path, &ext);
    if want == path {
        return Ok(format!("suffix already correct: {} ({})", path.display(), ext));
    }
    fs::rename(path, &want)
        .map_err(|e| format!("cannot rename to '{}': {}", want.display(), e))?;
    Ok(format!("forced suffix: {} -> {} (language: {})",
        path.display(), want.display(), lang.unwrap_or_else(|| "detected".to_string())))
}

// ---------------------------------------------------------------------------
// Self-contained static triage reporter embedded in EVERY generated source.
// ---------------------------------------------------------------------------
// The rebuilt executable must not silently exit: it carries the scan's static
// facts and answers -A / -d / -v / -h on its own. Nothing from the original
// image is executed (raw address arithmetic would fault).

fn qlit(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c { '\\' => o.push_str("\\\\"), '"' => o.push_str("\\\""), _ => o.push(c) }
    }
    o
}

/// "line\n" + "line\n" + ... (Java / C# / Go / C-style concatenation)
fn concat_lit(s: &str, sep: &str) -> String {
    let mut parts: Vec<String> = s.lines().map(|l| format!("\"{}\\n\"", qlit(l))).collect();
    if parts.is_empty() { parts.push("\"\"".into()); }
    parts.join(sep)
}

fn raw_rust(s: &str) -> String { format!("r###\"{}\"###", s.replace("\"###", "\"##")) }
fn raw_go(s: &str) -> String { format!("`{}`", s.replace('`', "'")) }
fn raw_py(s: &str) -> String { format!("\"\"\"{}\"\"\"", s.replace("\"\"\"", "'''")) }
fn raw_lua(s: &str) -> String { format!("[[{}]]", s.replace("]]", "]]..']]'..[[")) }

/// Top-level (or class-level) data declarations for `info.id`.
fn report_data(info: &Info, rep: &reportdata::Report) -> String {
    let secs = [("SUMMARY", &rep.summary), ("API", &rep.api),
                ("DISASM", &rep.disasm), ("XREFS", &rep.xrefs), ("HELP", &rep.help)];
    let mut o = String::new();
    match info.id {
        Lang::Rust => {
            for (n, t) in &secs { o.push_str(&format!("const RV_{}: &str = {};\n", n, raw_rust(t))); }
        }
        Lang::Go => {
            for (n, t) in &secs { o.push_str(&format!("var rv{} = {}\n", n.to_ascii_lowercase()
                .chars().enumerate().map(|(i,c)| if i==0 {c} else {c}).collect::<String>(), raw_go(t))); }
        }
        Lang::Java | Lang::CSharp => {
            for (n, t) in &secs { o.push_str(&format!("    static final String RV_{} = {};\n", n,
                concat_lit(t, " + "))); }
        }
        Lang::Python => {
            for (n, t) in &secs { o.push_str(&format!("RV_{} = {}\n", n, raw_py(t))); }
        }
        Lang::Lua => {
            for (n, t) in &secs { o.push_str(&format!("local rv_{} = {}\n", n.to_ascii_lowercase(), raw_lua(t))); }
        }
        Lang::Shell => {
            for (n, t) in &secs {
                o.push_str(&format!("rv_{}() {{ cat <<'RVSITE_{}_EOF'\n{}RVSITE_{}_EOF\n}}\n",
                    n.to_ascii_lowercase(), n, t, n));
            }
        }
        Lang::Js => {
            for (n, t) in &secs { o.push_str(&format!("const RV_{} = {};\n", n, concat_lit(t, " + "))); }
        }
        _ => {
            // Other languages: keep the facts as readable comments.
            for (n, t) in &secs {
                o.push_str(&format!("{} ---- rvsite {} ----\n", info.cm, n));
                for l in t.lines() { o.push_str(&format!("{} {}\n", info.cm, l)); }
            }
        }
    }
    o
}

/// The entry / dispatcher code for `info.id`.
fn report_entry(info: &Info, rep: &reportdata::Report) -> String {
    let mut o = String::new();
    let _ = rep;
    match info.id {
        Lang::Rust => {
            o.push_str("fn main() {\n");
            o.push_str("    let a = std::env::args().nth(1).unwrap_or_default();\n");
            o.push_str("    match a.as_str() {\n");
            o.push_str("        \"\" | \"-h\" | \"--help\" => { print!(\"{}{}\", RV_SUMMARY, RV_HELP); }\n");
            o.push_str("        \"-A\" | \"--api\" => print!(\"{}\", RV_API),\n");
            o.push_str("        \"-d\" | \"--disasm\" | \"--2asm\" => print!(\"{}\", RV_DISASM),\n");
            o.push_str("        \"-v\" | \"--xrefs\" => print!(\"{}\", RV_XREFS),\n");
            o.push_str("        \"-V\" | \"--version\" | \"-l\" | \"-H\" => print!(\"{}\", RV_SUMMARY),\n");
            o.push_str("        \"-a\" | \"--all\" => print!(\"{}{}{}{}\", RV_SUMMARY, RV_API, RV_DISASM, RV_XREFS),\n");
            o.push_str("        _ => { println!(\"unknown switch '{}'; try -h\", a); print!(\"{}\", RV_HELP); }\n");
            o.push_str("    }\n}\n");
        }
        Lang::Go => {
            o.push_str("func main() {\n");
            o.push_str("    a := \"\"\n    if len(os.Args) > 1 { a = os.Args[1] }\n");
            o.push_str("    switch a {\n");
            o.push_str("    case \"\", \"-h\", \"--help\": fmt.Print(rvsummary, rvhelp)\n");
            o.push_str("    case \"-A\", \"--api\": fmt.Print(rvapi)\n");
            o.push_str("    case \"-d\", \"--disasm\", \"--2asm\": fmt.Print(rvdisasm)\n");
            o.push_str("    case \"-v\", \"--xrefs\": fmt.Print(rvxrefs)\n");
            o.push_str("    case \"-V\", \"--version\", \"-l\", \"-H\": fmt.Print(rvsummary)\n");
            o.push_str("    case \"-a\", \"--all\": fmt.Print(rvsummary, rvapi, rvdisasm, rvxrefs)\n");
            o.push_str("    default: fmt.Printf(\"unknown switch '%s'; try -h\\n\", a); fmt.Print(rvhelp)\n");
            o.push_str("    }\n}\n");
        }
        Lang::Java => {
            o.push_str("    public static void main(String[] argv) {\n");
            o.push_str("        String a = argv.length > 0 ? argv[0] : \"\";\n");
            o.push_str("        if (a.isEmpty() || a.equals(\"-h\") || a.equals(\"--help\")) System.out.print(RV_SUMMARY + RV_HELP);\n");
            o.push_str("        else if (a.equals(\"-A\") || a.equals(\"--api\")) System.out.print(RV_API);\n");
            o.push_str("        else if (a.equals(\"-d\") || a.equals(\"--disasm\")) System.out.print(RV_DISASM);\n");
            o.push_str("        else if (a.equals(\"-v\") || a.equals(\"--xrefs\")) System.out.print(RV_XREFS);\n");
            o.push_str("        else if (a.equals(\"-V\") || a.equals(\"-l\") || a.equals(\"-H\")) System.out.print(RV_SUMMARY);\n");
            o.push_str("        else if (a.equals(\"-a\") || a.equals(\"--all\")) System.out.print(RV_SUMMARY + RV_API + RV_DISASM + RV_XREFS);\n");
            o.push_str("        else { System.out.println(\"unknown switch '\" + a + \"'; try -h\"); System.out.print(RV_HELP); }\n");
            o.push_str("    }\n");
        }
        Lang::CSharp => {
            o.push_str("    public static void Main(string[] argv) {\n");
            o.push_str("        string a = argv.Length > 0 ? argv[0] : \"\";\n");
            o.push_str("        if (a == \"\" || a == \"-h\") Console.Write(RV_SUMMARY + RV_HELP);\n");
            o.push_str("        else if (a == \"-A\") Console.Write(RV_API);\n");
            o.push_str("        else if (a == \"-d\") Console.Write(RV_DISASM);\n");
            o.push_str("        else if (a == \"-v\") Console.Write(RV_XREFS);\n");
            o.push_str("        else if (a == \"-a\") Console.Write(RV_SUMMARY + RV_API + RV_DISASM + RV_XREFS);\n");
            o.push_str("        else Console.Write(RV_SUMMARY);\n");
            o.push_str("    }\n");
        }
        Lang::Python => {
            o.push_str("if __name__ == \"__main__\":\n");
            o.push_str("    import sys\n");
            o.push_str("    a = sys.argv[1] if len(sys.argv) > 1 else \"\"\n");
            o.push_str("    if a in (\"\", \"-h\", \"--help\"): sys.stdout.write(RV_SUMMARY + RV_HELP)\n");
            o.push_str("    elif a in (\"-A\", \"--api\"): sys.stdout.write(RV_API)\n");
            o.push_str("    elif a in (\"-d\", \"--disasm\", \"--2asm\"): sys.stdout.write(RV_DISASM)\n");
            o.push_str("    elif a in (\"-v\", \"--xrefs\"): sys.stdout.write(RV_XREFS)\n");
            o.push_str("    elif a in (\"-V\", \"-l\", \"-H\"): sys.stdout.write(RV_SUMMARY)\n");
            o.push_str("    elif a in (\"-a\", \"--all\"): sys.stdout.write(RV_SUMMARY + RV_API + RV_DISASM + RV_XREFS)\n");
            o.push_str("    else: print(\"unknown switch '%s'; try -h\" % a); sys.stdout.write(RV_HELP)\n");
        }
        Lang::Lua => {
            o.push_str("local a = arg and arg[1] or \"\"\n");
            o.push_str("if a == \"\" or a == \"-h\" then io.write(rv_summary, rv_help)\n");
            o.push_str("elseif a == \"-A\" then io.write(rv_api)\n");
            o.push_str("elseif a == \"-d\" then io.write(rv_disasm)\n");
            o.push_str("elseif a == \"-v\" then io.write(rv_xrefs)\n");
            o.push_str("elseif a == \"-a\" then io.write(rv_summary, rv_api, rv_disasm, rv_xrefs)\n");
            o.push_str("else io.write(rv_summary) end\n");
        }
        Lang::Shell => {
            o.push_str("case \"${1:-}\" in\n");
            o.push_str("  \"\"|-h|--help) rv_summary; rv_help ;;\n");
            o.push_str("  -A|--api) rv_api ;;\n");
            o.push_str("  -d|--disasm) rv_disasm ;;\n");
            o.push_str("  -v|--xrefs) rv_xrefs ;;\n");
            o.push_str("  -a|--all) rv_summary; rv_api; rv_disasm; rv_xrefs ;;\n");
            o.push_str("  -V|-l|-H) rv_summary ;;\n");
            o.push_str("  *) echo \"unknown switch '$1'; try -h\"; rv_help ;;\n");
            o.push_str("esac\n");
        }
        Lang::Js => {
            o.push_str("(function(){ const a = process.argv[2] || \"\";\n");
            o.push_str("  if (!a || a === \"-h\") process.stdout.write(RV_SUMMARY + RV_HELP);\n");
            o.push_str("  else if (a === \"-A\") process.stdout.write(RV_API);\n");
            o.push_str("  else if (a === \"-d\") process.stdout.write(RV_DISASM);\n");
            o.push_str("  else if (a === \"-v\") process.stdout.write(RV_XREFS);\n");
            o.push_str("  else process.stdout.write(RV_SUMMARY + RV_HELP);\n");
            o.push_str("})();\n");
        }
        Lang::Swift | Lang::Zig => {
            // Keep these compilable: the facts are already emitted as comments.
            o.push_str(&format!("{} rebuilt source: static triage data above\n", info.cm));
        }
        _ => {
            o.push_str(&format!("{} rebuilt source: static triage data above; run rvsite -A/-d/-v on the original file\n", info.cm));
        }
    }
    o
}

/// Data + entry combined. For class-wrapped languages this goes INSIDE the
/// wrapper (before its closing brace); for the rest it is appended at the end.
fn report_tail(info: &Info, rep: &reportdata::Report) -> String {
    let mut o = report_data(info, rep);
    o.push('\n');
    o.push_str(&report_entry(info, rep));
    o
}
