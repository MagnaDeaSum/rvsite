// xrefs.rs -- Ghidra-style "relationships" report.
//
// Ghidra's core value is not the disassembly itself but the cross-reference
// database: symbol table, imports/exports (API surface), call graph, data and
// string references, and how one file relates to the others next to it. This
// module builds that view statically, for every supported format.

use container;
use detect::{self, Kind, Probe};
use disasm;
use disasm_x86;
use isa;
use output::{crc32, section, kv};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

fn printable_strings(d: &[u8], min: usize) -> Vec<(u64, String)> {
    let mut v = Vec::new();
    let mut s = 0usize;
    for i in 0..=d.len() {
        if i == d.len() || !(0x20..=0x7e).contains(&d[i]) {
            if i - s >= min { v.push((s as u64, String::from_utf8_lossy(&d[s..i]).to_string())); }
            s = i + 1;
        }
    }
    v
}

fn api_like(s: &str) -> bool {
    // A symbol/API name has no spaces: this keeps help text and prose out of
    // the API surface table (Ghidra's symbol table has the same property).
    if s.is_empty() || s.len() > 120 { return false; }
    if !s.chars().all(|c| c.is_ascii_alphanumeric() || "_./-+@$?()".contains(c)) { return false; }
    let t = s.to_ascii_lowercase();
    let keys = ["createfile","readfile","writefile","getprocaddress","loadlibrary",
        "virtualalloc","malloc","calloc","realloc","free","printf","fprintf","sprintf",
        "puts","fgets","memcpy","memset","strlen","strcmp","strcpy","exit","abort",
        "getstdhandle","messagebox","regopenkey","socket","connect","recv","send",
        "pthread_","__libc_start_main","java/lang/","java/io/","java/net/","android/",
        "kotlin/","scala/","system.out","stringconcatfactory","fd_write","wasi_",
        "py_initialize","lual_","sqlite3_","ssl_","evp_","curl_","openat","mmap",
        "getenv","setenv","fork","execve","system(","newinstance","invokestatic",
        "kernel32","user32","advapi32","msvcrt","libc.so","libstdc++","libc++",
        ".dll",".so",".dylib"];
    keys.iter().any(|k| t.contains(k))
}

fn trim(s: &str, n: usize) -> String { s.chars().take(n).collect() }

struct Graph {
    calls: Vec<(u64, u64, String)>,   // from, to, callee name/hint
    drefs: Vec<(u64, u64, String)>,   // from, data addr, what lives there
    syms: BTreeMap<u64, String>,
    imports: BTreeMap<u64, String>,
    strings: BTreeMap<u64, String>,
    apis: BTreeSet<String>,
}

fn build(data: &[u8], p: &Probe) -> Graph {
    let im = disasm::image(data, p);
    let mut g = Graph { calls: Vec::new(), drefs: Vec::new(),
        syms: BTreeMap::new(), imports: BTreeMap::new(),
        strings: BTreeMap::new(), apis: BTreeSet::new() };
    for (a, s) in &im.syms { g.syms.insert(*a, s.name.clone()); }
    for (a, s) in &im.imports { g.imports.insert(*a, s.clone()); g.apis.insert(s.clone()); }
    // Strings indexed by their file offset; native code references VAs, so
    // also index them at VA when the section is identity-mapped (most files).
    for (off, s) in printable_strings(data, 5) {
        g.strings.insert(off, s.clone());
        if api_like(&s) { g.apis.insert(trim(&s, 120)); }
    }
    // JVM / DEX / WASM / container API surfaces.
    if p.kind == Kind::Zip || p.kind == Kind::Ar {
        for e in container::entries(data, p) {
            for s in container::entry_strings(&e) {
                if api_like(&s) { g.apis.insert(trim(&s, 120)); }
            }
        }
    }
    if p.kind == Kind::JavaClass || p.kind == Kind::Dex || p.kind == Kind::Wasm
        || p.kind == Kind::Luac {
        for (_, s) in printable_strings(data, 6) {
            if api_like(&s) { g.apis.insert(trim(&s, 120)); }
        }
    }
    // Disassemble x86/x86-64 exec segments for the call graph + data xrefs.
    if im.arch == "x86-64 (AMD64)" || im.arch == "x86 (I386)" {
        for seg in &im.segs {
            let s = seg.off.min(data.len());
            let e = (seg.off + seg.size).min(data.len());
            if s >= e { continue; }
            let code = &data[s..e];
            let mut o = 0usize;
            while o < code.len() {
                let ins = disasm_x86::decode(&code[o..], seg.va + o as u64);
                let len = ins.len.max(1).min(code.len() - o);
                let a = seg.va + o as u64;
                if let Some(t) = ins.target {
                    if ins.mn.starts_with("call") {
                        let nm = g.imports.get(&t).cloned()
                            .or_else(|| g.syms.get(&t).cloned())
                            .unwrap_or_else(|| format!("sub_{:x}", t));
                        g.calls.push((a, t, nm));
                    }
                }
                if let Some(m) = ins.mem {
                    let what = g.imports.get(&m).cloned()
                        .or_else(|| g.syms.get(&m).cloned())
                        .or_else(|| g.strings.get(&m).cloned())
                        .unwrap_or_else(|| format!("data_0x{:x}", m));
                    g.drefs.push((a, m, what));
                }
                o += len;
            }
        }
    }
    g
}

fn name_at(g: &Graph, a: u64) -> String {
    g.syms.get(&a).cloned()
        .or_else(|| g.imports.get(&a).cloned())
        .unwrap_or_else(|| format!("sub_{:x}", a))
}

/// -v / --xrefs report.
pub fn report(data: &[u8], p: &Probe, path: &Path,
              out: &mut dyn Write) -> io::Result<()> {
    let g = build(data, p);
    let isa = isa::identify(data, p);
    section(out, "Relationships (xrefs / API / call graph)")?;
    kv(out, "file", &path.display().to_string())?;
    kv(out, "crc32", &format!("{:08x}", crc32(data)))?;
    kv(out, "instruction set", isa.name)?;
    kv(out, "likely source", isa.language)?;
    kv(out, "symbols", &format!("{}", g.syms.len()))?;
    kv(out, "import slots", &format!("{}", g.imports.len()))?;
    kv(out, "strings", &format!("{}", g.strings.len()))?;
    writeln!(out)?;

    // ---- API surface ----
    section(out, "API surface (imports / library calls)")?;
    if g.apis.is_empty() { writeln!(out, "  (no API-like names found)")?; }
    else {
        let mut v: Vec<&String> = g.apis.iter().collect();
        v.sort();
        for a in v.iter().take(120) { writeln!(out, "  {}", trim(a, 120))?; }
        if v.len() > 120 { writeln!(out, "  ... {} more", v.len() - 120)?; }
    }
    writeln!(out, "  total API-like names: {}", g.apis.len())?;
    writeln!(out)?;

    // ---- symbol table ----
    section(out, "Symbols / functions")?;
    if g.syms.is_empty() { writeln!(out, "  (stripped or no symbol table)")?; }
    else {
        for (a, n) in g.syms.iter().take(80) { writeln!(out, "  0x{:016x}  {}", a, trim(n, 100))?; }
        if g.syms.len() > 80 { writeln!(out, "  ... {} more", g.syms.len() - 80)?; }
    }
    writeln!(out)?;

    // ---- call graph ----
    section(out, "Call graph (caller -> callee)")?;
    let mut callers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut callees: BTreeMap<String, usize> = BTreeMap::new();
    for (from, _, nm) in &g.calls {
        callers.entry(name_at(&g, *from)).or_insert_with(BTreeSet::new).insert(nm.clone());
        *callees.entry(nm.clone()).or_insert(0) += 1;
    }
    if g.calls.is_empty() {
        writeln!(out, "  (no x86 call graph; see the ISA/container notes below)")?;
    } else {
        for (f, t) in callers.iter().take(60) {
            let mut ts: Vec<&String> = t.iter().collect(); ts.sort();
            writeln!(out, "  {:<32} -> {}", trim(f, 32), trim(&ts.iter().map(|x| x.as_str()).collect::<Vec<_>>().join(", "), 100))?;
        }
        writeln!(out, "  {} call sites, {} distinct callees", g.calls.len(), callees.len())?;
        let mut hot: Vec<(&String, &usize)> = callees.iter().collect();
        hot.sort_by(|a, b| b.1.cmp(a.1));
        writeln!(out, "  most-called:")?;
        for (n, c) in hot.iter().take(10) { writeln!(out, "    {:>5}x  {}", c, trim(n, 90))?; }
    }
    writeln!(out)?;

    // ---- data / string xrefs ----
    section(out, "Data & string cross-references")?;
    if g.drefs.is_empty() { writeln!(out, "  (no RIP-relative data references found)")?; }
    else {
        let mut by: BTreeMap<u64, (String, usize)> = BTreeMap::new();
        for (_, a, w) in &g.drefs {
            let e = by.entry(*a).or_insert((w.clone(), 0));
            e.1 += 1;
        }
        for (a, (w, n)) in by.iter().take(40) {
            writeln!(out, "  0x{:016x}  {:>4} refs  {}", a, n, trim(&w, 90))?;
        }
        writeln!(out, "  {} references to {} distinct data addresses", g.drefs.len(), by.len())?;
    }
    writeln!(out)?;

    // ---- container entries ----
    if p.kind == Kind::Zip || p.kind == Kind::Ar {
        section(out, "Container entry relationships")?;
        let es = container::entries(data, p);
        for e in es.iter().take(40) {
            let k = container::entry_isa(e);
            let strs = container::entry_strings(e);
            writeln!(out, "  {:<52} {:<28} {} strings  {} bytes", trim(&e.name, 52),
                trim(&k, 28), strs.len(), e.size)?;
        }
        writeln!(out)?;
    }

    // ---- related files in the same directory ----
    section(out, "Related files (same directory)")?;
    let dir: PathBuf = path.parent().unwrap_or(Path::new(".")).to_path_buf();
    let self_name = path.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
    let mine: HashSet<String> = g.apis.iter().map(|x| x.to_ascii_lowercase()).collect();
    let mut rows: Vec<(usize, usize, String, String)> = Vec::new();
    if let Ok(rd) = fs::read_dir(&dir) {
        let mut n = 0usize;
        for ent in rd.flatten() {
            if n >= 64 { break; }
            let q = ent.path();
            if !q.is_file() { continue; }
            let nm = q.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
            if nm == self_name { continue; }
            let d = match fs::read(&q) { Ok(x) => x, Err(_) => continue };
            n += 1;
            let cap = &d[..d.len().min(262144)];
            let mut shared = 0usize; let mut tot = 0usize;
            for (_, s) in printable_strings(cap, 6) {
                if api_like(&s) {
                    tot += 1;
                    if mine.contains(&trim(&s, 120).to_ascii_lowercase()) { shared += 1; }
                }
            }
            let pq = match detect::probe(&d) { Some(x) => x.name.to_string(), None => "unknown".to_string() };
            if shared > 0 { rows.push((shared, tot, nm, pq)); }
        }
    }
    rows.sort_by(|a, b| b.0.cmp(&a.0));
    if rows.is_empty() { writeln!(out, "  (no other file shares API-like names)")?; }
    else {
        for (sh, tot, nm, pq) in rows.iter().take(20) {
            writeln!(out, "  {:<44} {:<28} shared APIs={} (of {})", trim(nm, 44), trim(pq, 28), sh, tot)?;
        }
        writeln!(out, "  note: shared import/API names are the strongest static link")?;
        writeln!(out, "        between a binary and its DLLs, .so files, dex or data files.")?;
    }
    writeln!(out)?;
    Ok(())
}

/// -v together with -d: prepend the relationship report to the asm listing.
pub fn report_asm_header(data: &[u8], p: &Probe, path: &Path,
                         out: &mut dyn Write) -> io::Result<()> {
    let g = build(data, p);
    writeln!(out, "; ==== xrefs / API summary (full report: rvsite -v {} ) ====", path.display())?;
    writeln!(out, "; symbols={} imports={} strings={} api_names={} calls={} data_refs={}",
        g.syms.len(), g.imports.len(), g.strings.len(), g.apis.len(), g.calls.len(), g.drefs.len())?;
    let mut v: Vec<&String> = g.apis.iter().collect(); v.sort();
    for a in v.iter().take(20) { writeln!(out, ";   API {}", trim(a, 110))?; }
    writeln!(out)?;
    Ok(())
}

/// Used by -C / -d on hex data: quick clue summary.
pub fn clues(data: &[u8]) -> (usize, usize) {
    let s = printable_strings(data, 5);
    let a = s.iter().filter(|(_, x)| api_like(x)).count();
    (s.len(), a)
}

