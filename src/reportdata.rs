// reportdata.rs -- collect the STATIC facts of the scanned file into plain
// text blocks. The decompiled source embeds these blocks and becomes a
// self-contained triage reporter: running the rebuilt exe actually answers
// -A / -d / -v instead of silently exiting.
//
// Language-independent: each source generator wraps these strings in its
// own literal syntax. No machine code from the original image is executed.

use asm_jvm;
use container;
use detect::{Kind, Probe};
use disasm;
use disasm_x86;
use std::collections::{BTreeMap, BTreeSet};

pub struct Report {
    pub summary: String,
    pub api: String,
    pub disasm: String,
    pub xrefs: String,
    pub help: String,
}

fn safe(s: &str) -> String {
    // Keep emitted sources ASCII-clean: no encoding surprises in any compiler.
    s.chars().map(|c| if c == '\t' { ' ' }
        else if (c as u32) >= 0x20 && (c as u32) < 0x7f { c } else { '.' })
        .collect()
}

fn ident(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || c == '_' { o.push(c); }
        else if !o.ends_with('_') { o.push('_'); }
    }
    if o.is_empty() { "unknown".into() } else { o }
}

pub fn build(data: &[u8], p: &Probe) -> Report {
    // A .class is a JVM container, not an x86 image: use the real class facts.
    if p.kind == Kind::JavaClass { return asm_jvm::scan_report(data); }
    if p.class == "container" || p.kind == Kind::Dex { return container_report(data, p); }
    let im = disasm::image(data, p);
    let win = p.kind == Kind::Pe;

    // Decode every executable segment: instruction counts, call targets.
    let mut counts: BTreeMap<u64, usize> = BTreeMap::new();
    let mut targets: BTreeSet<u64> = BTreeSet::new();
    let mut calls: Vec<(u64, u64)> = Vec::new();       // (site, target)
    let mut total = 0usize;
    let mut mn: BTreeMap<String, usize> = BTreeMap::new();
    for g in &im.segs {
        let end = g.off.saturating_add(g.size).min(data.len());
        if g.off >= end { continue; }
        let code = &data[g.off..end];
        let mut q = 0usize;
        while q < code.len() && total < 200000 {
            let d = disasm_x86::decode(&code[q..], g.va + q as u64);
            *counts.entry(d.addr).or_insert(0) += 1;
            *mn.entry(d.mn.clone()).or_insert(0) += 1;
            if let Some(t) = d.target {
                targets.insert(t);
                if d.mn == "call" { calls.push((d.addr, t)); }
            }
            total += 1;
            q += d.len;
        }
    }

    // Function inventory: named symbols, call/jmp targets, image entry.
    let mut starts: BTreeMap<u64, String> = BTreeMap::new();
    for (a, s) in &im.syms { starts.insert(*a, ident(&s.name)); }
    for t in &targets {
        if !starts.contains_key(t) && counts.contains_key(t) {
            let n = im.syms.get(t).map(|s| ident(&s.name))
                .or_else(|| im.imports.get(t).map(|s| ident(s.split('!').last().unwrap_or(s))))
                .unwrap_or_else(|| format!("sub_{:x}", t));
            starts.insert(*t, n);
        }
    }
    if im.entry != 0 && counts.contains_key(&im.entry) {
        starts.entry(im.entry).or_insert_with(|| "entry_point".into());
    }
    let keys: Vec<u64> = starts.keys().cloned().collect();

    // Imports / dependent files.
    let mut dlls: Vec<String> = Vec::new();
    let mut apis: Vec<String> = Vec::new();
    for s in im.imports.values() {
        if let Some(i) = s.find('!') {
            let d = s[..i].to_string(); let a = s[i+1..].to_string();
            if !dlls.contains(&d) { dlls.push(d); }
            if !apis.contains(&a) { apis.push(a); }
        } else if !apis.contains(s) { apis.push(s.clone()); }
    }
    apis.sort(); dlls.sort();

    let name_of = |t: u64| -> String {
        im.imports.get(&t).map(|s| s.clone())
            .or_else(|| im.syms.get(&t).map(|s| s.name.clone()))
            .unwrap_or_else(|| format!("sub_{:x}", t))
    };

    // ---- summary ----
    let mut summary = String::new();
    summary.push_str("== rvsite static rebuild (self-contained triage) ==\n");
    summary.push_str(&format!("input bytes      : {}  (0x{:x})\n", data.len(), data.len()));
    summary.push_str(&format!("format           : {}\n", safe(p.name)));
    summary.push_str(&format!("architecture     : {}\n", im.arch));
    summary.push_str(&format!("image base/entry : 0x{:x} / 0x{:x}\n", im.base, im.entry));
    summary.push_str(&format!("function starts   : {}   external API stubs: {}\n",
        keys.len(), apis.len()));
    summary.push_str(&format!("decoded instrs   : {}\n", total));
    summary.push_str(&format!("ABI              : {}\n",
        if win { "Windows x64 (rcx,rdx,r8,r9)" } else { "SysV x86-64 (rdi,rsi,rdx,rcx,r8,r9)" }));
    summary.push_str("NOTE: lifted machine code is NOT executed (raw addresses would fault).\n");
    summary.push_str("      This program serves the STATIC facts extracted from the original file.\n");

    // ---- api ----
    let mut api = String::new();
    api.push_str("== External file interfaces / API surface ==\n");
    api.push_str(&format!("dependent files ({}):\n", dlls.len()));
    if dlls.is_empty() { api.push_str("  (none recorded in the import table)\n"); }
    for d in dlls.iter().take(40) { api.push_str(&format!("  {}\n", safe(d))); }
    api.push_str(&format!("\nimported APIs ({}):\n", apis.len()));
    for a in apis.iter().take(80) { api.push_str(&format!("  {}\n", safe(a))); }
    api.push_str("\ncall graph (first 60):\n");
    let mut n = 0;
    for (site, t) in &calls {
        if n >= 60 { break; }
        // caller = nearest preceding function start
        let caller = keys.iter().rev().find(|&&a| a <= *site)
            .map(|a| starts[a].clone()).unwrap_or_else(|| "entry_point".into());
        api.push_str(&format!("  {} -> {}   (at 0x{:x})\n", caller, safe(&name_of(*t)), site));
        n += 1;
    }
    if n == 0 { api.push_str("  (no direct calls recorded)\n"); }

    // ---- disasm ----
    let mut dasm = String::new();
    dasm.push_str("== Disassembly / function inventory ==\n");
    dasm.push_str(&format!("architecture: {}   entry: 0x{:x}   decoded instructions: {}\n",
        im.arch, im.entry, total));
    dasm.push_str(&format!("function starts ({}; first 240 listed):\n", keys.len()));
    for (i, a) in keys.iter().enumerate().take(240) {
        let stop = keys.get(i+1).cloned().unwrap_or(u64::MAX);
        let nins: usize = counts.range(*a..stop).map(|(_, v)| *v).sum();
        dasm.push_str(&format!("  0x{:x}  {:<40} {} instructions\n", a, starts[a], nins));
    }
    dasm.push_str("\ntop mnemonics:\n");
    let mut mm: Vec<(usize, String)> = mn.iter().map(|(k, v)| (*v, k.clone())).collect();
    mm.sort_by(|a, b| b.0.cmp(&a.0));
    for (c, m) in mm.iter().take(20) { dasm.push_str(&format!("  {:<12} {}\n", m, c)); }
    dasm.push_str("\nFor the full byte-exact NASM listing run: rvsite -d <original file>\n");

    // ---- xrefs ----
    let mut xr = String::new();
    xr.push_str("== Cross references / symbols / strings ==\n");
    xr.push_str(&format!("named symbols: {}\n", im.syms.len()));
    for (a, s) in im.syms.iter().take(60) {
        xr.push_str(&format!("  0x{:x}  {}\n", a, safe(&s.name)));
    }
    xr.push_str(&format!("\nimport slots: {}\n", im.imports.len()));
    for (a, s) in im.imports.iter().take(60) {
        xr.push_str(&format!("  0x{:x}  {}\n", a, safe(s)));
    }
    // printable strings from the whole file
    let mut strs: Vec<String> = Vec::new();
    let mut cur = String::new();
    for &b in data.iter().take(1 << 20) {
        if (0x20..0x7f).contains(&b) { cur.push(b as char); }
        else {
            if cur.len() >= 5 { let t = cur.clone(); if !strs.contains(&t) { strs.push(t); } }
            cur.clear();
        }
    }
    if cur.len() >= 5 { strs.push(cur); }
    xr.push_str(&format!("\nprintable strings (first 40, >=5 chars):\n"));
    for s in strs.iter().take(40) { xr.push_str(&format!("  {}\n", safe(s))); }

    // ---- help ----
    let mut help = String::new();
    help.push_str("== rvsite static rebuild -- usage ==\n");
    help.push_str("  (no args)      this summary + available switches\n");
    help.push_str("  -A / --api     dependent files, imported APIs, call graph\n");
    help.push_str("  -d / --disasm  function inventory, instruction counts, mnemonics\n");
    help.push_str("  -v / --xrefs   symbols, import slots, printable strings\n");
    help.push_str("  -h / --help    this usage\n");
    help.push_str("  -a / --all     all sections\n");
    help.push_str("\nStatic data only. For full analysis use the original rvsite binary\n");
    help.push_str("with -A / -d / -v / -x / -H / -l on the ORIGINAL file.\n");

    Report { summary: summary, api: api, disasm: dasm, xrefs: xr, help: help }
}

/// Containers (ZIP / APK / JAR / ar / PyInstaller / DEX): real entry inventory
/// instead of an empty x86 image view.
fn container_report(data: &[u8], p: &Probe) -> Report {
    let es = container::entries(data, p);
    let total: usize = es.iter().map(|e| e.size).sum();
    let mut summary = String::new();
    summary.push_str("== rvsite static rebuild (self-contained container triage) ==\n");
    summary.push_str(&format!("input bytes      : {}  (0x{:x})\n", data.len(), data.len()));
    summary.push_str(&format!("format           : {}\n", safe(p.name)));
    summary.push_str(&format!("entries          : {}   uncompressed bytes: {}\n", es.len(), total));
    summary.push_str("NOTE: static inventory only; container members are NOT executed.\n");

    let mut api = String::new();
    api.push_str("== External interfaces / member inventory ==\n");
    api.push_str(&format!("members ({}):\n", es.len()));
    for e in es.iter().take(80) {
        api.push_str(&format!("  {:<48} {} bytes ISA {}\n", safe(&e.name), e.size,
            safe(&container::entry_isa(e))));
    }

    let mut dasm = String::new();
    dasm.push_str("== Member disassembly inventory ==\n");
    for (i, e) in es.iter().enumerate().take(120) {
        dasm.push_str(&format!("  [{}] {:<44} csize={} size={} method={} crc={:08x}\n",
            i, safe(&e.name), e.csize, e.size, e.method, e.crc));
    }
    dasm.push_str("\nFor per-entry disassembly run: rvsite -d <original file>\n");

    let mut xr = String::new();
    xr.push_str("== Cross references / strings in members ==\n");
    for e in es.iter().take(40) {
        let ss = container::entry_strings(e);
        if ss.is_empty() { continue; }
        xr.push_str(&format!("  {} ({} strings):\n", safe(&e.name), ss.len()));
        for t in ss.iter().take(6) { xr.push_str(&format!("    {}\n", safe(t))); }
    }

    let mut help = String::new();
    help.push_str("== rvsite static rebuild -- usage ==\n");
    help.push_str("  (no args)      this summary + available switches\n");
    help.push_str("  -A / --api     member inventory with detected ISAs\n");
    help.push_str("  -d / --disasm  member sizes / compression / CRC\n");
    help.push_str("  -v / --xrefs   strings extracted from members\n");
    help.push_str("  -h / --help    this usage\n");
    help.push_str("  -a / --all     all sections\n");
    help.push_str("\nFor the full listing run: rvsite -C / -d <original file>\n");
    Report { summary: summary, api: api, disasm: dasm, xrefs: xr, help: help }
}
