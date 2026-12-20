// 2asm_bc.rs -- bytecode containers -> assembly-style listings.
//
// WASM, DEX and luac are virtual instruction sets just like x86 or the JVM:
// they have code sections, instructions and an import/API surface. This module
// emits byte-exact `db`/`dw` listings annotated with opcodes and resolves the
// host/library calls ("system calls") into a table at the top, then reports the
// inferred source language from the ISA (see isa.rs).
//
// Deliberately conservative: a decoder emits raw bytes plus names it can prove
// from the format, never guessed instruction boundaries that would mislead.

use detect::Probe;
use isa;
use output::crc32;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::Path;

fn one_line(s: &str) -> String {
    s.chars().map(|c| if c == '\n' || c == '\r' || c == ';' { ' ' } else { c })
        .take(180).collect()
}

fn header(out: &mut dyn Write, title: &str, data: &[u8], p: &Probe,
          path: &Path, isa: &isa::Isa) -> io::Result<()> {
    writeln!(out, "; rvsite 2asm - {} (bytecode -> asm)", title)?;
    writeln!(out, "; input: {}", path.display())?;
    writeln!(out, "; size: {} bytes (0x{:x})  crc32: {:08x}", data.len(), data.len(), crc32(data))?;
    writeln!(out, "; recognized as: {}", p.name)?;
    writeln!(out, "; instruction set: {}", isa.name)?;
    writeln!(out, "; likely source: {}", isa.language)?;
    writeln!(out, "; also possible: {}", isa.also)?;
    writeln!(out, "; evidence: {}", isa.evidence)?;
    writeln!(out, "; note: {}", isa.note)?;
    writeln!(out, ";")?;
    writeln!(out, "; db/dw lines are byte-exact; [SYS:...] marks a host/library")?;
    writeln!(out, "; call resolved from the import / method-id tables.")?;
    writeln!(out)?;
    Ok(())
}

fn sys_table(out: &mut dyn Write, title: &str,
             calls: &BTreeMap<String, BTreeSet<String>>) -> io::Result<()> {
    writeln!(out, "; ==== {} ====", title)?;
    if calls.is_empty() { writeln!(out, "; (none)")?; }
    else {
        let n: usize = calls.values().map(|s| s.len()).sum();
        for (cl, syms) in calls {
            writeln!(out, "; [SYS:{}] {} entries", cl, syms.len())?;
            for s in syms.iter().take(200) { writeln!(out, ";   {}", one_line(s))?; }
            if syms.len() > 200 { writeln!(out, ";   ... {} more", syms.len() - 200)?; }
        }
        writeln!(out, "; {} entries in {} categories", n, calls.len())?;
    }
    writeln!(out)?;
    Ok(())
}

pub fn db_lines_pub(out: &mut dyn Write, bytes: &[u8], ind: &str, label_prefix: &str) -> io::Result<()> {
    db_lines(out, bytes, ind, label_prefix)
}

fn db_lines(out: &mut dyn Write, bytes: &[u8], ind: &str, label_prefix: &str) -> io::Result<()> {
    let mut o = 0usize;
    while o < bytes.len() {
        let e = (o + 16).min(bytes.len());
        let mut s = String::new();
        for (i, b) in bytes[o..e].iter().enumerate() {
            if i > 0 { s.push_str(", "); }
            s.push_str(&format!("0x{:02x}", b));
        }
        writeln!(out, "{}{}_{:04x}: db {:<70} ; {} bytes", ind, label_prefix, o, s, e - o)?;
        o = e;
    }
    Ok(())
}

fn add_call(calls: &mut BTreeMap<String, BTreeSet<String>>, cl: &str, sym: String) {
    calls.entry(cl.to_string()).or_insert_with(BTreeSet::new).insert(sym);
}

fn host_class(owner: &str, name: &str) -> &'static str {
    if owner.starts_with("android/") || owner.starts_with("androidx/")
        || owner.starts_with("com/android/") { return "ANDROID FRAMEWORK"; }
    if owner.starts_with("java/io/") || owner.starts_with("java/nio/")
        || owner.starts_with("android/os/") { return "FILE I/O"; }
    if owner.starts_with("java/net/") || owner.starts_with("javax/net/")
        || owner.starts_with("android/net/") { return "NETWORK"; }
    if owner == "java/lang/Runtime" || owner == "java/lang/ProcessBuilder"
        || owner.starts_with("android/os/Process") { return "PROCESS/OS"; }
    if owner == "java/lang/Thread" || owner.starts_with("java/util/concurrent/")
        || owner.starts_with("android/os/Handler") { return "THREAD/SYNC"; }
    if owner == "java/lang/System" && (name == "out" || name == "err"
        || name.contains("getProperty") || name.contains("getenv") || name.contains("loadLibrary")) {
        return "SYSTEM/ENV";
    }
    if owner.starts_with("java/lang/reflect/") || owner == "java/lang/Class" { return "REFLECTION"; }
    if owner.starts_with("javax/crypto/") || owner.starts_with("java/security/") { return "CRYPTO/SECURITY"; }
    if owner.starts_with("kotlin/") { return "KOTLIN RUNTIME"; }
    if owner.starts_with("java/") || owner.starts_with("javax/") || owner.starts_with("sun/")
        || owner.starts_with("jdk/") { return "JDK/ANDROID RUNTIME"; }
    ""
}

// LEB128 unsigned, returns (value, bytes consumed).
fn uleb(d: &[u8], o: usize) -> (u64, usize) {
    let mut v = 0u64; let mut s = 0; let mut i = o;
    while i < d.len() && i - o < 10 {
        let b = d[i];
        v |= ((b & 0x7f) as u64) << s;
        i += 1;
        if b & 0x80 == 0 { return (v, i - o); }
        s += 7;
    }
    (v, if i > o { i - o } else { 1 })
}

fn cstr(d: &[u8], o: usize, n: usize) -> String {
    if o >= d.len() { return String::new(); }
    let e = (o + n).min(d.len());
    String::from_utf8_lossy(&d[o..e]).replace('\n', " ").replace('\r', " ")
}

// ---------------------------------------------------------------------------
// WASM
// ---------------------------------------------------------------------------

fn wasm_sec_name(id: u8) -> &'static str {
    match id {
        0 => "custom", 1 => "type", 2 => "import", 3 => "function", 4 => "table",
        5 => "memory", 6 => "global", 7 => "export", 8 => "start", 9 => "element",
        10 => "code", 11 => "data", 12 => "data count", _ => "unknown",
    }
}

pub fn report_wasm(data: &[u8], p: &Probe, path: &Path,
                   out: &mut dyn Write) -> io::Result<()> {
    let isa = isa::identify(data, p);
    header(out, "WASM module", data, p, path, &isa)?;
    let mut calls: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut o = 8usize;
    let mut sections: Vec<(u8, usize, usize)> = Vec::new(); // id, body off, size
    while o < data.len() {
        let id = data[o];
        let (sz, n) = uleb(data, o + 1);
        let b = o + 1 + n;
        if b + sz as usize > data.len() { break; }
        sections.push((id, b, sz as usize));
        o = b + sz as usize;
    }
    writeln!(out, ".module  ; {} sections", sections.len())?;
    for &(id, b, sz) in sections.iter() {
        writeln!(out, ".section {}  ; id={} size={} offset=0x{:x}", wasm_sec_name(id), id, sz, b)?;
        if id == 2 { // import section = the host API / "system call" surface
            let mut q = b;
            let (cnt, n) = uleb(data, q); q += n;
            for k in 0..cnt.min(4000) {
                let (ml, n1) = uleb(data, q); q += n1;
                let module = cstr(data, q, ml as usize); q += ml as usize;
                let (nl, n2) = uleb(data, q); q += n2;
                let name = cstr(data, q, nl as usize); q += nl as usize;
                if q >= b + sz { break; }
                let kind = data[q]; q += 1;
                // Skip the kind-specific payload conservatively.
                match kind {
                    0x00 => { let (_, m) = uleb(data, q); q += m; }
                    0x01 => { let (_, m) = uleb(data, q); q += m; let (_, m2) = uleb(data, q); q += m2;
                              if q < b + sz { q += 1; } let (lim, m3) = uleb(data, q); q += m3;
                              if lim & 1 != 0 { let (_, m4) = uleb(data, q); q += m4; } }
                    0x02 => { let (_, m) = uleb(data, q); q += m; let (lim, m2) = uleb(data, q); q += m2;
                              if lim & 1 != 0 { let (_, m3) = uleb(data, q); q += m3; } }
                    0x03 => { q += 2; }
                    _ => break,
                }
                let cl = wasm_host_class(&module, &name);
                writeln!(out, "  .import {:>4} \"{}\" \"{}\"  kind=0x{:02x}{}", k,
                    one_line(&module), one_line(&name), kind,
                    if cl.is_empty() { String::new() } else { format!("  [SYS:{}]", cl) })?;
                if !cl.is_empty() { add_call(&mut calls, cl, format!("{}.{}", module, name)); }
                if q >= b + sz { break; }
            }
        } else if id == 7 { // export
            let mut q = b;
            let (cnt, n) = uleb(data, q); q += n;
            for k in 0..cnt.min(4000) {
                let (nl, n1) = uleb(data, q); q += n1;
                let name = cstr(data, q, nl as usize); q += nl as usize;
                if q + 1 >= b + sz { break; }
                let kind = data[q]; q += 1;
                let (idx, m) = uleb(data, q); q += m;
                writeln!(out, "  .export {:>4} \"{}\" kind=0x{:02x} index={}", k, one_line(&name), kind, idx)?;
                if q >= b + sz { break; }
            }
        } else if id == 10 { // code: byte-exact listing with opcode hints
            let mut q = b;
            let (cnt, n) = uleb(data, q); q += n;
            for k in 0..cnt.min(1000) {
                let (bsz, n1) = uleb(data, q); q += n1;
                let e = (q + bsz as usize).min(data.len()).min(b + sz);
                writeln!(out, "  .func {:>4}  ; body {} bytes at 0x{:x}", k, bsz, q)?;
                // local declarations
                let mut lq = q;
                let (nl, n2) = uleb(data, lq); lq += n2;
                let mut locals = Vec::new();
                let mut ok = true;
                for _ in 0..nl.min(64) {
                    let (c, m) = uleb(data, lq); lq += m;
                    if lq >= e { ok = false; break; }
                    let t = data[lq]; lq += 1;
                    locals.push(format!("{} x type 0x{:02x}", c, t));
                }
                if !ok || lq >= e { q = e; continue; }
                writeln!(out, "    .locals {}  ; {}", nl, one_line(&locals.join(", ")))?;
                // WASM opcodes have variable-length LEB128 immediates; a
                // byte-wise mnemonic dump would mislabel immediate bytes.
                // Keep the body byte-exact and name the well-known opcodes
                // only as a legend. The import/export tables above carry the
                // semantic information that matters for language triage.
                let body = &data[lq..e.min(lq + 4096)];
                writeln!(out, "    ; {} instruction bytes (byte-exact)", e - lq)?;
                db_lines(out, body, "    ", "C")?;
                if e - lq > 4096 { writeln!(out, "    ; ... {} more bytes omitted", e - lq - 4096)?; }
                q = e;
            }
        } else if id == 0 { // custom: show the name
            let (nl, n) = uleb(data, b);
            if nl > 0 && nl < 200 {
                writeln!(out, "  .custom \"{}\"", one_line(&cstr(data, b + n, nl as usize)))?;
                if cstr(data, b + n, nl as usize) == "name" {
                    writeln!(out, "  ; name section: function names are available to tooling")?;
                }
            }
        }
    }
    sys_table(out, "host imports (WASM system calls)", &calls)?;
    writeln!(out, ".end module")?;
    writeln!(out, "; end of 2asm output")?;
    Ok(())
}

fn wasm_host_class(module: &str, name: &str) -> &'static str {
    let m = module.to_lowercase();
    if m.contains("wasi") { return "WASI SYSTEM CALL"; }
    if m.contains("env") && (name.contains("fd_") || name.contains("path_")
        || name.contains("proc_") || name.contains("clock_") || name.contains("random_")) {
        return "HOST SYSTEM CALL";
    }
    if m.contains("console") || name.contains("log") || name.contains("print") { return "CONSOLE I/O"; }
    if m.contains("fs") || m.contains("file") || name.contains("read") || name.contains("write") { return "FILE I/O"; }
    if m.contains("net") || m.contains("http") || m.contains("fetch") { return "NETWORK"; }
    if !m.is_empty() { return "HOST IMPORT"; }
    ""
}

// ---------------------------------------------------------------------------
// DEX
// ---------------------------------------------------------------------------

fn dex_str(data: &[u8], string_ids: usize, idx: u32) -> String {
    let o = match string_ids.checked_add(idx as usize * 4) { Some(x) if x + 4 <= data.len() => x, _ => return String::new() };
    use detect::rd;
    let so = rd::u32le(data, o) as usize;
    if so >= data.len() { return String::new(); }
    let (_, n) = uleb(data, so);
    cstr(data, so + n, 256.min(data.len().saturating_sub(so + n)))
}

fn dalvik_op(op: u8) -> &'static str {
    // Dalvik opcode names (first byte of each 16-bit code unit).
    const N: &[&str] = &[
        "nop","move","move/from16","move/16","move-wide","move-wide/from16","move-wide/16",
        "move-object","move-object/from16","move-object/16","move-result","move-result-wide",
        "move-result-object","move-exception","return-void","return","return-wide",
        "return-object","const/4","const/16","const","const/high16","const-wide/16",
        "const-wide/32","const-wide","const-wide/high16","const-string","const-string/jumbo",
        "const-class","monitor-enter","monitor-exit","check-cast","instance-of","array-length",
        "new-instance","new-array","filled-new-array","filled-new-array/range","fill-array-data",
        "throw","goto","goto/16","goto/32","packed-switch","sparse-switch","cmpl-float",
        "cmpg-float","cmpl-double","cmpg-double","cmp-long","if-eq","if-ne","if-lt","if-ge",
        "if-gt","if-le","if-eqz","if-nez","if-ltz","if-gez","if-gtz","if-lez","?","?","?","?",
        "?","?","?","?","aget","aget-wide","aget-object","aget-boolean","aget-byte","aget-char",
        "aget-short","aput","aput-wide","aput-object","aput-boolean","aput-byte","aput-char",
        "aput-short","iget","iget-wide","iget-object","iget-boolean","iget-byte","iget-char",
        "iget-short","iput","iput-wide","iput-object","iput-boolean","iput-byte","iput-char",
        "iput-short","sget","sget-wide","sget-object","sget-boolean","sget-byte","sget-char",
        "sget-short","sput","sput-wide","sput-object","sput-boolean","sput-byte","sput-char",
        "sput-short","invoke-virtual","invoke-super","invoke-direct","invoke-static",
        "invoke-interface","?","invoke-virtual/range","invoke-super/range","invoke-direct/range",
        "invoke-static/range","invoke-interface/range","?","?","neg-int","not-int","neg-long",
        "not-long","neg-float","neg-double","int-to-long","int-to-float","int-to-double",
        "long-to-int","long-to-float","long-to-double","float-to-int","float-to-long",
        "float-to-double","double-to-int","double-to-long","double-to-float","int-to-byte",
        "int-to-char","int-to-short","add-int","sub-int","mul-int","div-int","rem-int",
        "and-int","or-int","xor-int","shl-int","shr-int","ushr-int","add-long","sub-long",
        "mul-long","div-long","rem-long","and-long","or-long","xor-long","shl-long","shr-long",
        "ushr-long","add-float","sub-float","mul-float","div-float","rem-float","add-double",
        "sub-double","mul-double","div-double","rem-double","add-int/2addr","sub-int/2addr",
        "mul-int/2addr","div-int/2addr","rem-int/2addr","and-int/2addr","or-int/2addr",
        "xor-int/2addr","shl-int/2addr","shr-int/2addr","ushr-int/2addr","add-long/2addr",
        "sub-long/2addr","mul-long/2addr","div-long/2addr","rem-long/2addr","and-long/2addr",
        "or-long/2addr","xor-long/2addr","shl-long/2addr","shr-long/2addr","ushr-long/2addr",
        "add-float/2addr","sub-float/2addr","mul-float/2addr","div-float/2addr",
        "rem-float/2addr","add-double/2addr","sub-double/2addr","mul-double/2addr",
        "div-double/2addr","rem-double/2addr","add-int/lit16","rsub-int","mul-int/lit16",
        "div-int/lit16","rem-int/lit16","and-int/lit16","or-int/lit16","xor-int/lit16",
        "add-int/lit8","rsub-int/lit8","mul-int/lit8","div-int/lit8","rem-int/lit8",
        "and-int/lit8","or-int/lit8","xor-int/lit8","shl-int/lit8","shr-int/lit8",
        "ushr-int/lit8","?","?","?","?","?","?","?","?","?","?","?","?","?","?","?","?",
        "?","?","?","?","?","?","?","?","?","?","?","?","?","?","?","?",
        "?","?","?","?","?","?","?","?","?","?","?","?","?","?","?","?",
    ];
    N[op as usize]
}

pub fn report_dex(data: &[u8], p: &Probe, path: &Path,
                  out: &mut dyn Write) -> io::Result<()> {
    use detect::rd;
    let isa = isa::identify(data, p);
    header(out, "DEX (Dalvik/ART)", data, p, path, &isa)?;
    let ver = cstr(data, 4, 3);
    writeln!(out, ".dex  ; version {}", ver)?;
    let g = |o: usize| rd::u32le(data, o);
    let type_ids = g(0x40) as usize; let type_n = g(0x44) as usize;
    let proto_ids = g(0x48) as usize; let proto_n = g(0x4c) as usize;
    let field_n = g(0x54) as usize;
    let method_ids = g(0x58) as usize; let method_n = g(0x5c) as usize;
    let class_defs = g(0x60) as usize; let class_n = g(0x64) as usize;
    let str_off = g(0x38) as usize; let str_cnt = g(0x3c) as usize;
    writeln!(out, "; tables: strings={} types={} protos={} fields={} methods={} classes={}",
        str_cnt, type_n, proto_n, field_n, method_n, class_n)?;
    writeln!(out)?;

    // type table -> descriptor strings
    let mut types: Vec<String> = Vec::new();
    for i in 0..type_n.min(20000) {
        let o = type_ids + i * 4;
        if o + 4 > data.len() { break; }
        types.push(dex_str(data, str_off, rd::u32le(data, o)));
    }
    // method table -> (owner, name, proto) and the "system call" classification
    let mut calls: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut methods: Vec<(String, String, String)> = Vec::new();
    for i in 0..method_n.min(20000) {
        let o = method_ids + i * 8;
        if o + 8 > data.len() { break; }
        let cls = rd::u16le(data, o) as usize;
        let proto = rd::u16le(data, o + 2) as usize;
        let name = dex_str(data, str_off, rd::u32le(data, o + 4) as u32);
        let owner = types.get(cls).cloned().unwrap_or_default();
        let pr = if proto_ids + proto * 12 + 4 <= data.len() {
            dex_str(data, str_off, rd::u32le(data, proto_ids + proto * 12 + 4) as u32)
        } else { String::new() };
        let owner_clean = owner.trim_start_matches('L').trim_end_matches(';');
        let cl = host_class(owner_clean, &name);
        if !cl.is_empty() { add_call(&mut calls, cl, format!("{}.{}:{}", owner_clean, name, pr)); }
        methods.push((owner_clean.to_string(), name, pr));
    }
    sys_table(out, "API / system calls referenced by method ids", &calls)?;

    // class definitions
    for i in 0..class_n.min(4000) {
        let o = class_defs + i * 32;
        if o + 32 > data.len() { break; }
        let ci = rd::u32le(data, o) as usize;
        let name = types.get(ci).cloned().unwrap_or_default();
        let sup = types.get(rd::u32le(data, o + 4) as usize).cloned().unwrap_or_default();
        writeln!(out, ".class {}  ; super {}", one_line(&name), one_line(&sup))?;
        let cdo = rd::u32le(data, o + 28) as usize;
        if cdo > 0 && cdo + 16 < data.len() {
            // encoded_method list -> code_item insns
            let (sf, n1) = uleb(data, cdo); let (ifs, n2) = uleb(data, cdo + n1);
            let (dm, n3) = uleb(data, cdo + n1 + n2);
            let (vm, n4) = uleb(data, cdo + n1 + n2 + n3);
            let mut q = cdo + n1 + n2 + n3 + n4;
            let _ = (sf, ifs);
            let mut mi: u32 = 0;
            for kind in 0..2 {
                let cnt = if kind == 0 { dm } else { vm };
                for _ in 0..cnt.min(500) {
                    let (diff, m1) = uleb(data, q); q += m1;
                    let (acc, m2) = uleb(data, q); q += m2;
                    let (co64, m3) = uleb(data, q); q += m3;
                    let co = co64 as usize;
                    mi = mi.wrapping_add(diff as u32);
                    let (mn, nm, pr) = methods.get(mi as usize)
                        .cloned().unwrap_or((String::new(), String::new(), String::new()));
                    writeln!(out, "  .method {} {}.{}{}  ; access=0x{:x}",
                        if kind == 0 { "direct" } else { "virtual" }, one_line(&mn),
                        one_line(&nm), one_line(&pr), acc)?;
                    if co > 0 && co + 16 < data.len() {
                        let insns = rd::u32le(data, co + 12) as usize;
                        let e = (co + 16 + insns * 2).min(data.len());
                        let mut iq = co + 16;
                        let mut c2 = 0usize;
                        while iq + 2 <= e && c2 < 2000 {
                            let u = rd::u16le(data, iq);
                            let nmop = dalvik_op((u & 0xff) as u8);
                            writeln!(out, "    dw 0x{:04x}  ; {}", u, nmop)?;
                            iq += 2; c2 += 1;
                        }
                        if iq + 2 <= e { writeln!(out, "    ; ... {} more code units", (e - iq) / 2)?; }
                    }
                    if q >= data.len() { break; }
                }
            }
        }
        writeln!(out, ".end class")?;
    }
    writeln!(out, "; end of 2asm output")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// luac
// ---------------------------------------------------------------------------

fn lua_op_51(op: u8) -> &'static str {
    match op {
        0 => "MOVE", 1 => "LOADK", 2 => "LOADBOOL", 3 => "LOADNIL", 4 => "GETUPVAL",
        5 => "GETGLOBAL", 6 => "GETTABLE", 7 => "SETGLOBAL", 8 => "SETUPVAL",
        9 => "SETTABLE", 10 => "NEWTABLE", 11 => "SELF", 12 => "ADD", 13 => "SUB",
        14 => "MUL", 15 => "DIV", 16 => "MOD", 17 => "POW", 18 => "UNM", 19 => "NOT",
        20 => "LEN", 21 => "CONCAT", 22 => "JMP", 23 => "EQ", 24 => "LT", 25 => "LE",
        26 => "TEST", 27 => "TESTSET", 28 => "CALL", 29 => "TAILCALL", 30 => "RETURN",
        31 => "FORLOOP", 32 => "FORPREP", 33 => "TFORLOOP", 34 => "SETLIST",
        35 => "CLOSE", 36 => "CLOSURE", 37 => "VARARG", _ => "?",
    }
}

fn lua_op_54(op: u8) -> &'static str {
    match op {
        0 => "MOVE", 1 => "LOADI", 2 => "LOADF", 3 => "LOADK", 4 => "LOADKX",
        5 => "LOADFALSE", 6 => "LFALSESKIP", 7 => "LOADTRUE", 8 => "LOADNIL",
        9 => "GETUPVAL", 10 => "SETUPVAL", 11 => "GETTABUP", 12 => "GETTABLE",
        13 => "GETI", 14 => "GETFIELD", 15 => "SETTABUP", 16 => "SETTABLE",
        17 => "SETI", 18 => "SETFIELD", 19 => "NEWTABLE", 20 => "SELF",
        21 => "ADDI", 22 => "ADDK", 23 => "SUBK", 24 => "MULK", 25 => "MODK",
        26 => "POWK", 27 => "DIVK", 28 => "IDIVK", 29 => "BANDK", 30 => "BORK",
        31 => "BXORK", 32 => "SHRI", 33 => "SHLI", 34 => "ADD", 35 => "SUB",
        36 => "MUL", 37 => "MOD", 38 => "POW", 39 => "DIV", 40 => "IDIV",
        41 => "BAND", 42 => "BOR", 43 => "BXOR", 44 => "SHL", 45 => "SHR",
        46 => "MMBIN", 47 => "MMBINI", 48 => "MMBINK", 49 => "UNM", 50 => "BNOT",
        51 => "NOT", 52 => "LEN", 53 => "CONCAT", 54 => "CLOSE", 55 => "TBC",
        56 => "JMP", 57 => "EQ", 58 => "LT", 59 => "LE", 60 => "EQK", 61 => "EQI",
        62 => "LTI", 63 => "LEI", 64 => "GTI", 65 => "GEI", 66 => "TEST", 67 => "TESTSET",
        68 => "CALL", 69 => "TAILCALL", 70 => "RETURN", 71 => "RETURN0", 72 => "RETURN1",
        73 => "FORLOOP", 74 => "FORPREP", 75 => "TFORPREP", 76 => "TFORCALL",
        77 => "TFORLOOP", 78 => "SETLIST", 79 => "CLOSURE", 80 => "VARARG",
        81 => "VARARGPREP", 82 => "EXTRAARG", _ => "?",
    }
}

pub fn report_luac(data: &[u8], p: &Probe, path: &Path,
                   out: &mut dyn Write) -> io::Result<()> {
    use detect::rd;
    let isa = isa::identify(data, p);
    header(out, "Lua VM bytecode (luac)", data, p, path, &isa)?;
    let sig = &data[..4.min(data.len())];
    let ver = if data.len() > 4 { data[4] } else { 0 };
    let major = ver >> 4; let minor = ver & 15;
    let fmt = if data.len() > 5 { data[5] } else { 0 };
    writeln!(out, ".luac  ; signature {:02x}{:02x}{:02x}{:02x} version {}.{} format {}",
        sig.get(0).cloned().unwrap_or(0), sig.get(1).cloned().unwrap_or(0),
        sig.get(2).cloned().unwrap_or(0), sig.get(3).cloned().unwrap_or(0),
        major, minor, fmt)?;
    // LUAC_DATA "1b 4c 75 61 54 00" in 5.3/5.4
    if data.len() >= 12 && &data[6..12] == b"\x19\x93\r\n\x1a\n" {
        writeln!(out, "; LUAC_DATA catch bytes present (5.3/5.4 layout)")?;
    }
    let sizes = if data.len() > 12 {
        format!("instruction={} size_t={} integer={} number={}",
            data.get(12).cloned().unwrap_or(0), data.get(17).cloned().unwrap_or(0),
            data.get(18).cloned().unwrap_or(0), data.get(19).cloned().unwrap_or(0))
    } else { "n/a".to_string() };
    writeln!(out, "; {}", sizes)?;
    writeln!(out)?;

    // Source name and top-level prototype: layouts differ between versions, so
    // locate the first '@'/'=' string then emit a byte-exact instruction dump
    // with opcode names for the versions whose encoding we know.
    let mut src = String::new();
    let mut so = 0usize;
    for i in 12..data.len().min(256) {
        if data[i] == b'@' || data[i] == b'=' {
            let mut j = i + 1;
            while j < data.len() && data[j] != 0 && j - i < 200 { j += 1; }
            src = String::from_utf8_lossy(&data[i..j]).to_string();
            so = j + 1;
            break;
        }
    }
    if !src.is_empty() { writeln!(out, ".source \"{}\"", one_line(&src))?; }
    let insn_size = data.get(12).cloned().unwrap_or(4).max(4).min(8) as usize;
    if so == 0 { so = if data.len() > 32 { 32 } else { data.len() }; }
    // The first u32 after the source string is ncode (5.2+), or a different
    // field in 5.1; only trust it when it is plausibly bounded.
    let nc = rd::u32le(data, so) as usize;
    let code_off = so + 4;
    let plausible = nc > 0 && nc < 100000 && code_off + nc * insn_size <= data.len();
    writeln!(out, "; prototype code: {} instructions x {} bytes at 0x{:x}{}",
        if plausible { nc } else { 0 }, insn_size, code_off,
        if plausible { "" } else { " (layout not verified; raw dump below)" })?;
    writeln!(out)?;
    if plausible {
        writeln!(out, ".function main")?;
        for i in 0..nc.min(20000) {
            let o = code_off + i * insn_size;
            let u = rd::u32le(data, o);
            let op = (u & 0x7f) as u8;
            let nm = if major == 5 && minor == 4 { lua_op_54(op) }
                     else if major == 5 && minor == 1 { lua_op_51((u & 0x3f) as u8) }
                     else { "" };
            if nm.is_empty() {
                writeln!(out, "  dd 0x{:08x}  ; op 0x{:02x} (version {}.{} encoding)", u, op, major, minor)?;
            } else {
                writeln!(out, "  dd 0x{:08x}  ; {} A={} B={} C={}", u, nm,
                    (u >> 7) & 0xff, (u >> 16) & 0xff, (u >> 24) & 0xff)?;
            }
        }
        writeln!(out, ".end function")?;
    }
    // Constant strings in the file are the "API surface" of a Lua program.
    let mut calls: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut i = 0usize;
    while i < data.len() {
        if data[i] >= 0x20 && data[i] < 0x7f {
            let mut j = i;
            while j < data.len() && data[j] >= 0x20 && data[j] < 0x7f && j - i < 80 { j += 1; }
            if j - i >= 4 {
                let s = String::from_utf8_lossy(&data[i..j]).to_string();
                if s.contains("require") || s.starts_with("io.") || s.starts_with("os.")
                    || s == "print" || s == "load" || s == "dofile" || s == "loadfile"
                    || s == "coroutine" || s == "package" || s == "debug" {
                    add_call(&mut calls, "LUA STD LIB / HOST", s);
                }
            }
            i = j;
        } else { i += 1; }
    }
    sys_table(out, "Lua standard-library / host references", &calls)?;
    if plausible {
        writeln!(out, "; remaining prototype data (constants, upvalues, nested protos):")?;
    }
    let rest = (code_off + if plausible { nc * insn_size } else { 0 }).min(data.len());
    db_lines(out, &data[rest..rest.saturating_add(1024.min(data.len().saturating_sub(rest)))], "", "D")?;
    if data.len() - rest > 1024 { writeln!(out, "; ... {} more bytes omitted", data.len() - rest - 1024)?; }
    writeln!(out)?;
    writeln!(out, "; end of 2asm output")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// native non-x86-64: byte-exact flat listing with ISA annotation
// ---------------------------------------------------------------------------

/// Used when -d sees a native executable whose ISA is not x86-64. We do not
/// pretend to decode it; emitting db keeps the "asm -> back to bytes" property
/// intact while the header identifies the instruction set and source language.
pub fn report_native_db(data: &[u8], p: &Probe, path: &Path,
                        out: &mut dyn Write, isa_name: &str) -> io::Result<()> {
    let isa = isa::identify(data, p);
    header(out, &format!("native {} (byte-exact flat listing)", isa_name), data, p, path, &isa)?;
    writeln!(out, "; no decoder for {} is built in; every byte is emitted as db.", isa_name)?;
    writeln!(out, "; nasm -f bin out.asm -o rebuilt.bin rebuilds this image byte-for-byte.")?;
    writeln!(out)?;
    writeln!(out, "bits {}", if isa.bits == 64 { 64 } else { 32 })?;
    db_lines(out, data, "", "D")?;
    writeln!(out)?;
    writeln!(out, "; end of 2asm output")?;
    Ok(())
}
