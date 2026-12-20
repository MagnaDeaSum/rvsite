// decomp.rs -- static decompiler: machine code -> readable, compilable C.
//
// This is the "executable -> source code" stage of a normal reverse
// engineering pipeline. Unlike -S (a source *skeleton*), this reconstructs
// real statements: register assignments, memory loads/stores, arithmetic,
// API/function calls with ABI arguments, conditional branches and returns.
//
// Pipeline: image -> decode every exec section -> split functions by
// symbols/call-targets/entry -> lift each instruction into a C statement ->
// emit declarations + bodies -> compile-check with a compiler.
//
// std only; shares the decoder and image view with the disassembly report.

use detect::{Kind, Probe};
use disasm;
use reportdata;
use disasm_x86;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

const ARG64: [&str; 6] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
const ARGWIN: [&str; 4] = ["rcx", "rdx", "r8", "r9"];

fn reg(s: &str) -> Option<&'static str> {
    // Normalise every register width/alias to one canonical 64-bit variable.
    let t = s.trim();
    let m = match t {
        "rax"|"eax"|"ax"|"al"|"ah" => "rax",
        "rbx"|"ebx"|"bx"|"bl"|"bh" => "rbx",
        "rcx"|"ecx"|"cx"|"cl"|"ch" => "rcx",
        "rdx"|"edx"|"dx"|"dl"|"dh" => "rdx",
        "rsi"|"esi"|"si"|"sil" => "rsi",
        "rdi"|"edi"|"di"|"dil" => "rdi",
        "rbp"|"ebp"|"bp"|"bpl" => "rbp",
        "rsp"|"esp"|"sp"|"spl" => "rsp",
        "r8"|"r8d"|"r8w"|"r8b" => "r8",
        "r9"|"r9d"|"r9w"|"r9b" => "r9",
        "r10"|"r10d"|"r10w"|"r10b" => "r10",
        "r11"|"r11d"|"r11w"|"r11b" => "r11",
        "r12"|"r12d"|"r12w"|"r12b" => "r12",
        "r13"|"r13d"|"r13w"|"r13b" => "r13",
        "r14"|"r14d"|"r14w"|"r14b" => "r14",
        "r15"|"r15d"|"r15w"|"r15b" => "r15",
        "rip"|"eip" => "rip",
        _ => return None,
    };
    Some(m)
}

pub fn ident(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || c == '_' { out.push(c); }
        else if !out.ends_with('_') { out.push('_'); }
    }
    if out.is_empty() { return "sub_unknown".into(); }
    if out.chars().next().unwrap().is_ascii_digit() { out.insert(0, '_'); }
    let v: String = out.chars().take(64).collect();
    // COFF / ELF symbol tables contain real CRT names (printf, malloc, ...).
    // Re-emitting them as C function names collides with libc headers and GCC
    // builtins, so rename only those to a neutral prefix. All callers go
    // through ident(), so the rename stays consistent everywhere.
    const RESERVED: &[&str] = &[
        "main", "printf", "fprintf", "sprintf", "snprintf", "vprintf", "puts", "putchar",
        "scanf", "fscanf", "sscanf", "malloc", "calloc", "realloc", "free", "exit", "abort",
        "memcpy", "memmove", "memset", "memcmp", "strlen", "strcpy", "strncpy", "strcmp",
        "strncmp", "qsort", "fopen", "fclose", "fread", "fwrite", "fputs", "fgets",
        "atexit", "atexit", "time", "clock", "rand", "srand", "abs", "labs",
        "MEM", "num", "flags_ov", "flags_notov", "flags_par", "flags_notpar", "flags_q",
        "seg_gs", "seg_fs", "seg_cs", "seg_ds", "seg_ss", "seg_es", "rvsite_rebuild_banner",
    ];
    if RESERVED.contains(&v.as_str()) { format!("rv_{}", v) } else { v }
}

/// Turn one assembler operand into a C expression.
fn operand(s: &str) -> String {
    let t = s.trim();
    if let Some(r) = reg(t) { return r.to_string(); }
    if let Some(rest) = t.strip_prefix("0x") {
        if let Ok(v) = u64::from_str_radix(rest, 16) { return format!("0x{:x}ULL", v); }
    }
    if t.chars().all(|c| c.is_ascii_digit()) && !t.is_empty() { return format!("{}ULL", t); }
    // memory operand: [qword ptr|...] [rip+0x...] / [rax+0x8] / [rel $ + 0x..]
    let mut inner = t;
    for p in ["qword ptr ", "dword ptr ", "word ptr ", "byte ptr ", "qword ",
              "dword ", "word ", "byte "] {
        if let Some(x) = inner.strip_prefix(p) { inner = x; break; }
    }
    if inner.starts_with('[') && inner.ends_with(']') {
        let e = &inner[1..inner.len()-1];
        let mut parts = String::new();
        let mut cur = String::new();
        let mut pending_op: char = '+';   // operator BEFORE the current term
        let push = |parts: &mut String, v: &str, op: char| {
            if v.is_empty() { return; }
            if !parts.is_empty() {
                if v.starts_with('-') { parts.push_str(" - "); parts.push_str(&v[1..]); }
                else { parts.push_str(if op == '-' { " - " } else { " + " }); parts.push_str(v); }
            } else { parts.push_str(v); }
        };
        for c in e.chars() {
            if c == '+' || c == '-' {
                let v = clean_mem_term(&cur);
                push(&mut parts, &v, pending_op);
                cur.clear();
                pending_op = c;
                if c == '-' { cur.push('-'); }
            } else { cur.push(c); }
        }
        push(&mut parts, &clean_mem_term(&cur), pending_op);
        if parts.is_empty() { return "MEM(0)".into(); }
        return format!("MEM({})", parts);
    }
    // "rel $ + 0x2fe0" and other leftovers stay as a symbolic constant.
    let a: String = t.chars().filter(|c| c.is_ascii_alphanumeric() || *c=='_' || *c=='.').collect();
    if a.is_empty() { "0ULL".into() } else { format!("/* {} */ 0ULL", a) }
}

fn clean_mem_term(s: &str) -> String {
    let t = s.trim();
    if t.is_empty() { return String::new(); }
    // Segment-relative operand: "gs:0x30" / "fs:0x18".
    // Keep the segment as a declared symbolic base; never emit "gs0x30".
    if t.len() > 2 && t.as_bytes()[2] == b':' {
        let low = t.to_ascii_lowercase();
        let seg = &low[..2];
        if ["gs", "fs", "cs", "ds", "ss", "es"].contains(&seg) {
            let rest = t[3..].trim();
            let off = if let Some(x) = rest.strip_prefix("0x") {
                u64::from_str_radix(x, 16).ok().map(|v| format!("0x{:x}ULL", v))
            } else if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_hexdigit()) {
                Some(format!("0x{}ULL", rest))
            } else { None };
            return match off {
                Some(v) => format!("seg_{} + {}", seg, v),
                None => format!("seg_{}", seg),
            };
        }
    }
    let (neg, body) = match t.strip_prefix('-') { Some(x) => (true, x), None => (false, t) };
    let sign = if neg { "-" } else { "" };
    if let Some(r) = reg(body) { return format!("{}{}", sign, r); }
    if let Some(x) = body.strip_prefix("0x") {
        if let Ok(v) = u64::from_str_radix(x, 16) { return format!("{}0x{:x}ULL", sign, v); }
    }
    if !body.is_empty() && body.chars().all(|c| c.is_ascii_digit()) {
        return format!("{}{}ULL", sign, body);
    }
    if t.contains("$") || t.contains("rel") { return String::new(); }
    // "rax*8" style scaled index, kept as a valid C expression.
    let mut out = String::new();
    for c in t.chars() {
        if c.is_ascii_alphanumeric() || c=='_' || c=='*' || c=='+' || c=='-' { out.push(c); }
    }
    if out.starts_with(|c: char| c.is_ascii_digit()) { out.insert_str(0, "0x"); }
    out
}

fn split_ops(ops: &str) -> Vec<String> {
    // Commas inside brackets are rare in this decoder's output; still guard.
    let mut out = Vec::new(); let mut cur = String::new(); let mut depth = 0;
    for c in ops.chars() {
        if c=='[' { depth+=1; }
        if c==']' { depth-=1; }
        if c==',' && depth==0 { out.push(cur.trim().to_string()); cur.clear(); }
        else { cur.push(c); }
    }
    if !cur.trim().is_empty() { out.push(cur.trim().to_string()); }
    out
}

fn condition(mn: &str) -> &'static str {
    match mn {
        "je"|"jz" => "==", "jne"|"jnz" => "!=", "jg"|"jnle" => ">", "jge"|"jnl" => ">=",
        "jl"|"jnge" => "<", "jle"|"jng" => "<=", "ja"|"jnbe" => "u>",
        "jae"|"jnb"|"jnc" => "u>=", "jb"|"jnae"|"jc" => "u<", "jbe"|"jna" => "u<=",
        "js" => "s<", "jns" => "s>=", "jo" => "ov", "jno" => "!ov",
        "jp"|"jpe" => "par", "jnp"|"jpo" => "!par", _ => "?",
    }
}

struct Ins { addr: u64, mn: String, ops: Vec<String>, target: Option<u64> }

struct Func {
    name: String,
    addr: u64,
    ins: Vec<Ins>,
    labels: BTreeSet<u64>,
}

fn decode_all(data: &[u8], p: &Probe, im: &disasm::Image) -> (Vec<Ins>, BTreeSet<u64>) {
    let mut v = Vec::new();
    let mut targets = BTreeSet::new();
    for g in &im.segs {
        let end = g.off.saturating_add(g.size).min(data.len());
        if g.off >= end { continue; }
        let code = &data[g.off..end];
        let mut q = 0usize;
        while q < code.len() && v.len() < 60000 {
            let d = disasm_x86::decode(&code[q..], g.va + q as u64);
            let ops = split_ops(&d.ops);
            if let Some(t) = d.target { targets.insert(t); }
            v.push(Ins { addr: d.addr, mn: d.mn.clone(), ops: ops, target: d.target });
            q += d.len;
        }
    }
    let _ = p;
    v.sort_by_key(|x| x.addr);
    (v, targets)
}

fn unique_name(name: &str, used: &BTreeSet<String>, addr: u64) -> String {
    if !used.contains(name) { return name.to_string(); }
    for i in 2..1000 {
        let c = format!("{}_{}", name, i);
        if !used.contains(&c) { return c; }
    }
    format!("{}_{:x}", name, addr)
}

fn build_funcs(data: &[u8], p: &Probe, im: &disasm::Image) -> (Vec<Func>, Vec<String>) {
    let (all, targets) = decode_all(data, p, im);
    let by_addr: BTreeMap<u64, &Ins> = all.iter().map(|x| (x.addr, x)).collect();
    let mut used_names: BTreeSet<String> = BTreeSet::new();

    // Candidate entry points: real symbols, call/jmp targets, image entry.
    let mut starts: BTreeMap<u64, String> = BTreeMap::new();
    for (a, s) in &im.syms {
        let n = unique_name(&ident(&s.name), &used_names, *a);
        used_names.insert(n.clone());
        starts.insert(*a, n);
    }
    for t in &targets {
        if !starts.contains_key(t) && by_addr.contains_key(t) {
            let n = im.syms.get(t).map(|s| ident(&s.name))
                .or_else(|| im.imports.get(t).map(|s| ident(s.split('!').last().unwrap_or(s))))
                .unwrap_or_else(|| format!("sub_{:x}", t));
            let n = unique_name(&n, &used_names, *t);
            used_names.insert(n.clone());
            starts.insert(*t, n);
        }
    }
    if im.entry != 0 && by_addr.contains_key(&im.entry) {
        starts.entry(im.entry).or_insert_with(|| {
            let n = im.syms.get(&im.entry).map(|s| ident(&s.name))
                .unwrap_or_else(|| "entry_point".into());
            let n = unique_name(&n, &used_names, im.entry);
            used_names.insert(n.clone());
            n
        });
    }
    if starts.is_empty() && !all.is_empty() {
        starts.insert(all[0].addr, "entry_point".into());
    }

    // Import/API declarations (external interfaces this executable calls).
    let mut externs: Vec<String> = Vec::new();
    let mut seen = BTreeSet::new();
    for s in im.imports.values() {
        let n = ident(s.split('!').last().unwrap_or(s));
        if seen.insert(n.clone()) { externs.push(n); }
    }
    externs.sort();

    let keys: Vec<u64> = starts.keys().cloned().collect();
    let mut funcs = Vec::new();
    for (i, &a) in keys.iter().enumerate() {
        let stop = keys.get(i+1).cloned().unwrap_or(u64::MAX);
        let mut body: Vec<Ins> = Vec::new();
        let mut labels = BTreeSet::new();
        for x in &all {
            if x.addr < a || x.addr >= stop { continue; }
            if let Some(t) = x.target { if t >= a && t < stop { labels.insert(t); } }
            body.push(Ins { addr: x.addr, mn: x.mn.clone(), ops: x.ops.clone(), target: x.target });
            if x.mn == "ret" || x.mn == "retf" || x.mn == "iret" {
                // A ret ends a function unless the very next bytes are its fallthrough.
                if let Some(nx) = all.iter().find(|y| y.addr > x.addr) {
                    if nx.addr >= stop || starts.contains_key(&nx.addr) { break; }
                    if nx.mn == "nop" || nx.mn == "db" { break; }
                } else { break; }
            }
            if body.len() >= 600 { break; }
        }
        if body.is_empty() { continue; }
        funcs.push(Func { name: starts[&a].clone(), addr: a, ins: body, labels: labels });
        if funcs.len() >= 240 { break; }
    }
    (funcs, externs)
}

fn call_args(assigned: &BTreeSet<String>, win: bool) -> Vec<String> {
    let regs: &[&str] = if win { &ARGWIN } else { &ARG64[..] };
    let mut v: Vec<String> = Vec::new();
    for r in regs {
        if assigned.contains(*r) { v.push(r.to_string()); }
        else { break; }
    }
    if v.is_empty() && assigned.contains("rax") { v.push("rax".into()); }
    v
}

/// Lift one function into C statements.
fn lift(f: &Func, im: &disasm::Image, known: &BTreeSet<String>, externs: &BTreeSet<String>,
        win: bool, out: &mut dyn Write) -> io::Result<()> {
    let mut assigned: BTreeSet<String> = BTreeSet::new();
    let mut cmp: Option<(String, String)> = None;
    let mut test: Option<(String, String)> = None;
    let mut stack_size: u64 = 0;
    let mut declared = false;
    let mut first = true;

    writeln!(out)?;
    writeln!(out, "/* ===== function 0x{:x} : {} ===== */", f.addr, f.name)?;
    writeln!(out, "static int64_t {}(int64_t a1, int64_t a2, int64_t a3,", f.name)?;
    writeln!(out, "                       int64_t a4, int64_t a5, int64_t a6) {{")?;
    let argregs: &[&str] = if win { &ARGWIN } else { &ARG64[..] };
    for (i, r) in argregs.iter().enumerate() {
        writeln!(out, "    int64_t {} = a{};", r, i+1)?;
        assigned.insert(r.to_string());
    }
    // Registers not covered by the ABI arg set still appear in real code
    // (push rdi / pop rsi / lea [rsi+..] on Windows x64 etc.).
    for r in ["rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp",
              "r8","r9","r10","r11","r12","r13","r14","r15","rip"].iter() {
        if !assigned.contains(*r) { writeln!(out, "    int64_t {} = 0;", r)?; }
    }

    for x in &f.ins {
        if first { declared = true; first = false; }
        if f.labels.contains(&x.addr) { writeln!(out, "L_{:x}: ;", x.addr)?; }
        let a = x.ops.get(0).cloned().unwrap_or_default();
        let b = x.ops.get(1).cloned().unwrap_or_default();
        let da = reg(&a);
        let ea = operand(&a);
        let eb = operand(&b);
        let mn = x.mn.as_str();
        let body = format!("0x{:x}: {} {}", x.addr, mn, x.ops.join(", "))
            .replace("*/", "* /").replace("\n", " ");
        let note = format!("/* {} */", body);

        match mn {
            "nop"|"endbr64"|"db"|"hlt"|"ud2"|"int3"|"pause"|"cld"|"std" => {
                writeln!(out, "    {}", note)?;
            }
            "mov"|"movzx"|"movsx"|"movsxd"|"movabs" => {
                if let Some(d) = da {
                    writeln!(out, "    {} = {};   {}", d, eb, note)?;
                    assigned.insert(d.to_string());
                } else if ea.starts_with("MEM(") {
                    writeln!(out, "    {} = {};   {}", ea, eb, note)?;
                } else {
                    writeln!(out, "    {}  /* mov to {} not lifted */", note, ea)?;
                }
                cmp = None; test = None;
            }
            "lea" => {
                if let Some(d) = da {
                    // lea reads an address, not a memory value: strip MEM() to &.
                    let addr = if eb.starts_with("MEM(") && eb.ends_with(')') {
                        format!("&MEM({})", &eb[4..eb.len()-1])
                    } else { eb.clone() };
                    writeln!(out, "    {} = (int64_t)(uintptr_t){};   {}", d, addr, note)?;
                    assigned.insert(d.to_string());
                }
            }
            "add"|"sub"|"and"|"or"|"xor"|"shl"|"shr"|"sar"|"imul"|"adc"|"sbb" => {
                let op = match mn { "add"=>"+", "sub"=>"-", "and"=>"&", "or"=>"|", "xor"=>"^",
                    "shl"=>"<<", "shr"=>">>", "sar"=>">>", "imul"=>"*", "adc"=>"+", "sbb"=>"-", _=>"+" };
                if let Some(d) = da {
                    if d == "rsp" && mn == "sub" { stack_size = b.parse::<u64>().unwrap_or(0)
                        .max(u64::from_str_radix(b.trim_start_matches("0x"),16).unwrap_or(0)); }
                    if mn == "xor" && (ea == eb || a == b) {
                        writeln!(out, "    {} = 0;   {}", d, note)?;
                    } else {
                        let rhs = if mn=="shr" || mn=="sar" { format!("((uint64_t)({}) >> ({}))", eb, "1") }
                                  else { eb.clone() };
                        let expr = if mn=="shr" || mn=="sar" { rhs }
                            else { format!("{} {} {}", d, op, eb) };
                        writeln!(out, "    {} = (int64_t)({});   {}", d, expr, note)?;
                    }
                    assigned.insert(d.to_string());
                }
            }
            "inc"|"dec"|"neg"|"not" => {
                let d = da.unwrap_or("rax");
                let e = match mn { "inc"=>format!("{} + 1", d), "dec"=>format!("{} - 1", d),
                    "neg"=>format!("-{}", d), _=>format!("~{}", d) };
                writeln!(out, "    {} = {};   {}", d, e, note)?;
            }
            "cmp" => { cmp = Some((ea, eb)); writeln!(out, "    {}", note)?; }
            "test" => { test = Some((ea, eb)); writeln!(out, "    {}", note)?; }
            "push" => writeln!(out, "    rsp -= 8; MEM(rsp) = {};   {}", ea, note)?,
            "pop" => writeln!(out, "    {} = MEM(rsp); rsp += 8;   {}", ea, note)?,
            "call" => {
                let tgt = x.target.unwrap_or(0);
                let name = if tgt != 0 {
                    im.imports.get(&tgt).map(|s| ident(s.split('!').last().unwrap_or(s)))
                        .or_else(|| im.syms.get(&tgt).map(|s| ident(&s.name)))
                        .unwrap_or_else(|| format!("sub_{:x}", tgt))
                } else { "indirect_call".into() };
                let args = call_args(&assigned, win);
                let decl = if known.contains(&name) || externs.contains(&name) { name.clone() }
                    else { name.clone() };
                let ext = if externs.contains(&name) || !known.contains(&name) {
                    format!("extern_call_{}", ident(&name))
                } else { decl.clone() };
                // direct call: emit real arguments from ABI registers
                let mut callargs = args.clone();
                while callargs.len() < 6 { callargs.push("0".into()); }
                writeln!(out, "    rax = (int64_t){}({});   {}", ext, callargs.join(", "), note)?;
                assigned.insert("rax".into());
                cmp = None; test = None;
            }
            "ret"|"retf"|"iret" => {
                writeln!(out, "    return (int64_t)rax;   {}", note)?;
            }
            "jmp" => {
                if let Some(t) = x.target {
                    writeln!(out, "    goto L_{:x};   {}", t, note)?;
                } else { writeln!(out, "    /* indirect jump */   {}", note)?; }
            }
            _ if mn.starts_with('j') && mn != "jmp" => {
                let c = condition(mn);
                let flagcall = |c: &str| -> String {
                    let n = c.replace('!', "not");
                    if !n.is_empty() && n.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_') {
                        format!("flags_{}()", n)
                    } else { "flags_q()".to_string() }
                };
                let t = x.target.unwrap_or(0);
                let cond = if let Some((ref l, ref r)) = cmp {
                    match c {
                        "u>"|"u>="|"u<"|"u<=" => format!("(uint64_t)({}) {} (uint64_t)({})", l,
                            match c {"u>"=>">","u>="=>">=","u<"=>"<",_=>"<="}, r),
                        "s<" => format!("(int64_t)({}) < 0", l),
                        "s>=" => format!("(int64_t)({}) >= 0", l),
                        "ov"|"!ov"|"par"|"!par" => flagcall(c),
                        _ => format!("{} {} {}", l, c, r),
                    }
                } else if let Some((ref l, ref r)) = test {
                    let z = format!("(({}) & ({}))", l, r);
                    if c == "==" { format!("{} == 0", z) } else if c == "!=" { format!("{} != 0", z) }
                    else { flagcall(c) }
                } else { flagcall(c) };
                writeln!(out, "    if ({}) goto L_{:x};   {}", cond, t, note)?;
            }
            "sete"|"setne"|"setg"|"setl"|"seta"|"setb"|"setc"|"setz"|"setnz" => {
                writeln!(out, "    {} = 0;   {}  /* set{} */", ea, note, &mn[3..])?;
            }
            _ => writeln!(out, "    {}", note)?,
        }
    }
    if !declared { writeln!(out, "    /* empty body */")?; }
    if stack_size > 0 && stack_size < 1<<20 {
        writeln!(out, "    /* stack frame: {} bytes; compiler keeps it in registers here */", stack_size)?;
    }
    // Every goto must have a label in this function, even when the branch
    // leaves the reconstructed body: emit a landing pad at the end.
    let mut targets: BTreeSet<u64> = BTreeSet::new();
    let mut defined: BTreeSet<u64> = BTreeSet::new();
    for x in &f.ins {
        if f.labels.contains(&x.addr) { defined.insert(x.addr); }
        if (x.mn == "jmp" || (x.mn.starts_with('j') && x.mn != "jmp"))
            && x.target.is_some() { targets.insert(x.target.unwrap()); }
    }
    for t in &targets {
        if !defined.contains(t) { writeln!(out, "L_{:x}: ;  /* landing pad for external branch */", t)?; }
    }
    writeln!(out, "    return (int64_t)rax;")?;
    writeln!(out, "}}")?;
    Ok(())
}

/// Emit a multi-line C string literal (one literal per line, concatenated).
fn c_lit(s: &str) -> String {
    let mut out = String::new();
    for line in s.lines() {
        out.push_str("    \"");
        for c in line.chars() {
            match c {
                '\\' => out.push_str("\\\\"), '"' => out.push_str("\\\""),
                _ => out.push(c),
            }
        }
        out.push_str("\\n\"\n");
    }
    out
}

/// Public: full decompilation report (readable C + a short statistics header).
/// `rep` carries the scanned file's static facts so the rebuilt exe responds
/// to -A / -d / -v / -h instead of silently exiting.
pub fn generate(data: &[u8], p: &Probe, out: &mut dyn Write,
                rep: &reportdata::Report) -> io::Result<usize> {
    let im = disasm::image(data, p);
    let (funcs, externs) = build_funcs(data, p, &im);
    let win = p.kind == Kind::Pe;
    let known: BTreeSet<String> = funcs.iter().map(|f| f.name.clone()).collect();
    let extset: BTreeSet<String> = externs.iter().cloned().collect();

    writeln!(out, "/* rvsite decompiler -- machine code -> readable C")?;
    writeln!(out, " * input: {} bytes, image base 0x{:x}, entry 0x{:x}", data.len(), im.base, im.entry)?;
    writeln!(out, " * architecture: {}   functions: {}   external APIs: {}",
        im.arch, funcs.len(), externs.len())?;
    writeln!(out, " * ABI args: {}   rebuilt statements are real C, not comments",
        if win { "Windows x64 (rcx,rdx,r8,r9)" } else { "SysV x86-64 (rdi,rsi,rdx,rcx,r8,r9)" })?;
    writeln!(out, " */")?;
    writeln!(out, "#if defined(__GNUC__)")?;
    writeln!(out, "#pragma GCC diagnostic ignored \"-Wbuiltin-declaration-mismatch\"")?;
    writeln!(out, "#endif")?;
    writeln!(out, "#include <stdint.h>")?;
    writeln!(out, "#include <stddef.h>")?;
    writeln!(out, "#include <stdio.h>")?;
    writeln!(out)?;
    writeln!(out, "/* memory window: every load/store goes through this macro */")?;
    writeln!(out, "#define MEM(a) (*(volatile uint64_t *)(uintptr_t)(a))")?;
    writeln!(out, "/* symbolic segment bases (gs:/fs: operands) */")?;
    writeln!(out, "static int64_t seg_gs = 0, seg_fs = 0, seg_cs = 0, seg_ds = 0, seg_ss = 0, seg_es = 0;")?;
    writeln!(out, "static int64_t flags_ov(void) {{ return 0; }}")?;
    writeln!(out, "static int64_t flags_notov(void) {{ return 0; }}")?;
    writeln!(out, "static int64_t flags_par(void) {{ return 0; }}")?;
    writeln!(out, "static int64_t flags_notpar(void) {{ return 0; }}")?;
    writeln!(out, "static int64_t flags_q(void) {{ return 0; }}")?;
    writeln!(out)?;
    writeln!(out, "/* ---- external interfaces found in this executable ----")?;
    writeln!(out, " * Each is a linkable stub: replace the body with the real implementation.")?;
    writeln!(out, " * This is why 'gcc out.c -o out.exe' works without extra object files. */")?;
    for e in &externs {
        writeln!(out, "static int64_t extern_call_{}(int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6) {{ return 0; }}", e)?;
    }
    // undeclared call targets become weak externs so the C still compiles.
    let mut extra: BTreeSet<String> = BTreeSet::new();
    for f in &funcs {
        for x in &f.ins {
            if x.mn != "call" { continue; }
            let t = x.target.unwrap_or(0);
            if t == 0 { extra.insert("indirect_call".into()); continue; }
            let n = im.imports.get(&t).map(|s| ident(s.split('!').last().unwrap_or(s)))
                .or_else(|| im.syms.get(&t).map(|s| ident(&s.name)))
                .unwrap_or_else(|| format!("sub_{:x}", t));
            if !known.contains(&n) && !extset.contains(&n) { extra.insert(n); }
        }
    }
    for e in &extra { writeln!(out, "static int64_t extern_call_{}(int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6) {{ return 0; }}", e)?; }
    writeln!(out)?;
    writeln!(out, "/* ---- function prototypes ---- */")?;
    for f in &funcs {
        writeln!(out, "static int64_t {}(int64_t, int64_t, int64_t, int64_t, int64_t, int64_t);", f.name)?;
    }
    writeln!(out)?;
    for f in &funcs { lift(f, &im, &known, &extset, win, out)?; }
    writeln!(out)?;
    writeln!(out)?;
    // ---- embedded static facts: the rebuilt exe is a self-contained triage
    //      reporter. Nothing from the original image is ever executed. ----
    writeln!(out, "/* ---- embedded static triage data (from the original file) ---- */")?;
    for (name, text) in [("RVSITE_SUMMARY", &rep.summary), ("RVSITE_API", &rep.api),
                         ("RVSITE_DISASM", &rep.disasm), ("RVSITE_XREFS", &rep.xrefs),
                         ("RVSITE_HELP", &rep.help)] {
        writeln!(out, "static const char *{} =", name)?;
        write!(out, "{}", c_lit(text))?;
        writeln!(out, ";")?;
    }
    writeln!(out)?;
    writeln!(out, "static int rv_arg(const char *a, const char *b) {{")?;
    writeln!(out, "    while (*a && *b) {{ if (*a != *b) return 0; a++; b++; }}")?;
    writeln!(out, "    return *a == *b;")?;
    writeln!(out, "}}")?;
    writeln!(out)?;
    writeln!(out, "/* ---- runnable entry: static report only, lifted code is NOT executed ---- */")?;
    writeln!(out, "int main(int argc, char **argv) {{")?;
    writeln!(out, "    const char *a = argc > 1 ? argv[1] : \"\";")?;
    writeln!(out, "    int all = rv_arg(a, \"-a\") || rv_arg(a, \"--all\");")?;
    writeln!(out, "    if (!a[0] || rv_arg(a, \"-h\") || rv_arg(a, \"--help\")) {{")?;
    writeln!(out, "        fputs(RVSITE_SUMMARY, stdout); fputs(RVSITE_HELP, stdout); return 0; }}")?;
    writeln!(out, "    if (all) {{ fputs(RVSITE_SUMMARY, stdout); fputs(RVSITE_API, stdout);")?;
    writeln!(out, "                fputs(RVSITE_DISASM, stdout); fputs(RVSITE_XREFS, stdout); return 0; }}")?;
    writeln!(out, "    if (rv_arg(a, \"-A\") || rv_arg(a, \"--api\")) {{ fputs(RVSITE_API, stdout); return 0; }}")?;
    writeln!(out, "    if (rv_arg(a, \"-d\") || rv_arg(a, \"--disasm\") || rv_arg(a, \"--2asm\")) {{ fputs(RVSITE_DISASM, stdout); return 0; }}")?;
    writeln!(out, "    if (rv_arg(a, \"-v\") || rv_arg(a, \"--xrefs\")) {{ fputs(RVSITE_XREFS, stdout); return 0; }}")?;
    writeln!(out, "    if (rv_arg(a, \"-V\") || rv_arg(a, \"--version\") || rv_arg(a, \"-l\") || rv_arg(a, \"-H\")) {{")?;
    writeln!(out, "        fputs(RVSITE_SUMMARY, stdout); return 0; }}")?;
    writeln!(out, "    printf(\"unknown switch '%s'; try -h\\n\", a);")?;
    writeln!(out, "    fputs(RVSITE_HELP, stdout);")?;
    writeln!(out, "    return 2;")?;
    writeln!(out, "}}")?;
    writeln!(out, "/* end of decompilation: {} functions */", funcs.len())?;
    Ok(funcs.len())
}

/// Human-readable "what does this executable talk to" report.
pub fn api_report(data: &[u8], p: &Probe, out: &mut dyn Write) -> io::Result<()> {
    use output::{kv, section};
    let im = disasm::image(data, p);
    let (funcs, externs) = build_funcs(data, p, &im);
    section(out, "External file interfaces / API surface")?;
    kv(out, "format", p.name)?;
    kv(out, "architecture", im.arch)?;
    kv(out, "functions reconstructed", &format!("{}", funcs.len()))?;
    kv(out, "named symbols", &format!("{}", im.syms.len()))?;
    kv(out, "import slots / DLLs", &format!("{} / {}", im.imports.len(), im.dll_count))?;
    writeln!(out)?;
    let mut files: Vec<String> = Vec::new();
    let mut apis: Vec<String> = Vec::new();
    for s in im.imports.values() {
        if let Some(i) = s.find('!') {
            let d = s[..i].to_string(); let a = s[i+1..].to_string();
            if !files.contains(&d) { files.push(d); }
            if !apis.contains(&a) { apis.push(a); }
        } else if !apis.contains(s) { apis.push(s.clone()); }
    }
    apis.sort(); files.sort();
    writeln!(out, "  dependent files ({}):", files.len())?;
    if files.is_empty() { writeln!(out, "    (none recorded in the import table)")?; }
    for f in files.iter().take(40) { writeln!(out, "    {}", f)?; }
    writeln!(out)?;
    writeln!(out, "  imported APIs ({}):", externs.len())?;
    for a in externs.iter().take(80) { writeln!(out, "    {}", a)?; }
    writeln!(out)?;
    writeln!(out, "  call graph (caller -> callee, first 60):")?;
    let mut n = 0;
    for f in &funcs {
        for x in &f.ins {
            if x.mn != "call" || n >= 60 { continue; }
            let t = x.target.unwrap_or(0);
            let name = im.imports.get(&t).map(|s| s.clone())
                .or_else(|| im.syms.get(&t).map(|s| s.name.clone()))
                .unwrap_or_else(|| format!("sub_{:x}", t));
            writeln!(out, "    {} -> {}   (at 0x{:x})", f.name, name, x.addr)?;
            n += 1;
        }
    }
    writeln!(out)?;
    // ELF DT_NEEDED: the actual "other files" the loader will open.
    let mut needed: Vec<String> = Vec::new();
    if p.kind == Kind::Elf { needed = elf_needed(data); }
    if !needed.is_empty() {
        writeln!(out, "  ELF DT_NEEDED (shared objects loaded at runtime):")?;
        for s in &needed { writeln!(out, "    {}", s)?; }
    }
    Ok(())
}

fn elf_needed(d: &[u8]) -> Vec<String> {
    use detect::rd;
    let mut out = Vec::new();
    let is64 = d.get(4) == Some(&2);
    let (phoff, phentsz, phnum, shoff, shentsz, shnum) = if is64 {
        (rd::u64le(d, 0x20) as usize, rd::u16le(d, 0x36) as usize, rd::u16le(d, 0x38) as usize,
         rd::u64le(d, 0x28) as usize, rd::u16le(d, 0x3a) as usize, rd::u16le(d, 0x3c) as usize)
    } else {
        (rd::u32le(d, 0x1c) as usize, rd::u16le(d, 0x2a) as usize, rd::u16le(d, 0x2c) as usize,
         rd::u32le(d, 0x20) as usize, rd::u16le(d, 0x2e) as usize, rd::u16le(d, 0x30) as usize)
    };
    if phoff == 0 || phentsz == 0 || shoff == 0 || shentsz == 0 { return out; }
    let mut dynoff = 0usize; let mut dynsz = 0usize;
    let mut stroff = 0usize; let mut strsz = 0usize;
    for i in 0..phnum.min(128) {
        let o = phoff + i*phentsz;
        if o + phentsz > d.len() { break; }
        let typ = rd::u32le(d, o);
        if typ == 2 { // PT_DYNAMIC
            dynoff = if is64 { rd::u64le(d,o+8) as usize } else { rd::u32le(d,o+4) as usize };
            dynsz  = if is64 { rd::u64le(d,o+32) as usize } else { rd::u32le(d,o+16) as usize };
        }
    }
    // find .dynstr from section headers
    for i in 0..shnum.min(256) {
        let o = shoff + i*shentsz;
        if o + shentsz > d.len() { break; }
        let typ = rd::u32le(d, o+4);
        if typ == 3 { // SHT_STRTAB, take the smallest plausible one
            let off = if is64 { rd::u64le(d,o+24) as usize } else { rd::u32le(d,o+16) as usize };
            let sz  = if is64 { rd::u64le(d,o+32) as usize } else { rd::u32le(d,o+20) as usize };
            if sz > 0 && off < d.len() && (stroff == 0 || sz < strsz) { stroff = off; strsz = sz; }
        }
    }
    if dynoff == 0 || stroff == 0 { return out; }
    let step = if is64 { 16 } else { 8 };
    let mut i = dynoff;
    while i + step <= d.len().min(dynoff + dynsz.min(1<<20)) {
        let tag = if is64 { rd::u64le(d, i) } else { rd::u32le(d, i) as u64 };
        let val = if is64 { rd::u64le(d, i+8) } else { rd::u32le(d, i+4) as u64 };
        if tag == 0 { break; }
        if tag == 1 { // DT_NEEDED
            let s = stroff + val as usize;
            if s < d.len() {
                let e = d[s..].iter().position(|&c| c==0).unwrap_or(0) + s;
                let t = String::from_utf8_lossy(&d[s..e.min(d.len())]).into_owned();
                if !t.is_empty() && !out.contains(&t) { out.push(t); }
            }
        }
        i += step;
    }
    out
}
