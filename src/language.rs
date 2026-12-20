// language.rs -- heuristic "which language / toolchain produced this?"
// Pure static string signatures + format priors. No execution, no unpacking.

use detect::{Kind, Probe};
use isa;
use output::section;
use std::collections::HashMap;
use std::io::{self, Write};

struct Sig {
    lang: &'static str,
    pat: &'static str,
    w: u32,
}

// All patterns must be lowercase; input strings are lowercased before matching.
const SIGS: &[Sig] = &[
    // Rust
    Sig { lang: "Rust (rustc/cargo)", pat: "rustc", w: 6 },
    Sig { lang: "Rust (rustc/cargo)", pat: "/rustc/", w: 8 },
    Sig { lang: "Rust (rustc/cargo)", pat: "rust_begin_unwind", w: 8 },
    Sig { lang: "Rust (rustc/cargo)", pat: "rust_eh_personality", w: 8 },
    Sig { lang: "Rust (rustc/cargo)", pat: "rust_backtrace", w: 5 },
    Sig { lang: "Rust (rustc/cargo)", pat: "panicked at", w: 6 },
    Sig { lang: "Rust (rustc/cargo)", pat: "library/std/src", w: 8 },
    Sig { lang: "Rust (rustc/cargo)", pat: "core::panicking", w: 7 },
    Sig { lang: "Rust (rustc/cargo)", pat: "cargo", w: 3 },
    Sig { lang: "Rust (rustc/cargo)", pat: "tokio", w: 3 },
    // Go
    Sig { lang: "Go", pat: "go build id", w: 10 },
    Sig { lang: "Go", pat: "go1.", w: 8 },
    Sig { lang: "Go", pat: "go:buildid", w: 8 },
    Sig { lang: "Go", pat: "gopclntab", w: 10 },
    Sig { lang: "Go", pat: "runtime.goexit", w: 8 },
    Sig { lang: "Go", pat: "runtime.main", w: 8 },
    Sig { lang: "Go", pat: "runtime.gcwritebarrier", w: 7 },
    Sig { lang: "Go", pat: "godebug", w: 6 },
    Sig { lang: "Go", pat: "goroot", w: 7 },
    // GCC / Clang / MinGW
    Sig { lang: "C/C++ (GCC/Clang/MinGW)", pat: "gcc: (", w: 8 },
    Sig { lang: "C/C++ (GCC/Clang/MinGW)", pat: "clang version", w: 9 },
    Sig { lang: "C/C++ (GCC/Clang/MinGW)", pat: "gnu c", w: 5 },
    Sig { lang: "C/C++ (GCC/Clang/MinGW)", pat: "__gmon_start__", w: 8 },
    Sig { lang: "C/C++ (GCC/Clang/MinGW)", pat: "libgcc_s", w: 7 },
    Sig { lang: "C/C++ (GCC/Clang/MinGW)", pat: "libstdc++", w: 7 },
    Sig { lang: "C/C++ (GCC/Clang/MinGW)", pat: "mingw", w: 7 },
    Sig { lang: "C/C++ (GCC/Clang/MinGW)", pat: "glibc_", w: 7 },
    Sig { lang: "C/C++ (GCC/Clang/MinGW)", pat: "__libc_start_main", w: 8 },
    Sig { lang: "C/C++ (GCC/Clang/MinGW)", pat: "_itm_deregistertmclonetable", w: 7 },
    // MSVC
    Sig { lang: "C/C++ (MSVC)", pat: "dans", w: 8 },
    Sig { lang: "C/C++ (MSVC)", pat: "msvcrt", w: 6 },
    Sig { lang: "C/C++ (MSVC)", pat: "vcruntime", w: 8 },
    Sig { lang: "C/C++ (MSVC)", pat: "msvcp", w: 6 },
    Sig { lang: "C/C++ (MSVC)", pat: "microsoft visual c++", w: 8 },
    // .NET
    Sig { lang: "C# / .NET", pat: "mscoree.dll", w: 12 },
    Sig { lang: "C# / .NET", pat: "bsjb", w: 10 },
    Sig { lang: "C# / .NET", pat: "#strings", w: 9 },
    Sig { lang: "C# / .NET", pat: "#blob", w: 8 },
    Sig { lang: "C# / .NET", pat: "system.private.corelib", w: 10 },
    Sig { lang: "C# / .NET", pat: ".netframework", w: 9 },
    Sig { lang: "C# / .NET", pat: "v4.0.30319", w: 9 },
    Sig { lang: "C# / .NET", pat: "corbindtoruntime", w: 8 },
    // Delphi / C++Builder
    Sig { lang: "Delphi / C++Builder", pat: "borland", w: 9 },
    Sig { lang: "Delphi / C++Builder", pat: "delphi", w: 9 },
    Sig { lang: "Delphi / C++Builder", pat: "embarcadero", w: 9 },
    Sig { lang: "Delphi / C++Builder", pat: "system.sysutils", w: 9 },
    Sig { lang: "Delphi / C++Builder", pat: "c++builder", w: 9 },
    // Frozen Python
    Sig { lang: "Python (frozen)", pat: "pyinstaller", w: 12 },
    Sig { lang: "Python (frozen)", pat: "_meipass", w: 12 },
    Sig { lang: "Python (frozen)", pat: "libpython", w: 11 },
    Sig { lang: "Python (frozen)", pat: "py_initialize", w: 10 },
    Sig { lang: "Python (frozen)", pat: "python3", w: 8 },
    Sig { lang: "Python (frozen)", pat: "pythonhome", w: 8 },
    Sig { lang: "Python (frozen)", pat: "nuitka", w: 11 },
    Sig { lang: "Python (frozen)", pat: "cx_freeze", w: 10 },
    Sig { lang: "Python (frozen)", pat: "pyi-", w: 7 },
    // Node / Electron
    Sig { lang: "Node/Electron", pat: "electron", w: 9 },
    Sig { lang: "Node/Electron", pat: "electron_run_as_node", w: 10 },
    Sig { lang: "Node/Electron", pat: "libnode", w: 10 },
    Sig { lang: "Node/Electron", pat: "node_options", w: 8 },
    Sig { lang: "Node/Electron", pat: "napi_", w: 6 },
    // Swift
    Sig { lang: "Swift", pat: "libswift", w: 11 },
    Sig { lang: "Swift", pat: "swift_", w: 6 },
    // JVM family refinements
    Sig { lang: "Kotlin (JVM)", pat: "kotlin.jvm.internal", w: 12 },
    Sig { lang: "Kotlin (JVM)", pat: "lkotlin/", w: 9 },
    Sig { lang: "Kotlin (JVM)", pat: "kotlin/", w: 9 },
    Sig { lang: "Scala (JVM)", pat: "scala.collection", w: 10 },
    Sig { lang: "Scala (JVM)", pat: "scala/", w: 9 },
    Sig { lang: "Groovy (JVM)", pat: "groovy/", w: 9 },
    Sig { lang: "Clojure (JVM)", pat: "clojure/", w: 9 },
    Sig { lang: "Java (JVM)", pat: "jdk/internal", w: 5 },
    Sig { lang: "Java (JVM)", pat: "javax/", w: 4 },
    Sig { lang: "Java (JVM)", pat: "java/", w: 4 },
    Sig { lang: "Java (JVM)", pat: "landroid/", w: 5 },
    Sig { lang: "Java (JVM)", pat: "lombok", w: 6 },
    // Others
    Sig { lang: "VB6", pat: "msvbvm60.dll", w: 12 },
    Sig { lang: "VB6", pat: "vb5!", w: 10 },
    Sig { lang: "AutoIt", pat: "au3!ea06", w: 12 },
    Sig { lang: "AutoIt", pat: "autoit", w: 10 },
    Sig { lang: "Free Pascal", pat: "freepascal", w: 10 },
    // WASM target toolchains.
    Sig { lang: "Rust (WASM)", pat: "wasm_bindgen", w: 12 },
    Sig { lang: "Rust (WASM)", pat: "__wbindgen", w: 12 },
    Sig { lang: "Go (TinyGo WASM)", pat: "tinygo", w: 12 },
    Sig { lang: "AssemblyScript (WASM)", pat: "assemblyscript", w: 12 },
];

type Hit = (u32, u32, Vec<String>); // score, hit count, evidence

fn add(acc: &mut HashMap<&'static str, Hit>, lang: &'static str, w: u32, ev: String) {
    let e = acc.entry(lang).or_insert((0, 0, Vec::new()));
    e.0 += w;
    e.1 += 1;
    if e.2.len() < 3 && !e.2.contains(&ev) {
        e.2.push(ev);
    }
}

fn scan(data: &[u8], acc: &mut HashMap<&'static str, Hit>) -> usize {
    let mut total = 0usize;
    let mut i = 0usize;
    while i < data.len() {
        if (0x20..=0x7e).contains(&data[i]) {
            let s = i;
            while i < data.len() && (0x20..=0x7e).contains(&data[i]) {
                i += 1;
            }
            if i - s >= 4 {
                total += 1;
                let txt = String::from_utf8_lossy(&data[s..i]).into_owned();
                let low = txt.to_ascii_lowercase();
                for sig in SIGS {
                    if low.contains(sig.pat) {
                        let ev = if txt.len() > 72 {
                            format!("{}...", &txt[..72])
                        } else { txt.clone() };
                        add(acc, sig.lang, sig.w, ev);
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    total
}

fn format_prior(p: &Probe) -> Option<(&'static str, u32, &'static str)> {
    match p.kind {
        Kind::JavaClass => Some(("Java (JVM)", 12, "CAFEBABE class file")),
        Kind::Dex => Some(("Java (JVM)", 12, "Dalvik DEX container")),
        Kind::Luac => Some(("Lua (luac)", 20, "precompiled Lua chunk")),
        Kind::Wasm => Some(("WebAssembly (language unknown)", 5, "WebAssembly module")),
        Kind::Script => Some(("Shell / script", 10, "shebang line")),
        _ => None,
    }
}

fn confidence(score: u32) -> &'static str {
    if score >= 30 { "high" } else if score >= 10 { "medium" }
    else if score >= 3 { "low" } else { "none" }
}

/// The single language selected by the scan. `-S` is only allowed to emit this
/// one, and the output suffix is derived from it (never from the user's -o).
/// Uses exactly the same signature scan + format prior + ISA votes as report().
pub fn detected(data: &[u8], p: &Probe) -> &'static str {
    let isa = isa::identify(data, p);
    let mut acc: HashMap<&'static str, Hit> = HashMap::new();
    scan(data, &mut acc);
    if let Some((l, w, why)) = format_prior(p) {
        add(&mut acc, l, w, format!("format: {}", why));
    }
    for (l, w, why) in isa::language_votes(p, &isa) {
        add(&mut acc, l, w, format!("ISA: {}", why));
    }
    let mut rows: Vec<(&'static str, Hit)> = acc.into_iter().collect();
    // Deterministic: score desc, then label asc (same order as the report).
    rows.sort_by(|a, b| (b.1).0.cmp(&(a.1).0).then_with(|| a.0.cmp(b.0)));
    match rows.first() {
        Some(x) => x.0,
        None => isa.language,   // format/ISA prior always gives at least one row
    }
}

pub fn report(data: &[u8], p: &Probe, out: &mut dyn Write) -> io::Result<()> {
    // Independent evidence: identify the instruction set / VM first.
    let isa = isa::identify(data, p);
    isa::report(out, p, &isa)?;
    section(out, "Language / toolchain guess")?;
    let mut acc: HashMap<&'static str, Hit> = HashMap::new();
    let nstrings = scan(data, &mut acc);
    let prior = format_prior(p);
    if let Some((l, w, why)) = prior {
        add(&mut acc, l, w, format!("format: {}", why));
    }
    for (l, w, why) in isa::language_votes(p, &isa) {
        add(&mut acc, l, w, format!("ISA: {}", why));
    }
    writeln!(out, "  printable strings (>=4 chars): {}", nstrings)?;
    writeln!(out, "  method: lowercase substring signatures + format/ISA prior")?;
    writeln!(out, "  detected language: {}   (this is the only language -S may emit)",
        detected(data, p))?;
    writeln!(out)?;

    let mut rows: Vec<(&'static str, Hit)> = acc.into_iter().collect();
    rows.sort_by(|a, b| (b.1).0.cmp(&(a.1).0));
    if rows.is_empty() {
        writeln!(out, "  no signature hit; likely stripped native code (C/C++/asm),")?;
        writeln!(out, "  a tiny hand-crafted binary, or encrypted/compressed content.")?;
    } else {
        let n = rows.len().min(6);
        let mut i = 0usize;
        while i < n {
            let (lang, (score, hits, ev)) = &rows[i];
            writeln!(out, "  [{:<6}] {:<28} score={:<4} hits={}",
                confidence(*score), lang, score, hits)?;
            let mut e = String::new();
            for (k, s) in ev.iter().enumerate() {
                if k > 0 { e.push_str(" | "); }
                e.push_str(&format!("\"{}\"", s));
            }
            if !e.is_empty() { writeln!(out, "           evidence: {}", e)?; }
            i += 1;
        }
    }
    writeln!(out)?;
    writeln!(out, "  note: heuristic only. A hit shows a runtime/toolchain artifact, not")?;
    writeln!(out, "        proof of the source language. Packed or stripped files may")?;
    writeln!(out, "        hide all signatures; cross-check imports, symbols and sections.")?;
    Ok(())
}
