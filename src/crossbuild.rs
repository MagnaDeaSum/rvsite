// crossbuild.rs -- cross-compile a NEW source file into every supported target.
//
// This closes the loop of the static RE pipeline: after decompiling /
// regenerating source, the user can compile that source for Win64, Linux
// 32/64 and macOS Intel/ARM with one command. The target table mirrors
// scripts/build.sh; all tool paths are auto-detected (env var -> PATH ->
// well-known location) and can be overridden with environment variables, so
// a different toolchain on another machine still works.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct CrossResult {
    pub name: String,
    pub path: PathBuf,
    pub triple: String,
}

const ALL: &[(&str, &str, &str)] = &[
    ("linux64",     "x86_64-unknown-linux-gnu",  "rvsite-linux64"),
    ("linux32",     "i686-unknown-linux-gnu",    "rvsite-linux32"),
    ("win64",       "x86_64-pc-windows-gnu",     "rvsite-win64.exe"),
    ("macos-intel", "x86_64-apple-darwin",       "rvsite-macos-intel"),
    ("macos-arm",   "aarch64-apple-darwin",      "rvsite-macos-arm"),
];

fn which(cmd: &str) -> Option<String> {
    if let Ok(p) = env::var("PATH") {
        for d in p.split(':') {
            let f = Path::new(d).join(cmd);
            if f.is_file() { return Some(f.to_string_lossy().into_owned()); }
        }
    }
    None
}

fn first_existing(v: &[String]) -> Option<String> {
    v.iter().find(|p| Path::new(p).is_file()).cloned()
}

fn env_or(envs: &[&str], cmds: &[&str], known: &[String]) -> Option<String> {
    for e in envs { if let Ok(v) = env::var(e) {
        if Path::new(&v).is_file() { return Some(v); }
        if let Some(p) = which(&v) { return Some(p); }
    }}
    for c in cmds { if let Some(p) = which(c) { return Some(p); } }
    first_existing(known)
}

/// rustc + its sysroot (needed for rust-lld and std libraries).
fn rustc() -> Result<String, String> {
    env_or(&["RVSITE_RUSTC", "RUSTC"], &["rustc"], &[
        "/data/workspace/rust/bin/rustc".into(), "/usr/local/bin/rustc".into(),
        "/root/.cargo/bin/rustc".into(),
    ]).ok_or_else(|| "cannot find rustc (set RVSITE_RUSTC or add it to PATH)".to_string())
}

fn sysroot(rc: &str) -> String {
    Command::new(rc).arg("--print").arg("sysroot").output().ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string()).unwrap_or_default()
}

pub fn root() -> PathBuf {
    if let Ok(v) = env::var("RVSITE_ROOT") { return PathBuf::from(v); }
    // <root>/bin/rvsite-<target> -> <root>
    if let Ok(exe) = env::current_exe() {
        if let Some(bin) = exe.parent() {
            if bin.file_name().and_then(|x| x.to_str()) == Some("bin") {
                if let Some(r) = bin.parent() { return r.to_path_buf(); }
            }
            if let Some(r) = bin.parent() { return r.to_path_buf(); }
        }
    }
    PathBuf::from(".")
}

/// Build `src` for chosen targets into `outdir`. Returns one entry per success.
pub fn build(src: &Path, outdir: &Path, only: Option<&str>) -> Result<Vec<CrossResult>, String> {
    if !src.is_file() { return Err(format!("source file not found: {}", src.display())); }
    fs::create_dir_all(outdir).map_err(|e| format!("cannot create {}: {}", outdir.display(), e))?;
    let rc = rustc()?;
    let sr = sysroot(&rc);
    let root = root();
    let lld = first_existing(&[
        format!("{}/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld", sr),
        "/data/workspace/rust/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld".into(),
    ]).or_else(|| which("rust-lld"));
    let mingw = env_or(&["RVSITE_LINKER_WIN", "RVSITE_LINKER"],
        &["x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32-gcc-10-posix"], &[
        "/data/workspace/cross/usr/bin/x86_64-w64-mingw32-gcc-10-posix".into(),
        "/usr/bin/x86_64-w64-mingw32-gcc".into(),
    ]);
    let sdk = env::var("SDKROOT").unwrap_or_else(|_| root.join("sdk").to_string_lossy().into_owned());
    let cc32 = root.join("sys32/cc32.py");
    // A user-supplied new source file gets its own stem; the project's main.rs
    // keeps the canonical rvsite-* names so bin/ stays the delivery directory.
    let stem = src.file_stem().and_then(|x| x.to_str()).unwrap_or("rvsite");
    let canonical = stem == "main";

    let mut ok: Vec<CrossResult> = Vec::new();
    let mut errs: Vec<String> = Vec::new();
    for (name, triple, default_out) in ALL {
        if let Some(x) = only { if x != "all" && *name != x { continue; } }
        if !canonical && only.is_none() { /* still build all targets */ }
        let outname = if canonical { default_out.to_string() }
            else { format!("{}-{}", stem, if *name == "win64" { "win64.exe" } else { name }) };
        let out = outdir.join(outname);
        let mut c = Command::new(&rc);
        c.env("SDKROOT", &sdk);
        c.arg("--edition=2015").arg("-O").arg("--target").arg(*triple);
        match *name {
            "linux32" => {
                if cc32.is_file() { c.arg("-C").arg(format!("linker={}", cc32.display())); }
                else { c.arg("-C").arg("link-arg=-m32"); }
            }
            "win64" => {
                if let Some(ref g) = mingw { c.arg("-C").arg(format!("linker={}", g)); }
                c.arg("-C").arg("target-feature=+crt-static").arg("-C").arg("debuginfo=0");
            }
            "macos-intel" | "macos-arm" => {
                if let Some(ref l) = lld { c.arg("-C").arg(format!("linker={}", l)); }
                c.arg("-C").arg("link-arg=-syslibroot").arg("-C").arg(format!("link-arg={}", sdk));
            }
            _ => {}
        }
        c.arg("-o").arg(&out).arg(src);
        print!("rvsite: cross-compiling {:<12} -> {} ... ", name, out.display());
        match c.output() {
            Ok(r) if r.status.success() && out.is_file() => {
                println!("OK ({} bytes)", fs::metadata(&out).map(|m| m.len()).unwrap_or(0));
                ok.push(CrossResult { name: name.to_string(), path: out,
                    triple: triple.to_string() });
            }
            Ok(r) => {
                let mut e = String::from_utf8_lossy(&r.stderr).into_owned();
                e.truncate(600);
                println!("failed");
                errs.push(format!("{}: {}", name, e.replace('\n', " | ")));
                let _ = fs::remove_file(&out);
            }
            Err(e) => { println!("failed"); errs.push(format!("{}: {}", name, e)); }
        }
    }
    if ok.is_empty() { return Err(format!("all targets failed:\n  {}", errs.join("\n  "))); }
    if !errs.is_empty() {
        for e in &errs { eprintln!("rvsite: warning: {}", e); }
    }
    Ok(ok)
}
