// toolchain.rs -- compiler / interpreter auto-detection + argument collection.
//
// After decompiling, rvsite verifies the produced source with a real compiler:
//   1. environment variables (RVSITE_CC, CC, CXX, RUSTC, JAVAC, PYTHON, ...)
//   2. PATH lookup
//   3. well-known absolute locations
//   4. if nothing is found: ASK the user for the absolute path of their
//      compiler / interpreter (they may use a compiler we never heard of)
//
// Every compiler keeps a full argument collection (syntax check, compile,
// run) both built in and user-extensible via compilers.conf, so a custom
// toolchain is never reduced to "just call it with no flags".

use std::env;
use std::fs;
use std::io::{self, Write, BufRead};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Debug)]
pub struct Tool {
    pub name: String,       // short id, e.g. "gcc"
    pub ext: String,        // source suffix, ".c"
    pub path: String,       // absolute path or command name
    pub check: Vec<String>, // syntax-check flags
    pub compile: Vec<String>, // full-compile flags ("{out}" is replaced)
    pub from: String,       // where it came from
}

/// Built-in argument collections. placeholder {src} = source, {out} = output.
const BUILTIN: &[(&str, &str, &str, &str, &str)] = &[
    // name, ext, env var, syntax check, compile
    ("gcc",     ".c",   "CC",       "-fsyntax-only",                     "-c -o {out}.o"),
    ("clang",   ".c",   "CC",       "-fsyntax-only",                     "-c -o {out}.o"),
    ("cc",      ".c",   "CC",       "-fsyntax-only",                     "-c -o {out}.o"),
    ("g++",     ".cpp", "CXX",      "-fsyntax-only",                     "-c -o {out}.o"),
    ("clang++", ".cpp", "CXX",      "-fsyntax-only",                     "-c -o {out}.o"),
    ("rustc",   ".rs",  "RUSTC",    "--edition=2015 --crate-type lib --emit=metadata -o {out}.rmeta", "--edition=2015 -o {out}"),
    ("go",      ".go",  "GO",       "fmt",                               "build -o {out}"),
    ("javac",   ".java","JAVAC",    "-d {out}.classes",                  "-d {out}.classes"),
    ("java",    ".j",   "JAVA",     "",                                  "-jar {jar}"),
    ("python3", ".py",  "PYTHON",   "-m py_compile",                     "-m py_compile"),
    ("python",  ".py",  "PYTHON",   "-m py_compile",                     "-m py_compile"),
    ("luac",    ".lua", "LUA",      "-p",                                "-o {out}.luac"),
    ("sh",      ".sh",  "SHELL",    "-n",                                "-n"),
    ("bash",    ".sh",  "SHELL",    "-n",                                "-n"),
    ("nasm",    ".asm", "NASM",     "",                                  "-f bin -o {out}.bin"),
    ("csc",     ".cs",  "CSC",      "/t:library /out:{out}.dll",         "/t:library /out:{out}.dll"),
    ("mcs",     ".cs",  "CSC",      "-target:library -out:{out}.dll",    "-target:library -out:{out}.dll"),
    ("swiftc",  ".swift","SWIFTC",  "-parse",                            "-c -o {out}.o"),
    ("fpc",     ".pas", "FPC",      "-Cn",                               "-o{out}"),
    ("gfortran",".f90", "FC",       "-fsyntax-only",                     "-c -o {out}.o"),
    ("zig",     ".zig", "ZIG",      "build-obj",                         "build-obj"),
    ("wat2wasm",".wat", "WAT2WASM", "",                                  "-o {out}.wasm"),
];

fn words(s: &str) -> Vec<String> {
    s.split_whitespace().map(|x| x.to_string()).filter(|x| !x.is_empty()).collect()
}

/// Read user-supplied compiler rows from compilers.conf.
/// Line format: NAME|EXT|PATH|CHECK_ARGS|COMPILE_ARGS   ('#' = comment)
pub fn load_conf(path: Option<&Path>) -> Vec<Tool> {
    let mut out = Vec::new();
    let candidates: Vec<PathBuf> = match path {
        Some(p) => vec![p.to_path_buf()],
        None => vec![
            env::var_os("RVSITE_COMPILERS").map(PathBuf::from).unwrap_or_default(),
            PathBuf::from("compilers.conf"),
            PathBuf::from("scripts/compilers.conf"),
        ],
    };
    for c in candidates {
        if c.as_os_str().is_empty() { continue; }
        let txt = match fs::read_to_string(&c) { Ok(x) => x, Err(_) => continue };
        for line in txt.lines() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') || l.starts_with("//") { continue; }
            let f: Vec<&str> = l.split('|').collect();
            if f.len() < 3 { continue; }
            let name = f[0].trim().to_string();
            let ext = { let mut e = f[1].trim().to_string(); if !e.starts_with('.') { e.insert(0,'.'); } e };
            let path = f[2].trim().to_string();
            let check = words(f.get(3).copied().unwrap_or(""));
            let compile = words(f.get(4).copied().unwrap_or(""));
            if name.is_empty() || path.is_empty() { continue; }
            out.push(Tool { name: name, ext: ext, path: path, check: check,
                compile: compile, from: format!("compilers.conf ({})", c.display()) });
        }
    }
    out
}

/// Built-in rows, as Tool values (path empty until resolved).
pub fn builtin_tools() -> Vec<Tool> {
    BUILTIN.iter().map(|&(n, e, _, c, b)| Tool {
        name: n.to_string(), ext: e.to_string(), path: String::new(),
        check: words(c), compile: words(b), from: "built-in".into(),
    }).collect()
}

fn env_for(name: &str, ext: &str) -> Vec<String> {
    let mut v = Vec::new();
    if let Ok(x) = env::var("RVSITE_TOOL") { if !x.is_empty() { v.push(x); } }
    match ext {
        ".c" | ".cpp" => { for k in ["RVSITE_CC","CC","RVSITE_CXX","CXX"].iter() {
            if let Ok(x) = env::var(k) { if !x.is_empty() { v.push(x); } } } }
        ".rs" => { for k in ["RVSITE_RUSTC","RUSTC"].iter() {
            if let Ok(x) = env::var(k) { if !x.is_empty() { v.push(x); } } } }
        ".py" => { for k in ["RVSITE_PYTHON","PYTHON","PYTHON3"].iter() {
            if let Ok(x) = env::var(k) { if !x.is_empty() { v.push(x); } } } }
        ".java"|".j" => { for k in ["RVSITE_JAVAC","JAVAC","JAVA_HOME"].iter() {
            if let Ok(x) = env::var(k) { if !x.is_empty() { v.push(x); } } } }
        ".asm" => { for k in ["RVSITE_NASM","NASM"].iter() {
            if let Ok(x) = env::var(k) { if !x.is_empty() { v.push(x); } } } }
        _ => {}
    }
    if let Ok(x) = env::var(format!("RVSITE_{}", name.to_ascii_uppercase())) {
        if !x.is_empty() { v.push(x); }
    }
    if v.is_empty() {
        for &(n, e, k, _, _) in BUILTIN {
            if n == name || e == ext {
                if let Ok(x) = env::var(k) { if !x.is_empty() { v.push(x); break; } }
            }
        }
    }
    v
}

/// Resolve an executable path from PATH without shelling out.
fn in_path(cmd: &str) -> Option<String> {
    if cmd.contains('/') { return if Path::new(cmd).is_file() { Some(cmd.into()) } else { None }; }
    let dirs = env::var_os("PATH")?;
    for d in env::split_paths(&dirs) {
        let p = d.join(cmd);
        if p.is_file() {
            #[cfg(unix)] {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(m) = fs::metadata(&p) {
                    if m.permissions().mode() & 0o111 == 0 { continue; }
                }
            }
            return Some(p.to_string_lossy().into_owned());
        }
    }
    None
}

const KNOWN_PATHS: &[&str] = &[
    "/usr/bin", "/usr/local/bin", "/bin", "/opt/homebrew/bin", "/opt/local/bin",
    "/usr/lib/llvm/bin", "/opt/yb/runtimes/python/3.12/bin",
    "/data/workspace/cross/usr/bin", "/data/workspace/rust/bin",
];

fn looks_like(cmd: &str, name: &str) -> bool {
    // "x86_64-w64-mingw32-gcc-10-posix" counts as a gcc-compatible tool.
    cmd == name || cmd.ends_with(&format!("-{}", name)) ||
        (name == "gcc" && cmd.contains("gcc")) || (name == "clang" && cmd.contains("clang")) ||
        (name == "rustc" && cmd.contains("rustc")) || cmd.starts_with(name)
}

/// Find a usable tool for `ext`. Returns the tool with an absolute path set.
pub fn find(ext: &str, forced: Option<&str>, conf: &[Tool]) -> Option<Tool> {
    // 0. explicit --tool / conf entry wins
    if let Some(p) = forced {
        let base = conf.iter().find(|t| t.ext == ext && (t.name == p || t.path == p)).cloned();
        let mut t = base.unwrap_or_else(|| Tool {
            name: Path::new(p).file_name().and_then(|x| x.to_str()).unwrap_or("custom").into(),
            ext: ext.into(), path: String::new(),
            check: words("-fsyntax-only"), compile: words("-c -o {out}.o"),
            from: "user-supplied path".into(),
        });
        if Path::new(p).is_file() { t.path = p.into(); t.from = "RVSITE_TOOL / --tool".into(); return Some(t); }
        if let Some(x) = in_path(p) { t.path = x; return Some(t); }
        return None;
    }
    // 1. user conf rows matching this suffix, in file order
    for t in conf {
        if t.ext != ext { continue; }
        let p = if Path::new(&t.path).is_file() { Some(t.path.clone()) } else { in_path(&t.path) };
        if let Some(x) = p {
            let mut z = t.clone(); z.path = x; z.from = format!("{} [custom args]", t.from);
            return Some(z);
        }
    }
    // 2. environment variables
    for v in env_for("", ext) {
        let cand = if Path::new(&v).is_file() { Some(v.clone()) } else { in_path(&v) };
        if let Some(x) = cand {
            let t = builtin_for(ext);
            let mut z = t; z.path = x; z.from = format!("environment variable ({}): {}", ext, v);
            return Some(z);
        }
    }
    // 3. PATH / known absolute dirs, in built-in preference order
    for t in builtin_tools().into_iter().filter(|t| t.ext == ext) {
        for v in env_for(&t.name, ext) {
            if let Some(x) = in_path(&v) {
                let mut z = t.clone(); z.path = x; z.from = "environment variable".into(); return Some(z);
            }
        }
        if let Some(x) = in_path(&t.name) {
            let mut z = t; z.path = x; z.from = "PATH".into(); return Some(z);
        }
        for d in KNOWN_PATHS {
            let p = Path::new(d).join(&t.name);
            if p.is_file() { let mut z = t.clone(); z.path = p.to_string_lossy().into_owned();
                z.from = "well-known location".into(); return Some(z); }
            if let Ok(rd) = fs::read_dir(d) {
                for e in rd.flatten() {
                    let n = e.file_name().to_string_lossy().into_owned();
                    if looks_like(&n, &t.name) {
                        let mut z = t.clone(); z.path = e.path().to_string_lossy().into_owned();
                        z.from = "well-known location (compatible name)".into(); return Some(z);
                    }
                }
            }
        }
    }
    // Fallback: a JRE/JDK without a standalone `javac` on PATH still carries
    // the compiler inside the jdk.compiler module.
    if ext == ".java" {
        if let Some(j) = in_path("java") {
            let mut t = builtin_for(".java");
            t.name = "javac-module".into();
            t.path = j;
            t.check = words("-m jdk.compiler/com.sun.tools.javac.Main -d {out}.classes");
            t.compile = t.check.clone();
            t.from = "JDK jdk.compiler module".into();
            return Some(t);
        }
    }
    None
}

fn builtin_for(ext: &str) -> Tool {
    builtin_tools().into_iter().find(|t| t.ext == ext).unwrap_or_else(|| Tool {
        name: "custom".into(), ext: ext.into(), path: String::new(),
        check: Vec::new(), compile: Vec::new(), from: "generic".into(),
    })
}

/// Step 4: ask the user for the absolute path. Returns None on non-interactive EOF.
pub fn ask_path(ext: &str) -> Option<String> {
    println!("rvsite: no compiler/interpreter found for {} sources.", ext);
    println!("        Enter its absolute path (other compilers work; arguments go to compilers.conf):");
    print!("        > ");
    let _ = io::stdout().flush();
    let mut line = String::new();
    match io::stdin().lock().read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => {
            let p = line.trim().trim_matches(|c| c=='"' || c=='\'').to_string();
            if p.is_empty() { return None; }
            if Path::new(&p).is_file() { Some(p) } else if let Some(x) = in_path(&p) { Some(x) }
            else { println!("rvsite: path does not exist: {}", p); None }
        }
    }
}

/// Persist a user tool (including the full argument collection) to conf.
pub fn save_conf(path: Option<&Path>, t: &Tool) -> io::Result<PathBuf> {
    let p = path.map(|x| x.to_path_buf()).unwrap_or_else(|| {
        env::var_os("RVSITE_COMPILERS").map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("compilers.conf"))
    });
    let mut txt = String::new();
    if p.exists() { txt = fs::read_to_string(&p).unwrap_or_default(); }
    if !txt.ends_with('\n') && !txt.is_empty() { txt.push('\n'); }
    txt.push_str(&format!("# added by rvsite: full argument collection for {}\n{}|{}|{}|{}|{}\n",
        t.name, t.name, t.ext, t.path, t.check.join(" "), t.compile.join(" ")));
    fs::write(&p, txt)?;
    Ok(p)
}

pub struct CheckResult {
    pub tool: Tool,
    pub ok: bool,
    pub cmdline: String,
    pub message: String,
}

/// Compile / syntax-check a generated source file with the argument collection.
pub fn check(src: &Path, ext: &str, forced: Option<&str>, conf: &[Tool],
             do_compile: bool) -> Result<CheckResult, String> {
    let t = match find(ext, forced, conf) {
        Some(x) => x,
        None => {
            let p = ask_path(ext).ok_or_else(|| format!(
                "No usable {} compiler: not found in env, PATH or common locations, and no interactive path.\
                 Use --tool <absolute-path>, or add name|{}|path|check-args|compile-args to compilers.conf", ext, ext))?;
            let mut z = builtin_for(ext);
            z.path = p; z.name = Path::new(&z.path).file_name().and_then(|x| x.to_str())
                .unwrap_or("custom").to_string();
            z.from = "user-entered absolute path".into();
            let f = save_conf(None, &z).map_err(|e| e.to_string())?;
            println!("rvsite: saved {} and its full argument set to {}", z.name, f.display());
            z
        }
    };
    let args = if do_compile && !t.compile.is_empty() { t.compile.clone() } else { t.check.clone() };
    let out = src.with_extension("rvsite_out");
    let subst = |a: &str| -> String {
        a.replace("{src}", &src.to_string_lossy())
         .replace("{out}", &out.to_string_lossy())
         .replace("{jar}", "jasmin.jar")
    };
    let argv: Vec<String> = args.iter().map(|a| subst(a)).collect();
    let mut cmdline = format!("{} {}", t.path, argv.join(" "));
    if !cmdline.contains(&src.to_string_lossy().into_owned()) {
        cmdline.push(' '); cmdline.push_str(&src.to_string_lossy());
    }
    let mut c = Command::new(&t.path);
    c.args(&argv);
    if !argv.iter().any(|a| a == &src.to_string_lossy()) { c.arg(src); }
    let cwd = src.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    c.current_dir(cwd);
    let r = c.output();
    match r {
        Ok(o) => {
            let mut msg = String::from_utf8_lossy(&o.stdout).into_owned();
            let e = String::from_utf8_lossy(&o.stderr).into_owned();
            if !e.is_empty() { if !msg.is_empty() { msg.push('\n'); } msg.push_str(&e); }
            Ok(CheckResult { tool: t, ok: o.status.success(), cmdline: cmdline,
                message: msg.chars().take(4000).collect() })
        }
        Err(e) => Err(format!("cannot start '{}': {}", t.path, e)),
    }
}

/// Print the whole argument collection (built-in + user conf).
pub fn list_tools(conf: &[Tool], out: &mut dyn Write) -> io::Result<()> {
    writeln!(out, "== Compiler / interpreter argument collection ==")?;
    writeln!(out, "{}", "-".repeat(64))?;
    writeln!(out, "  {:<12} {:<8} {:<44} {}", "name", "suffix", "check arguments", "compile arguments")?;
    for t in builtin_tools() {
        writeln!(out, "  {:<12} {:<8} {:<44} {}", t.name, t.ext,
            t.check.join(" "), t.compile.join(" "))?;
    }
    if !conf.is_empty() {
        writeln!(out)?;
        writeln!(out, "  -- user defined (compilers.conf, full arguments kept) --")?;
        for t in conf {
            writeln!(out, "  {:<12} {:<8} {:<44} {}  <= {}", t.name, t.ext,
                t.check.join(" "), t.compile.join(" "), t.path)?;
        }
    }
    writeln!(out)?;
    writeln!(out, "  custom format: name|suffix|absolute-path|check-args|compile-args")?;
    writeln!(out, "  placeholders: {{src}} source file  {{out}} output prefix")?;
    writeln!(out, "  lookup order: RVSITE_TOOL / --tool -> compilers.conf -> env -> PATH -> common paths -> interactive path")?;
    Ok(())
}
