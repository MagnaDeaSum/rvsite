// args.rs -- long/short option parser with short-option clustering.
// No external crates: everything here is std only. English only.

use std::env;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

pub const VERSION: &str = "rvsite 1.1";

pub const HELP: &str = r#"rvsite 1.1 -- static triage + dynamic debugging and packet capture

Usage: rvsite [options] <FILE>

Static analysis (never runs the sample):
  rvsite app.exe                        format, ISA, language
  rvsite -d -o app.asm app.exe          NASM assembly listing
  nasm -f bin app.asm -o app2.exe       rebuild the original file byte for byte
  rvsite -v app.exe                     APIs, call graph, strings, data xrefs
  rvsite -d app.apk                     APK entry list + per-entry disassembly
  rvsite -C app.apk                     container contents only
  rvsite -d -o x.asm UDP.class          Java class -> byte-exact NASM db
  rvsite -J -d -o x.j UDP.class         Java class -> Jasmin syntax
  rvsite -r x86 -o code.asm dump.hex    hex data file as machine code
  rvsite -a -o report.txt app.exe       full report
  rvsite -e out frozen.exe              unpack PyInstaller
  rvsite -S -o out.rs app.exe           assembly -> source in the scanned language
  rvsite --fix-source out.whatever      repair a renamed source file's suffix
  rvsite -D -o app.c app.exe            decompile: machine code -> readable C
  rvsite -A app.exe                     dependent files / imported APIs / call graph
  rvsite -T app.c                       auto-find compiler and check the source
  rvsite --list-tools                   compiler / interpreter argument collection

Options (short options cluster, e.g. -xHl):
  -d, --disasm      disassembly / bytecode listing
  -S, --source      asm -> source (ONLY the language found by the scan)
      --fix-source  force the source file's suffix from its marker
  -D, --decompile   executable -> readable, compilable C
  -A, --api         dependent files / imported APIs / call graph
  -T, --test-source auto-find compiler and check the source
      --tool <PATH> force a compiler/interpreter absolute path
      --compile     full compile (with -T / -D)
      --list-tools  show the full argument collection
      --cross [T]   cross-compile a new source file (default: all targets)
  -v, --xrefs       APIs, call graph, string & data references
  -r, --raw [ISA]   hex / raw data as machine code (guess if omitted)
                    x86 x64 arm arm64 jvm dex wasm
  -C, --contents    APK/ZIP/JAR/ar entry listing
  -H, --header      file header
  -l, --lang        language / toolchain
  -x, --hex         full hex dump
  -a, --all         everything above
  -o, --output <F>  write to file
  -e, --extract <D> unpack PyInstaller
      --asm-only    executable segments only
  -J, --jasmin      Java class -> Jasmin (default: NASM db)
  -h, --help        this help
  -V, --version     version

Dynamic analysis (runs the target, does not run static samples):
  rvsite --gui [PORT]                              live HTML interface + proxy
  rvsite --capture [--pcap F] -- CMD [ARGS...]     trace a program, capture packets
  rvsite --capture-pid PID [--duration SEC]        attach to a running process
  rvsite --debug -- CMD [ARGS...]                  interactive debugger + tracing
  rvsite --debug-pid PID                          attach the debugger
  rvsite --proxy [PORT]                           standalone HTTP(S) proxy
  rvsite --dyn-report --link-static FILE [-o F]    static -A + runtime report
  rvsite --pcap-read FILE                          replay / dissect a pcap
  rvsite --explain -- CMD [ARGS...]                narrated run: every call + why

Narrated run (--explain; aliases --walkthrough / --narrate):
  rvsite --explain -- /bin/ls -la
  rvsite --explain --duration 5 --json ev.json -o story.txt -- CMD

Foreground orders (prefix :: ; change with --prefix S ; join with ';' ;
  give at startup with --cmd "..." , repeatable):
      INFORMATION
        ::help                  order list
        ::status                session / clipboard / file state
        ::summary               run overview
        ::stats                 observation statistics (real [NNN] events)
        ::calls [N]             call ranking with shares
        ::errors                failed (-errno) calls
        ::evidence              URLs / HTTP / modules / file artifacts
        ::tail [N]              numbered tail of the monitor log
        ::filter <KEYWORD>      log search
      COPY / FILES
        ::clip                  copy log to clipboard now
        ::clip on|off|all       auto-copy each line / copy full log
        ::log <F>               write numbered log to F once
        ::live <F>              append lines to F in real time
        ::unlive [F]            stop realtime writing
      CONTROL
        ::send <TEXT>           forward TEXT to program stdin
        ::echo on|off           foreground result block
        ::quiet on|off          merged-stream echo
        ::dbg <COMMAND>         debugger command (--debug)
        ::stop [TEXT]           clean exit (sends TEXT, default empty line)

Examples:
  rvsite --explain -- CMD
  rvsite --explain --cmd "live mon.txt; clip on" -- CMD
  rvsite --capture --monitor-log mon.txt --json ev.json -- CMD
  rvsite --debug --prefix '@@' -- CMD

Options (foreground / copy / file):
      --clip / --clipboard    auto-copy monitor log to clipboard
      --monitor-log <F>       realtime monitor log (alias --live)
      --copy-log <F>          realtime [TARGET]/[MONITOR] stream
      --target-log <F>        realtime target output (needs --plain)
      --cmd <TEXT>            startup order(s)
      --prefix <S>            order prefix (default ::)
      --echo                  keep the default result block
      --no-echo               suppress the result block
      --plain                 pipe target output; print merged stream

Capture / debug options:
      --pcap <F>        Wireshark-compatible libpcap file
      --json <F>        raw JSON event stream
      --link-static <F> join static -A scan with runtime hits
      --duration <SEC>  stop tracing after N seconds
      --no-proxy        do not inject proxy environment variables
      --quiet           do not echo events to the console
  -o, --output <F>      final narration / combined report

Three output kinds -- do not feed them to the wrong tool:
  [NASM]  x86/x86-64 images, -r hex/raw -> nasm -f bin
  [TEXT]  dex/apk/wasm/luac/container -> report only, NOT for nasm
  [BOTH]  Java class: -d = NASM db; -J = Jasmin (assemble with jasmin)
  [TEXT]  -v/-a/-H/-l/-x/-C -> read or grep
  [SRC]   -S -> source in the scanned language; suffix is forced correct

Formats: PE32/PE32+ - ELF32/64 - Mach-O/fat - Java class - WASM - DEX/APK -
         LUAC - PYC - COFF/OBJ - ar - Intel HEX/hex text - shebang -
         PyInstaller - ZIP/JAR - raw data (-r)
"#;


#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Static, Gui, Proxy, CaptureCmd, CapturePid, DebugCmd, DebugPid, DynReport, PcapRead,
    Explain,
}
impl Default for Mode { fn default() -> Mode { Mode::Static } }

#[derive(Default, Debug)]
pub struct Options {
    pub input: Option<PathBuf>,
    pub output: Option<PathBuf>,
    pub hex: bool,
    pub header: bool,
    pub lang: bool,
    pub disasm: bool,
    pub asm_only: bool,
    pub all: bool,
    pub xrefs: bool,
    pub raw: Option<String>,
    pub contents: bool,
    pub extract: Option<PathBuf>,
    pub help: bool,
    pub jasmin: bool,
    pub version: bool,
    pub source: bool,
    pub fix_source: bool,
    pub decompile: bool,
    pub api: bool,
    pub test_source: bool,
    pub tool: Option<String>,
    pub do_compile: bool,
    pub list_tools: bool,
    pub cross: Option<String>,
    // Dynamic options
    pub mode: Mode,
    pub command: Vec<String>,
    pub pid: u32,
    pub port: u16,
    pub link_static: Option<PathBuf>,
    pub pcap: Option<PathBuf>,
    pub json_out: Option<PathBuf>,
    pub events: Option<PathBuf>,
    pub duration: Option<u64>,
    pub quiet: bool,
    pub no_proxy: bool,
    // foreground / background monitor channel
    pub split: i8,                       // -1 = --plain capture mode
    pub copy_log: Option<PathBuf>,       // realtime merged [TARGET]/[MONITOR] text
    pub target_log: Option<PathBuf>,     // realtime captured target output
    pub monitor_log: Option<PathBuf>,    // realtime monitor log
    pub clip: bool,                      // auto-refresh system clipboard
    pub prefix: String,                  // foreground order prefix ("::")
    pub echo: bool,                      // echo command responses to stdout
    pub no_echo: bool,                   // suppress the foreground result block
    pub cmds: Vec<String>,               // --cmd startup orders
}

impl Options {
    fn no_analysis_switch(&self) -> bool {
        !self.hex && !self.header && !self.lang && !self.disasm
            && !self.xrefs && !self.contents && self.raw.is_none() && !self.all
            && !self.source && !self.fix_source && !self.decompile && !self.api
            && !self.test_source && !self.list_tools && self.cross.is_none()
    }
    pub fn want_header(&self) -> bool { self.all || self.header || self.no_analysis_switch() }
    pub fn want_lang(&self) -> bool { self.all || self.lang || self.no_analysis_switch() }
    pub fn want_hex(&self) -> bool { self.all || self.hex }
    pub fn want_disasm(&self) -> bool { self.all || self.disasm || self.raw.is_some() }
    pub fn want_xrefs(&self) -> bool { self.all || self.xrefs }
    pub fn want_contents(&self) -> bool { self.contents || self.all }
}

fn eq(a: &OsStr, b: &str) -> bool { a == OsStr::new(b) }

fn need_value(raw: &[OsString], i: &mut usize, opt: &str) -> Result<OsString, String> {
    *i += 1;
    if *i >= raw.len() { return Err(format!("option {} requires a value", opt)); }
    Ok(raw[*i].clone())
}

// ---------------------------------------------------------------------------
// Static parser (short-option clustering compatible with the original CLI)
// ---------------------------------------------------------------------------
fn cluster(t: &str, raw: &[OsString], i: &mut usize, o: &mut Options) -> Result<(), String> {
    let cs: Vec<char> = t[1..].chars().collect();
    let mut j = 0usize;
    while j < cs.len() {
        match cs[j] {
            'x' => o.hex = true,
            'H' => o.header = true,
            'l' => o.lang = true,
            'd' => o.disasm = true,
            'v' => o.xrefs = true,
            'C' => o.contents = true,
            'a' => o.all = true,
            'h' => o.help = true,
            'J' => o.jasmin = true,
            'S' => o.source = true,
            'D' => o.decompile = true,
            'A' => o.api = true,
            'T' => o.test_source = true,
            'V' => o.version = true,
            'o' => {
                let rest: String = cs[j + 1..].iter().collect();
                if !rest.is_empty() { o.output = Some(PathBuf::from(rest)); }
                else { o.output = Some(PathBuf::from(need_value(raw, i, "-o")?)); }
                return Ok(());
            }
            'r' => {
                let rest: String = cs[j + 1..].iter().collect();
                if !rest.is_empty() { o.raw = Some(rest); }
                else {
                    let nxt = raw.get(*i + 1).and_then(|x| x.to_str()).unwrap_or("");
                    let known = ["x86","x64","x86-64","x86-32","i386","amd64","arm",
                                 "arm32","arm64","aarch64","jvm","java","dex","wasm",
                                 "lua","pyc","mips","riscv","32","64"];
                    if known.contains(&nxt.to_ascii_lowercase().as_str()) {
                        *i += 1; o.raw = Some(nxt.to_string());
                    } else { o.raw = Some("auto".to_string()); }
                }
                return Ok(());
            }
            'e' => {
                let rest: String = cs[j + 1..].iter().collect();
                if !rest.is_empty() { o.extract = Some(PathBuf::from(rest)); }
                else { o.extract = Some(PathBuf::from(need_value(raw, i, "-e")?)); }
                return Ok(());
            }
            c => return Err(format!("unknown short option '-{}' (try --help)", c)),
        }
        j += 1;
    }
    Ok(())
}

fn long(t: &str, raw: &[OsString], i: &mut usize, o: &mut Options) -> Result<(), String> {
    let mut parts = t.splitn(2, '=');
    let name = parts.next().unwrap_or("");
    let inline = parts.next();
    match name {
        "--hex" => o.hex = true,
        "--header" => o.header = true,
        "--lang" => o.lang = true,
        "--disasm" | "--2asm" | "--diasm" => o.disasm = true,
        "--asm-only" => o.asm_only = true,
        "--jasmin" => o.jasmin = true,
        "--source" => o.source = true,
        "--fix-source" => o.fix_source = true,
        "--decompile" | "--decomp" => o.decompile = true,
        "--api" | "--interfaces" => o.api = true,
        "--test-source" => o.test_source = true,
        "--compile" => o.do_compile = true,
        "--list-tools" => o.list_tools = true,
        "--tool" => {
            o.tool = Some(match inline {
                Some(v) if !v.is_empty() => v.to_string(),
                _ => need_value(raw, i, "--tool")?.to_string_lossy().into_owned(),
            });
        }
        "--cross" => {
            o.cross = Some(match inline {
                Some(v) if !v.is_empty() => v.to_string(),
                _ => {
                    let nxt = raw.get(*i + 1).and_then(|x| x.to_str()).unwrap_or("");
                    let names = ["all","linux64","linux32","win64","macos-intel","macos-arm"];
                    if names.contains(&nxt) { *i += 1; nxt.to_string() } else { "all".to_string() }
                }
            });
        }
        "--xrefs" => o.xrefs = true,
        "--contents" => o.contents = true,
        "--raw" => {
            o.raw = Some(match inline {
                Some(v) if !v.is_empty() => v.to_string(),
                _ => {
                    let nxt = raw.get(*i + 1).and_then(|x| x.to_str()).unwrap_or("");
                    let known = ["x86","x64","x86-64","i386","amd64","arm","arm64",
                                 "aarch64","jvm","java","dex","wasm","mips","riscv"];
                    if known.contains(&nxt.to_ascii_lowercase().as_str()) {
                        *i += 1; nxt.to_string()
                    } else { "auto".to_string() }
                }
            });
        },
        "--all" => o.all = true,
        "--help" => o.help = true,
        "--version" => o.version = true,
        "--output" => {
            o.output = Some(match inline {
                Some(v) if !v.is_empty() => PathBuf::from(v),
                _ => PathBuf::from(need_value(raw, i, "--output")?),
            });
        }
        "--extract" | "--unpack" => {
            o.extract = Some(match inline {
                Some(v) if !v.is_empty() => PathBuf::from(v),
                _ => PathBuf::from(need_value(raw, i, "--extract")?),
            });
        }
        _ => return Err(format!("unknown option '{}' (try --help)", name)),
    }
    Ok(())
}

fn parse_static(raw: &[OsString]) -> Result<Options, String> {
    let mut o = Options::default();
    let mut i = 0usize;
    let mut end_of_opts = false;
    while i < raw.len() {
        let os = raw[i].as_os_str();
        if !end_of_opts && eq(os, "--") { end_of_opts = true; i += 1; continue; }
        match os.to_str() {
            Some(t) if !end_of_opts && t.starts_with("--") && t.len() > 2 => long(t, &raw, &mut i, &mut o)?,
            Some(t) if !end_of_opts && t.starts_with('-') && t.len() > 1 => cluster(t, &raw, &mut i, &mut o)?,
            _ => {
                if o.input.is_none() { o.input = Some(PathBuf::from(os)); }
                else { return Err("too many input files (exactly one <FILE> is accepted)".to_string()); }
            }
        }
        i += 1;
    }
    Ok(o)
}

// ---------------------------------------------------------------------------
// Dynamic parser: options before the target command, everything after it
// belongs to the target (including its own -flags).
// ---------------------------------------------------------------------------
fn mode_of(s: &str) -> Option<Mode> {
    match s {
        "--gui" | "--interface" => Some(Mode::Gui),
        "--proxy" => Some(Mode::Proxy),
        "--capture" | "--trace" => Some(Mode::CaptureCmd),
        "--capture-pid" | "--attach" => Some(Mode::CapturePid),
        "--debug" => Some(Mode::DebugCmd),
        "--debug-pid" => Some(Mode::DebugPid),
        "--dyn-report" => Some(Mode::DynReport),
        "--pcap-read" => Some(Mode::PcapRead),
        "--explain" | "--walkthrough" | "--narrate" => Some(Mode::Explain),
        _ => None,
    }
}

fn parse_dynamic(raw: &[OsString], at: usize, mode: Mode) -> Result<Options, String> {
    let mut o = Options::default();
    o.mode = mode;
    o.port = 17860;
    let mut i = at + 1;
    let mut cmd_start: Option<usize> = None;

    // For GUI/proxy/pid modes a leading numeric argument is the port / pid.
    if mode == Mode::Gui || mode == Mode::Proxy || mode == Mode::CapturePid || mode == Mode::DebugPid {
        if let Some(v) = raw.get(i).and_then(|x| x.to_str()).and_then(|x| x.parse::<u32>().ok()) {
            if mode == Mode::Gui || mode == Mode::Proxy { o.port = v.min(65535) as u16; }
            else { o.pid = v; }
            i += 1;
        }
    }
    while i < raw.len() {
        let t = raw[i].to_string_lossy().into_owned();
        if t == "--" { cmd_start = Some(i + 1); break; }
        if t == "-o" || t == "--output" {
            o.output = Some(PathBuf::from(need_value(raw, &mut i, &t)?));
            // need_value advanced i to the value
        } else if let Some(v) = t.strip_prefix("--output=") {
            o.output = Some(PathBuf::from(v));
        } else if t == "--pcap" || t == "--json" || t == "--link-static" || t == "--events" || t == "--duration" || t == "--port" || t == "--copy-log" || t == "--target-log" || t == "--monitor-log" || t == "--live" || t == "--cmd" || t == "--prefix" {
            let key = t.clone();
            let v = need_value(raw, &mut i, &key)?.to_string_lossy().into_owned();
            match key.as_str() {
                "--pcap" => o.pcap = Some(PathBuf::from(v)),
                "--json" => o.json_out = Some(PathBuf::from(v)),
                "--link-static" => o.link_static = Some(PathBuf::from(v)),
                "--events" => o.events = Some(PathBuf::from(v)),
                "--duration" => o.duration = v.parse::<u64>().ok(),
                "--port" => o.port = v.parse::<u16>().unwrap_or(17860),
                "--copy-log" => o.copy_log = Some(PathBuf::from(v)),
                "--target-log" => o.target_log = Some(PathBuf::from(v)),
                "--monitor-log" | "--live" => o.monitor_log = Some(PathBuf::from(v)),
                "--cmd" => o.cmds.push(v),
                "--prefix" => o.prefix = v,
                _ => {}
            }
        } else if t.starts_with("--pcap=") { o.pcap = Some(PathBuf::from(&t[7..])); }
        else if t.starts_with("--json=") { o.json_out = Some(PathBuf::from(&t[7..])); }
        else if t.starts_with("--link-static=") { o.link_static = Some(PathBuf::from(&t[14..])); }
        else if t.starts_with("--duration=") { o.duration = t[11..].parse().ok(); }
        else if t.starts_with("--port=") { o.port = t[7..].parse().unwrap_or(17860); }
        else if t.starts_with("--copy-log=") { o.copy_log = Some(PathBuf::from(&t[11..])); }
        else if t.starts_with("--target-log=") { o.target_log = Some(PathBuf::from(&t[13..])); }
        else if t.starts_with("--monitor-log=") { o.monitor_log = Some(PathBuf::from(&t[14..])); }
        else if t.starts_with("--live=") { o.monitor_log = Some(PathBuf::from(&t[7..])); }
        else if t.starts_with("--cmd=") { o.cmds.push(t[6..].to_string()); }
        else if t.starts_with("--prefix=") { o.prefix = t[9..].to_string(); }
        else if t == "--clip" || t == "--clipboard" { o.clip = true; }
        else if t == "--echo" { o.echo = true; }
        else if t == "--no-echo" { o.no_echo = true; }
        else if t == "--split" || t == "--explain-split" { o.split = 1; }
        else if t == "--plain" || t == "--explain-plain" { o.split = -1; }
        else if t == "--quiet" || t == "-q" { o.quiet = true; }
        else if t == "--no-proxy" { o.no_proxy = true; }
        else if t == "-h" || t == "--help" { o.help = true; }
        else if t.starts_with('-') {
            return Err(format!("unknown dynamic option '{}' (try --help)", t));
        } else {
            cmd_start = Some(i);
            break;
        }
        i += 1;
    }

    match mode {
        Mode::CaptureCmd | Mode::DebugCmd | Mode::Explain => {
            let st = cmd_start.ok_or_else(|| "missing target command after --capture / --debug / --explain".to_string())?;
            for x in &raw[st..] { o.command.push(x.to_string_lossy().into_owned()); }
            if o.command.is_empty() { return Err("missing target command".into()); }
        },
        Mode::CapturePid | Mode::DebugPid => {
            if o.pid == 0 {
                if let Some(st) = cmd_start {
                    o.pid = raw[st].to_string_lossy().parse::<u32>().unwrap_or(0);
                }
            }
            if o.pid == 0 { return Err("missing PID".into()); }
        },
        Mode::PcapRead => {
            if let Some(st) = cmd_start { o.input = Some(PathBuf::from(&raw[st])); }
            if o.input.is_none() { return Err("missing pcap file".into()); }
        },
        _ => {}
    }
    Ok(o)
}

/// Options whose next argv element is always a value, never a mode token.
fn takes_required_value(t: &str) -> bool {
    matches!(t,
        "-o" | "--output" | "--pcap" | "--json" | "--link-static" | "--events" |
        "--duration" | "--port" | "--copy-log" | "--target-log" | "--monitor-log" |
        "--live" | "--cmd" | "--prefix" | "-e" | "--extract" | "--tool")
}
/// Options whose value may be omitted; a following mode token wins.
fn takes_optional_value(t: &str) -> bool {
    matches!(t, "-r" | "--raw" | "--cross")
}

pub fn parse() -> Result<Options, String> {
    let raw: Vec<OsString> = env::args_os().skip(1).collect();
    let mut skip = false;
    for (i, x) in raw.iter().enumerate() {
        if skip { skip = false; continue; }
        if let Some(t) = x.to_str() {
            if t == "--" { break; }                 // everything after -- is the target command
            if takes_required_value(t) { skip = true; continue; }
            if takes_optional_value(t) {
                let next_is_mode = raw.get(i + 1).and_then(|v| v.to_str())
                    .and_then(mode_of).is_some();
                if !next_is_mode { skip = true; continue; }
            }
            if let Some(m) = mode_of(t) { return parse_dynamic(&raw, i, m); }
        }
    }
    parse_static(&raw)
}
