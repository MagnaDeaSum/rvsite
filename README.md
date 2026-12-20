# rvsite -- Static Triage with Live Domain-Aware Dynamic Analysis

**rvsite** is a zero-dependency, single-command-build reverse-engineering
instrument written in Rust with the standard library only: no cargo, no crates,
no external data files. It has two halves that share one evidence model:

1. **Static triage** -- read a binary or bytecode file and report its format,
   ISA, likely source language, imported APIs and dependent files, call graph,
   strings and data xrefs, container entries, and a byte-exact assembly listing
   that `nasm -f bin` can turn back into the original file. It can lift an
   executable into readable, compilable source, find a compiler to validate it,
   and cross-compile new binaries.
2. **Live analysis** -- run a program of your choosing under ptrace syscall
   interception and emit a stream of `Event` objects covering **network,
   hardware, I/O and nine more runtime domains**. The same events feed the
   text report, the JSON log, the libpcap export, the interactive debugger, the
   live HTML GUI, and the narrated `--explain` walkthrough.

Samples are only read, never executed -- the sole exception is the target
program you explicitly name after `--explain` (or another dynamic mode). Only
run programs you trust. All regular output is plain text; the GUI is an
offline HTML page served by rvsite itself.

```
rvsite app.exe                       format, ISA, language
rvsite -d -o app.asm app.exe         NASM assembly listing
nasm -f bin app.asm -o app2.exe      rebuild the original file byte for byte
rvsite -D -o app.c app.exe           decompile: machine code -> readable C
rvsite -A app.exe                    dependent files / imported APIs / call graph
rvsite -v app.exe                    xrefs, strings, data references
rvsite --explain -- /bin/echo hi     narrated run: every call + why
rvsite --capture --pcap net.pcap -- CMD   trace calls and capture packets
rvsite --gui                          live HTML interface + HTTP(S) proxy
```

Full copy-paste-ready commands are in `rvsite -h`.

---

## 1. Package Layout

```
rvsite/
├── README.md                 this file (overview, commands, design, build)
├── bin/                      delivered platform binaries + crossed-example/
├── src/                      mainline sources (static + dynamic + explain)
│   ├── args.rs               CLI parser, Mode enum, single English HELP text
│   ├── static pipeline       detect, headers, isa, language, disasm, xrefs,
│   │                         2asm*, decomp, source, container, pyi, crossbuild
│   ├── dynfacts.rs           domain knowledge: ~150 syscalls, ioctl/sockopt
│   │                         vocabulary, domain notes, hardware snapshot
│   ├── dynevent.rs           the shared Event model (incl. the domain tag)
│   ├── dyntrace.rs           ptrace syscall interception + debugger
│   ├── dynexplain.rs         narrated runs (--explain)
│   ├── dynfront.rs          foreground :: channel, monitor log sink, clipboard
│   ├── dynprobe.rs           measured process counters (Win32 FFI / procfs), file diff
│   ├── dynamic.rs            mode dispatch
│   ├── dynpcap.rs            libpcap read/write + protocol dissection
│   ├── dynproxy.rs           companion HTTP(S) proxy
│   ├── dynreport.rs          combined text report / static-vs-dynamic join
│   ├── dynsession.rs         live GUI session + event bus
│   └── dyn_gui.html          live HTML interface (Runtime domains pane)
├── src32/                    32-bit source copy (static-only, see README.txt)
├── sys32/                    32-bit CRT / linker helpers
├── scripts/                  per-platform build & cross-compile scripts
├── sample/                   full test case set (see samples_README.md)
└── MANIFEST-like lists       sample/MANIFEST.txt
```

`src/` is the authoritative source tree; `src32/` is a deliberately older,
static-only copy used for 32-bit targets (Linux x86 and Android ARMv7). The
dynamic modules exist only in `src/`. Documentation in this package is exactly
two files: `README.md` and `sample/samples_README.md` (renamed from
`sample/README.md` in this release).

---

## 2. Quick Start

```sh
# Mainline sources: compiled directly with rustc, no dependencies
cd rvsite
rustc --edition=2015 -O -o rvsite src/main.rs
./rvsite -h
./rvsite -a -o report.txt <sample file>
./rvsite --explain -- /bin/echo hi     # watch every call and its principle
```

Per-platform scripts live in `scripts/`; all outputs land in `bin/`:

```sh
sh scripts/build-linux64.sh
sh scripts/build.sh all           # cross-compile every target in the table
./bin/rvsite-linux64 sample/native/elf64-gcc.bin | head -30
```

On Windows, use the delivered `bin/rvsite-win64.exe` directly; no runtime
libraries need to be installed.

---

## 3. Static Command Reference

| Option | Effect |
|---|---|
| default | format / header / ISA / language triage report |
| `-d, --disasm` | assembly or bytecode listing |
| `-D, --decompile` | executable -> readable, compilable source |
| `-A, --api` | external file interfaces / imported APIs / call graph |
| `-v, --xrefs` | API surface, symbols, call graph, string & data xrefs |
| `-C, --contents` | APK / ZIP / JAR / ar entry listing |
| `-H` `-l` `-x` | header fields / language toolchain / full hex dump |
| `-a, --all` | everything above |
| `-S, --source` | assembly -> source in the detected language |
| `--fix-source` | restore a wrongly changed suffix from its marker |
| `-T, --test-source` | auto-detect a compiler and compile-check the source |
| `--tool <PATH>` | force an absolute compiler / interpreter path |
| `--compile` | with `-T`, do a full compile |
| `--list-tools` | print the full compiler argument collection |
| `-r, --raw [ISA]` | hex / raw data as machine code |
| `-e, --extract <D>` | unpack a PyInstaller CArchive |
| `-J, --jasmin` | Java class -> Jasmin syntax |
| `--asm-only` | executable segments only |
| `--cross [target] [source.rs] [-o dir]` | cross-compile a new source file |
| `-o, --output <F>` | write to file |
| `-h / -V` | help / version |

Short options cluster (e.g. `-xHl`); value options `-o/-e/-r` go at the end
of a cluster, e.g. `-xHlo out.txt`.

### Output kinds -- do not feed them to the wrong tool

| Kind | Source | Next tool |
|---|---|---|
| `[NASM]` | x86/x86-64 images, assembly from `-r` | `nasm -f bin` |
| `[LIST]` | WASM / DEX / APK / LUAC / containers | read-only report |
| `[BOTH]` | Java class: NASM `db` by default; `-J` gives Jasmin | `nasm` or `jasmin` |
| `[TEXT]` | `-v` / `-a` / `-H` / `-l` / `-x` / `-C`, dynamic reports | read or grep |
| `[SRC]` | `-S` / `-D` | matching compiler / interpreter |
| `[PCAP]` | `--pcap` from any live mode | Wireshark / `--pcap-read` |
| `[JSON]` | `--json` event stream | `--dyn-report --events`, GUI, scripts |

### Supported formats

PE32/PE32+ · ELF32/64 · Mach-O/fat · Java class · WASM · DEX/APK · LUAC ·
PYC · COFF/OBJ · ar · Intel HEX / hex text · shebang · PyInstaller CArchive ·
ZIP/JAR · raw data (`-r`). An unrecognized file prints `first bytes` and a
`-r <ISA>` hint and returns exit code 3 (expected degradation).

---

## 4. Live Dynamic Analysis

| Mode | Command |
|---|---|
| narrated run | `rvsite --explain -- CMD [ARGS...]` |
| trace / packets | `rvsite --capture [--pcap F] -- CMD` |
| attach | `rvsite --capture-pid PID` |
| debugger | `rvsite --debug -- CMD` / `rvsite --debug-pid PID` |
| live HTML | `rvsite --gui [PORT]` |
| proxy | `rvsite --proxy [PORT]` |
| joined report | `rvsite --dyn-report --link-static FILE [-o F]` |
| pcap replay | `rvsite --pcap-read FILE` |

```sh
rvsite --explain -- CMD
rvsite --explain --monitor-log mon.txt -- CMD
rvsite --explain --cmd "live mon.txt; clip on" -- CMD
rvsite --capture --pcap net.pcap --json ev.json -- CMD
rvsite --explain --plain -- CMD > merged.txt
```

### `::` orders

Prefix `::` (change with `--prefix S`); join with `;`; run at startup with
`--cmd "..."`. Order results go to the monitor log and to one marked,
selectable foreground block printed after a newline:

```
<<< rvsite monitor | order #3 ::stats | +2.9s | 36 lines >>>
| == Observation statistics ==
| ...
<<< end rvsite | select block to copy, ::clip, ::log F | ::help for more >>>
```

| Group | Order | Effect |
|---|---|---|
| info | `::help` | order list |
| info | `::status` / `::summary` | session state / run overview |
| info | `::stats` | observation statistics from real `[NNN]` events |
| info | `::calls [N]` | call ranking with counts and shares |
| info | `::errors` | failed (`-errno`) calls |
| info | `::evidence` | URLs / HTTP / modules / file artifacts / endpoints |
| info | `::tail [N]` / `::filter <KW>` | numbered tail / log search |
| copy | `::clip` / `::clip on\|off\|all` | copy now / auto / full |
| copy | `::log <F>` | write numbered log once |
| copy | `::live <F>` / `::unlive [F]` | start / stop realtime file writing |
| control | `::send <TEXT>` | forward TEXT to program stdin |
| control | `::echo on\|off` / `::quiet on\|off` | result block / merged stream |
| control | `::dbg <COMMAND>` | debugger command |
| control | `::stop [TEXT]` | clean exit, flushes pcap / json / -o |

```sh
# at the program's input prompt, while it keeps running:
::live C:\temp\mon.txt
::stats
::calls 10
::errors
::evidence
::clip
::log C:\temp\snapshot.txt
::stop
```

### Copy / file options

| Option | Effect |
|---|---|
| `--clip` / `--clipboard` | auto-copy monitor log to clipboard |
| `--monitor-log <F>` / `--live <F>` | realtime monitor log, flushed per line |
| `--copy-log <F>` | realtime `[TARGET]`/`[MONITOR]` stream |
| `--target-log <F>` | realtime target output (requires `--plain`) |
| `--cmd <TEXT>` | startup order(s), repeatable |
| `--prefix <S>` | order prefix (default `::`) |
| `--echo` / `--no-echo` | keep / suppress result block |
| `--plain` | pipe target output, print merged stream |
| `-o <F>` | final narration / combined report |
| `--pcap <F>` / `--json <F>` | libpcap / JSON event stream |
| `--link-static <F>` / `--events <F>` | static join / event log |
| `--duration <SEC>` / `--port <N>` | time limit / port |
| `--no-proxy` / `--quiet` | proxy injection off / quiet |

Notes: clipboard = Win32 `CF_UNICODETEXT` or OSC 52. `--clip` refreshes on new
lines; `::clip` copies on demand, `::clip all` copies the full log. `--plain`
pipes stdout/stderr (unterminated prompts appear immediately), stdin stays
owned by rvsite so `::` orders work. On an interactive console an empty read
never closes the target's stdin; EOF propagates only for pipes. Use `::stop`
(not Ctrl+C): the console broadcasts Ctrl+C to all attached processes; rvsite
isolates the child group on Windows and ignores the first Ctrl+C. Statistics
count `[NNN]` event lines only -- principle text and command results excluded.

---

## 5. Implementation Notes

**Constraints shape the design**: CRC32, DEFLATE, ZIP central directory,
Intel HEX, the x86 decoder, the marshal subset and the compiler argument table
are all in-project code that can be audited line by line. Memory reads go
through a bounds-safe reader; addresses are always `u64` and `usize` is used
only for indices and offsets, so a 32-bit host can analyze 64-bit images.

**Static pipeline**: `fs::read` once -> `detect::probe` -> `headers::report`
-> two independent evidence chains (`isa::identify`, `language::report`) ->
`disasm::image` -> dispatch by Kind -> `xrefs::report` -> `output::Sink`.

**Byte-exact reassembly**: `2asm.rs` emits the whole file byte by byte as `db`
in offset order, with disassembly only as comments; `--asm-only` narrows it to
executable segments. Decoder correctness therefore has an objective criterion.

**Live pipeline**: `dynamic.rs` dispatches the `Mode` from `args.rs`.
`dynfront.rs` owns the foreground `::` channel, the background monitor log,
clipboard and realtime files; `dyntrace.rs` does ptrace interception and the
debugger; `dynexplain.rs` writes the narrated log; `dynprobe.rs` measures
process counters where ptrace is unavailable; `dynfacts.rs` holds the domain
vocabulary. All backends emit `dynevent::Event` values; `dynpcap.rs` writes
valid libpcap frames and dissects HTTP/DNS/TLS; `dynproxy.rs` injects a
companion proxy; `dynsession.rs` serves `dyn_gui.html`; `dynreport.rs` joins
static `-A` facts with runtime hits. `dynfront.rs` keeps observation statistics
incrementally (`Snapshot::feed` on each `[NNN]` line), so `::stats` is O(1)
instead of rescanning the whole log; the merged stream is written live instead
of buffered in memory. No crate, data file or helper program.

**Toolchain and cross-compilation**: `toolchain.rs` maintains the argument
collection of 22 built-in compilers / interpreters; `crossbuild.rs` and
`scripts/build.sh` share the target table below. `--cross all` produces five
new binaries in one command.

### Delivered binaries and cross-compilation

| File | Rust target triple | Script |
|---|---|---|
| `bin/rvsite-linux64` | `x86_64-unknown-linux-gnu` | `build-linux64.sh` |
| `bin/rvsite-linux32` | `i686-unknown-linux-gnu` | `build-linux32.sh` (uses `src32/`, `sys32/`) |
| `bin/rvsite-win64.exe` | `x86_64-pc-windows-gnu` | `build-win64.ps1` / `build.sh win64` |
| `bin/rvsite-macos-intel` | `x86_64-apple-darwin` | `build-macos-intel.sh` |
| `bin/rvsite-macos-arm` | `aarch64-apple-darwin` | `build-macos-arm.sh` |
| (optional) `rvsite-android32` | `armv7-linux-androideabi` | `build-android32.sh` |

Cross-compiling = `rustc --target <triple>` + the matching `libstd` + the
matching linker (`x86_64-w64-mingw32-gcc` for Win64, rust-lld with `SDKROOT`
for macOS, the NDK clang for Android). `scripts/build.sh all` attempts all six
and reports which ones failed instead of silently skipping. Environment
variables: `RVSITE_RUSTC`, `RVSITE_LINKER`, `SDKROOT`, `ANDROID_NDK_HOME`,
`ANDROID_API`, `RVSITE_ROOT`. All five platform files are recognized in
reverse by the Linux build (`file` and its own header parser);
`bin/crossed-example/` holds five files generated live by `--cross all`.

`--explain` and the foreground/background channel are compiled from `src/`.
Rebuild any delivered binary from `src/` with the scripts above to pick up the
newest option set.

---

## 6. Strengths and Boundaries

**Strengths**: all Rust std code, fully auditable; single-command build; a
32-bit host can analyze 64-bit files; purely static reading for suspicious
samples; `-d` output rebuildable with `nasm -f bin`; nearly twenty format
families; foreground-only live analysis with a `::` command channel, clipboard and
realtime log files; one shared event model across capture, debugger, GUI,
report, pcap, JSON and narrated runs; plain-text output that can be
redirected and post-processed.

**Architectural gaps vs Ghidra / IDA / Binary Ninja / radare2 / jadx**:

- **Disassembly**: linear sweep, no code/data separation, CFG or structure
  recovery; one hand-written x86-64 decoder; ARM/ARM64/MIPS/RISC-V get hints.
- **Decompilation**: `-D` is statement lifting, not pseudo-C (no IR, types,
  calling conventions or library signatures).
- **Header parsing**: field level; relocations, exports, exception tables,
  debug info, TLS and resources are not parsed.
- **Containers / bytecode**: DEX/APK are entry lists + bytecode listings; ZIP
  supports only stored / deflate; PyInstaller only unpacks the CArchive.
- **Xref precision**: only direct `call`s and RIP-relative operands.
- **Observation, not patching**: static reports are one-shot; live modes never
  inject code, hook functions, set hooks or modify the target. No plugin
  ecosystem, no persistent database.
- **Scale limits**: 20000 symbol/section/method ids, 50000 instructions of
  hex disassembly, 64 MiB DEFLATE inflation, most lists truncated to 40-120
  lines, narration capped at 20000 calls.
- **Platform**: full syscall interception needs Linux x86-64 ptrace; other
  platforms get measured process-level counters and module/file evidence, not
  per-call arguments. `src32/` is static-only. Clipboard needs a Win32 console
  or an OSC-52-capable terminal.

**Good for**: fast static first-pass triage; recording format / ISA /
toolchain / API surface in CI; auditable offline cross-compilable tooling;
recording a program's live behaviour into copyable logs.
**Not good for**: program-logic recovery, data-structure reconstruction,
pseudo-code, vulnerability research, unpacking, full interactive debugging,
binary diff, bulk automated analysis, ARM/MIPS/RISC-V semantics.

> One-line positioning: **rvsite is a readable, portable, verifiable triage
> instrument with a teaching-grade live-analysis lens, not a decompilation
> workstation.**

---

## 7. Regression

All test cases are in `sample/`; see **`sample/samples_README.md`**:

```sh
sh sample/test-all.sh ./bin/rvsite-linux64         # 75 files x switch groups
sh sample/test-all.sh ./bin/rvsite-linux64 full    # also -T compile checks
python3 sample/test-deep.py ./bin/rvsite-linux64   # source / suffix / nasm
python3 sample/make-samples.py                     # rebuild 61 format samples
python3 sample/compiled/build.py                   # rebuild compiled samples
```

On Windows use `sample\test-all.ps1` or `sample\test-all.bat`. Static
self-check: 75 samples x multiple switch groups (724 runs), plus 332 deep
closed-loop runs, 0 crashes and 0 errors. `sample/MANIFEST.txt` lists the
expected detection result of every file. Narrated runs are a separate,
explicitly requested execution and are not part of the automated sample
sweep -- the static regression never executes any sample.
