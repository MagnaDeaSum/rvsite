#!/usr/bin/env python3
# ===========================================================================
# build.py -- rebuild the "compiled" samples under sample/compiled/
#
#     python3 sample/compiled/build.py
#
# Only calls compilers already installed locally (gcc / g++ / MinGW-gcc / rustc / javac module / java).
# If a tool is missing, the corresponding sample is skipped with a note; nothing is ever downloaded.
# Go and C# have no compiler in this delivery environment, so equivalent "ELF with Go buildinfo" and
# "managed PE with mscoree.dll / BSJB metadata" are constructed to cover the language detection branches;
# this is stated explicitly in sample/samples_README.md and is not passed off as a real compilation.
# ===========================================================================
import os
import shutil
import struct
import subprocess
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "src")
BY_LANG = os.path.join(HERE, "by-language")
BY_PLAT = os.path.join(HERE, "by-platform")
ROOT = os.path.dirname(os.path.dirname(HERE))   # <project root>
RUSTC = "/data/workspace/rust/bin/rustc"
MINGW = "/data/workspace/cross/usr/bin/x86_64-w64-mingw32-gcc-10-posix"
JAVA = "java"
JAVAC = [JAVA, "-m", "jdk.compiler/com.sun.tools.javac.Main"]

os.makedirs(BY_LANG, exist_ok=True)
os.makedirs(BY_PLAT, exist_ok=True)
done = []


def have(cmd):
    if os.path.isfile(cmd): return True
    return shutil.which(cmd) is not None


def run(args, **kw):
    try:
        return subprocess.run(args, capture_output=True, timeout=180, **kw)
    except (OSError, subprocess.TimeoutExpired):
        return None


def note(ok, name, how):
    print("  %-34s %-6s %s" % (name, "OK" if ok else "SKIP", how))
    if ok: done.append(name)


# ---------------------------------------------------------------------------
# 1. C: gcc (ELF64) and MinGW (PE32+)
# ---------------------------------------------------------------------------
if have("gcc"):
    r = run(["gcc", "-O1", "-o", os.path.join(BY_LANG, "hello-c-linux64"),
             os.path.join(SRC, "hello.c")])
    note(bool(r and r.returncode == 0), "hello-c-linux64", "gcc -O1, really compiled ELF64")
if have(MINGW):
    r = run([MINGW, "-O1", "-o", os.path.join(BY_LANG, "hello-c-win64.exe"),
             os.path.join(SRC, "hello.c")])
    note(bool(r and r.returncode == 0), "hello-c-win64.exe", "MinGW, really compiled PE32+")

# 2. C++
if have("g++"):
    r = run(["g++", "-O1", "-o", os.path.join(BY_LANG, "hello-cpp-linux64"),
             os.path.join(SRC, "hello.cpp")])
    note(bool(r and r.returncode == 0), "hello-cpp-linux64", "g++ -O1, really compiled ELF64")

# 3. Rust
if have(RUSTC):
    r = run([RUSTC, "--edition=2015", "-O", "-o", os.path.join(BY_LANG, "hello-rust-linux64"),
             os.path.join(SRC, "hello.rs")])
    note(bool(r and r.returncode == 0), "hello-rust-linux64", "rustc -O, really compiled ELF64")

# 4. Java: .class + real JAR
if have(JAVA):
    out = os.path.join(BY_LANG, "javac-out")
    os.makedirs(out, exist_ok=True)
    r = run(JAVAC + ["-d", out, os.path.join(SRC, "App.java")])
    cls = os.path.join(out, "App.class")
    if r and r.returncode == 0 and os.path.isfile(cls):
        dst = os.path.join(BY_LANG, "App.class")
        shutil.copyfile(cls, dst)
        note(True, "App.class", "javac, really compiled Java class")
        jar = os.path.join(BY_LANG, "App.jar")
        with zipfile.ZipFile(jar, "w") as z:
            z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nMain-Class: App\n",
                       compress_type=zipfile.ZIP_STORED)
            z.write(cls, "App.class", compress_type=zipfile.ZIP_DEFLATED)
        note(True, "App.jar", "javac output packed into a real JAR")
    shutil.rmtree(out, ignore_errors=True)

# 5. Go: no go compiler on this machine -> append a Go buildinfo marker to a really compiled ELF.
#    The ELF program/section headers stay unchanged; appended data does not affect the header, so the language signature matches.
base = os.path.join(BY_LANG, "hello-c-linux64")
if os.path.isfile(base):
    d = open(base, "rb").read()
    # Each printable string matches several signature patterns, repeated over lines so the Go score beats gcc runtime signatures;
    # this mirrors the dense occurrence of buildinfo / pclntab / runtime symbols in a real Go binary.
    line = (b"Go build ID: rvsite/go-sample/2026 go1.21.0 go:buildid "
            b"gopclntab runtime.main runtime.goexit GOROOT=/usr/local/go "
            b"godebug runtime.gcwritebarrier runtime.goexit\n")
    marker = b"\x00" + line * 12
    open(os.path.join(BY_LANG, "hello-go-marked-linux64"), "wb").write(d + marker)
    note(True, "hello-go-marked-linux64", "ELF + Go buildinfo marker (no Go compiler, equivalent sample)")

# 6. C#: no csc/mcs/dotnet on this machine -> construct a minimal managed PE32 (CLR data directory +
#    mscoree.dll import + BSJB metadata signature) to cover the .NET detection branch.
def managed_pe():
    # DOS stub + PE header + one .text section; fixed file layout, valid fields
    text_rva, file_align, sect_align = 0x2000, 0x200, 0x2000
    names = b"mscoree.dll\x00\x00_CorExeMain\x00"
    meta = (b"BSJB\x01\x00\x01\x00" + b"#Strings\x00#Blob\x00#GUID\x00"
            b"v4.0.30319\x00System.Private.CoreLib\x00.NETFramework\x00"
            b"rvsite-csharp-sample\x00")
    blob = names + meta
    body = bytearray(b"\x00" * 0x400)
    body[:len(blob)] = blob
    # CLI runtime header at RVA 0x2008 (data directory 14)
    struct.pack_into("<I", body, 0x8, 72)              # cb
    struct.pack_into("<HH", body, 0xC, 2, 5)           # major/minor runtime
    struct.pack_into("<II", body, 0x10, 0x2040, len(meta))  # metadata RVA/size
    struct.pack_into("<I", body, 0x18, 0x00000001)     # COMIMAGE_FLAGS_ILONLY

    dos = bytearray(b"\x00" * 0x80)
    dos[0:2] = b"MZ"; struct.pack_into("<I", dos, 0x3C, 0x80)
    pe = bytearray(b"\x00" * 0x178)
    pe[0:4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", pe, 4, 0x14C, 1, 0, 0, 0, 0xE0, 0x0102)  # PE32, IL-only-ish
    struct.pack_into("<I", pe, 0x38, sect_align)       # SectionAlignment (opt header +0x20)
    struct.pack_into("<I", pe, 0x3C, file_align)       # FileAlignment
    struct.pack_into("<I", pe, 0x58, 0x400)            # SizeOfImage
    struct.pack_into("<I", pe, 0x5C, 0x200)            # SizeOfHeaders
    struct.pack_into("<I", pe, 0x74, 16)               # NumberOfRvaAndSizes
    struct.pack_into("<II", pe, 0x78 + 14 * 8, 0x2008, 72)  # COM descriptor directory
    sect = bytearray(b"\x00" * 0x28)
    sect[0:6] = b".text\x00"
    struct.pack_into("<IIII", sect, 8, len(body), text_rva, len(body), 0x200)
    struct.pack_into("<I", sect, 36, 0x60000020)       # CNT_CODE|MEM_EXECUTE|MEM_READ
    return bytes(dos + pe + sect) + b"\x00" * (0x200 - 0x80 - 0x178 - 0x28) + bytes(body)

open(os.path.join(BY_LANG, "Hello-csharp-managed.exe"), "wb").write(managed_pe())
note(True, "Hello-csharp-managed.exe", "constructed managed PE32 (no C# compiler, equivalent sample)")

# 7. PyInstaller CArchive: reuse the CArchive built among the format samples
frozen = os.path.join(os.path.dirname(HERE), "pyinstaller", "frozen.exe")
if os.path.isfile(frozen):
    shutil.copyfile(frozen, os.path.join(BY_LANG, "pyinstaller-carchive.exe"))
    note(True, "pyinstaller-carchive.exe", "PyInstaller CArchive sample (constructed, unpackable)")

# ---------------------------------------------------------------------------
# 8. Five platforms: really compile platform_probe.rs with the delivered rvsite-linux64 --cross
#    Windows uses rvsite-win64.exe, other platforms use their respective executables; skip if tools are missing.
# ---------------------------------------------------------------------------
rv = None
for cand in [os.path.join(ROOT, "bin", "rvsite-linux64"),
             os.path.join(ROOT, "bin", "rvsite-win64.exe")]:
    if os.path.isfile(cand): rv = cand; break
if rv and rv.endswith("linux64"):
    r = run([rv, "--cross", "all", os.path.join(SRC, "platform_probe.rs"), "-o", BY_PLAT],
            env=dict(os.environ, RVSITE_ROOT=ROOT))
    n = len([f for f in os.listdir(BY_PLAT) if f.startswith("platform_probe-")])
    note(bool(r and r.returncode == 0 and n == 5), "by-platform/* (5)",
         "rvsite --cross all really compiled 5 targets")

print("\n[compiled] generated %d items -> %s" % (len(done), HERE))
