#!/usr/bin/env python3
# ============================================================================
# make-samples.py -- build samples in-house to check every analysis pipeline of rvsite
#
#     python3 sample/make-samples.py [output dir]     # default <project root>/sample
#
# Uses only the Python standard library + compilers already on the machine (falls back to hand-built structures when one is missing),
# generating samples for the 18 Kinds in detect.rs, plus truncated / malformed samples for robustness testing.
# No network, no downloaded sample sets, and none of the analyzed samples are ever executed.
#
# Files are written by format into <output dir>/<group>/; MANIFEST.txt lists "relative path -> expected detection result" line by line.
# ============================================================================

import os
import shutil
import struct
import subprocess
import sys
import zipfile
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(ROOT, "sample")
os.makedirs(OUT, exist_ok=True)
manifest = []

# ---------------------------------------------------------------------------
# Grouping rules: one-to-one with the directory table in sample/samples_README.md; each file goes into exactly one group.
# malformed takes priority (truncated / malformed samples are grouped together).
# ---------------------------------------------------------------------------
def group_of(name):
    n = name.lower()
    if n.startswith("trunc-") or "bad" in n or n == "wasm-truncated.wasm":
        return "malformed"
    if n.startswith("raw-") or n in ("random.bin", "empty.bin"): return "raw"
    if n.endswith(".wasm"): return "wasm"
    if n.endswith((".dex", ".apk")): return "dex-apk"
    if n.endswith(".class"): return "class"
    if n.endswith(".luac"): return "luac"
    if n.endswith(".pyc"): return "pyc"
    if n.endswith(".obj"): return "coff-obj"
    if n.endswith(".a") and not n.startswith("trunc-"): return "ar"
    if n.endswith(".hex") or n == "dump.txt": return "intel-hex"
    if n.endswith((".sh", ".py")): return "shebang"
    if n == "frozen.exe": return "pyinstaller"
    if n.endswith((".zip", ".jar")): return "zip-jar"
    if n.startswith(("elf", "pe", "dos-mz", "macho")): return "native"
    return "native"



def w(name, data, expect):
    """Write one sample and register its expected detection result in the MANIFEST"""
    g = group_of(name)
    os.makedirs(os.path.join(OUT, g), exist_ok=True)
    p = os.path.join(OUT, g, name)
    with open(p, "wb") as f:
        f.write(data)
    manifest.append((g + "/" + name, expect))
    return p


def have(cmd):
    return shutil.which(cmd) is not None


def run(args, **kw):
    try:
        return subprocess.run(args, capture_output=True, timeout=60, **kw)
    except (OSError, subprocess.TimeoutExpired):
        return None


# ---------------------------------------------------------------------------
# 1. Native executables: compile real ones when a compiler exists, otherwise assemble structurally valid headers
# ---------------------------------------------------------------------------
def elf_header(bits=64, machine=62, endian="<", nsec=0, shoff=0, shentsize=64):
    """Minimal ELF header (+ optional section table) covering every e_machine ISA branch"""
    ident = b"\x7fELF" + bytes([2 if bits == 64 else 1, 1 if endian == "<" else 2, 1, 0]) + b"\0" * 8
    if bits == 64:
        ehsize, phentsize, phnum = 64, 56, 0
        hdr = struct.pack(endian + "HHIQQQIHHHHHH", 2, machine, 1, 0x400000, 0, shoff,
                          0, ehsize, phentsize, phnum, shentsize, nsec, 0)
    else:
        ehsize, phentsize, phnum = 52, 32, 0
        hdr = struct.pack(endian + "HHIIIIIHHHHHH", 2, machine, 1, 0x8048000, 0, shoff,
                          0, ehsize, phentsize, phnum, shentsize, nsec, 0)
    return ident + hdr


def section_header(bits=64, endian="<", name=1, typ=1, flags=6, addr=0x400000,
                   off=0x100, size=0x40, entsize=0):
    if bits == 64:
        return struct.pack(endian + "IIQQQQIIQQ", name, typ, flags, addr, off, size, 0, 0, 1, entsize)
    return struct.pack(endian + "IIIIIIIIII", name, typ, flags, addr, off, size, 0, 0, 1, entsize)


def make_elf():
    c = os.path.join(OUT, "_tiny.c")
    with open(c, "w") as f:
        f.write("int main(void){ return 42; }\n")
    exe = os.path.join(OUT, "_tiny_elf64")
    r = run(["gcc", "-O2", "-o", exe, c]) if have("gcc") else None
    if r and r.returncode == 0:
        w("elf64-gcc.bin", open(exe, "rb").read(), "ELF x86-64")
    else:
        w("elf64-gcc.bin", elf_header() + b"\0" * 512, "ELF x86-64")
    # 32-bit ELF (compile a real one if multilib is available, otherwise build a valid ELF32 header)
    exe32 = os.path.join(OUT, "_tiny_elf32")
    r = run(["gcc", "-m32", "-O2", "-o", exe32, c]) if have("gcc") else None
    if r and r.returncode == 0:
        w("elf32-i386.bin", open(exe32, "rb").read(), "ELF32 x86")
    else:
        d = elf_header(32, 3, "<", nsec=1, shoff=52, shentsize=40)
        d += section_header(32, "<", off=52 + 40, size=64)
        d += b"\0" * 64
        w("elf32-i386.bin", d, "ELF32 x86")
    # Full e_machine coverage: ARM / AArch64 / MIPS / RISC-V / PowerPC / IA64
    for name, m in [("arm", 40), ("aarch64", 183), ("mips", 8), ("riscv", 243),
                    ("ppc", 20), ("ia64", 50), ("loongarch", 258)]:
        w("elf64-" + name + ".bin", elf_header(64, m) + b"\0" * 256, "ELF e_machine=" + str(m))
    # Big-endian ELF32
    w("elf32-mips-be.bin", elf_header(32, 8, ">", nsec=1, shoff=52, shentsize=40) +
      section_header(32, ">", off=92, size=32) + b"\0" * 32, "ELF32 big-endian MIPS")


def make_pe():
    """PE32+ and PE32: MZ header + PE\0\0 + COFF header + optional header + one section"""
    def pe(machine=0x8664, magic=0x20B):
        e_lfanew = 0x80
        d = bytearray(b"\0" * 0x600)
        d[0:2] = b"MZ"
        struct.pack_into("<I", d, 0x3C, e_lfanew)
        d[e_lfanew:e_lfanew + 4] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", d, e_lfanew + 4, machine, 1, 0, 0, 0,
                        0xF0 if magic == 0x10B else 0xF0, 0x22 if magic == 0x20B else 0x102)
        opt = e_lfanew + 24
        struct.pack_into("<H", d, opt, magic)
        struct.pack_into("<I", d, opt + 16, 0x1000)          # AddressOfEntryPoint
        struct.pack_into("<I", d, opt + 20, 0x1000)          # BaseOfCode
        if magic == 0x20B:
            struct.pack_into("<Q", d, opt + 24, 0x140000000)  # ImageBase
            dd = opt + 112
        else:
            struct.pack_into("<I", d, opt + 28, 0x400000)
            dd = opt + 96
        struct.pack_into("<I", d, opt + 56 if magic == 0x20B else opt + 56, 0x2000)
        # Import table data directory (entry 1)
        struct.pack_into("<II", d, dd + 8, 0x2000, 0x28)
        sh = opt + (240 if magic == 0x20B else 224)
        d[sh:sh + 8] = b".text\0\0\0"
        struct.pack_into("<IIIIIIHHI", d, sh + 8, 0x100, 0x1000, 0x200, 0x200,
                         0, 0, 0, 0, 0x60000020)
        # Put a piece of x86-64 code in .text for -d / xrefs
        code = bytes.fromhex("4883ec28" "488b05" "00000000" "e8" "0b000000" "4883c428" "c3")
        d[0x200:0x200 + len(code)] = code
        return bytes(d)
    w("pe64-amd64.exe", pe(), "PE32+ x86-64")
    # PE with a real import table: RVA 0x1100 falls in .text's raw range (file offset 0x300),
    # so the static flow that finds an executable's other-file interfaces / APIs has something to find.
    d = bytearray(pe())
    opt = 0x80 + 24
    struct.pack_into("<I", d, opt + 108, 16)                 # NumberOfRvaAndSizes
    struct.pack_into("<II", d, opt + 112 + 8, 0x1100, 0x28)  # import directory RVA/size
    # descriptor (0x300) + all-zero terminator (0x314); tables start at 0x340 with no overlap
    struct.pack_into("<IIIII", d, 0x300, 0x1140, 0, 0, 0x1180, 0x1160)
    struct.pack_into("<QQQ", d, 0x340, 0x1190, 0x11a0, 0)    # ILT (0x340-0x358)
    struct.pack_into("<QQQ", d, 0x360, 0x1190, 0x11a0, 0)    # IAT (0x360-0x378)
    d[0x380:0x380+13] = b"KERNEL32.dll\0"
    d[0x390:0x390+15] = b"\0\0ExitProcess\0"
    d[0x3a0:0x3a0+16] = b"\0\0GetStdHandle\0"
    w("pe64-imports.exe", bytes(d), "PE32+ with KERNEL32 imports")
    w("pe32-i386.exe", pe(0x014C, 0x10B), "PE32 x86")
    w("pe64-arm64.exe", pe(0xAA64), "PE32+ ARM64")
    # Only MZ, no PE signature (DOS 16-bit path)
    d = bytearray(b"\0" * 128)
    d[0:2] = b"MZ"
    w("dos-mz.exe", bytes(d), "DOS MZ")
    # Compile a real PE with MinGW if available
    if have("x86_64-w64-mingw32-gcc"):
        c = os.path.join(OUT, "_tiny.c")
        exe = os.path.join(OUT, "_tiny.exe")
        r = run(["x86_64-w64-mingw32-gcc", "-O2", "-o", exe, c])
        if r and r.returncode == 0:
            w("pe64-mingw.exe", open(exe, "rb").read(), "PE32+ MinGW")


def make_real_world():
    """Real compiler output: PE64 compiled by MinGW (with CRT / COFF symbols / import table / various instructions).
     Regression on the same scenario the user tested, to ensure -D output C compiles directly with gcc."""
    c = os.path.join(OUT, "_real.c")
    exe = os.path.join(OUT, "_real.exe")
    src = """#include <stdio.h>
#include <string.h>
#include <stdlib.h>
static int cmp(const void *a, const void *b) { return *(const int*)a - *(const int*)b; }
int main(int argc, char **argv) {
    int v[8] = {7,3,9,1,5,2,8,4};
    qsort(v, 8, sizeof(int), cmp);
    char *s = malloc(64);
    strcpy(s, "rvsite-mingw-real-sample");
    printf("%s argc=%d sum=%d\\n", s, argc, v[0]+v[7]);
    free(s);
    return 0;
}
"""
    open(c, "w").write(src)
    fixed = "/data/workspace/cross/usr/bin/x86_64-w64-mingw32-gcc-10-posix"
    cc = fixed if os.path.isfile(fixed) else "x86_64-w64-mingw32-gcc"
    r = run([cc, "-O1", "-o", exe, c])
    if r and r.returncode == 0:
        w("pe64-mingw-real.exe", open(exe, "rb").read(), "PE32+ MinGW real C program (CRT + COFF symbols)")
    # Go-runtime-marked ELF: exercises the Go skeleton + main() path
    d = bytearray(elf_header(64, 0x3E) + b"\0" * 512)
    for i, b in enumerate(b"runtime.goexit runtime.main Go build ID: go1.21 linux/amd64"):
        d[64 + i] = b
    w("elf64-go-marked.bin", bytes(d), "ELF x86-64 with Go runtime markers")

def make_macho():
    """Mach-O 64/32 thin binaries and fat universal binaries"""
    def thin(cpu, bits=64, le=True):
        # Write magic byte by byte to avoid endianness ambiguity; pack the following fields in target byte order
        magic = {(64, True): "cffaedfe", (64, False): "feedfacf",
                 (32, True): "cefaedfe", (32, False): "feedface"}[(bits, le)]
        e = "<" if le else ">"
        rest = [cpu, 0, 2, 1, 72, 0]           # cputype, subtype, filetype, ncmds, sizeofcmds, flags
        if bits == 64:
            rest.append(0)                      # reserved
        hdr = bytes.fromhex(magic) + struct.pack(e + "i" * 2 + "I" * (len(rest) - 2), *rest)
        cmd = struct.pack(e + "II", 0x19, 72) + b"__TEXT".ljust(16, b"\0")
        cmd += struct.pack(e + "QQQQiiII", 0, 0x1000, 0, 0x1000, 7, 5, 0, 0)
        return hdr + cmd
    w("macho-x64.bin", thin(0x01000007), "Mach-O 64 x86-64")
    w("macho-arm64.bin", thin(0x0100000C), "Mach-O 64 ARM64")
    w("macho-x86.bin", thin(7, 32), "Mach-O 32 x86")
    w("macho-ppc-be.bin", thin(18, 32, False), "Mach-O 32 big-endian PPC")
    # fat: CAFEBABE + two architecture table entries pointing to thin Mach-O images at given offsets
    a = thin(0x01000007)
    b = thin(0x0100000C)
    off1, off2 = 0x1000, 0x2000
    fat = struct.pack(">II", 0xCAFEBABE, 2)
    fat += struct.pack(">IIIII", 0x01000007, 0, off1, len(a), 0)
    fat += struct.pack(">IIIII", 0x0100000C, 0, off2, len(b), 0)
    d = bytearray(off2 + len(b))
    d[0:len(fat)] = fat
    d[off1:off1 + len(a)] = a
    d[off2:off2 + len(b)] = b
    w("macho-fat.bin", bytes(d), "Mach-O universal (fat)")
    fat64 = struct.pack(">II", 0xCAFEBABF, 2)
    fat64 += struct.pack(">IIQQII", 0x0100000C, 0, off1, len(a), 0, 0)
    fat64 += struct.pack(">IIQQII", 0x01000007, 0, off2, len(b), 0, 0)
    d64 = bytearray(off2 + len(b))
    d64[0:len(fat64)] = fat64
    d64[off1:off1 + len(a)] = a
    d64[off2:off2 + len(b)] = b
    w("macho-fat64.bin", bytes(d64), "Mach-O universal (fat64)")


def make_coff():
    # COFF file header 20 bytes + 1 section header 40 bytes + .text content + symbol table
    body = bytes.fromhex("554889e5" "b82a000000" "5dc3")
    hdr = struct.pack("<HHIIIHH", 0x8664, 1, 0, 20 + 40, 4, 0, 0)
    sh = b".text\0\0\0" + struct.pack("<IIIIIIHHI", 0, 0, len(body),
                                      20 + 40 + len(body), 0, 0, 0, 0, 0x60000020)
    symoff = 20 + 40 + len(body)
    sym = b"main\0\0\0\0" + struct.pack("<IhHBB", 0, 2, 0, 0x20, 0)
    d = hdr + sh + body + sym + struct.pack("<I", 20)
    w("coff-x64.obj", d, "COFF object")
    w("coff-arm64.obj", struct.pack("<HHIIIHH", 0xAA64, 1, 0, 60, 4, 0, 0) + d[20:], "COFF object")


# ---------------------------------------------------------------------------
# 2. Bytecode / virtual machine formats
# ---------------------------------------------------------------------------
def make_class():
    """Hand-build a legal minimal Java class: the constant pool is walked by class_cp_end()"""
    cp = []
    cp.append(bytes([1]) + struct.pack(">H", 4) + b"Code")        # #1 Utf8
    cp.append(bytes([1]) + struct.pack(">H", 1) + b"A")           # #2 Utf8
    cp.append(bytes([7]) + struct.pack(">H", 2))                  # #3 Class -> #2
    cp.append(bytes([1]) + struct.pack(">H", 16) + b"java/lang/Object")  # #4 Utf8
    cp.append(bytes([7]) + struct.pack(">H", 4))                  # #5 Class -> #4
    cp.append(bytes([1]) + struct.pack(">H", 4) + b"main")        # #6 Utf8
    cp.append(bytes([1]) + struct.pack(">H", 22) + b"([Ljava/lang/String;)V")  # #7
    cp.append(bytes([1]) + struct.pack(">H", 10) + b"SourceFile")  # #8
    cp.append(bytes([1]) + struct.pack(">H", 6) + b"A.java")      # #9
    d = struct.pack(">IHH", 0xCAFEBABE, 0, 52) + struct.pack(">H", len(cp) + 1) + b"".join(cp)
    d += struct.pack(">HHH", 0x21, 3, 5)       # access_flags / this / super
    d += struct.pack(">H", 0)                  # interfaces
    d += struct.pack(">H", 0)                  # fields
    d += struct.pack(">H", 1)                  # methods
    d += struct.pack(">HHHH", 0x0009, 6, 7, 1)
    # Code attribute: name_idx(u2), length(u4), max_stack, max_locals, code_length,
    #            code, exception_table_length, attributes_count
    code = b"\xb1"                       # return
    attr = struct.pack(">HHI", 1, 1, 2) + struct.pack(">I", len(code)) + code
    attr += struct.pack(">HH", 0, 0)
    d += struct.pack(">HI", 1, len(attr)) + attr
    d += struct.pack(">H", 1) + struct.pack(">HIH", 8, 2, 9)
    w("Hello.class", d, "Java class")
    # A "CAFEBABE but structurally incomplete" sample to exercise cafebabe()'s degradation branch
    w("class-truncated.class", d[:16], "CAFEBABE")


def make_real_class():
    """A multi-method class really compiled by javac: branches, multiple returns, try/catch,
     field access and invokedynamic. The .java produced by -D must compile again with javac."""
    src_path = os.path.join(OUT, "_udp.java")
    java_src = """import java.util.*;
class UDPSample {
    static int counter;
    static String tag = "udp";
    static int add(int a, int b) {
        int c = a + b;
        if (c > 10) { return c; } else { return a - b; }
    }
    static void send(String host, int port) {
        try {
            byte[] buf = tag.getBytes();
            System.out.println("send " + host + ":" + port + " " + buf.length);
        } catch (Exception e) { System.out.println(e); }
        counter++;
    }
    static long loop(int n) {
        long s = 0;
        for (int i = 0; i < n; i++) { s += i * 2; if (s > 100) break; }
        return s;
    }
    public static void main(String[] args) {
        int x = add(3, 9);
        send("127.0.0.1", 9999);
        long y = loop(x);
        System.out.println("done " + x + " " + y + " " + tag);
    }
}
"""
    open(src_path, "w").write(java_src)
    gdir = os.path.join(OUT, group_of("UDPSample.class"))
    cls = os.path.join(gdir, "UDPSample.class")
    if os.path.exists(cls):
        os.remove(cls)
    if have("javac"):
        r = run(["javac", "-d", gdir, src_path])
    elif have("java"):
        r = run(["java", "-m", "jdk.compiler/com.sun.tools.javac.Main", "-d", gdir, src_path])
    else:
        r = None
    if r is not None and r.returncode == 0 and os.path.isfile(cls):
        w("UDPSample.class", open(cls, "rb").read(),
          "Java class (real javac output, multi-method)")

def make_wasm():
    def sec(sid, payload):
        return bytes([sid]) + leb(len(payload)) + payload
    def leb(n):
        out = bytearray()
        while True:
            b = n & 0x7F
            n >>= 7
            out.append(b | (0x80 if n else 0))
            if not n:
                return bytes(out)
    typ = sec(1, b"\x01\x60\x00\x00")                 # 1 function type () -> ()
    func = sec(3, b"\x01\x00")                         # 1 function, type 0
    exp = sec(7, b"\x01\x04main\x00\x00")              # export "main"
    body = b"\x00\x0b"                                 # locals=0, end
    code = sec(10, b"\x01" + leb(len(body)) + body)
    d = b"\0asm" + struct.pack("<I", 1) + typ + func + exp + code
    w("add.wasm", d, "WebAssembly module")
    w("wasm-truncated.wasm", d[:8], "WebAssembly module")


def make_dex():
    """Minimal DEX 035 header + string/type/proto/method ids + map_list"""
    d = bytearray(0x200)
    d[0:8] = b"dex\n035\0"
    # header: checksum(4), signature(20), file_size, header_size, endian_tag...
    struct.pack_into("<I", d, 32, len(d))
    struct.pack_into("<I", d, 36, 112)
    struct.pack_into("<I", d, 40, 0x12345678)  # endian_tag
    struct.pack_into("<I", d, 52, 0x100)       # map_off
    struct.pack_into("<I", d, 56, 1)           # string_ids_size
    struct.pack_into("<I", d, 60, 0x70)        # string_ids_off
    struct.pack_into("<I", d, 64, 1)           # type_ids_size
    struct.pack_into("<I", d, 68, 0x74)        # type_ids_off
    struct.pack_into("<I", d, 72, 1)           # proto_ids_size
    struct.pack_into("<I", d, 76, 0x78)        # proto_ids_off
    struct.pack_into("<I", d, 80, 0)           # field_ids_size
    struct.pack_into("<I", d, 84, 0)           # field_ids_off
    struct.pack_into("<I", d, 88, 1)           # method_ids_size
    struct.pack_into("<I", d, 92, 0x88)        # method_ids_off
    struct.pack_into("<I", d, 96, 0)       # class_defs_size
    struct.pack_into("<I", d, 100, 0)
    struct.pack_into("<I", d, 104, 0x100)
    struct.pack_into("<I", d, 108, 0x100)
    # string id -> string data "onCreate"
    struct.pack_into("<I", d, 0x70, 0x90)
    d[0x90:0x90 + 9] = b"\x08onCreate\0"
    struct.pack_into("<I", d, 0x74, 0)     # type_idx -> string 0
    # proto_ids (12 bytes): shorty_idx, return_type_idx, parameters_off
    struct.pack_into("<III", d, 0x78, 0, 0, 0)
    # method_ids (8 bytes): class_idx, proto_idx, name_idx
    struct.pack_into("<HHI", d, 0x88, 0, 0, 0)
    # map_list at 0x100
    struct.pack_into("<I", d, 0x100, 3)
    struct.pack_into("<HHII", d, 0x104, 0, 0, 1, 0)
    struct.pack_into("<HHII", d, 0x110, 1, 0, 1, 0x70)
    struct.pack_into("<HHII", d, 0x11C, 0x1000, 0, 1, 0x100)
    w("classes.dex", bytes(d), "Dalvik DEX")
    w("dex-040.dex", b"dex\n040\0" + bytes(d[8:]), "DEX 040")


def make_luac():
    # Lua 5.1 / 5.4 headers: ESC Lua + version + format + LUAC_DATA + sizes
    d = b"\x1bLua" + bytes([0x51, 0]) + b"\x19\x93\r\n\x1a\n"
    d += bytes([4, 4, 4, 8, 8]) + b"\0" * 24
    w("script.luac", d, "Lua bytecode (luac)")
    d54 = b"\x1bLua" + bytes([0x54, 0]) + b"\x19\x93\r\n\x1a\n"
    d54 += bytes([4, 8, 8]) + b"\0" * 32
    w("script54.luac", d54, "Lua 5.4 bytecode")


def make_pyc():
    # Prefer the local python's py_compile (real magic), otherwise hand-build a 3.11-style header
    src = os.path.join(OUT, "_tiny.py")
    with open(src, "w") as f:
        f.write("def greet(name):\n    return 'hi ' + name\n")
    r = run([sys.executable, "-m", "py_compile", src])
    cand = os.path.join(OUT, "__pycache__", "_tiny.cpython-" +
                        str(sys.version_info.major) + str(sys.version_info.minor) + ".pyc")
    if r and r.returncode == 0 and os.path.exists(cand):
        w("script.pyc", open(cand, "rb").read(), "Python bytecode (.pyc)")
    else:
        import importlib.util
        magic = importlib.util.MAGIC_NUMBER
        w("script.pyc", magic + b"\0" * 12 + b"\xe3" + b"\0" * 32, "Python bytecode (.pyc)")


def make_script():
    w("hello.sh", b"#!/bin/sh\necho 'hello from shebang'\n", "Shebang script")
    w("hello.py", b"#!/usr/bin/env python3\nprint('hi')\n", "Shebang script")


# ---------------------------------------------------------------------------
# 3. Containers: ZIP / JAR / APK / ar / PyInstaller
# ---------------------------------------------------------------------------
def make_containers():
    def sample(name):
        return open(os.path.join(OUT, group_of(name), name), "rb").read()
    dex = sample("classes.dex")
    cls = sample("Hello.class")
    wasm = sample("add.wasm")
    elf = sample("elf64-gcc.bin")

    def z(name, entries):
        gdir = os.path.join(OUT, group_of(name))
        os.makedirs(gdir, exist_ok=True)
        p = os.path.join(gdir, name)
        with zipfile.ZipFile(p, "w") as f:
            for n, data, method in entries:
                f.writestr(n, data, compress_type=method)
        return p

    z("plain.zip", [("readme.txt", b"hello zip\n", zipfile.ZIP_STORED),
                    ("data.bin", bytes(range(256)) * 2, zipfile.ZIP_DEFLATED)])
    manifest.append((group_of("plain.zip") + "/plain.zip", "ZIP archive"))
    z("app.jar", [("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\nMain-Class: Hello\n", zipfile.ZIP_STORED),
                  ("Hello.class", cls, zipfile.ZIP_DEFLATED)])
    manifest.append((group_of("app.jar") + "/app.jar", "JAR (Java archive)"))
    z("app.apk", [("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\0" * 64, zipfile.ZIP_STORED),
                  ("classes.dex", dex, zipfile.ZIP_DEFLATED),
                  ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n", zipfile.ZIP_STORED),
                  ("lib/armeabi-v7a/libnative.so", elf[:512], zipfile.ZIP_DEFLATED),
                  ("assets/add.wasm", wasm, zipfile.ZIP_STORED),
                  ("resources.arsc", b"\x02\x00\x0c\x00" + b"\0" * 60, zipfile.ZIP_STORED)])
    manifest.append((group_of("app.apk") + "/app.apk", "APK (Android package)"))
    # ar static library: use a real one if ar is available, otherwise hand-assemble a member
    os.makedirs(os.path.join(OUT, group_of("libhello.a")), exist_ok=True)
    lib = os.path.join(OUT, group_of("libhello.a"), "libhello.a")
    obj = os.path.join(OUT, group_of("coff-x64.obj"), "coff-x64.obj")
    made = False
    if have("ar"):
        r = run(["ar", "rcs", lib, obj])
        made = bool(r and r.returncode == 0 and os.path.getsize(lib) > 8)
    if not made:
        with open(lib, "wb") as f:
            f.write(b"!<arch>\n" +
                    b"a.out/           0           0     0     644     4         `\n" +
                    b"\xc3\xc3\xc3\xc3")
    w("libhello.a", open(lib, "rb").read(), "ar archive")
    # PyInstaller CArchive: cookie within the last 8 KiB of the file; TOC is described in pyi.rs
    w("frozen.exe", pyinstaller_cookie(b"PYZ-00.pyz"), "PyInstaller CArchive")


def pyz_archive():
    """A minimal PYZ that pyi.rs can really unpack: header + one zlib-compressed module + marshal TOC"""
    magic = b"\x33\x0d\x0d\x0a"             # arbitrary pyc magic
    body = zlib.compress(b"\xe3" + b"\0" * 20)
    head = b"PYZ\0" + magic + b"\0\0\0\0"   # TOC offset is filled in later
    off = len(head)
    data = head + body
    toc_off = len(data)
    # marshal: [ ('mymod', (kind=0, off, len)) ]
    def i32(n): return b"i" + struct.pack("<i", n)
    name = b"mymod"
    toc = b"[" + struct.pack("<I", 1)
    toc += b"(" + struct.pack("<I", 2)
    toc += b"z" + bytes([len(name)]) + name
    toc += b"(" + struct.pack("<I", 3) + i32(0) + i32(off) + i32(len(body))
    out = bytearray(data + toc)
    struct.pack_into(">I", out, 8, toc_off)
    return bytes(out)


def pyinstaller_cookie(unused):
    """Build a structurally valid PyInstaller CArchive: data + TOC + 88-byte cookie"""
    magic = b"MEI\014\013\012\013\016"
    inner = pyz_archive()
    # TOC entry: structlen(4), pos(4), csize(4), usize(4), cmpr(1), typecode(1), name
    name = b"PYZ-00.pyz\0"
    entry_len = 4 + 4 + 4 + 4 + 1 + 1 + len(name)
    toc = struct.pack("!IIII", entry_len, 0, len(inner), len(inner))
    toc += bytes([0, ord("z")]) + name
    pkg = len(inner) + len(toc) + 88
    # Cookie field order matches pyi::detect: pkg_len, toc_off, toc_len, pyvers
    cookie = magic + struct.pack("!IIII", pkg, len(inner), len(toc), 311)
    cookie += b"libpython3.11.so.1.0\0".ljust(64, b"\0")
    assert len(cookie) == 88, len(cookie)
    return inner + toc + cookie


# ---------------------------------------------------------------------------
# 4. Hex / raw data / malformed samples
# ---------------------------------------------------------------------------
def make_hexdata():
    code = bytes.fromhex("4883ec28" "488b05" "00000000" "e8" "0b000000" "4883c428" "c3")
    # Intel HEX
    lines = []
    for i in range(0, len(code), 8):
        chunk = code[i:i + 8]
        rec = bytes([len(chunk)]) + struct.pack(">H", 0x1000 + i) + b"\0" + chunk
        rec += bytes([(-sum(rec)) & 0xFF])
        lines.append(":" + rec.hex().upper())
    lines.append(":00000001FF")
    w("code.hex", ("\n".join(lines) + "\n").encode(), "Intel HEX records")
    # Hex text with comments and leading addresses
    txt = "; x86-64 prologue dump\n00001000: " + " ".join("%02X" % b for b in code[:8]) + "\n"
    txt += "00001008  " + code[8:].hex().upper() + "  // rest\n"
    w("dump.txt", txt.encode(), "hex text / dump")
    # Raw binaries: one each for x86-64 / ARM64 / JVM, for the -r ISA branches
    w("raw-x64.bin", code * 4, "raw (-r x64)")
    w("raw-arm64.bin", struct.pack("<III", 0xD503201F, 0x94000000, 0xD65F03C0) * 4, "raw (-r arm64)")
    w("raw-jvm.bin", bytes([0x2A, 0x2B, 0xB1, 0x00]) * 8, "raw (-r jvm)")


def make_malformed():
    w("empty.bin", b"", "empty / unrecognized")
    w("random.bin", bytes(range(256)), "unrecognized")
    for name in ["elf64-gcc.bin", "pe64-amd64.exe", "Hello.class", "app.apk", "classes.dex",
                 "add.wasm", "script.pyc", "libhello.a", "code.hex", "macho-x64.bin"]:
        p = os.path.join(OUT, group_of(name), name)
        if os.path.exists(p):
            d = open(p, "rb").read()
            trunc = max(1, len(d) // 3)
            w("trunc-" + name, d[:trunc], "truncated " + name)
    # ELF / PE with deliberately corrupted header fields
    d = bytearray(elf_header(64, 62, "<", nsec=0xFFFF, shoff=0xFFFFFFFF, shentsize=0xFFFF))
    d += b"\0" * 64
    w("elf-badfields.bin", bytes(d), "ELF with hostile fields")
    d = bytearray(open(os.path.join(OUT, group_of("pe64-amd64.exe"), "pe64-amd64.exe"), "rb").read())
    struct.pack_into("<I", d, 0x3C, 0x7FFFFFFF)
    w("pe-badoffset.exe", bytes(d), "PE with hostile e_lfanew")


def main():
    make_elf()
    make_pe()
    make_real_world()
    make_macho()
    make_coff()
    make_class()
    make_real_class()
    make_wasm()
    make_dex()
    make_luac()
    make_pyc()
    make_script()
    make_containers()
    make_hexdata()
    make_malformed()
    # Remove temporary files (scan both the root and every group directory)
    for d in [OUT] + [os.path.join(OUT, x) for x in os.listdir(OUT)
                      if os.path.isdir(os.path.join(OUT, x))]:
        if not os.path.isdir(d): continue
        for f in os.listdir(d):
            if f.startswith("_") or f == "__pycache__":
                p = os.path.join(d, f)
                if os.path.isdir(p): shutil.rmtree(p, ignore_errors=True)
                elif os.path.isfile(p): os.remove(p)
    # Also register the "compiled" samples under compiled/ in the manifest so MANIFEST covers every example.
    for sub, label in [("compiled/by-language", "compiled sample"),
                       ("compiled/by-platform", "compiled cross-target sample")]:
        d = os.path.join(OUT, *sub.split("/"))
        if not os.path.isdir(d): continue
        for n in sorted(os.listdir(d)):
            if os.path.isfile(os.path.join(d, n)):
                manifest.append((sub + "/" + n, label))
    with open(os.path.join(OUT, "MANIFEST.txt"), "w", encoding="utf-8") as f:
        f.write("# File -> expected detection result (auto-generated by sample/make-samples.py; paths relative to sample/)\n")
        for n, e in manifest:
            f.write("%s\t%s\n" % (n, e))
    print("[samples] %d samples -> %s" % (len(manifest), OUT))


if __name__ == "__main__":
    main()
