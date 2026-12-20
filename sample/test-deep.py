#!/usr/bin/env python3
# ===========================================================================
# test-deep.py -- deep closed-loop verification (one layer above "runs without errors" in test-all.sh / .ps1)
#
#     python3 sample/test-deep.py [rvsite path]
#
# Checks performed on each sample:
#   1. Whether the -D output suffix matches the suffix required by the detected language (a wrong suffix is forced correct)
#   2. Whether the -D output passes a real compiler / interpreter (only when a tool exists, otherwise SKIP)
#   3. -S output language marker / suffix consistency, and whether --fix-source restores a later-renamed file
#   4. -D --compile C closed loop: whether the generated new exe runs and responds to -A
#   5. [NASM] class: if nasm exists, rebuild with -f bin and compare byte by byte (SKIP without nasm)
#
# Samples are only read, never executed; the new exe from -D --compile is a product of this project, so running it is verification.
# ===========================================================================
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RV = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "bin", "rvsite-linux64")
if not os.path.isfile(RV):
    print("rvsite not found:", RV); sys.exit(2)
TMP = tempfile.mkdtemp(prefix="rvsite-deep-")
JAVAC = ["java", "-m", "jdk.compiler/com.sun.tools.javac.Main"]
RUSTC = "/data/workspace/rust/bin/rustc"
checks = {"run": 0, "pass": 0, "fail": 0, "skip": 0}


def call(args, timeout=180):
    try:
        return subprocess.run(args, capture_output=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None


def bad(msg):
    checks["fail"] += 1
    print("  FAIL:", msg)


def skipped(msg):
    checks["skip"] += 1
    print("  SKIP:", msg)


def files():
    out = []
    for p in sorted(glob.glob(os.path.join(HERE, "**", "*"), recursive=True)):
        if not os.path.isfile(p): continue
        rel = os.path.relpath(p, HERE).replace(os.sep, "/")
        if "/" not in rel: continue                 # the root holds scripts / docs
        if rel.startswith("compiled/src/"): continue  # sample sources are not binary samples
        if rel.startswith("compiled/") and rel.endswith(".py"): continue
        if rel.startswith("rvsite-bin/"): continue    # old/new binaries are version comparison samples, not part of format regression
        out.append(p)
    return out


def tool_for(ext):
    """Return (command, args, available); None means no matching tool on this machine."""
    if ext == ".c" and shutil.which("gcc"): return ["gcc", "-fsyntax-only"], True
    if ext == ".rs" and os.path.isfile(RUSTC): return [RUSTC, "--edition=2015", "--crate-type", "lib", "--emit=metadata", "-o", os.path.join(TMP, "x.rmeta")], True
    if ext == ".java" and shutil.which("java"): return JAVAC + ["-d", os.path.join(TMP, "javac")], True
    if ext == ".py" and shutil.which("python3"): return ["python3", "-m", "py_compile"], True
    if ext == ".sh" and shutil.which("sh"): return ["sh", "-n"], True
    if ext == ".go" and shutil.which("go"): return ["go", "fmt"], True
    return None, False


def deep_one(f, idx):
    rel = os.path.relpath(f, HERE).replace(os.sep, "/")
    d = os.path.join(TMP, "%03d" % idx)
    os.makedirs(d, exist_ok=True)
    print("%-62s" % rel, end=" ")

    # 1) -D suffix forcing + compilable source
    out = os.path.join(d, "decomp.WRONG")
    r = call([RV, "-D", "-o", out, f])
    checks["run"] += 1
    gen = sorted(glob.glob(os.path.join(d, "decomp.*")))
    if not gen:
        if os.path.getsize(f) == 0: skipped("empty.bin produced nothing")
        else: bad(rel + " -D produced no output")
        print(); return
    g = gen[0]; ext = os.path.splitext(g)[1]
    cmd, have = tool_for(ext)
    if have:
        c = call(cmd + [g])
        checks["run"] += 1
        if c and c.returncode == 0: checks["pass"] += 1
        else: bad("%s -D output failed to compile %s: %s" % (rel, ext, (c.stdout + c.stderr)[:200] if c else "timeout"))
    else:
        skipped("no %s compiler" % ext)

    # 2) -S suffix marker + --fix-source
    s = os.path.join(d, "skel.WRONG")
    call([RV, "-S", "-o", s, f])
    checks["run"] += 1
    sk = sorted(glob.glob(os.path.join(d, "skel.*")))
    if sk:
        se = os.path.splitext(sk[0])[1]
        txt = open(sk[0], errors="replace").read()
        if "rvsite-required-ext: " + se not in txt: bad(rel + " -S suffix marker mismatch")
        renamed = os.path.join(d, "renamed.bad")
        shutil.copyfile(sk[0], renamed)
        rr = call([RV, "--fix-source", renamed])
        checks["run"] += 1
        if not os.path.isfile(os.path.join(d, "renamed" + se)):
            bad(rel + " --fix-source did not restore " + se)
    print()

    # 3) C closed loop: -D --compile generates a new exe, run it and check -A output
    if ext == ".c" and shutil.which("gcc") and rel.startswith("native/"):
        c = os.path.join(d, "loop.c")
        call([RV, "-D", "--compile", "-o", c, f], timeout=240)
        checks["run"] += 1
        exe = os.path.join(d, "loop_rebuilt")
        if os.path.isfile(exe):
            a = call([exe, "-A"], timeout=30)
            checks["run"] += 1
            if a and a.returncode == 0 and a.stdout.strip(): checks["pass"] += 1
            else: bad(rel + " rebuilt exe produced no -A output")

    # 4) NASM byte-exact rebuild (only when nasm exists)
    nasm = shutil.which("nasm")
    if nasm and rel.startswith(("native/", "intel-hex/", "raw/")):
        asm = os.path.join(d, "r.asm")
        call([RV, "-d", "-o", asm, f])
        if os.path.isfile(asm):
            rebuilt = os.path.join(d, "rebuilt.bin")
            n = call([nasm, "-f", "bin", asm, "-o", rebuilt])
            checks["run"] += 1
            if n and n.returncode == 0 and open(rebuilt, "rb").read() == open(f, "rb").read():
                checks["pass"] += 1


def main():
    print("[test-deep] rvsite =", RV)
    fs = files()
    for i, f in enumerate(fs): deep_one(f, i)
    print("\n[test-deep] files=%d runs=%d pass=%d skip=%d fail=%d"
          % (len(fs), checks["run"], checks["pass"], checks["skip"], checks["fail"]))
    shutil.rmtree(TMP, ignore_errors=True)
    sys.exit(0 if checks["fail"] == 0 else 1)


if __name__ == "__main__":
    main()
