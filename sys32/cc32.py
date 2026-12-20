#!/usr/bin/env python3
import sys, subprocess
import os
L=os.environ.get('RVSITE_SYS32',os.path.dirname(os.path.abspath(__file__)))
C=os.environ.get('RVSITE_CROSS',os.path.normpath(os.path.join(L,'..','..','cross')))
LLD=os.environ.get('RVSITE_RUST_LLD','')
if not LLD:
    import shutil
    LLD=shutil.which('rust-lld') or ''
# prefer rustc's bundled rust-lld when available
if not LLD and shutil.which('rustc'):
    import subprocess
    try:
        sy=subprocess.check_output(['rustc','--print','sysroot'],text=True).strip()
        c=os.path.join(sy,'lib','rustlib','x86_64-unknown-linux-gnu','bin','rust-lld')
        if os.path.exists(c): LLD=c
    except Exception: pass
out=[]
for a in sys.argv[1:]:
    if a.startswith('-Wl,'):
        out.extend(a[4:].split(','))
    elif a in ('-m32','-nodefaultlibs','-fuse-ld=lld') or a.startswith('-B'):
        continue
    else:
        out.append(a)
cmd=[LLD,'-flavor','gnu',L+'/Scrt1.o',L+'/crti.o','-L'+L,'-L'+C+'/lib32','-L'+C+'/usr/lib32']+out+[L+'/crtn.o','-dynamic-linker','/lib/ld-linux.so.2']
sys.exit(subprocess.call(cmd))
