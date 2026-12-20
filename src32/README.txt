src32/ -- 32-bit platform sources (same code set as the main rvsite_src/ tree)

Why a separate folder:
  32-bit targets (i686-linux / armv7-android) compile the same Rust sources, but
  the build scripts, target triples and linkers differ, so the sources are kept
  in their own copy to avoid disturbing the Win64 / Linux64 setup.

Building:
  sh ../scripts/build-linux32.sh     # i686-unknown-linux-gnu
  sh ../scripts/build-android32.sh   # armv7-android / Termux (with GUI)

32-bit adaptation notes:
  * Addresses in the source are always u64, never pointer-width; usize is used
    only for array indices and file offsets, where it is naturally 32-bit on a
    32-bit host, and every u64->usize conversion is guarded by min(data.len()).
  * Therefore 64-bit PE32+/ELF64 files can be analyzed even when compiled and
    run on a 32-bit system.
  * Install std for the target: rustup target add i686-unknown-linux-gnu
    or rustup target add armv7-linux-androideabi (with the NDK clang as linker).

Graphical interface (Android 32):
  scripts/gui.html is an offline graphical report viewer: drop in a rvsite
  -a/-v report to see the API table, call graph (SVG), container entries and
  related files, and the assembly byte view.
  sh scripts/rvsite-gui.sh <file>  does "generate report + open viewer" in one step.
