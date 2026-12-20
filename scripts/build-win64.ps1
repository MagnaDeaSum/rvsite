# ============================================================================
# build-win64.ps1 -- native Windows x64 build (run on Windows)
#
#     powershell -ExecutionPolicy Bypass -File .\scripts\build-win64.ps1
#
# Same conventions as scripts/build.sh, Windows branch:
#   source src/main.rs -> output bin/rvsite-win64.exe
#   MSVC toolchain by default; add -Toolchain gnu for MinGW-w64
# ============================================================================
param(
    [ValidateSet('msvc', 'gnu')]
    [string]$Toolchain = 'msvc'
)

$ErrorActionPreference = 'Stop'

# ---- 1. Paths (PSScriptRoot is scripts/, the project root is one level up) ----
$Root   = Split-Path -Parent $PSScriptRoot
$Src    = Join-Path $Root 'src\main.rs'
$BinDir = Join-Path $Root 'bin'
$Out    = Join-Path $BinDir 'rvsite-win64.exe'

if (-not (Test-Path $Src)) { throw "Source not found: $Src" }
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

# ---- 2. Target triple ----
$Target = if ($Toolchain -eq 'msvc') { 'x86_64-pc-windows-msvc' }
          else                       { 'x86_64-pc-windows-gnu'  }

Write-Host "[rvsite] target : $Target"
Write-Host "[rvsite] source : $Src"
Write-Host "[rvsite] output : $Out"

# ---- 3. Install the standard library if missing (rustup target add automatically) ----
if (Get-Command rustup -ErrorAction SilentlyContinue) {
    rustup target add $Target 2>$null | Out-Null
}

# ---- 4. Compile: single command, optimized, static CRT, no debug info ----
$args = @('--edition=2015', '-O', '--target', $Target,
          '-C', 'target-feature=+crt-static', '-C', 'debuginfo=0',
          '-o', $Out, $Src)
& rustc @args
if ($LASTEXITCODE -ne 0) { throw "rustc compile failed (exit $LASTEXITCODE)" }

if (-not (Test-Path $Out)) { throw "Output not produced: $Out" }
Write-Host "[rvsite] done   : $Out"
Write-Host "[rvsite] try it : & '$Out' --help"
