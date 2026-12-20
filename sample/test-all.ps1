# ============================================================================
# test-all.ps1 -- run every example in sample/ through each static flow of rvsite
#
#     powershell -ExecutionPolicy Bypass -File sample\test-all.ps1
#     powershell -ExecutionPolicy Bypass -File sample\test-all.ps1 -Rvsite C:\path\rvsite-win64.exe
#     powershell -ExecutionPolicy Bypass -File sample\test-all.ps1 -Mode full
#
# Pass criteria identical to test-all.sh: an exit code outside 0/2/3/4 (3 = unrecognized, an expected degradation)
# or output containing panicked counts as a failure. The script never executes the samples, only feeds them to rvsite.
# ============================================================================
param(
    [string]$Rvsite = "",
    [ValidateSet('quick', 'full')][string]$Mode = 'quick'
)

$ErrorActionPreference = 'Continue'
$SampleDir = $PSScriptRoot
$Root = Split-Path -Parent $SampleDir
if (-not $Rvsite) { $Rvsite = Join-Path $Root 'bin\rvsite-win64.exe' }
if (-not (Test-Path -LiteralPath $Rvsite -PathType Leaf)) {
    Write-Host "rvsite not found: $Rvsite"; exit 2
}
$Tmp = Join-Path $env:TEMP ("rvsite-test-all-" + $PID)
New-Item -ItemType Directory -Path $Tmp -Force | Out-Null

$script:nRun = 0
$script:nFail = 0

function Invoke-Case {
    param([string]$Tag, [string]$File, [string[]]$Switches)
    $script:nRun++
    $out = (& $Rvsite @Switches $File 2>&1 | Out-String)
    $rc = $LASTEXITCODE
    if ($rc -notin 0, 2, 3, 4) {
        $script:nFail++
        Write-Host ("  FAIL[{0}] {1} rc={2} {3}" -f $Tag, $File, $rc, $out.Substring(0, [Math]::Min(200, $out.Length)))
        return
    }
    if ($out -match 'panicked') { $script:nFail++; Write-Host "  FAIL[$Tag] $File panicked" }
}

Write-Host "[test-all] rvsite = $Rvsite   mode = $Mode"
Write-Host "[test-all] sample dir = $SampleDir"
Write-Host ""

# Collect samples only from subdirectories: the root holds scripts and docs, compiled/src holds sample sources.
$files = Get-ChildItem -LiteralPath $SampleDir -Recurse -File |
    Where-Object {
        $rel = $_.FullName.Substring($SampleDir.Length + 1)
        ($rel -like '*\*') -and
        ($rel -notlike 'compiled\src\*') -and
        ($rel -notlike 'compiled\*.py') -and
        ($rel -notlike 'rvsite-bin\*')
    } | Sort-Object FullName

foreach ($f in $files) {
    $rel = $f.FullName.Substring($SampleDir.Length + 1)
    $group = ($rel -split '[\\/]')[0]
    Write-Host ("{0,-62} " -f $rel) -NoNewline

    Invoke-Case 'detect'  $f.FullName @()
    Invoke-Case 'header'  $f.FullName @('-H')
    Invoke-Case 'lang'    $f.FullName @('-l')
    Invoke-Case 'xrefs'   $f.FullName @('-v')
    Invoke-Case 'api'     $f.FullName @('-A')
    Invoke-Case 'asm'     $f.FullName @('-d')
    Invoke-Case 'all'     $f.FullName @('-a', '-o', (Join-Path $Tmp 'report.txt'))
    Invoke-Case 'source'  $f.FullName @('-S', '-o', (Join-Path $Tmp 'src.wrong'))
    Invoke-Case 'decomp'  $f.FullName @('-D', '-o', (Join-Path $Tmp 'dec.wrong'))

    switch -Wildcard ($group) {
        'wasm' { Invoke-Case 'contents' $f.FullName @('-C') }
        'dex-apk' { Invoke-Case 'contents' $f.FullName @('-C') }
        'zip-jar' { Invoke-Case 'contents' $f.FullName @('-C') }
        'ar' { Invoke-Case 'contents' $f.FullName @('-C') }
        'pyinstaller' {
            Invoke-Case 'contents' $f.FullName @('-C')
            Invoke-Case 'extract'  $f.FullName @('-e', (Join-Path $Tmp 'unpacked'))
        }
        'pyc' { Invoke-Case 'contents' $f.FullName @('-C') }
        'luac' { Invoke-Case 'contents' $f.FullName @('-C') }
        'malformed' { Invoke-Case 'contents' $f.FullName @('-C') }
        'class' { Invoke-Case 'jasmin' $f.FullName @('-J', '-d') }
        'intel-hex' {
            Invoke-Case 'raw-x64' $f.FullName @('-r', 'x64')
            Invoke-Case 'raw-arm64' $f.FullName @('-r', 'arm64')
            Invoke-Case 'raw-jvm' $f.FullName @('-r', 'jvm')
        }
        'raw' {
            Invoke-Case 'raw-x64' $f.FullName @('-r', 'x64')
            Invoke-Case 'raw-arm64' $f.FullName @('-r', 'arm64')
            Invoke-Case 'raw-jvm' $f.FullName @('-r', 'jvm')
        }
        'compiled' {
            if ($rel -like '*\by-platform\*') { Invoke-Case 'contents' $f.FullName @('-C') }
        }
    }
    if ($Mode -eq 'full') { Invoke-Case 'testsrc' $f.FullName @('-T') }
    Write-Host 'OK'
}

Write-Host ""
Write-Host ("[test-all] files={0} runs={1} failures={2}" -f $files.Count, $script:nRun, $script:nFail)
if ($script:nFail -eq 0) { Write-Host "[test-all] all passed ✔" } else { Write-Host "[test-all] failures present ✘" }
Remove-Item -LiteralPath $Tmp -Recurse -Force -ErrorAction SilentlyContinue
exit $script:nFail
