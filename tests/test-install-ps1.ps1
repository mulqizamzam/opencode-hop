#Requires -Version 7.0
<#
Regression tests for install.ps1. Pure-logic only: no network, no Windows.
Run: pwsh tests/test-install-ps1.ps1
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$src  = Join-Path $root 'install.ps1'
$script:pass = 0
$script:fail = 0

function Ok   { $script:pass++ }
function Bad  { $script:fail++; Write-Host "FAIL: $args" }
function Check([string]$label, [bool]$cond, [string]$detail = '') {
  if ($cond) { Ok } else { Bad "$label ${detail}" }
}

# ---------------------------------------------------------------- 1. parse check
$tokens = $null; $parseErrors = $null
$scriptText = [IO.File]::ReadAllText($src)
[System.Management.Automation.PSParser]::Tokenize($scriptText, [ref]$parseErrors) | Out-Null
Check 'ps1 parses without errors' ($parseErrors.Count -eq 0) ("errors: " + (($parseErrors | ForEach-Object { $_.Message }) -join '; '))

# ------------------------------------------- 2. extract shipped functions (live)
# IEX at script level so the functions stay defined in this scope.
function Get-Shipped([string]$name) {
  $m = [regex]::Match($scriptText, "(?m)^function $name \{[\s\S]*?^\}")
  if (-not $m.Success) { throw "cannot extract $name" }
  $script:fnText = $m.Value
}
Get-Shipped 'Get-PeMachine'
Invoke-Expression $script:fnText
Get-Shipped 'Get-Sha256'
Invoke-Expression $script:fnText

# ------------------------------------------------------------- 3. Get-PeMachine
$dir = New-Item -ItemType Directory -Force ([IO.Path]::GetTempPath() + 'opencode-hop-test-' + [Guid]::NewGuid().ToString('N')) | Select-Object -ExpandProperty FullName

function New-FakePe([string]$outPath, [int[]]$machineBytes) {
  $bytes = New-Object byte[] 256
  $bytes[0] = 0x4D; $bytes[1] = 0x5A                       # 'MZ'
  $bytes[0x3C] = 0x80                                       # peOffset = 0x80
  $bytes[0x80] = 0x50; $bytes[0x81] = 0x45; $bytes[0x82] = 0; $bytes[0x83] = 0
  $bytes[0x84] = $machineBytes[0]; $bytes[0x85] = $machineBytes[1]
  [IO.File]::WriteAllBytes($outPath, $bytes)
}

$peX64   = Join-Path $dir 'x64.exe'
$peArm   = Join-Path $dir 'arm64.exe'
$peBad   = Join-Path $dir 'bad.exe'
$peTiny  = Join-Path $dir 'tiny.exe'
$peNoPe  = Join-Path $dir 'nape.exe'
New-FakePe $peX64  @(0x64, 0x86)   # 0x8664
New-FakePe $peArm  @(0x64, 0xAA)   # 0xAA64
New-FakePe $peBad  @(0x00, 0x01)   # 0x0100 -> other
[IO.File]::WriteAllBytes($peTiny, (New-Object byte[] 32))
[IO.File]::WriteAllBytes($peNoPe, (New-Object byte[] 128))   # no MZ header

Check 'Get-PeMachine x64'   ((Get-PeMachine $peX64) -eq 'x64')
Check 'Get-PeMachine arm64' ((Get-PeMachine $peArm) -eq 'arm64')
Check 'Get-PeMachine other' ((Get-PeMachine $peBad) -like 'other-*')
Check 'Get-PeMachine too-small' ((Get-PeMachine $peTiny) -eq 'too-small')
Check 'Get-PeMachine not-pe' ((Get-PeMachine $peNoPe) -eq 'not-pe')

# ------------------------------------------------------ 4. Get-Sha256 (live fn)
$hello = Join-Path $dir 'hello.txt'
[IO.File]::WriteAllText($hello, 'hello world')
$expectedSha = -join ([System.Security.Cryptography.SHA256]::Create().ComputeHash([IO.File]::ReadAllBytes($hello)) | ForEach-Object { $_.ToString('x2') })
Check 'Get-Sha256 known value' ((Get-Sha256 $hello) -eq $expectedSha)

# --------------------- 5. SHA256SUMS matching (the shipped Get-SumsHash, not a copy)
Get-Shipped 'Get-SumsHash'
Invoke-Expression $script:fnText
$h = ('a' * 64)
$sumsFile = Join-Path $dir 'SHA256SUMS'
[IO.File]::WriteAllText($sumsFile, @(
  ($((($h[0..62]) -join '') + 'b') + '  opencode-hop-windows-x64.exe.sig'),
  ($h + '  opencode-hop-windows-x64.exe'),
  ($((($h[0..62]) -join '') + 'c') + '  opencode-hop-windows-arm64.exe')
) -join "`r`n")
Check 'sums: exact asset match' ((Get-SumsHash $sumsFile 'opencode-hop-windows-x64.exe') -eq $h)
Check 'sums: superset name not matched' ((Get-SumsHash $sumsFile 'opencode-hop-windows-x64.exe.sig') -eq (($h[0..62] + 'b') -join ''))
Check 'sums: missing asset'     ((Get-SumsHash $sumsFile 'opencode-hop-darwin-arm64') -eq $null)
$sumsCrlf = Join-Path $dir 'SHA256SUMS.crlf'
[IO.File]::WriteAllText($sumsCrlf, ($h + "  opencode-hop-linux-x64`r`n"))
Check 'sums: CRLF file matches' ((Get-SumsHash $sumsCrlf 'opencode-hop-linux-x64') -eq $h)

# ------------- 5b. a registry READ failure must never lead to a PATH write
# On non-Windows pwsh the registry API throws; Get-UserPathValue must return
# an error sentinel (not $null) and Add-UserPath must refuse to write.
Get-Shipped 'Get-UserPathValue'
Invoke-Expression $script:fnText
Get-Shipped 'Test-UserPathContainsBin'
Invoke-Expression $script:fnText
Get-Shipped 'Add-UserPath'
Invoke-Expression $script:fnText
$script:BinDir = 'C:\fake\bin'
$script:PathStatus = ''
if ($null -eq $env:Path) { $env:Path = '' }   # some hosts run pwsh without PATH set
$v = Get-UserPathValue
if ($v -and $v.Error) {
  Add-UserPath 6>$null
  Check 'ps1: registry read error refuses PATH write' ($script:PathStatus -like 'could not read*') ("PathStatus: " + $script:PathStatus)
} else {
  # Registry readable on this host (Windows runner): refusal path not exercised.
  Check 'ps1: registry readable, refusal path skipped' $true
}

# ---------------- 6. finally-block temp cleanup (regression guard for the shipped command)
# Extract the cleanup command line from the top-level finally block and run it
# for real against a non-empty temp directory: it must delete it, no errors.
# The top-level finally block (column-0 '} finally {') is the one that
# cleans $Temp; the indented finally blocks inside functions are ignored.
$lines = [IO.File]::ReadAllLines($src)
$cleanupLine = $null
for ($i = 0; $i -lt $lines.Count; $i++) {
  if ($lines[$i] -match '^\}\s+finally\s*\{$') {
    for ($j = $i + 1; $j -lt $lines.Count; $j++) {
      if ($lines[$j] -match '^\}') { break }
      if ($lines[$j] -match '\$Temp' -and $lines[$j] -notmatch '^\s*if\s') {
        $cleanupLine = $lines[$j].Trim()
        break
      }
    }
    break
  }
}
Check 'finally cleanup line found' ($null -ne $cleanupLine)
if ($cleanupLine) {
  $probe = Join-Path $dir 'probe'
  New-Item -ItemType Directory $probe | Out-Null
  [IO.File]::WriteAllText((Join-Path $probe 'asset.bin'), 'x')
  $block = [scriptblock]::Create("$`Temp = '$probe'`n$cleanupLine")
  $err = $null
  try { & $block 2>&1 | Out-Null; $err = $null } catch { $err = $_ }
  Check 'finally cleanup runs without error' ($null -eq $err) ("error: " + ($err -join ' ') + " | line: $cleanupLine")
  Check 'finally cleanup removes temp dir' (-not (Test-Path $probe))
}

# ------------------------------------------------------- 7. cross-install parity
# install.sh and install.ps1 must agree on the asset naming and install layout.
$sh = [IO.File]::ReadAllText((Join-Path $root 'install.sh'))
Check 'sh: asset name parity' ($sh -match 'ASSET="\$PROG-\$OS-\$ARCH"')
Check 'ps1: asset name parity' ($scriptText -match '\$Asset = "\$Prog-windows-\$Arch\.exe"')

# ----------------- 8. bootstrap self-verification (shipped Verify-BootstrapCopy, no network)
# install.cmd's hot path downloads this installer to %TEMP%\opencode-hop-install.ps1 and runs it
# unverified; Verify-BootstrapCopy must hash-check that copy before any installer logic.
Get-Shipped 'Get-Sha256'
$shaFn = $script:fnText
Get-Shipped 'Get-SumsHash'
$sumsFn = $script:fnText
Get-Shipped 'Verify-BootstrapCopy'
$verifyFn = $script:fnText
Invoke-Expression $verifyFn
$bootCopy = Join-Path ([IO.Path]::GetTempPath()) 'opencode-hop-install.ps1'
if (Test-Path $bootCopy) { Remove-Item -Force $bootCopy }   # stale bootstrap from a killed install.cmd
$bootSums = Join-Path $dir 'boot-SHA256SUMS'
$head = @'
$ErrorActionPreference='Stop'
$Base = 'https://example.invalid'
'@
$fakeFn = "function Invoke-Download { param([string]`$Url, [string]`$OutFile, [int]`$Retries = 3); Copy-Item -LiteralPath '$bootSums' -Destination `$OutFile -Force }"
$bootstrapScript = (@($head, $shaFn, $sumsFn, $fakeFn, $verifyFn, 'Verify-BootstrapCopy', "Write-Host 'BOOT-OK'")) -join "`n"
$bootstrapScript += "`n"
[IO.File]::WriteAllText($bootCopy, $bootstrapScript)
# The generated script's content does not depend on the fixture, so its own
# hash is the 'good release' entry: a matching fixture must pass verification.
$bootCopyHash = (Get-FileHash -Algorithm SHA256 -Path $bootCopy).Hash.ToLowerInvariant()
function Invoke-Bootstrap { param([string]$File, [string]$SumsText)
  [IO.File]::WriteAllText($script:bootSums, $SumsText)
  pwsh -NoProfile -File $File 2>&1 | Out-String
}
$okOut = Invoke-Bootstrap $bootCopy ($bootCopyHash + '  install.ps1')
Check 'bootstrap: matching hash runs' ($okOut -like '*BOOT-OK*')
$swapped = Invoke-Bootstrap $bootCopy (('b' * 64) + '  install.ps1')
Check 'bootstrap: swapped copy is fatal' ($swapped -like '*checksum mismatch*')
$miss = Invoke-Bootstrap $bootCopy ''
Check 'bootstrap: missing entry warns, continues' (($miss -like '*no entry*') -and ($miss -like '*BOOT-OK*'))
$elsewhere = Join-Path $dir 'not-the-bootstrap.ps1'
Copy-Item $bootCopy $elsewhere
$skip = Invoke-Bootstrap $elsewhere ''
Check 'bootstrap: non-bootstrap path skips verification' (($skip -like '*BOOT-OK*') -and ($skip -notlike '*no entry*'))
Remove-Item -Force $bootCopy, $elsewhere, $bootSums

Remove-Item -Recurse -Force $dir
Write-Host ''
Write-Host "PASS: $($script:pass)"
Write-Host "FAIL: $($script:fail)"
if ($script:fail -gt 0) { exit 1 } else { exit 0 }
