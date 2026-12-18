# yara.ps1 - Wazuh Active Response for Windows agents.
#
# Triggered by the Windows Downloads FIM rules (100302/100303). Scans the
# reported file with YARA and moves it to a locked-down quarantine directory
# on a match. The log format matches the Linux yara.sh, so the same stock
# yara_decoder and rules 108000-108002 fire from Windows as well.
#
# Author: Daniel Hallbro
#
# Invoked by yara.cmd, which pipes the Wazuh AR JSON in on stdin.

$ErrorActionPreference = 'Stop'

$LogFile          = "C:\Program Files (x86)\ossec-agent\active-response\active-responses.log"
$QuarantineDir    = "C:\ProgramData\Wazuh\quarantine"
$AllowedPrefixes  = @("C:\Users\")
$SettleMaxSeconds = 30
$YaraTimeout      = 60

function Write-ARLog([string]$level, [string]$msg) {
    $line = ("wazuh-yara: {0} - {1}" -f $level, $msg)
    # Open shared read-write so we coexist with the agent's log forwarder and any
    # tail. Retry briefly on a transient lock, and never throw: a failed log line
    # must not abort the quarantine.
    for ($attempt = 0; $attempt -lt 10; $attempt++) {
        try {
            $fs = New-Object System.IO.FileStream($LogFile, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
            try {
                $sw = New-Object System.IO.StreamWriter($fs, (New-Object System.Text.ASCIIEncoding))
                $sw.WriteLine($line); $sw.Flush(); $sw.Close()
            } finally { $fs.Dispose() }
            return
        } catch { Start-Sleep -Milliseconds 100 }
    }
}

# Percent-encode every character outside a conservative safe set, so a crafted
# filename cannot inject newlines or break the decoder fields.
function Encode([string]$s) {
    if ([string]::IsNullOrEmpty($s)) { return "" }
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $s.ToCharArray()) {
        if ($ch -match '[A-Za-z0-9._/+@,:~=\\-]') { [void]$sb.Append($ch) }
        else { [void]$sb.AppendFormat('%{0:X2}', [int][char]$ch) }
    }
    return $sb.ToString()
}

# Value following a flag in parameters.extra_args.
function Get-Arg($argv, [string]$flag) {
    if ($null -eq $argv) { return $null }
    for ($i = 0; $i -lt $argv.Count; $i++) {
        if ($argv[$i] -eq $flag -and ($i + 1) -lt $argv.Count) { return $argv[$i + 1] }
    }
    return $null
}

# ===== Read input =====
# execd sends exactly one newline-terminated JSON message and does NOT reliably
# close stdin on Windows. ReadToEnd() would block forever waiting for EOF, and
# because execd waits on this process, every later AR would queue behind it
# until the agent restarts. Read a single line, per the Wazuh AR contract.
$raw = [Console]::In.ReadLine()
if ([string]::IsNullOrWhiteSpace($raw)) { exit 1 }
try { $data = $raw | ConvertFrom-Json } catch { exit 1 }

# Stateless response: only act on "add".
if ($data.command -ne 'add') { exit 0 }

$YaraPath  = Get-Arg $data.parameters.extra_args '-yara_path'
$YaraRules = Get-Arg $data.parameters.extra_args '-yara_rules'
$FileName  = $data.parameters.alert.syscheck.path

# ===== Validate setup =====
if (-not $YaraPath -or -not $YaraRules -or -not $FileName) {
    Write-ARLog 'ERROR' 'Missing parameter: -yara_path, -yara_rules and syscheck.path are mandatory'
    exit 1
}

$YaraBin = Join-Path $YaraPath 'yara.exe'
if (-not (Test-Path -LiteralPath $YaraBin -PathType Leaf)) {
    Write-ARLog 'ERROR' ("YARA binary not found: " + (Encode $YaraBin)); exit 1
}
if (-not (Test-Path -LiteralPath $YaraRules -PathType Leaf)) {
    Write-ARLog 'ERROR' ("Rules file missing: " + (Encode $YaraRules)); exit 1
}

$SafeName = Encode $FileName

# ===== Validate target =====
if (-not (Test-Path -LiteralPath $FileName)) { exit 0 }   # gone already

$item = Get-Item -LiteralPath $FileName -Force
if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    Write-ARLog 'WARN' ("Skipped reparse point: " + $SafeName); exit 0
}
if ($item.PSIsContainer) { exit 0 }

# Enforce the allowlist on the resolved full path.
$Real = $item.FullName
$allowed = $false
foreach ($p in $AllowedPrefixes) {
    if ($Real.StartsWith($p, [StringComparison]::OrdinalIgnoreCase)) { $allowed = $true }
}
if (-not $allowed) {
    Write-ARLog 'WARN' ("Outside allowed paths, skipped: " + $SafeName); exit 0
}
$SafeReal = Encode $Real

# Wait until the file stops growing (download in progress), bounded.
$prev = -1
try { $cur = $item.Length } catch { exit 0 }
for ($i = 0; $i -lt $SettleMaxSeconds -and $prev -ne $cur; $i++) {
    Start-Sleep -Seconds 1
    $prev = $cur
    try { $cur = (Get-Item -LiteralPath $Real -Force).Length } catch { exit 0 }
}

# ===== Scan =====
$flags = @('-w')
if ($YaraRules.ToLower().EndsWith('.yarc')) { $flags += '-C' }

# Launch via System.Diagnostics.Process so we own the process handle from
# creation. Start-Process -PassThru attaches afterwards, and when yara exits in
# a few ms the handle can't be opened and ExitCode comes back null.
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName               = $YaraBin
$psi.Arguments              = (($flags + @("`"$YaraRules`"", "`"$Real`"")) -join ' ')
$psi.UseShellExecute        = $false
$psi.CreateNoWindow         = $true
$psi.RedirectStandardInput  = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError  = $true
$proc = [System.Diagnostics.Process]::Start($psi)
$proc.StandardInput.Close()   # yara must not inherit execd's stdin pipe
$outTask = $proc.StandardOutput.ReadToEndAsync()
$errTask = $proc.StandardError.ReadToEndAsync()

if (-not $proc.WaitForExit($YaraTimeout * 1000)) {
    try { $proc.Kill() } catch {}
    Write-ARLog 'ERROR' ("YARA scan timed out on " + $SafeReal)
    exit 1
}
$proc.WaitForExit()           # flush redirected streams
$rc  = $proc.ExitCode
$out = @($outTask.Result -split "`r?`n" | Where-Object { $_ })

if ($rc -ne 0) {
    Write-ARLog 'ERROR' ("YARA scan failed (exit $rc) on " + $SafeReal); exit 1
}

# Output lines are "<rule> <path>". Keep only valid rule identifiers.
$matched = @()
foreach ($line in $out) {
    $rule = ($line -split '\s+')[0]
    if ($rule -match '^[A-Za-z_][A-Za-z0-9_]*$') { $matched += $rule }
}
if ($matched.Count -eq 0) { exit 0 }

# One line, all matching rules comma-separated, so one file gives one alert.
$ruleList = ($matched -join ',')
Write-ARLog 'INFO' ("Scan result: $ruleList " + $SafeReal)

# ===== Quarantine =====
if (-not (Test-Path -LiteralPath $QuarantineDir)) {
    New-Item -ItemType Directory -Path $QuarantineDir -Force | Out-Null
    icacls $QuarantineDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null
}

$base  = Split-Path -Leaf $Real
$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$QuarantineFile = Join-Path $QuarantineDir ("{0}_{1}_{2}" -f $stamp, $PID, $base)

try {
    Move-Item -LiteralPath $Real -Destination $QuarantineFile -Force
} catch {
    Write-ARLog 'ERROR' ("Failed to quarantine file: " + $SafeReal); exit 1
}

# Strip inheritance and leave only Administrators, so the sample can't run.
icacls $QuarantineFile /inheritance:r /grant:r "Administrators:F" | Out-Null

try {
    $qSha = (Get-FileHash -LiteralPath $QuarantineFile -Algorithm SHA256).Hash.ToLower()
} catch {
    $qSha = 'unavailable'
}
Write-ARLog 'INFO' ("File quarantined: " + $SafeReal + " -> " + (Encode $QuarantineFile) + " sha256=$qSha")
# Last line of a successful run: correlation rule 100112 hangs off it, so Scan result and File quarantined reach Slack first.
Write-ARLog 'INFO' ("Scan complete: $ruleList " + $SafeReal + " sha256=$qSha")
exit 0
