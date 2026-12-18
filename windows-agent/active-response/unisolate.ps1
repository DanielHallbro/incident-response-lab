# unisolate.ps1 - lift the network quarantine applied by isolate.ps1.
#
# Deletes the WazuhQuarantine block rules and puts each firewall profile back
# to the on/off state saved at isolation time. netsh only (fast under SYSTEM).
# Invoked by unisolate.cmd: either from the manager (AR dispatch, JSON line on
# stdin) or by hand. By hand over SSH use `ssh -n`; from a console use
# `unisolate.cmd < NUL`.

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'

$ARDir    = "C:\Program Files (x86)\ossec-agent\active-response"
$LogFile  = "$ARDir\active-responses.log"
$State    = "$ARDir\quarantine.state"
$Netsh    = "$env:SystemRoot\System32\netsh.exe"
$RuleName = "WazuhQuarantine"

function Write-ARLog([string]$msg) {
    $line = "{0} wazuh-quarantine: INFO - {1}" -f (Get-Date -Format 'yyyy/MM/dd HH:mm:ss'), $msg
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

function Invoke-Netsh([string]$arguments) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName               = $Netsh
    $psi.Arguments              = $arguments
    $psi.UseShellExecute        = $false
    $psi.CreateNoWindow         = $true
    $psi.RedirectStandardInput  = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError  = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $p.StandardInput.Close()
    $o = $p.StandardOutput.ReadToEndAsync(); $e = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit(30000)) { try { $p.Kill() } catch {}; return 1 }
    $p.WaitForExit()
    return $p.ExitCode
}

# Consume the single AR JSON line if one is piped in; content is not needed.
# One line only: execd does not reliably close stdin on Windows.
if ([Console]::IsInputRedirected) { try { [void][Console]::In.ReadLine() } catch {} }

# Exit code 1 here just means "no such rule" - fine.
[void](Invoke-Netsh "advfirewall firewall delete rule name=$RuleName")

if (Test-Path -LiteralPath $State) {
    $failed = $false
    foreach ($line in (Get-Content -LiteralPath $State)) {
        if ($line -match '^(Domain|Private|Public)=OFF$') {
            if ((Invoke-Netsh ("advfirewall set {0}profile state off" -f $Matches[1].ToLower())) -ne 0) { $failed = $true }
        }
    }
    if ($failed) {
        Write-ARLog "Host isolation lifted - quarantine rules removed, but restoring a profile state FAILED (state file kept)"
        exit 1
    }
    Remove-Item -LiteralPath $State -Force
    Write-ARLog "Host isolation lifted - firewall restored to pre-quarantine state"
} else {
    Write-ARLog "Host isolation lifted - no saved state found, quarantine rules removed"
}
exit 0
