# isolate.ps1 - Wazuh Active Response: network-quarantine a Windows endpoint.
#
# Triggered by rules 100111/100112 (confirmed malware: YARA + VirusTotal). Turns Windows
# Firewall on for all profiles and adds two BLOCK rules named WazuhQuarantine
# (in + out) for every remote address except the Wazuh manager and the
# Velociraptor server, plus all IPv6. Block rules beat allow rules in Windows
# Firewall, so built-in allow rules (DNS, DHCP, ...) cannot leak traffic.
# The previous on/off state of each profile is saved so unisolate.ps1 can
# restore it exactly. Lift with unisolate.ps1.
#
# Uses netsh only: the NetSecurity cmdlets (New-NetFirewallRule etc.) take
# ~75 s to load under SYSTEM, netsh takes well under a second.
#
# Invoked by isolate.cmd, which pipes the Wazuh AR JSON in on stdin.
# Log lines match the Linux isolate.sh so decoder quarantine_decoder and
# rules 100120/100121 fire for both platforms.

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'

$ARDir    = "C:\Program Files (x86)\ossec-agent\active-response"
$LogFile  = "$ARDir\active-responses.log"
$State    = "$ARDir\quarantine.state"
$Netsh    = "$env:SystemRoot\System32\netsh.exe"   # NOT the Wazuh netsh.exe in bin\
$RuleName = "WazuhQuarantine"
$Manager  = "10.0.6.1"
$Velo     = "10.0.6.40"

# Everything except 10.0.6.1, 10.0.6.40 and loopback, plus all IPv6 except :: and ::1.
$BlockIPs = "0.0.0.0-10.0.6.0,10.0.6.2-10.0.6.39,10.0.6.41-126.255.255.255," +
            "128.0.0.0-255.255.255.255,::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"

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

# Run system netsh with stdin closed, so it never inherits execd's open pipe.
# Returns an object with ExitCode and Output.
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
    if (-not $p.WaitForExit(30000)) { try { $p.Kill() } catch {}; return [pscustomobject]@{ ExitCode = 1; Output = 'timeout' } }
    $p.WaitForExit()
    return [pscustomobject]@{ ExitCode = $p.ExitCode; Output = ($o.Result + $e.Result) }
}

# Current ON/OFF state per profile, e.g. @{ Domain='ON'; Private='ON'; Public='ON' }.
function Get-ProfileStates {
    $states = [ordered]@{}
    $current = $null
    foreach ($line in ((Invoke-Netsh "advfirewall show allprofiles state").Output -split "`r?`n")) {
        if ($line -match '^(Domain|Private|Public) Profile Settings') { $current = $Matches[1] }
        elseif ($current -and $line -match '^State\s+(ON|OFF)') { $states[$current] = $Matches[1]; $current = $null }
    }
    return $states
}

# ===== Read input =====
# execd sends one newline-terminated JSON line and does NOT reliably close
# stdin on Windows: read a single line, never to EOF.
$raw = [Console]::In.ReadLine()
if ([string]::IsNullOrWhiteSpace($raw)) { exit 1 }
try { $data = $raw | ConvertFrom-Json } catch { exit 1 }
if ($data.command -ne 'add') { exit 0 }

if (Test-Path -LiteralPath $State) {
    Write-ARLog "Host already isolated, nothing to do"; exit 0
}

# ===== Save profile states =====
$states = Get-ProfileStates
if ($states.Count -ne 3) {
    Write-ARLog "ERROR - could not read firewall profile state, host NOT isolated"; exit 1
}
Set-Content -LiteralPath $State -Value ($states.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -Encoding ASCII

# ===== Isolate =====
[void](Invoke-Netsh "advfirewall firewall delete rule name=$RuleName")   # clear leftovers
$steps = @(
    "advfirewall set allprofiles state on",
    "advfirewall firewall add rule name=$RuleName dir=out action=block profile=any remoteip=$BlockIPs",
    "advfirewall firewall add rule name=$RuleName dir=in action=block profile=any remoteip=$BlockIPs"
)
foreach ($s in $steps) {
    $r = Invoke-Netsh $s
    if ($r.ExitCode -ne 0) {
        # Half-applied isolation is worse than none: roll back.
        [void](Invoke-Netsh "advfirewall firewall delete rule name=$RuleName")
        foreach ($k in $states.Keys) {
            if ($states[$k] -eq 'OFF') { [void](Invoke-Netsh ("advfirewall set {0}profile state off" -f $k.ToLower())) }
        }
        Remove-Item -LiteralPath $State -Force -ErrorAction SilentlyContinue
        Write-ARLog ("ERROR - isolation failed and was rolled back at: " + ($s.Split(' ')[0..3] -join ' '))
        exit 1
    }
}

Write-ARLog "Host isolated - only $Manager (Wazuh) and $Velo (Velociraptor) reachable"
exit 0
