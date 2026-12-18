# Active response: file quarantine and network isolation

| Response | Trigger | Linux | Windows |
|---|---|---|---|
| YARA scan and file quarantine | FIM 100300/100301 (Linux), 100302/100303 (Windows) | [yara.sh](../ubuntu-agent/active-response/yara.sh) | [yara.cmd](../windows-agent/active-response/yara.cmd) -> [yara.ps1](../windows-agent/active-response/yara.ps1) |
| Network isolation | 100111, 100112 | [isolate.sh](../ubuntu-agent/active-response/isolate.sh) | [isolate.cmd](../windows-agent/active-response/isolate.cmd) -> [isolate.ps1](../windows-agent/active-response/isolate.ps1) |
| Lift isolation | manual | [unisolate.sh](../ubuntu-agent/active-response/unisolate.sh) | [unisolate.cmd](../windows-agent/active-response/unisolate.cmd) -> [unisolate.ps1](../windows-agent/active-response/unisolate.ps1) |

Windows won't run a `.ps1` as an active response directly. Each `.cmd` wrapper passes the JSON from stdin to PowerShell.

## File quarantine (YARA)

Both scripts wait until the file stops growing, scan it with YARA, move it to quarantine and log its SHA256.

- Linux: `/var/ossec/quarantine`, owned by root, file mode 000.
- Windows: `C:\ProgramData\Wazuh\quarantine`, inheritance removed, Administrators only.

The Windows script writes the same log format as the Linux one, so one decoder and one rule set (108000-108005) cover both. The Linux script is a hardened rewrite of the course-provided version of Wazuh's yara.sh:

- only regular files under allowed paths, no symlinks (reparse points on Windows)
- the file is opened once and scanned through that descriptor
- file names are percent-encoded before logging, so a crafted name can't inject log lines or break the decoder
- the rules file must be owned by root and not writable by others
- the settle loop and the YARA run both have time limits
- all matching rules go on one log line, so one file gives one alert

## Network isolation

**Linux.** `isolate.sh` saves the current iptables and ip6tables rules and flushes them. It then sets every policy to DROP and allows loopback plus all traffic to and from 10.0.6.1 and 10.0.6.40. IPv6 is blocked except loopback. There is no exception for established connections, so open sessions are cut too. `unisolate.sh` restores the saved rules.

**Windows.** `isolate.ps1` saves the on/off state of each firewall profile and turns the firewall on. It adds two block rules named `WazuhQuarantine`, one in and one out, covering every address except 10.0.6.1, 10.0.6.40 and loopback, plus all IPv6. Block rules beat allow rules in Windows Firewall, so built-in allow rules can't leak traffic. If a step fails, the script rolls back. It uses `netsh` because the NetSecurity cmdlets take about 75 s to load under SYSTEM. `unisolate.ps1` deletes the rules and restores each profile's state.

Both log `Host isolated ...` to the active-response log. The manager decodes it with `quarantine_decoder` and raises 100120.

## Verifying isolation

On the isolated host:

```
ping 8.8.8.8       # fails
ping 10.0.6.10     # fails (other hosts)
ping 10.0.6.1      # works (Wazuh)
ping 10.0.6.40     # works (Velociraptor)
```

The agent stays Active in Wazuh and the client stays online in Velociraptor.

## A detail that matters

Wazuh's execd sends one JSON line on stdin and keeps stdin open. A script that reads to EOF hangs, and every later active response queues behind it until the agent restarts. All scripts here read exactly one line.
