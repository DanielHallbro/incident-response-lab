<a id="readme-top"></a>

# Incident Response Lab

[![Type](https://img.shields.io/badge/Type-Incident_Response-980000)](https://github.com/DanielHallbro/incident-response-lab)
[![SIEM](https://img.shields.io/badge/SIEM%2FXDR-Wazuh-005571)](https://wazuh.com/)
[![DFIR](https://img.shields.io/badge/DFIR-Velociraptor-2E7D32)](https://docs.velociraptor.app/)
[![Threat Intel](https://img.shields.io/badge/Threat_Intel-VirusTotal-394EFF?logo=virustotal)](https://www.virustotal.com/)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Status](https://img.shields.io/badge/Status-Submitted-success)](https://github.com/DanielHallbro/incident-response-lab)
[![School](https://img.shields.io/badge/School-Frans_Schartau-blue)](https://www.franz-schartau.se/)

**Author:** Daniel Hållbro (Student)
**School:** Frans Schartaus Handelsinstitut
**Course:** Incident Response (IDR50)
**Year:** 2026

### [Download Report (PDF)](https://github.com/DanielHallbro/incident-response-lab/releases/latest/download/Incident_Response_Lab_Report.pdf) | [Watch the Demo (YouTube)](https://www.youtube.com/watch?v=pCp60H4FnLY)

*(Direct download link via GitHub Releases)*

---

Automated malware response with Wazuh, YARA, VirusTotal and Velociraptor on a Linux and a Windows endpoint.

A file lands on an endpoint. Wazuh sees it, YARA and VirusTotal both confirm it, and the file is quarantined. The host is cut off from the network, except for the Wazuh manager and the Velociraptor server, so the investigation can continue on the isolated machine. Slack gets the alerts and a Velociraptor hunt collects the evidence. From download to isolation takes about 3-10 seconds, with no human in the loop.

![Automated incident response flow](diagrams/incident-flowchart.png)

U / W in the flowchart are the timestamps in the video, for the Ubuntu part and the Windows part.

## The incident

The payload is the [EICAR test file](https://www.eicar.org/). It is harmless, but antivirus engines and YARA flag it, so the whole chain runs for real. It arrives two ways:

| Endpoint | Delivery |
|---|---|
| Windows 11 | A phishing mail about an overdue invoice. The user downloads `invoice.pdf`. |
| Ubuntu Server | A fake project README says to run `curl ... \| bash`. The script drops `kworker-update` in a hidden folder under the user's home. |

## How it works

| Step | What happens | Wazuh rule |
|---|---|---|
| 1 | File lands in a monitored folder | - |
| 2 | Real-time FIM sees the new file | 100301 (Ubuntu) / 100302 (Windows) |
| 3a | YARA active response scans the file and moves it to quarantine | 108001, 108002 |
| 3b | The manager looks up the file hash in VirusTotal | 100110 |
| 4 | Both sources agree on the same host within 120 s = confirmed malware | 100111 / 100112 |
| 5a | Network isolation: only Wazuh and Velociraptor stay reachable | 100120 |
| 5b | Alerts at level 12+ go to Slack, with a VirusTotal link | - |
| 6 | Analyst checks the dashboard and runs a Velociraptor triage hunt | - |
| 7 | Analyst lifts the isolation by hand | 100121 |

Some choices behind it:

- **Two sources before isolation.** A VirusTotal hit alone only shows on the dashboard. A YARA hit alone quarantines the file but leaves the host online. Cutting a host off the network needs both.
- **Recovery is manual.** Automation can decide a host is compromised. Deciding it is clean again is the analyst's job.
- **VirusTotal is rate limited.** Only the four custom FIM rules trigger a lookup, which keeps it inside the free tier (4/min, 500/day).
- **The response scripts assume hostile input.** They run as root or SYSTEM on attacker-controlled file names, so they skip symlinks and reparse points, only act inside allowed paths and encode file names before logging. The Windows isolation rolls back if it only half applies.

More detail in [docs/](docs/).

## Architecture

![Architecture](diagrams/architecture.png)

| Host | IP | Role |
|---|---|---|
| Wazuh manager | 10.0.6.1 | SIEM/XDR, rules, VirusTotal integration, Slack, dashboard |
| Velociraptor | 10.0.6.40 | DFIR server and C2 for hunts (clients 8000, GUI 8889) |
| Ubuntu Server (agent 001) | 10.0.6.2 | Endpoint: Wazuh and Velociraptor agents, YARA, auditd, Snort |
| Windows 11 (agent 004) | 10.0.6.30 | Endpoint: Wazuh and Velociraptor agents, YARA |
| Kali | 10.0.6.10 | Attacker and SOC workstation, serves the demo payloads |
| Metasploitable 2 | 10.0.6.20 | Vulnerable target for the Snort rules |

All VMs run in VirtualBox on an internal network (10.0.6.0/24). Outbound traffic goes through a NAT adapter per VM.

## Repository layout

```
wazuh-manager/      local_rules.xml, local_decoder.xml, custom ossec.conf sections (secrets redacted)
ubuntu-agent/       yara.sh, isolate.sh, unisolate.sh, YARA rules, FIM config
windows-agent/      yara.ps1, isolate.ps1, unisolate.ps1 and their .cmd wrappers, YARA rules, FIM config
velociraptor/       triage artifacts for the isolated host, Linux and Windows
dashboard/          saved-objects export of the incident dashboard (4 visualizations)
snort/              custom TCP port scan rule
simulation/         reversible red team script for testing Wazuh FIM
demo-environment/   fake phishing inbox, fake project README and the install script used in the demo
diagrams/           architecture and flowchart
docs/               one page per component
```

## Docs

- [Full report (PDF)](docs/Incident_Response_Lab_Report.pdf)
- [Architecture](docs/architecture.md)
- [Incident chain and MITRE ATT&CK mapping](docs/incident-chain.md)
- [Threat intelligence: VirusTotal](docs/threat-intel-virustotal.md)
- [Active response: quarantine and isolation](docs/active-response.md)
- [Velociraptor triage](docs/velociraptor-triage.md)
- [Wazuh dashboard](docs/dashboard.md)

## Safety

Everything runs in an isolated lab on private IP addresses. The only "malware" is the EICAR test string, and no payload files are in this repository. The fake download domain `get.sysperf.example` uses the reserved `.example` TLD, so it can never resolve to a real host. The Slack webhook and the VirusTotal API key are replaced with `REDACTED_*` everywhere.

## License

[MIT](LICENSE), except `ubuntu-agent/active-response/yara.sh`, which builds on Wazuh's yara.sh and is GPLv2.
