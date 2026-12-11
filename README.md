# incident-response-lab

A virtualized SOC lab for practising incident handling, built around Wazuh (SIEM/XDR) and Velociraptor (DFIR). The scenario is a malware chain: a phishing email delivers an EICAR `invoice.pdf`, which should be detected, enriched, escalated and contained.

> Work in progress. The base lab and detection are in place. Enrichment, correlation, quarantine and the final report are still being built.

## Architecture

![Incident Response Lab architecture](Incident-response.png)

All VMs run in VirtualBox on a Windows host and share the `snort-net` internal network (10.0.6.0/24). Each VM reaches the internet through its own VirtualBox NAT adapter, which Wazuh uses for Slack and VirusTotal.

| Host | IP | Role |
|---|---|---|
| Wazuh manager | 10.0.6.1 | SIEM/XDR manager |
| Velociraptor | 10.0.6.40 | DFIR server |
| Ubuntu-Server | 10.0.6.2 | Endpoint: Snort NIDS, YARA, Wazuh and Velociraptor agents |
| Windows 11 | 10.0.6.30 | Endpoint: Wazuh and Velociraptor agents |
| Kali | 10.0.6.10 | Attacker, admin browser |
| Metasploitable 2 | 10.0.6.20 | Vulnerable target |

## Done

- Wazuh and Velociraptor agents deployed on Ubuntu and Windows
- Custom detection rules for FIM, YARA and reverse shells
- YARA Active Response that quarantines matching files
- Velociraptor hunt
- Slack alerting for level 12 and above
- Architecture diagram

## Left to do

The next step is to make alerts more trustworthy by enriching YARA detections with VirusTotal lookups and raising the severity when both sources agree. After that comes containment: isolating an infected host on both Linux and Windows while keeping it reachable for Wazuh and Velociraptor, so the investigation can continue on the quarantined machine.

The remaining work is mostly about presenting the incident: a Wazuh dashboard, a flowchart of the attack and response, and a short demo video.

## License

[MIT](LICENSE)
