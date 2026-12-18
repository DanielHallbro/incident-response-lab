# Architecture

![Architecture](../diagrams/architecture.png)

All VMs run in VirtualBox on a Windows host and share the internal network `snort-net` (10.0.6.0/24). Each VM has its own NAT adapter for outbound traffic. In the incident flow only the Wazuh manager uses it, for VirusTotal and Slack.

## Hosts

| Host | IP | Open ports (tcp) | Agents |
|---|---|---|---|
| Wazuh manager | 10.0.6.1 | 1514/1515 agents, 443 dashboard, 55000 API | - |
| Velociraptor | 10.0.6.40 | 8000 clients (TLS), 8889 GUI | - |
| Ubuntu Server | 10.0.6.2 | 22 SSH, Snort NIDS | Wazuh (001), Velociraptor |
| Windows 11 | 10.0.6.30 | 22 SSH (OpenSSH) | Wazuh (004), Velociraptor |
| Kali | 10.0.6.10 | 8080 demo web server | none |
| Metasploitable 2 | 10.0.6.20 | many vulnerable services | none |

## Data flows

| From -> to | Port | Purpose |
|---|---|---|
| Agents -> Wazuh | 1514, 1515/tcp | Events, enrollment |
| Wazuh -> agents | 1514/tcp | Active response: YARA, isolation |
| Clients -> Velociraptor | 8000/tcp TLS | C2: hunts and collection |
| Snort -> Wazuh agent | local file | Alert log through localfile |
| YARA and isolation scripts -> Wazuh agent | local file | active-responses.log |
| Wazuh -> VirusTotal | 443/tcp | File hash lookup, FIM rules only |
| Wazuh -> Slack | 443/tcp | Webhook, level 12 and above |
| Endpoints -> Kali | 8080/tcp | Malware download (demo) |
| Kali -> Wazuh, Velociraptor | 443, 8889/tcp | Admin dashboards |

## During isolation

An isolated endpoint can only reach 10.0.6.1 (Wazuh) and 10.0.6.40 (Velociraptor). These are the green lines in the diagram. The Wazuh agent keeps reporting and the Velociraptor client stays online for hunts. Everything else is dropped, including IPv6 and sessions that were already open.

## Endpoint monitoring

- **Ubuntu:** real-time FIM with whodata (auditd) on `/home`, `/etc` and `/var/ossec/etc`. See [ubuntu-agent/ossec.conf-syscheck-excerpt.xml](../ubuntu-agent/ossec.conf-syscheck-excerpt.xml).
- **Windows:** real-time FIM on the user's Downloads folder. See [windows-agent/ossec.conf-syscheck-excerpt.xml](../windows-agent/ossec.conf-syscheck-excerpt.xml).
