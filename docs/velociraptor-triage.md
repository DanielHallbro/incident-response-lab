# Velociraptor triage on the isolated host

Isolation keeps the Velociraptor channel (10.0.6.40:8000) open, so the SOC can investigate a host that can't do further harm. There is one artifact per OS:

- [Custom.Incident.Triage.Linux.yaml](../velociraptor/Custom.Incident.Triage.Linux.yaml)
- [Custom.Incident.Triage.Windows.yaml](../velociraptor/Custom.Incident.Triage.Windows.yaml)

Each runs as a hunt and shows only the last `SinceMinutes` (default 30), so the result reads like a short incident report.

| Source | OS | What it answers |
|---|---|---|
| PayloadAuditTrail | Linux | What ran. From auditd: the `curl` that fetched the payload, the `chmod +x` and Wazuh's move to quarantine. |
| SshLogins | Linux | Whose session ran the install and from where. SOC logins through the jump host are filtered out. |
| MarkOfTheWeb | Windows | Where the file came from: `HostUrl`, `ReferrerUrl`, `ZoneId` 3 (Internet). |
| QuarantinedFiles / QuarantinedPayload | both | The quarantined file and its SHA256, which matches Slack and VirusTotal. |
| WazuhResponse | both | Wazuh's own log on the endpoint: YARA hit, quarantine, isolation. |
| NetworkConnections | both | Proof that containment held: only `wazuh-agent` -> 10.0.6.1:1514 and `velociraptor` -> 10.0.6.40:8000. |
| Processes | both | Full process list. |

## Why auditd and not shell history

Isolation cuts the user's shell, so `.bash_history` is never written. auditd watches `/home` and records the exact command lines.

## Running it

1. In the Velociraptor GUI, open View Artifacts, choose Add an Artifact, paste the YAML and save.
2. In Hunt Manager, create a new hunt with the artifact. Set the OS include condition and leave it paused.
3. After isolation, run the hunt. A hunt collects only once per client, so copy it for the next run.

## Post-incident sweep

[windows-agent/yara-rules/webshell-sweep.yar](../windows-agent/yara-rules/webshell-sweep.yar) is a YARA rule for c99/r57 and generic PHP webshells. Run through `Generic.Detection.Yara.Glob`, it found a webshell in `/var/www/html` that was outside the FIM scope.
