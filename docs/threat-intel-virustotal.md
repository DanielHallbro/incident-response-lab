# Threat intelligence: VirusTotal

## How it works

Wazuh ships a VirusTotal integration, `/var/ossec/integrations/virustotal.py` on the manager (Wazuh 4.14, used unmodified). `wazuh-integratord` on the manager runs it for selected alerts. It sends the file's MD5 to the VirusTotal v2 `file/report` endpoint and writes the answer back to Wazuh as a new event, with `virustotal.positives`, `virustotal.total`, `virustotal.permalink` and more. The stock rule 87105 fires on a positive result. The custom rules build on it.

## Keeping API calls low

The free tier allows 4 lookups per minute and 500 per day. Only the four custom FIM rules trigger a lookup, so only new or changed files in `/home` (Ubuntu) and Downloads (Windows) are checked. YARA runs locally on the agent and costs nothing.

```xml
<integration>
  <name>virustotal</name>
  <api_key>REDACTED_VIRUSTOTAL_API_KEY</api_key>
  <rule_id>100300,100301,100302,100303</rule_id>
  <alert_format>json</alert_format>
</integration>
```

## Correlation with YARA

| Rule | Level | Fires when | Effect |
|---|---|---|---|
| 100110 | 10 | VirusTotal reports positives | Dashboard only |
| 100111 | 15 | VirusTotal positive after a YARA match (108001), same agent, within 120 s | Slack and isolation |
| 100112 | 15 | YARA scan complete (108005) after a VirusTotal positive (100110), same agent, within 120 s | Slack and isolation |

Wazuh correlation only looks backwards: a rule fires on the second event and checks that the first one happened. So it takes two rules, one for each order. Both use `ignore="60"` to give one alert per incident.

A rule can only print fields from the event that fired it. 100111 shows the VirusTotal engine count, MD5, SHA1, scan date and report link. 100112 shows the file, the YARA rules and the SHA256, plus a VirusTotal link built from the hash.

The rules are in [wazuh-manager/local_rules.xml](../wazuh-manager/local_rules.xml) and the integration block is in [wazuh-manager/ossec.conf-custom-sections.xml](../wazuh-manager/ossec.conf-custom-sections.xml).
