# Wazuh dashboard

"Incident Response - EICAR Malware Chain", exported in [dashboard/incident-dashboard.ndjson](../dashboard/incident-dashboard.ndjson).

| Visualization | Type | Shows |
|---|---|---|
| Detection chain by rule | Table | Alert count per rule, filtered to the incident rules. Reads top to bottom as the chain. |
| VirusTotal verdicts | Table | File path and number of positive engines per lookup |
| Alerts by endpoint | Pie | Which agent was hit |
| Alerts Over Time | Histogram | Alerts per rule over time. One incident is one short burst. |

## Import

Dashboards Management -> Saved objects -> Import, then pick the `.ndjson` file.

Suggested query and time range for a demo run:

```
rule.id: (100300 or 100301 or 100302 or 100303 or 100110 or 100111 or 100112 or 108001 or 108002 or 100120 or 100121)
```

Last 15 minutes keeps each run separate.
