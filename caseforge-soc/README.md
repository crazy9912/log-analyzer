# CaseForge SOC — Windows Security Event Correlation & Investigation

A functional **SOC Analyst L1 portfolio project** built around Windows Security and Sysmon event correlation, investigation workflow, analyst dispositions, and incident reporting. Added to this repository under `caseforge-soc/` without replacing the existing log-analyzer project.

## Features

- Normalized Windows Security Event IDs **4624 (logon), 4625 (failed logon), 4672 (privileges), 4688 (process creation), 4720 (account creation)** and **Sysmon Event ID 1 (process creation)**.
- Four detection patterns:
  1. 5+ failed logins from one account/IP within 5 minutes;
  2. successful login after 5+ recent failures;
  3. suspicious PowerShell or cmd command-line indicators;
  4. user account creation that should be validated.
- Offline JSON / newline-delimited JSON log ingestion.
- Severity-ranked SIEM-style alerts and contextual evidence.
- Interactive dashboard: investigation notes, benign/escalated/closed dispositions, event timeline, and JSON report export.
- Local unit tests and fully synthetic sample events.

## Try the interactive dashboard

Open [CaseForge SOC dashboard](../index.html). Once GitHub Pages is enabled for the repository, the root `index.html` serves the static interactive demo.

The browser demo **does not send any event data to a server**. Import your own normalized JSON locally. It supports up to 10,000 events per import.

## Run the Python detection engine

Requires Python 3.10+, no third-party libraries:

```bash
cd caseforge-soc
python -m unittest -v
python engine.py --output caseforge-report.json
python engine.py --input my-normalized-events.json --output result.json
```

A normalized event has this shape:

```json
{
  "timestamp": "2026-12-26T08:30:00Z",
  "event_id": 4625,
  "host": "WIN-LAB-01",
  "user": "lab-user",
  "src_ip": "192.0.2.10",
  "record_id": "LAB-1"
}
```

For Sysmon and 4688 events, optional fields include `process`, `parent`, and `command_line`. This is a **normalized data format**; it does not parse raw Windows .evtx files or query Splunk directly. Export and normalize only logs you have permission to analyze.

## Detection logic

| Rule | Trigger | Priority |
|---|---|---|
| Failed logon burst | Five 4625 events within 300 seconds for host, username, source IP | High |
| Login after failures | 4624 after at least five recent 4625 events for same account/IP | Critical |
| Suspicious shell command | Sysmon 1 / Windows 4688 with selected process command indicators | High |
| New user creation | Windows 4720 event | Medium |

These are **triage indicators** and do not establish an actual security compromise. Verify against change tickets, identity context, baseline activity, and incident response policy.

## Project architecture

```text
Windows/Sysmon normalized event JSON
                 │
       Python correlation engine
                 │
        Finding/evidence JSON
                 │
       SOC analyst case review

Browser-side analysis: JSON → JS correlation → dashboard → report
```

## Security and privacy

Do not upload private Windows logs or customer data to a public repository. Sanitize personally identifying information, tokens and credentials. The online static dashboard performs processing locally and displays only synthetic data until a file is imported. Investigation dispositions are temporary until exported; no backend persistence or authentication is included.

## Author

Mopuri Chandu — cybersecurity project portfolio.
