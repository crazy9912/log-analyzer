"""CaseForge SOC - deterministic Windows authentication/process correlation.

Inputs are normalized JSON lines or a JSON array. Synthetic demo uses RFC 5737 IPs.
Rules are triage leads, NOT proof of compromise.
"""
from collections import defaultdict
from datetime import datetime, timezone
import json

SUSPICIOUS_PROCESS_TERMS = ("-encodedcommand", "frombase64string", "downloadstring", "invoke-expression", " i e x ", " -enc ")
SYSTEM_PROCESSES = ("cmd.exe", "powershell.exe", "pwsh.exe")

def normalize(event):
    """Normalize event fields without executing any content."""
    e = dict(event)
    ts = e.get("timestamp", e.get("ts"))
    if isinstance(ts, (int, float)):
        value = float(ts)
    elif isinstance(ts, str):
        value = datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    else:
        raise ValueError("Missing or invalid timestamp")
    if not -62135596800 <= value <= 253402300799:
        raise ValueError("Timestamp out of range")
    eid = int(e.get("event_id", e.get("EventID", 0)))
    return {
        "timestamp": value, "event_id": eid,
        "host": str(e.get("host", "unknown"))[:100],
        "user": str(e.get("user", "unknown"))[:100],
        "src_ip": str(e.get("src_ip", ""))[:100],
        "process": str(e.get("process", ""))[:300],
        "parent": str(e.get("parent", ""))[:300],
        "command_line": str(e.get("command_line", ""))[:1000],
        "record_id": str(e.get("record_id", ""))[:100],
    }

def correlate(events):
    rows = sorted((normalize(e) for e in events), key=lambda e: e["timestamp"])
    if len(rows) > 100000:
        raise ValueError("Limit analysis to 100000 events")
    findings, failed_by_key, admin_by_host = [], defaultdict(list), defaultdict(list)
    for e in rows:
        if e["event_id"] == 4625:
            failed_by_key[(e["host"], e["user"], e["src_ip"])].append(e)
        if e["event_id"] == 4672:
            admin_by_host[(e["host"], e["user"])].append(e)
    def emit(rule, severity, summary, evidence, guidance):
        first = evidence[0]
        findings.append({
            "id": "CF-%03d" % (len(findings) + 1),
            "rule": rule, "severity": severity, "summary": summary,
            "host": first["host"], "user": first["user"],
            "first_seen": min(x["timestamp"] for x in evidence),
            "last_seen": max(x["timestamp"] for x in evidence),
            "event_ids": [x["event_id"] for x in evidence],
            "record_ids": [x["record_id"] for x in evidence],
            "evidence_count": len(evidence), "guidance": guidance,
        })
    for (host, user, src), failures in failed_by_key.items():
        for index, e in enumerate(failures):
            window = [x for x in failures if e["timestamp"] - 300 < x["timestamp"] <= e["timestamp"]]
            if len(window) >= 5:
                emit("Authentication brute-force pattern", "High",
                     f"Five or more failed logons for {user} on {host} within five minutes, from {src or 'unknown source'}.",
                     window, "Verify source legitimacy, check account lockouts and related successful logons.")
                break
    for e in rows:
        if e["event_id"] == 4624:
            failures = failed_by_key.get((e["host"], e["user"], e["src_ip"]), [])
            related = [x for x in failures if 0 <= e["timestamp"] - x["timestamp"] <= 600]
            if len(related) >= 5:
                emit("Successful login after failures", "Critical",
                     f"Successful logon for {e['user']} followed repeated failures from the same source.",
                     related[-8:] + [e], "Validate user and source, review session activity and escalate if unauthorized.")
        if e["event_id"] in (1, 4688):
            command = (" " + e["command_line"].lower() + " ")
            executable = e["process"].replace("\\", "/").split("/")[-1].lower()
            if executable in SYSTEM_PROCESSES and any(term in command for term in SUSPICIOUS_PROCESS_TERMS):
                emit("Suspicious shell command", "High",
                     f"Suspicious command-line pattern on {e['host']} for {e['user']}.",
                     [e], "Inspect process tree and script content in an isolated environment; validate admin activity.")
        if e["event_id"] == 4720:
            emit("New user account created", "Medium",
                 f"New local/domain account event observed on {e['host']}.",
                 [e], "Check change ticket, creating principal and subsequent privileges.")
    return sorted(findings, key=lambda f: (-{"Critical":4,"High":3,"Medium":2,"Low":1}[f["severity"]],f["first_seen"],f["id"]))

def demo_events():
    start = 1798257600
    events = []
    for i in range(6):
        events.append(dict(timestamp=start+i*24,event_id=4625,host="WIN-LAB-01",user="lab-admin",src_ip="192.0.2.44",record_id=f"A{i+1}"))
    events += [
        dict(timestamp=start+170,event_id=4624,host="WIN-LAB-01",user="lab-admin",src_ip="192.0.2.44",record_id="A7"),
        dict(timestamp=start+190,event_id=4672,host="WIN-LAB-01",user="lab-admin",src_ip="192.0.2.44",record_id="A8"),
        dict(timestamp=start+260,event_id=1,host="WIN-LAB-01",user="lab-admin",process="powershell.exe",parent="winword.exe",command_line="powershell.exe -EncodedCommand [REDACTED LAB TOKEN]",record_id="P1"),
        dict(timestamp=start+310,event_id=4720,host="DC-LAB-01",user="svc-helpdesk",record_id="U1"),
        dict(timestamp=start+340,event_id=4624,host="WIN-LAB-02",user="employee",src_ip="198.51.100.10",record_id="B1"),
        dict(timestamp=start+380,event_id=1,host="WIN-LAB-02",user="employee",process="notepad.exe",parent="explorer.exe",command_line="notepad.exe",record_id="P2"),
    ]
    return events

def summary(events):
    rows = [normalize(e) for e in events]
    findings = correlate(rows)
    return {
        "events": len(rows),
        "hosts": len({e["host"] for e in rows}),
        "users": len({e["user"] for e in rows}),
        "findings": findings,
        "event_counts": {str(eid): sum(e["event_id"] == eid for e in rows) for eid in sorted({e["event_id"] for e in rows})},
        "note": "Heuristic triage findings. Check authorization, context and false positives.",
    }

if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description="Analyze normalized Windows/Sysmon events (offline).")
    p.add_argument("--input", help="JSON array or NDJSON of normalized events")
    p.add_argument("--output", default="caseforge-report.json")
    a = p.parse_args()
    if a.input:
        with open(a.input, encoding="utf-8") as f:
            raw = f.read()
        try:
            values = json.loads(raw)
        except json.JSONDecodeError:
            values = [json.loads(s) for s in raw.splitlines() if s.strip()]
        if not isinstance(values, list):
            p.error("Input must be a JSON array or NDJSON")
    else:
        values = demo_events()
    result = summary(values)
    with open(a.output, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    print(f"Analyzed {result['events']} events; {len(result['findings'])} findings; saved {a.output}")
