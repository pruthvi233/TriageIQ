import json
from datetime import datetime
from pathlib import Path

MALWARE_WORDS = ("MALWARE", "TROJAN", "RAT ", "BACKDOOR", "ATTACK_RESPONSE", "EXPLOIT", "SHELLCODE", "C2", "CNC", "RETURNED ROOT", "LANDUPDATE", "EXPLOIT_KIT", "PHISHING", "REMOTE_ACCESS", "TROJAN_ACTIVITY")

def duration_seconds(inc):
    try:
        start = datetime.fromisoformat(inc["start"])
        end = datetime.fromisoformat(inc["end"])
        return max((end - start).total_seconds(), 0.0)
    except Exception:
        return 0.0

def has_malware_keyword(inc):
    joined = " ".join(inc["unique_signatures"]).upper()
    return int(any(w in joined for w in MALWARE_WORDS))

def to_row(inc):
    return {
        "incident_id": inc["incident_id"],
        "scenario": inc["scenario"],
        "alert_count": inc["alert_count"],
        "unique_signature_count": len(inc["unique_signatures"]),
        "external_ip_count": len(inc["external_ips"]),
        "duration_seconds": duration_seconds(inc),
        "best_severity": inc["best_severity"] if inc["best_severity"] is not None else 3,
        "has_malware_keyword": has_malware_keyword(inc),
        "label": 1 if inc["label"] == "TRUE" else 0,
    }

def main(inp="data/incidents_labeled.json", out="data/features.json"):
    incidents = json.loads(Path(inp).read_text())
    rows = [to_row(i) for i in incidents]
    Path(out).write_text(json.dumps(rows, indent=2))
    cols = ["incident_id", "alert_count", "unique_signature_count", "external_ip_count", "duration_seconds", "best_severity", "has_malware_keyword", "label"]
    print(" ".join(f"{c:>22}" for c in cols))
    for r in rows:
        print(" ".join(f"{str(r[c])[:22]:>22}" for c in cols))
    print(f"\n{len(rows)} rows -> {out}")
    return rows

if __name__ == "__main__":
    main()
