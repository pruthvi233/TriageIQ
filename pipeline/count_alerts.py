"""Count alerts per scenario from Suricata eve.json files.

Separates capture artifacts (e.g. "invalid checksum" events caused by NIC checksum
offload when capturing on the same machine) from usable alerts, so the numbers we
report later are honest. Writes results/scale.json. Usage:
    python -m pipeline.count_alerts [suricata_dir] [output_json]
"""
import json
import sys
from collections import Counter
from pathlib import Path

# Signatures that describe how the traffic was captured, not what the traffic did.
ARTIFACT_MARKERS = ("invalid checksum",)


def is_artifact(signature):
    sig = (signature or "").lower()
    return any(marker in sig for marker in ARTIFACT_MARKERS)


def summarize(eve_path):
    raw = artifacts = flows = 0
    sigs = Counter()
    first = last = None
    with open(eve_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            kind = ev.get("event_type")
            if kind == "flow":
                flows += 1
            elif kind == "alert":
                raw += 1
                sig = ev.get("alert", {}).get("signature", "unknown")
                if is_artifact(sig):
                    artifacts += 1
                    continue
                sigs[sig] += 1
                ts = ev.get("timestamp")
                if ts:
                    first = ts if first is None or ts < first else first
                    last = ts if last is None or ts > last else last
    return {
        "alerts": raw,
        "artifact_alerts": artifacts,
        "usable_alerts": raw - artifacts,
        "flows": flows,
        "unique_signatures": len(sigs),
        "top_signatures": sigs.most_common(5),
        "first_alert": first,
        "last_alert": last,
    }


def main(root="data/raw/suricata", out="results/scale.json"):
    root = Path(root)
    scenarios = {}
    for eve in sorted(root.glob("*/eve.json")):
        scenarios[eve.parent.name] = summarize(eve)
    total_raw = sum(s["alerts"] for s in scenarios.values())
    total_art = sum(s["artifact_alerts"] for s in scenarios.values())
    result = {
        "scenarios": len(scenarios),
        "total_raw_alerts": total_raw,
        "total_artifact_alerts": total_art,
        "total_usable_alerts": total_raw - total_art,
        "total_flows": sum(s["flows"] for s in scenarios.values()),
        "per_scenario": scenarios,
    }
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w") as f:
        json.dump(result, f, indent=2)
    print(f"{'scenario':36} {'raw':>7} {'artifact':>9} {'usable':>7} {'flows':>7} {'sigs':>5}")
    for name, s in scenarios.items():
        print(f"{name:36} {s['alerts']:>7} {s['artifact_alerts']:>9} {s['usable_alerts']:>7} {s['flows']:>7} {s['unique_signatures']:>5}")
    print(f"\nTOTAL: {result['scenarios']} scenarios | raw {total_raw} | artifacts {total_art} | usable {total_raw - total_art} -> {out}")
    return result


if __name__ == "__main__":
    main(*sys.argv[1:3])
