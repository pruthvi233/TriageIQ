"""Count raw alerts per scenario from Suricata eve.json files.

Produces results/scale.json - the first real numbers for the project
(scenarios, raw alerts, unique signatures). Usage:
    python -m pipeline.count_alerts [suricata_dir] [output_json]
"""
import json
import sys
from collections import Counter
from pathlib import Path


def summarize(eve_path):
    alerts = flows = 0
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
                alerts += 1
                sigs[ev.get("alert", {}).get("signature", "unknown")] += 1
                ts = ev.get("timestamp")
                if ts:
                    first = ts if first is None or ts < first else first
                    last = ts if last is None or ts > last else last
    return {
        "alerts": alerts,
        "flows": flows,
        "unique_signatures": len(sigs),
        "top_signatures": sigs.most_common(5),
        "first_alert": first,
        "last_alert": last,
    }


def main(root="data/raw/suricata", out="results/scale.json"):
    root = Path(root)
    scenarios = {}
    all_sigs = set()
    for eve in sorted(root.glob("*/eve.json")):
        info = summarize(eve)
        scenarios[eve.parent.name] = info
        all_sigs.update(sig for sig, _ in info["top_signatures"])
    result = {
        "scenarios": len(scenarios),
        "total_alerts": sum(s["alerts"] for s in scenarios.values()),
        "total_flows": sum(s["flows"] for s in scenarios.values()),
        "per_scenario": scenarios,
    }
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w") as f:
        json.dump(result, f, indent=2)
    print(f"{'scenario':40} {'alerts':>8} {'flows':>8} {'sigs':>6}")
    for name, s in scenarios.items():
        print(f"{name:40} {s['alerts']:>8} {s['flows']:>8} {s['unique_signatures']:>6}")
    print(f"\nTOTAL: {result['scenarios']} scenarios, {result['total_alerts']} raw alerts -> {out}")
    return result


if __name__ == "__main__":
    main(*sys.argv[1:3])
