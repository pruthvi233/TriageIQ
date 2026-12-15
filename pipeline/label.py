"""Label each incident TRUE or NOISE against the structured ground truth.

Usage: python -m pipeline.label
"""
import json
from pathlib import Path

INCIDENTS, GROUND_TRUTH, OUT = "data/incidents.json", "data/ground_truth.json", "data/incidents_labeled.json"


def label_one(inc, gt):
    scenario_gt = gt.get(inc["scenario"])
    if scenario_gt is None:
        return "UNKNOWN", "no ground truth entry for this scenario"
    if inc["host"] in scenario_gt.get("not_infected", []):
        return "NOISE", "host explicitly confirmed not infected in the exercise answers"
    if inc["host"] not in scenario_gt.get("victims", []):
        return "NOISE", "host is not the documented victim of interest"
    attackers = scenario_gt.get("attackers", [])
    if not attackers:
        return "TRUE", scenario_gt.get("note", "host matches documented victim; no attacker IP published")
    if any(ip in attackers for ip in inc["external_ips"]):
        return "TRUE", "host matches victim and contacted a documented attacker IP"
    return "NOISE", "host matches victim but no overlap with documented attacker IPs - check manually"


def main():
    incidents = json.loads(Path(INCIDENTS).read_text())
    gt = json.loads(Path(GROUND_TRUTH).read_text())
    counts = {"TRUE": 0, "NOISE": 0, "UNKNOWN": 0}
    for inc in incidents:
        label, reason = label_one(inc, gt)
        inc["label"], inc["label_reason"] = label, reason
        counts[label] += 1
    Path(OUT).write_text(json.dumps(incidents, indent=2))

    print(f"{'incident_id':55} {'label':>7}  reason")
    for inc in incidents:
        print(f"{inc['incident_id']:55} {inc['label']:>7}  {inc['label_reason']}")
    print(f"\nTOTAL: {counts['TRUE']} TRUE, {counts['NOISE']} NOISE, {counts['UNKNOWN']} UNKNOWN -> {OUT}")

    true_scenarios = {i["scenario"] for i in incidents if i["label"] == "TRUE"}
    for scenario, info in gt.items():
        if info.get("expected_true_incidents", 0) > 0 and scenario not in true_scenarios:
            print(f"!!! COVERAGE GAP: {scenario} expected a true incident but produced none (likely zero alerts)")


if __name__ == "__main__":
    main()
