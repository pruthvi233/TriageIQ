"""Correlate Suricata alerts into host-centric incidents.

An incident is all usable alerts for one internal host within one scenario,
split into separate incidents when the gap between consecutive alerts
exceeds SESSION_GAP_SECONDS. Host-centric grouping was chosen because
First to Last and Nemotodes each showed one infected host contacting
many external C2 servers; grouping by (attacker, victim) pair would have
split a single infection into many incidents.

Usage: python -m pipeline.correlate [suricata_dir] [output_json]
"""
import ipaddress
import json
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from pipeline.count_alerts import is_artifact

SESSION_GAP_SECONDS = 1800  # 30 minutes


def is_internal(ip):
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def parse_ts(ts):
    return datetime.fromisoformat(ts)


def load_alerts(eve_path):
    alerts = []
    with open(eve_path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if ev.get("event_type") != "alert":
                continue
            sig = ev.get("alert", {}).get("signature", "unknown")
            if is_artifact(sig):
                continue
            ts = ev.get("timestamp")
            if not ts:
                continue
            alerts.append({
                "ts": ts, "src_ip": ev.get("src_ip"), "dest_ip": ev.get("dest_ip"),
                "signature": sig, "severity": ev.get("alert", {}).get("severity"),
            })
    return alerts


def internal_host_of(alert):
    src_i, dst_i = is_internal(alert["src_ip"]), is_internal(alert["dest_ip"])
    if src_i and not dst_i:
        return alert["src_ip"]
    if dst_i and not src_i:
        return alert["dest_ip"]
    if src_i and dst_i:
        return alert["src_ip"]  # both internal (e.g. host <-> domain controller)
    return None


def correlate_scenario(scenario, alerts):
    by_host = defaultdict(list)
    for a in alerts:
        host = internal_host_of(a)
        if host:
            by_host[host].append(a)

    incidents = []
    for host, host_alerts in by_host.items():
        host_alerts.sort(key=lambda a: a["ts"])
        sessions, current = [], [host_alerts[0]]
        for prev, cur in zip(host_alerts, host_alerts[1:]):
            gap = (parse_ts(cur["ts"]) - parse_ts(prev["ts"])).total_seconds()
            if gap > SESSION_GAP_SECONDS:
                sessions.append(current)
                current = []
            current.append(cur)
        sessions.append(current)

        for i, sess in enumerate(sessions, 1):
            external_ips = sorted({
                (a["dest_ip"] if a["src_ip"] == host else a["src_ip"]) for a in sess
            } - {host})
            sevs = [a["severity"] for a in sess if a["severity"] is not None]
            incidents.append({
                "incident_id": f"{scenario}__{host}__{i}",
                "scenario": scenario, "host": host,
                "start": sess[0]["ts"], "end": sess[-1]["ts"],
                "alert_count": len(sess),
                "unique_signatures": sorted({a["signature"] for a in sess}),
                "external_ips": external_ips,
                "best_severity": min(sevs) if sevs else None,  # 1 = highest in Suricata
            })
    return incidents


def main(root="data/raw/suricata", out="data/incidents.json"):
    root = Path(root)
    all_incidents = []
    for eve in sorted(root.glob("*/eve.json")):
        scenario = eve.parent.name
        alerts = load_alerts(eve)
        if alerts:
            all_incidents.extend(correlate_scenario(scenario, alerts))

    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(all_incidents, indent=2))

    print(f"{'incident_id':55} {'alerts':>7} {'sigs':>5}")
    for inc in all_incidents:
        print(f"{inc['incident_id']:55} {inc['alert_count']:>7} {len(inc['unique_signatures']):>5}")
    print(f"\nTOTAL: {len(all_incidents)} incidents -> {out}")
    return all_incidents


if __name__ == "__main__":
    main(*sys.argv[1:3])
