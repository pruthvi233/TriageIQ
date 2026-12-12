import json

from pipeline.count_alerts import summarize


def _write(path, events):
    path.write_text("\n".join(json.dumps(e) for e in events) + "\n")


def test_summarize_counts_alerts_and_flows(tmp_path):
    eve = tmp_path / "eve.json"
    _write(eve, [
        {"event_type": "alert", "timestamp": "2026-12-12T10:00:00.000000+0000", "alert": {"signature": "A"}},
        {"event_type": "alert", "timestamp": "2026-12-12T10:05:00.000000+0000", "alert": {"signature": "A"}},
        {"event_type": "alert", "timestamp": "2026-12-12T10:07:00.000000+0000", "alert": {"signature": "B"}},
        {"event_type": "flow", "timestamp": "2026-12-12T10:01:00.000000+0000"},
        {"event_type": "dns"},
    ])
    out = summarize(eve)
    assert out["alerts"] == 3
    assert out["flows"] == 1
    assert out["unique_signatures"] == 2
    assert out["first_alert"].startswith("2026-12-12T10:00")
    assert out["last_alert"].startswith("2026-12-12T10:07")


def test_summarize_skips_bad_lines(tmp_path):
    eve = tmp_path / "eve.json"
    eve.write_text('not json\n{"event_type": "alert", "alert": {"signature": "X"}}\n')
    assert summarize(eve)["alerts"] == 1


def test_summarize_separates_capture_artifacts(tmp_path):
    eve = tmp_path / "eve.json"
    _write(eve, [
        {"event_type": "alert", "timestamp": "2026-12-12T10:00:00.000000+0000", "alert": {"signature": "SURICATA TCPv4 invalid checksum"}},
        {"event_type": "alert", "timestamp": "2026-12-12T10:00:01.000000+0000", "alert": {"signature": "SURICATA TCPv6 invalid checksum"}},
        {"event_type": "alert", "timestamp": "2026-12-12T10:00:02.000000+0000", "alert": {"signature": "ET DNS Query for .to TLD"}},
    ])
    out = summarize(eve)
    assert out["alerts"] == 3
    assert out["artifact_alerts"] == 2
    assert out["usable_alerts"] == 1
    assert out["unique_signatures"] == 1
