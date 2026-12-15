from pipeline.correlate import correlate_scenario, internal_host_of, is_internal


def test_is_internal():
    assert is_internal("10.1.2.3") and is_internal("192.168.56.101")
    assert not is_internal("8.8.8.8")


def test_internal_host_of_picks_the_private_side():
    assert internal_host_of({"src_ip": "10.1.2.3", "dest_ip": "8.8.8.8"}) == "10.1.2.3"
    assert internal_host_of({"src_ip": "8.8.8.8", "dest_ip": "10.1.2.3"}) == "10.1.2.3"


def test_session_splits_on_large_gap():
    alerts = [
        {"ts": "2026-01-01T00:00:00+0000", "src_ip": "10.0.0.5", "dest_ip": "1.2.3.4", "signature": "A", "severity": 1},
        {"ts": "2026-01-01T00:05:00+0000", "src_ip": "10.0.0.5", "dest_ip": "1.2.3.4", "signature": "A", "severity": 1},
        {"ts": "2026-01-01T02:00:00+0000", "src_ip": "10.0.0.5", "dest_ip": "1.2.3.4", "signature": "A", "severity": 1},
    ]
    incidents = correlate_scenario("s", alerts)
    assert len(incidents) == 2  # the 2-hour gap splits it
    assert incidents[0]["alert_count"] == 2
    assert incidents[1]["alert_count"] == 1
