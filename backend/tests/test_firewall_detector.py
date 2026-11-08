"""Firewall detection rules at, below and above each threshold, plus the conditions that must not alert."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone

from app.services.firewall_log import (
    FirewallEvent,
    RULE_LABELS,
    detect_all,
    detect_blocked_bursts,
    detect_port_scans,
    detect_unusual_outbound,
)

BASE = datetime(2026, 11, 6, 14, 0, 0, tzinfo=timezone.utc)


def event(
    seconds: int = 0,
    *,
    action: str = "BLOCK",
    direction: str = "INBOUND",
    protocol: str = "TCP",
    src_ip: str = "203.0.113.50",
    src_port: int = 50000,
    dst_ip: str = "10.0.0.80",
    dst_port: int = 22,
    event_id: int = 0,
) -> FirewallEvent:
    return FirewallEvent(
        occurred_at=BASE + timedelta(seconds=seconds),
        direction=direction,
        action=action,
        protocol=protocol,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        event_id=event_id,
    )


def test_blocked_burst_alerts_at_the_threshold_and_not_below():
    assert detect_blocked_bursts([event(seconds=i) for i in range(9)]) == []
    alerts = detect_blocked_bursts([event(seconds=i) for i in range(10)])
    assert len(alerts) == 1
    assert alerts[0].rule == "blocked_burst"
    assert alerts[0].severity == "high"
    assert alerts[0].src_ip == "203.0.113.50"
    assert "10 blocked attempts" in alerts[0].details


def test_blocked_burst_outside_the_window_does_not_alert():
    events = [event(seconds=i * 10) for i in range(10)]
    assert detect_blocked_bursts(events) == []


def test_blocked_burst_resets_after_each_alert():
    alerts = detect_blocked_bursts([event(seconds=i) for i in range(20)])
    assert len(alerts) == 2
    assert alerts[0].occurred_at == BASE + timedelta(seconds=9)
    assert alerts[1].occurred_at == BASE + timedelta(seconds=19)


def test_blocked_burst_ignores_allowed_events():
    assert detect_blocked_bursts([event(seconds=i, action="ALLOW") for i in range(12)]) == []


def test_port_scan_needs_distinct_ports():
    below = [event(seconds=i, dst_port=1000 + i) for i in range(14)]
    assert detect_port_scans(below) == []

    repeated = [event(seconds=i, dst_port=22) for i in range(20)]
    assert detect_port_scans(repeated) == []

    scan = [event(seconds=i, dst_port=1000 + i) for i in range(15)]
    alerts = detect_port_scans(scan)
    assert len(alerts) == 1
    assert alerts[0].rule == "port_scan"
    assert "15 distinct destination ports" in alerts[0].details


def test_port_scan_requires_inbound_blocked_supported_protocol():
    scan = [event(seconds=i, dst_port=1000 + i) for i in range(15)]
    assert detect_port_scans([replace(item, direction="OUTBOUND") for item in scan]) == []
    assert detect_port_scans([replace(item, action="ALLOW") for item in scan]) == []
    assert detect_port_scans([replace(item, protocol="ICMP") for item in scan]) == []


def test_port_scan_resets_after_each_alert():
    events = []
    for index in range(30):
        events.append(event(seconds=index, dst_port=1000 + index))
    alerts = detect_port_scans(events)
    assert len(alerts) == 2


def test_unusual_outbound_alerts_only_for_allowed_outbound_watchlisted_ports():
    alert = detect_unusual_outbound([event(seconds=1, direction="OUTBOUND", action="ALLOW", dst_port=4444)])
    assert len(alert) == 1
    assert alert[0].rule == "unusual_outbound"
    assert alert[0].severity == "medium"
    assert "4444" in alert[0].details

    assert detect_unusual_outbound([event(direction="OUTBOUND", action="BLOCK", dst_port=4444)]) == []
    assert detect_unusual_outbound([event(direction="INBOUND", action="ALLOW", dst_port=4444)]) == []
    assert detect_unusual_outbound([event(direction="OUTBOUND", action="ALLOW", dst_port=443)]) == []


def test_detect_all_is_sorted_and_labelled():
    events = [
        event(seconds=5, direction="OUTBOUND", action="ALLOW", dst_port=3389),
        *[event(seconds=i, dst_port=1000 + i) for i in range(15)],
        *[event(seconds=i, src_ip="198.51.100.9", dst_port=22) for i in range(10)],
    ]
    alerts = detect_all(events)
    assert [alert.occurred_at for alert in alerts] == sorted(alert.occurred_at for alert in alerts)
    assert {alert.rule for alert in alerts} == set(RULE_LABELS)
    assert all(len(alert.details) <= 500 for alert in alerts)
