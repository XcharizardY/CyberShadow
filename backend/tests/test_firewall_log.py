"""Firewall log parsing: normalization, skip reporting and payload-free errors."""
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.services.firewall_log import (
    MAX_LINE_CHARS,
    format_timestamp,
    parse_firewall_log,
    parse_line,
    parse_timestamp,
)

SAMPLE_LOG = Path(__file__).parent / "fixtures" / "sample_firewall.log"
VALID_LINE = "2026-11-06T14:20:02Z,INBOUND,BLOCK,TCP,203.0.113.200,55000,10.0.0.80,22"


def row(
    timestamp: str = "2026-11-06T14:20:02Z",
    direction: str = "INBOUND",
    action: str = "BLOCK",
    protocol: str = "TCP",
    src_ip: str = "203.0.113.200",
    src_port: str = "55000",
    dst_ip: str = "10.0.0.80",
    dst_port: str = "22",
) -> str:
    return ",".join((timestamp, direction, action, protocol, src_ip, src_port, dst_ip, dst_port))


def test_valid_line_is_structured():
    event = parse_line(VALID_LINE)
    assert event is not None
    assert event.direction == "INBOUND"
    assert event.action == "BLOCK"
    assert event.protocol == "TCP"
    assert event.src_ip == "203.0.113.200"
    assert event.src_port == 55000
    assert event.dst_ip == "10.0.0.80"
    assert event.dst_port == 22
    assert event.occurred_at == datetime(2026, 11, 6, 14, 20, 2, tzinfo=timezone.utc)


def test_aliases_and_ip_addresses_are_normalized():
    event = parse_line(row(timestamp="2026-11-06T17:20:02+03:00", direction="out", action="accept", protocol="udp", src_ip="2001:0DB8::1", dst_ip="10.0.0.1"))
    assert event is not None
    assert event.direction == "OUTBOUND"
    assert event.action == "ALLOW"
    assert event.protocol == "UDP"
    assert event.src_ip == "2001:db8::1"
    assert event.dst_ip == "10.0.0.1"


def test_timestamp_normalization_and_formatting():
    assert parse_timestamp("2026-11-06T17:20:02+03:00") == datetime(2026, 11, 6, 14, 20, 2, tzinfo=timezone.utc)
    assert parse_timestamp("2026-11-06T14:20:02.250Z") == datetime(2026, 11, 6, 14, 20, 2, 250000, tzinfo=timezone.utc)
    assert format_timestamp(datetime(2026, 11, 6, 14, 20, 2, tzinfo=timezone.utc)) == "2026-11-06T14:20:02Z"
    assert format_timestamp(datetime(2026, 11, 6, 14, 20, 2, 250000)) == "2026-11-06T14:20:02.250000Z"
    with pytest.raises(ValueError, match="invalid timestamp"):
        parse_timestamp("not-a-timestamp")


def test_comments_and_blank_lines_are_ignored():
    parsed = parse_firewall_log(f"\n# heading\n{VALID_LINE}\n   \n")
    assert len(parsed.events) == 1
    assert parsed.skipped == 0
    assert parsed.errors == ()


def test_malformed_lines_report_reasons_without_echoing_values():
    canary = "CANARY-198.51.100.240"
    data = "\n".join([
        row(src_ip=canary),
        row(direction="SIDEWAYS"),
        row(src_port="99999"),
        "too,few,columns",
        row(timestamp="yesterday"),
    ])
    parsed = parse_firewall_log(data)
    assert parsed.events == ()
    assert parsed.skipped == 5
    combined = "\n".join(parsed.errors)
    assert "line 1: invalid source IP address" in combined
    assert "line 2: unsupported direction" in combined
    assert "line 3: source port is outside 0-65535" in combined
    assert "line 4: expected 8 fields, got 3" in combined
    assert "line 5: invalid timestamp" in combined
    assert canary not in combined
    assert "SIDEWAYS" not in combined and "99999" not in combined and "yesterday" not in combined


def test_sample_log_has_the_expected_valid_and_malformed_lines():
    parsed = parse_firewall_log(SAMPLE_LOG.read_bytes())
    assert len(parsed.events) == 195
    assert parsed.skipped == 5
    assert [error.split(":")[0] for error in parsed.errors] == ["line 196", "line 197", "line 198", "line 199", "line 200"]
    assert all("input=" not in error for error in parsed.errors)


def test_oversized_line_is_rejected_without_the_payload():
    payload = "x" * (MAX_LINE_CHARS + 10)
    parsed = parse_firewall_log(payload)
    assert parsed.skipped == 1
    assert parsed.errors[0] == f"line 1: line exceeds {MAX_LINE_CHARS} characters"
    assert payload[:20] not in parsed.errors[0]


def test_bytes_are_decoded_with_a_tolerated_bom():
    parsed = parse_firewall_log(("\ufeff" + VALID_LINE + "\n").encode("utf-8"))
    assert len(parsed.events) == 1
    assert parsed.skipped == 0


def test_non_ascii_port_digits_are_not_accepted():
    parsed = parse_firewall_log(row(src_port="٥٥"))
    assert parsed.skipped == 1
    assert parsed.errors == ("line 1: source port is not a number",)


def test_parse_line_returns_none_for_malformed_input():
    assert parse_line("") is None
    assert parse_line("# comment") is None
    assert parse_line(row(action="MAYBE")) is None
