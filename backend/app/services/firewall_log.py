"""Parse normalized firewall logs and run the three deterministic detection rules.

The parser and detector are pure: they take text or event values and return dataclasses, with no database, network or
web-framework dependency. The import service owns persistence, deduplication, lookback and audit.

Log format (one record per line, exactly eight columns):

    timestamp,direction,action,protocol,src_ip,src_port,dst_ip,dst_port

Blank lines and lines beginning with ``#`` are ignored. Malformed records are skipped and reported by line number and
reason only: the offending values never enter an error message, an audit row or an API response.
"""
from __future__ import annotations

import csv
import ipaddress
import re
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Sequence

EXPECTED_FIELD_COUNT = 8
MAX_LINE_CHARS = 4096
MAX_REPORTED_ERRORS = 50

DIRECTION_ALIASES = {
    "IN": "INBOUND",
    "INBOUND": "INBOUND",
    "OUT": "OUTBOUND",
    "OUTBOUND": "OUTBOUND",
}
ACTION_ALIASES = {
    "ALLOW": "ALLOW",
    "ACCEPT": "ALLOW",
    "PASS": "ALLOW",
    "BLOCK": "BLOCK",
    "DENY": "BLOCK",
    "DROP": "BLOCK",
}
PROTOCOL_ALIASES = {"TCP": "TCP", "UDP": "UDP", "ICMP": "ICMP"}

DETECTION_CONFIG: dict[str, dict[str, Any]] = {
    # Many blocked events from one source in a short period.
    "blocked_burst": {"threshold": 10, "window_seconds": 60, "severity": "high"},
    # One inbound source probing many distinct destination ports.
    "port_scan": {
        "distinct_ports": 15,
        "window_seconds": 60,
        "protocols": ("TCP", "UDP"),
        "severity": "high",
    },
    # Allowed outbound traffic to services that are usually risky.
    "unusual_outbound": {
        "ports": frozenset({
            21,     # FTP
            22,     # SSH
            23,     # Telnet
            25,     # SMTP
            135,    # RPC
            139,    # NetBIOS
            445,    # SMB
            1433,   # MSSQL
            1521,   # Oracle
            3306,   # MySQL
            3389,   # RDP
            4444,   # common reverse-shell/Metasploit port
            5900,   # VNC
            6667,   # IRC
            31337,  # historical backdoor port
        }),
        "severity": "medium",
    },
}

RULE_LABELS = {
    "blocked_burst": "Repeated blocked attempts",
    "port_scan": "Port scan",
    "unusual_outbound": "Unusual outbound port",
}
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}

_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")


@dataclass(frozen=True)
class FirewallEvent:
    """One validated firewall record. ``occurred_at`` is an aware UTC datetime."""

    occurred_at: datetime
    direction: str
    action: str
    protocol: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    event_id: int = 0


@dataclass(frozen=True)
class FirewallAlert:
    """One detection result; ``details`` is built from bounded, non-secret evidence."""

    occurred_at: datetime
    rule: str
    severity: str
    src_ip: str
    details: str


@dataclass(frozen=True)
class FirewallParseResult:
    """Validated events plus a bounded, payload-free skip report."""

    events: tuple[FirewallEvent, ...]
    skipped: int
    errors: tuple[str, ...]


def parse_timestamp(raw_value: str) -> datetime:
    """Validate an ISO-8601 timestamp and return an aware UTC datetime."""
    value = raw_value.strip()
    if not value:
        raise ValueError("empty timestamp")
    normalized = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError("invalid timestamp") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def format_timestamp(value: datetime) -> str:
    """Render a datetime with the same UTC representation used by the parser."""
    aware = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    aware = aware.astimezone(timezone.utc)
    timespec = "seconds" if aware.microsecond == 0 else "microseconds"
    return aware.isoformat(timespec=timespec).replace("+00:00", "Z")


def _parse_port(raw_value: str, label: str) -> int:
    value = raw_value.strip()
    # isdigit() accepts non-ASCII numerals; require plain ASCII 0-9 port text.
    if not (value.isascii() and value.isdigit()):
        raise ValueError(f"{label} is not a number")
    port = int(value)
    if not 0 <= port <= 65535:
        raise ValueError(f"{label} is outside 0-65535")
    return port


def _parse_ip(raw_value: str, label: str) -> str:
    value = raw_value.strip()
    if not value:
        raise ValueError(f"empty {label}")
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError as exc:
        raise ValueError(f"invalid {label}") from exc


def _parse_line_with_error(line: str) -> tuple[FirewallEvent | None, str | None]:
    """Parse one line, returning either an event or a bounded reason (never the input)."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None, None
    if len(line) > MAX_LINE_CHARS:
        return None, f"line exceeds {MAX_LINE_CHARS} characters"
    try:
        row = next(csv.reader([line], skipinitialspace=True))
    except (csv.Error, StopIteration):
        return None, "could not parse CSV fields"
    if len(row) != EXPECTED_FIELD_COUNT:
        return None, f"expected {EXPECTED_FIELD_COUNT} fields, got {len(row)}"
    (
        timestamp_raw,
        direction_raw,
        action_raw,
        protocol_raw,
        src_ip_raw,
        src_port_raw,
        dst_ip_raw,
        dst_port_raw,
    ) = (field.strip() for field in row)
    try:
        occurred_at = parse_timestamp(timestamp_raw)
        try:
            direction = DIRECTION_ALIASES[direction_raw.upper()]
        except KeyError as exc:
            raise ValueError("unsupported direction") from exc
        try:
            action = ACTION_ALIASES[action_raw.upper()]
        except KeyError as exc:
            raise ValueError("unsupported action") from exc
        try:
            protocol = PROTOCOL_ALIASES[protocol_raw.upper()]
        except KeyError as exc:
            raise ValueError("unsupported protocol") from exc
        src_ip = _parse_ip(src_ip_raw, "source IP address")
        src_port = _parse_port(src_port_raw, "source port")
        dst_ip = _parse_ip(dst_ip_raw, "destination IP address")
        dst_port = _parse_port(dst_port_raw, "destination port")
    except ValueError as exc:
        return None, str(exc)
    return FirewallEvent(
        occurred_at=occurred_at,
        direction=direction,
        action=action,
        protocol=protocol,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
    ), None


def parse_line(line: str) -> FirewallEvent | None:
    """Parse one line, returning None for malformed or non-event lines."""
    event, _ = _parse_line_with_error(line)
    return event


def parse_firewall_log(
    data: str | bytes,
    *,
    max_reported_errors: int = MAX_REPORTED_ERRORS,
) -> FirewallParseResult:
    """Parse an uploaded log, skipping blank/comment lines and reporting malformed ones by number and reason."""
    if isinstance(data, (bytes, bytearray, memoryview)):
        text = bytes(data).decode("utf-8-sig", errors="replace")
    elif isinstance(data, str):
        text = data.lstrip("\ufeff")
    else:
        raise TypeError("firewall log data must be text or bytes")
    events: list[FirewallEvent] = []
    errors: list[str] = []
    skipped = 0
    for line_number, line in enumerate(text.splitlines(), start=1):
        event, error = _parse_line_with_error(line)
        if event is not None:
            events.append(event)
            continue
        if error is None:
            continue
        skipped += 1
        if len(errors) < max_reported_errors:
            errors.append(f"line {line_number}: {_CONTROL_CHARACTERS.sub('?', error)}")
    return FirewallParseResult(events=tuple(events), skipped=skipped, errors=tuple(errors))


def _prepare(events: Iterable[FirewallEvent]) -> list[FirewallEvent]:
    """Sort usable events chronologically, with the database id as a stable tie-breaker."""
    prepared = []
    for event in events:
        occurred_at = event.occurred_at
        if occurred_at.tzinfo is None:
            occurred_at = occurred_at.replace(tzinfo=timezone.utc)
        prepared.append((occurred_at, event))
    prepared.sort(key=lambda item: (item[0], int(item[1].event_id or 0)))
    return [event for _, event in prepared]


def _alert(event: FirewallEvent, rule: str, severity: str, src_ip: str, details: str) -> FirewallAlert:
    return FirewallAlert(
        occurred_at=event.occurred_at,
        rule=rule,
        severity=severity,
        src_ip=src_ip,
        details=details,
    )


def detect_blocked_bursts(
    events: Sequence[FirewallEvent],
    config: dict[str, Any] | None = None,
) -> list[FirewallAlert]:
    """Alert when one source is blocked repeatedly inside a time window.

    The window resets after each alert, so a sustained flood produces one alert per threshold instead of one for every
    later block.
    """
    settings = config or DETECTION_CONFIG["blocked_burst"]
    threshold = int(settings["threshold"])
    window = timedelta(seconds=int(settings["window_seconds"]))
    severity = str(settings["severity"])

    by_source: dict[str, list[FirewallEvent]] = defaultdict(list)
    for event in _prepare(events):
        if event.action != "BLOCK" or not event.src_ip:
            continue
        by_source[event.src_ip].append(event)

    alerts: list[FirewallAlert] = []
    for source, source_events in by_source.items():
        recent: deque[FirewallEvent] = deque()
        for event in source_events:
            recent.append(event)
            while recent and event.occurred_at - recent[0].occurred_at > window:
                recent.popleft()
            if len(recent) >= threshold:
                first_seen = recent[0].occurred_at
                duration = int((event.occurred_at - first_seen).total_seconds())
                ports = sorted({item.dst_port for item in recent})
                port_text = ", ".join(str(port) for port in ports[:8])
                if len(ports) > 8:
                    port_text += f", +{len(ports) - 8} more"
                details = (
                    f"{len(recent)} blocked attempts in {duration} seconds "
                    f"(threshold: {threshold} within {int(window.total_seconds())}s); "
                    f"destination ports: {port_text or 'unknown'}."
                )
                alerts.append(_alert(event, "blocked_burst", severity, source, details))
                recent.clear()
    return alerts


def detect_port_scans(
    events: Sequence[FirewallEvent],
    config: dict[str, Any] | None = None,
) -> list[FirewallAlert]:
    """Alert when one inbound source probes many distinct destination ports."""
    settings = config or DETECTION_CONFIG["port_scan"]
    threshold = int(settings["distinct_ports"])
    window = timedelta(seconds=int(settings["window_seconds"]))
    protocols = {str(value).upper() for value in settings["protocols"]}
    severity = str(settings["severity"])

    by_source: dict[str, list[FirewallEvent]] = defaultdict(list)
    for event in _prepare(events):
        if event.direction != "INBOUND" or event.action != "BLOCK" or event.protocol not in protocols:
            continue
        if event.src_ip:
            by_source[event.src_ip].append(event)

    alerts: list[FirewallAlert] = []
    for source, source_events in by_source.items():
        recent: deque[FirewallEvent] = deque()
        ports: Counter[int] = Counter()
        for event in source_events:
            recent.append(event)
            ports[event.dst_port] += 1
            while recent and event.occurred_at - recent[0].occurred_at > window:
                expired = recent.popleft()
                ports[expired.dst_port] -= 1
                if ports[expired.dst_port] <= 0:
                    del ports[expired.dst_port]
            if len(ports) >= threshold:
                first_seen = recent[0].occurred_at
                duration = int((event.occurred_at - first_seen).total_seconds())
                targets = sorted({item.dst_ip for item in recent if item.dst_ip})
                target_text = ", ".join(targets[:5])
                if len(targets) > 5:
                    target_text += f", +{len(targets) - 5} more"
                details = (
                    f"{len(ports)} distinct destination ports probed in {duration} "
                    f"seconds (threshold: {threshold} within {int(window.total_seconds())}s); "
                    f"targets: {target_text or 'unknown'}."
                )
                alerts.append(_alert(event, "port_scan", severity, source, details))
                recent.clear()
                ports.clear()
    return alerts


def detect_unusual_outbound(
    events: Sequence[FirewallEvent],
    config: dict[str, Any] | None = None,
) -> list[FirewallAlert]:
    """Alert on allowed outbound connections to watchlisted service ports."""
    settings = config or DETECTION_CONFIG["unusual_outbound"]
    watched_ports = {int(port) for port in settings["ports"]}
    severity = str(settings["severity"])

    alerts: list[FirewallAlert] = []
    for event in _prepare(events):
        if event.direction != "OUTBOUND" or event.action != "ALLOW":
            continue
        if event.dst_port not in watched_ports:
            continue
        source = event.src_ip or "unknown"
        destination = event.dst_ip or "unknown"
        details = (
            f"Allowed outbound {event.protocol} connection from {source} to "
            f"{destination}:{event.dst_port}; port {event.dst_port} is on "
            "the unusual-outbound watchlist."
        )
        alerts.append(_alert(event, "unusual_outbound", severity, source, details))
    return alerts


def detect_all(
    events: Sequence[FirewallEvent],
    config: dict[str, dict[str, Any]] | None = None,
) -> list[FirewallAlert]:
    """Run every rule and return a deterministic, severity-sorted list."""
    settings = config or DETECTION_CONFIG
    alerts = [
        *detect_blocked_bursts(events, settings["blocked_burst"]),
        *detect_port_scans(events, settings["port_scan"]),
        *detect_unusual_outbound(events, settings["unusual_outbound"]),
    ]
    alerts.sort(
        key=lambda alert: (
            alert.occurred_at,
            SEVERITY_ORDER.get(alert.severity, 99),
            alert.rule,
            alert.src_ip,
        )
    )
    return alerts


def detection_lookback_seconds(config: dict[str, dict[str, Any]] | None = None) -> int:
    """Largest rule window, used to load context around a new import batch."""
    settings = config or DETECTION_CONFIG
    return max(
        int(settings["blocked_burst"]["window_seconds"]),
        int(settings["port_scan"]["window_seconds"]),
    )


__all__ = [
    "DETECTION_CONFIG",
    "MAX_LINE_CHARS",
    "MAX_REPORTED_ERRORS",
    "RULE_LABELS",
    "SEVERITY_ORDER",
    "FirewallAlert",
    "FirewallEvent",
    "FirewallParseResult",
    "detect_all",
    "detect_blocked_bursts",
    "detect_port_scans",
    "detect_unusual_outbound",
    "detection_lookback_seconds",
    "format_timestamp",
    "parse_firewall_log",
    "parse_line",
    "parse_timestamp",
]
