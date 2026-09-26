"""Resolve the caller's address without letting arbitrary clients spoof it.

`request.client.host` is the socket peer. Behind a reverse proxy every request appears to come from the proxy, which
would turn both the request limiter and the login throttle into one shared bucket. X-Forwarded-For is only consulted
when the socket peer is itself a configured trusted proxy, and then the header is walked right-to-left so a client
cannot prepend a fake address: each hop we skip was appended by a proxy we trust.
"""
from __future__ import annotations

import ipaddress
from collections.abc import Iterable

Address = ipaddress.IPv4Address | ipaddress.IPv6Address
Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_address(value: str | None) -> Address | None:
    """Parse one hop. Accepts bare addresses, IPv6 in brackets, and IPv4 with a port."""
    if not value:
        return None
    candidate = value.strip()
    if not candidate:
        return None
    if candidate.startswith("["):  # [2001:db8::1]:443
        candidate = candidate[1:].split("]", 1)[0]
    elif candidate.count(":") == 1 and "." in candidate:  # 198.51.100.7:54321
        candidate = candidate.rsplit(":", 1)[0]
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def _trusted(address: Address, networks: Iterable[Network]) -> bool:
    return any(address.version == network.version and address in network for network in networks)


def resolve_client_ip(
    peer: str | None,
    forwarded_for: str | None,
    trusted_networks: Iterable[Network] = (),
) -> str:
    """The address to attribute the request to, or 'unknown' when the socket peer is absent.

    A malformed peer is returned as-is (bounded by the caller's logging) rather than trusted as a proxy. A malformed
    X-Forwarded-For entry is ignored; if every entry is malformed the trusted proxy's own address is used.
    """
    address = parse_address(peer)
    if address is None:
        return (peer or "unknown")[:64]
    networks = tuple(trusted_networks)
    if not networks or not _trusted(address, networks):
        return str(address)
    hops = [hop for hop in (parse_address(part) for part in (forwarded_for or "").split(",")) if hop is not None]
    for hop in reversed(hops):
        if not _trusted(hop, networks):
            return str(hop)
    return str(address)
