"""IP threat-intelligence lists: parse and make safe for a router.

Malware that connects to a hard-coded IP never asks DNS, so the DNS
blocklist cannot stop it. A router can, if it has a list of bad networks.

The dangerous part is not missing a bad IP, it is blocking a good one. Some
public lists include private ranges (192.168.0.0/16) that would cut a home
network off from itself, so `sanitize` is the safety core of this module."""

import ipaddress
from pathlib import Path

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

# Every range that must never reach a router blocklist: private, loopback,
# link-local, CGNAT, documentation, multicast, reserved, and IPv6 equivalents.
_NON_GLOBAL = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
        "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
        "224.0.0.0/4", "240.0.0.0/4",
        "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "100::/64",
        "2001::/23", "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "ff00::/8",
    )
]

# Wider than this is far more likely a feed error than a real block.
MIN_PREFIX = {4: 8, 6: 16}


def parse_ip_line(line: str) -> Network | None:
    """Accepts '1.2.3.4', '1.2.3.0/24', and either followed by a '#' or ';'
    comment (Spamhaus uses ';'). Anything else returns None."""
    line = line.split("#", 1)[0].split(";", 1)[0].strip()
    if not line or len(line.split()) != 1:
        return None
    try:
        return ipaddress.ip_network(line, strict=False)
    except ValueError:
        return None


def parse_networks(values) -> list[Network]:
    """Parse a config list of IPs/CIDRs. Raises ValueError on a bad entry so
    a typo in never_block_ips fails loudly instead of protecting nothing."""
    networks = []
    for value in values:
        network = parse_ip_line(str(value))
        if network is None:
            raise ValueError(f"not an IP address or CIDR: {value!r}")
        networks.append(network)
    return networks


def load_ip_dir(directory: str) -> set[Network]:
    networks: set[Network] = set()
    base = Path(directory)
    for path in sorted([*base.glob("*.txt"), *base.glob("*.netset")]):
        with path.open(encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                network = parse_ip_line(line)
                if network is not None:
                    networks.add(network)
    return networks


def _overlaps_any(network: Network, others: list[Network]) -> bool:
    return any(network.version == o.version and network.overlaps(o) for o in others)


def sanitize(networks, never_block_ips: list[Network] = ()) -> list[Network]:
    """Return a collapsed, safe-to-load list. Drops anything that touches a
    non-public range or a never_block entry, and anything implausibly wide."""
    never_block_ips = list(never_block_ips)
    kept = {4: [], 6: []}
    for network in networks:
        if network.prefixlen < MIN_PREFIX[network.version]:
            continue
        if _overlaps_any(network, _NON_GLOBAL) or _overlaps_any(network, never_block_ips):
            continue
        kept[network.version].append(network)
    collapsed = []
    for version in (4, 6):
        collapsed.extend(ipaddress.collapse_addresses(kept[version]))
    return collapsed
