"""Write an IP blocklist a router or Linux firewall can load.

Unlike the domain blocklist, this file is rebuilt from the feeds on every
run instead of merged: IP addresses get reassigned, so old entries must expire."""

from datetime import datetime, timezone
from pathlib import Path

from ai_firewall.ip_intel import Network

FORMATS = ("plain", "nftables")
TABLE = "ghost_firewall"


def _nft_set(name: str, addr_type: str, networks: list[Network]) -> list[str]:
    lines = [f"\tset {name} {{", f"\t\ttype {addr_type}", "\t\tflags interval"]
    if networks:  # nft rejects an empty "elements = { }"
        lines.append("\t\telements = {")
        lines.extend(f"\t\t\t{n}," for n in networks)
        lines.append("\t\t}")
    lines.append("\t}")
    return lines


def render(networks: list[Network], fmt: str = "plain") -> str:
    if fmt not in FORMATS:
        raise ValueError(f"unknown IP blocklist format: {fmt}")
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    header = f"# Ghost Firewall IP blocklist, {len(networks)} networks, {stamp}"
    if fmt == "plain":
        return "\n".join([header, *(str(n) for n in networks)]) + "\n"

    v4 = [n for n in networks if n.version == 4]
    v6 = [n for n in networks if n.version == 6]
    lines = [
        "#!/usr/sbin/nft -f",
        header,
        "# Load with: nft -f <this file>. Re-loading replaces the previous version.",
        f"table inet {TABLE}",
        f"delete table inet {TABLE}",
        f"table inet {TABLE} {{",
        *_nft_set("bad_v4", "ipv4_addr", v4),
        *_nft_set("bad_v6", "ipv6_addr", v6),
        "\tchain input {",
        "\t\ttype filter hook input priority filter - 10; policy accept;",
        "\t\tip saddr @bad_v4 drop",
        "\t\tip6 saddr @bad_v6 drop",
        "\t}",
        "\tchain forward {",
        "\t\ttype filter hook forward priority filter - 10; policy accept;",
        "\t\tip daddr @bad_v4 drop",
        "\t\tip6 daddr @bad_v6 drop",
        "\t\tip saddr @bad_v4 drop",
        "\t\tip6 saddr @bad_v6 drop",
        "\t}",
        "\tchain output {",
        "\t\ttype filter hook output priority filter - 10; policy accept;",
        "\t\tip daddr @bad_v4 drop",
        "\t\tip6 daddr @bad_v6 drop",
        "\t}",
        "}",
    ]
    return "\n".join(lines) + "\n"


def write_ip_blocklist(path: str, networks: list[Network], fmt: str = "plain") -> int:
    out = Path(path)
    tmp = out.with_name(out.name + ".tmp")
    tmp.write_text(render(networks, fmt), encoding="utf-8")
    tmp.replace(out)
    return len(networks)
