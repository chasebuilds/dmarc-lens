"""Optional local sender map: CIDR blocks to human labels. No DNS lookups.

File format, one entry per line:

    # comment
    192.0.2.0/28        Corporate mail gateway
    2001:db8:1::/48     Corporate mail gateway (IPv6)

The most specific matching block wins.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path

IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network


class SenderMap:
    def __init__(self, entries: list[tuple[IPNet, str]] | None = None):
        self.entries = sorted(entries or [], key=lambda e: e[0].prefixlen, reverse=True)

    @classmethod
    def parse(cls, text: str) -> tuple[SenderMap, list[str]]:
        entries, problems = [], []
        for n, line in enumerate(text.splitlines(), 1):
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) < 2:
                problems.append(f"line {n}: expected 'CIDR label'")
                continue
            try:
                net = ipaddress.ip_network(parts[0], strict=False)
            except ValueError:
                problems.append(f"line {n}: not a network: {parts[0][:50]!r}")
                continue
            entries.append((net, parts[1].strip()[:80]))
        return cls(entries), problems

    @classmethod
    def from_file(cls, path: Path) -> tuple[SenderMap, list[str]]:
        return cls.parse(Path(path).read_text("utf-8"))

    def label(self, ip: str) -> str | None:
        addr = ipaddress.ip_address(ip)
        for net, name in self.entries:
            if addr.version == net.version and addr in net:
                return name
        return None

    def __len__(self) -> int:
        return len(self.entries)


def netblock(ip: str) -> str:
    """Group addresses into /24 (IPv4) or /48 (IPv6) blocks."""
    addr = ipaddress.ip_address(ip)
    prefix = 24 if addr.version == 4 else 48
    return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))
