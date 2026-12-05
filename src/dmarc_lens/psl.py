"""Organizational domain lookup (RFC 7489 section 3.2) over a public suffix list.

The bundled list is a labeled SUBSET. Users can pass a full list they downloaded
themselves. Matching follows the published PSL algorithm: normal rules, "*."
wildcards and "!" exceptions, longest match wins, implicit "*" fallback.
"""

from __future__ import annotations

from importlib import resources
from pathlib import Path

BUNDLED_NAME = "public_suffix_subset.dat"


class PublicSuffixList:
    def __init__(self, text: str, label: str):
        self.label = label
        self.rules: set[str] = set()
        self.wildcards: set[str] = set()
        self.exceptions: set[str] = set()
        for line in text.splitlines():
            rule = line.strip().split()[0] if line.strip() else ""
            if not rule or rule.startswith("//"):
                continue
            rule = rule.lower().strip(".")
            if rule.startswith("!"):
                self.exceptions.add(rule[1:])
            elif rule.startswith("*."):
                self.wildcards.add(rule[2:])
            else:
                self.rules.add(rule)

    @classmethod
    def bundled(cls) -> PublicSuffixList:
        text = resources.files("dmarc_lens").joinpath("data", BUNDLED_NAME).read_text("utf-8")
        return cls(text, "bundled subset (incomplete)")

    @classmethod
    def from_file(cls, path: Path) -> PublicSuffixList:
        return cls(Path(path).read_text("utf-8"), f"user file {Path(path).name}")

    @property
    def size(self) -> int:
        return len(self.rules) + len(self.wildcards) + len(self.exceptions)

    def public_suffix(self, domain: str) -> str:
        labels = domain.lower().strip(".").split(".")
        n = len(labels)
        # An exception rule is always the prevailing rule; its suffix drops the leftmost label.
        for i in range(n):
            if ".".join(labels[i:]) in self.exceptions:
                return ".".join(labels[i + 1:])
        # Otherwise the longest normal or wildcard match wins (scan longest first).
        for i in range(n):
            cand = ".".join(labels[i:])
            if cand in self.rules:
                return cand
            if i + 1 < n and ".".join(labels[i + 1:]) in self.wildcards:
                return cand
        return labels[-1]

    def org_domain(self, domain: str) -> str | None:
        """Return the organizational domain, or None if the name is itself a public suffix."""
        domain = domain.lower().strip(".")
        if not domain:
            return None
        labels = domain.split(".")
        s_len = len(self.public_suffix(domain).split("."))
        if len(labels) <= s_len:
            return None
        return ".".join(labels[-(s_len + 1):])
