"""Read report files from disk: XML, gzip, zip and .eml messages carrying those.

Nothing is ever extracted to disk. Archive members are decompressed into memory
with hard byte limits, so a zip bomb stops at the limit instead of filling RAM,
and member names that try to escape a folder (zip-slip) are refused and reported
even though no path is ever written.
"""

from __future__ import annotations

import email
import email.policy
import gzip
import io
import zipfile
import zlib
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath

REPORT_SUFFIXES = (".xml", ".gz", ".zip", ".eml")
_CHUNK = 64 * 1024


@dataclass(frozen=True)
class Limits:
    max_input_bytes: int = 64 * 1024 * 1024
    max_member_bytes: int = 64 * 1024 * 1024
    max_total_bytes: int = 512 * 1024 * 1024
    max_ratio: int = 250
    ratio_floor_bytes: int = 1024 * 1024
    max_members: int = 1000
    max_depth: int = 3


@dataclass(frozen=True)
class Payload:
    source: str
    data: bytes


@dataclass(frozen=True)
class Issue:
    source: str
    kind: str
    message: str


class LimitExceeded(ValueError):
    pass


class _Budget:
    def __init__(self, limits: Limits):
        self.limits = limits
        self.used = 0

    def take(self, n: int) -> None:
        self.used += n
        if self.used > self.limits.max_total_bytes:
            raise LimitExceeded(
                f"total decompressed size passed the {self.limits.max_total_bytes} byte limit"
            )


def is_absolute_anywhere(name: str) -> bool:
    """True if a path is absolute on Windows or POSIX (drive, UNC or leading slash)."""
    win = PureWindowsPath(name)
    return bool(PurePosixPath(name).is_absolute() or win.is_absolute() or win.drive or win.root)


def safe_member_name(name: str) -> bool:
    """Reject archive member names that could escape an extraction folder."""
    if not name or "\x00" in name:
        return False
    if is_absolute_anywhere(name):
        return False
    parts = name.replace("\\", "/").split("/")
    return ".." not in parts


def _read_limited(
    stream, compressed_size: int, limits: Limits, budget: _Budget, what: str
) -> bytes:
    out = bytearray()
    while True:
        chunk = stream.read(_CHUNK)
        if not chunk:
            break
        out += chunk
        budget.take(len(chunk))
        if len(out) > limits.max_member_bytes:
            raise LimitExceeded(
                f"{what} decompresses past the {limits.max_member_bytes} byte limit"
            )
        if (
            compressed_size > 0
            and len(out) > limits.ratio_floor_bytes
            and len(out) / compressed_size > limits.max_ratio
        ):
            raise LimitExceeded(
                f"{what} expands more than {limits.max_ratio}x (likely a decompression bomb)"
            )
    return bytes(out)


def _kind(name: str, data: bytes) -> str:
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if data[:4] == b"PK\x03\x04" or data[:4] == b"PK\x05\x06":
        return "zip"
    head = data[:64].lstrip(b"\xef\xbb\xbf \t\r\n")
    if head.startswith(b"<"):
        return "xml"
    if name.lower().endswith(".eml") or b"\nContent-Type:" in data[:8192] or data[:5] == b"From:":
        return "eml"
    return "unknown"


def _unpack(
    name: str, data: bytes, depth: int, limits: Limits, budget: _Budget,
    payloads: list[Payload], issues: list[Issue],
) -> None:
    if depth > limits.max_depth:
        issues.append(Issue(name, "limit", f"nesting deeper than {limits.max_depth} levels"))
        return
    kind = _kind(name, data)
    try:
        if kind == "xml":
            payloads.append(Payload(name, data))
        elif kind == "gzip":
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
                inner = _read_limited(gz, len(data), limits, budget, "gzip stream")
            inner_name = name[:-3] if name.lower().endswith(".gz") else name + "!gunzip"
            _unpack(inner_name, inner, depth + 1, limits, budget, payloads, issues)
        elif kind == "zip":
            _unpack_zip(name, data, depth, limits, budget, payloads, issues)
        elif kind == "eml":
            _unpack_eml(name, data, depth, limits, budget, payloads, issues)
        else:
            issues.append(Issue(name, "skipped", "not XML, gzip, zip or an email message"))
    except LimitExceeded as exc:
        issues.append(Issue(name, "limit", str(exc)))
    except (OSError, EOFError, zlib.error, zipfile.BadZipFile, ValueError) as exc:
        issues.append(Issue(name, "corrupt", f"{type(exc).__name__}: {exc}"))


def _unpack_zip(name, data, depth, limits, budget, payloads, issues) -> None:
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        infos = zf.infolist()
        if len(infos) > limits.max_members:
            issues.append(Issue(name, "limit", f"{len(infos)} members, over {limits.max_members}"))
            return
        for info in infos:
            member = f"{name}!{info.filename}"
            if info.is_dir():
                continue
            if not safe_member_name(info.filename):
                issues.append(Issue(
                    name, "zip-slip",
                    f"refused member with an unsafe path: {info.filename!r}",
                ))
                continue
            if info.flag_bits & 0x1:
                issues.append(Issue(member, "skipped", "encrypted member"))
                continue
            if info.file_size > limits.max_member_bytes:
                issues.append(Issue(member, "limit", (
                    f"declares {info.file_size} bytes uncompressed, over the "
                    f"{limits.max_member_bytes} byte limit"
                )))
                continue
            try:
                with zf.open(info) as fh:
                    inner = _read_limited(fh, info.compress_size, limits, budget, "zip member")
            except LimitExceeded as exc:
                issues.append(Issue(member, "limit", str(exc)))
                continue
            _unpack(member, inner, depth + 1, limits, budget, payloads, issues)


_ATTACH_TYPES = {
    "application/zip", "application/x-zip-compressed", "application/gzip", "application/x-gzip",
    "application/xml", "text/xml", "application/octet-stream",
}


def _unpack_eml(name, data, depth, limits, budget, payloads, issues) -> None:
    msg = email.message_from_bytes(data, policy=email.policy.default)
    found = 0
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        filename = part.get_filename() or ""
        if ctype not in _ATTACH_TYPES and not filename.lower().endswith(REPORT_SUFFIXES):
            continue
        blob = part.get_payload(decode=True)
        if not blob:
            continue
        found += 1
        label = filename if filename and safe_member_name(filename) else f"part{found}"
        _unpack(f"{name}!{label}", blob, depth + 1, limits, budget, payloads, issues)
    if not found:
        issues.append(Issue(name, "skipped", "email has no report attachment"))


def _display(path: Path, root: Path) -> str:
    try:
        rel = path.relative_to(root)
        return rel.as_posix() if str(rel) != "." else path.name
    except ValueError:
        return path.name


def iter_files(inputs: Iterable[Path]) -> Iterable[tuple[Path, str]]:
    for raw in inputs:
        root = Path(raw)
        if root.is_dir():
            for p in sorted(root.rglob("*")):
                if p.is_file() and not p.is_symlink() and p.name.lower().endswith(REPORT_SUFFIXES):
                    yield p, f"{root.name}/{_display(p, root)}"
        else:
            yield root, root.name


def load_inputs(
    inputs: Iterable[Path], limits: Limits | None = None
) -> tuple[list[Payload], list[Issue]]:
    limits = limits or Limits()
    budget = _Budget(limits)
    payloads: list[Payload] = []
    issues: list[Issue] = []
    for path, shown in iter_files(inputs):
        if path.is_symlink():
            issues.append(Issue(shown, "skipped", "symbolic links are not followed"))
            continue
        try:
            size = path.stat().st_size
        except OSError as exc:
            issues.append(Issue(shown, "unreadable", type(exc).__name__))
            continue
        if size > limits.max_input_bytes:
            issues.append(
                Issue(shown, "limit", f"file is {size} bytes, over {limits.max_input_bytes}")
            )
            continue
        data = path.read_bytes()
        _unpack(shown, data, 0, limits, budget, payloads, issues)
    return payloads, issues


def load_bytes(name: str, data: bytes, limits: Limits | None = None):
    limits = limits or Limits()
    payloads: list[Payload] = []
    issues: list[Issue] = []
    _unpack(name, data, 0, limits, _Budget(limits), payloads, issues)
    return payloads, issues
