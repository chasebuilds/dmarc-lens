"""XML parsing with a guard against DTDs and entity expansion.

DMARC aggregate reports never need a DOCTYPE, so any document that declares one
is rejected before ElementTree sees it. That blocks billion-laughs style entity
expansion and external entities (XXE) regardless of the expat version in use.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from xml.parsers import expat

DEFAULT_MAX_XML_BYTES = 32 * 1024 * 1024


class UnsafeXMLError(ValueError):
    """The document uses a feature that is never needed in a DMARC report."""


class MalformedXMLError(ValueError):
    """The document is not well-formed XML."""


def _refuse(what: str):
    def handler(*_args):
        raise UnsafeXMLError(f"{what} is not allowed in a DMARC report")

    return handler


def safe_fromstring(data: bytes, max_bytes: int = DEFAULT_MAX_XML_BYTES) -> ET.Element:
    if len(data) > max_bytes:
        raise UnsafeXMLError(f"XML document is {len(data)} bytes, over the {max_bytes} byte limit")
    probe = expat.ParserCreate()
    probe.StartDoctypeDeclHandler = _refuse("DOCTYPE declaration")
    probe.EntityDeclHandler = _refuse("entity declaration")
    probe.UnparsedEntityDeclHandler = _refuse("unparsed entity")
    probe.ExternalEntityRefHandler = _refuse("external entity")
    probe.NotationDeclHandler = _refuse("notation declaration")
    try:
        probe.Parse(data, True)
    except expat.ExpatError as exc:
        raise MalformedXMLError(f"not well-formed XML: {exc}") from None
    try:
        return ET.fromstring(data)
    except ET.ParseError as exc:  # pragma: no cover - probe already parsed it
        raise MalformedXMLError(f"not well-formed XML: {exc}") from None
