"""Safe SQLi metadata-channel and request-body discovery models.

This module performs no network I/O and never sends test payloads. It reports
channel capability separately from injection detection and extracts only
redacted field names from bounded JSON/XML request bodies.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import json
import re
import xml.etree.ElementTree as ET
from typing import Iterable

CHANNEL_PRIORITY = ("error", "boolean", "union")
ALL_CHANNELS = ("error", "boolean", "union", "time")
_SENSITIVE = re.compile(
    r"(?:pass(?:word)?|secret|token|csrf|session|auth|cookie|api[_-]?key|"
    r"credential|private|signature|bearer)", re.I,
)
_FIELD = re.compile(r"^[A-Za-z_][A-Za-z0-9_.:-]{0,127}$")
_MAX_BODY_BYTES = 256 * 1024
_MAX_FIELDS = 128
_MAX_DEPTH = 8


class ChannelState(str, Enum):
    NOT_TESTED = "not_tested"
    UNSUPPORTED = "unsupported"
    VERIFICATION_FAILED = "verification_failed"
    AVAILABLE = "available"
    EXTRACTION_INCONCLUSIVE = "extraction_inconclusive"
    EXTRACTION_COMPLETED = "extraction_completed"


@dataclass(frozen=True, slots=True)
class ChannelAssessment:
    """Redacted evidence summary for one potential metadata channel."""

    channel: str
    state: ChannelState
    reason: str = ""
    verification_evidence: bool = False
    independent_result: bool = False
    reflected_only: bool = False
    valid_result_count: int = 0

    def __post_init__(self) -> None:
        if self.channel not in ALL_CHANNELS:
            raise ValueError("Unsupported extraction channel.")
        if not isinstance(self.state, ChannelState):
            raise ValueError("Invalid extraction channel state.")
        if not isinstance(self.reason, str) or len(self.reason) > 240:
            raise ValueError("Invalid extraction channel reason.")
        if any(ord(char) < 0x20 or ord(char) == 0x7f for char in self.reason):
            raise ValueError("Control characters are not allowed in channel reasons.")
        if (isinstance(self.valid_result_count, bool)
                or not isinstance(self.valid_result_count, int)
                or not 0 <= self.valid_result_count <= 10000):
            raise ValueError("Invalid validated result count.")
        if self.state in {ChannelState.AVAILABLE, ChannelState.EXTRACTION_COMPLETED}:
            if not (self.verification_evidence and self.independent_result
                    and not self.reflected_only and self.valid_result_count > 0):
                raise ValueError(
                    "A channel cannot be available without independent, non-reflected validated evidence."
                )


def channel_assessment(
    channel: str, *, tested: bool = False, supported: bool = True,
    verification_passed: bool = False, independent_result: bool = False,
    reflected_only: bool = False, valid_result_count: int = 0, reason: str = "",
) -> ChannelAssessment:
    """Classify a channel without treating SQLi detection or HTTP 200 as proof."""
    if not tested:
        state = ChannelState.NOT_TESTED
    elif not supported:
        state = ChannelState.UNSUPPORTED
    elif not verification_passed:
        state = ChannelState.VERIFICATION_FAILED
    elif independent_result and not reflected_only and valid_result_count > 0:
        state = ChannelState.AVAILABLE
    else:
        state = ChannelState.EXTRACTION_INCONCLUSIVE
    return ChannelAssessment(
        channel, state, reason, verification_passed, independent_result,
        reflected_only, valid_result_count,
    )


def select_available_channel(
    assessments: Iterable[ChannelAssessment],
) -> ChannelAssessment | None:
    """Choose only verified metadata channels; time-based is never selectable."""
    by_name = {item.channel: item for item in assessments}
    for name in CHANNEL_PRIORITY:
        item = by_name.get(name)
        if item is not None and item.state in {
            ChannelState.AVAILABLE, ChannelState.EXTRACTION_COMPLETED,
        }:
            return item
    return None


def channel_report(assessments: Iterable[ChannelAssessment]) -> list[dict[str, object]]:
    """Serialize a stable, complete status list without payloads or extracted values."""
    by_name = {item.channel: item for item in assessments}
    return [
        {
            "channel": name,
            "status": by_name[name].state.value,
            "reason": by_name[name].reason,
            "verification_evidence": by_name[name].verification_evidence,
            "independent_result": by_name[name].independent_result,
            "reflected_only": by_name[name].reflected_only,
            "valid_result_count": by_name[name].valid_result_count,
        } if name in by_name else {
            "channel": name, "status": ChannelState.NOT_TESTED.value,
            "reason": "", "verification_evidence": False,
            "independent_result": False, "reflected_only": False,
            "valid_result_count": 0,
        }
        for name in ALL_CHANNELS
    ]


def discover_body_fields(content_type: str, body: bytes) -> tuple[str, ...]:
    """Return redacted JSON/XML field paths; reject oversized or unsafe documents."""
    if not isinstance(content_type, str) or not isinstance(body, bytes):
        return ()
    if not body or len(body) > _MAX_BODY_BYTES:
        return ()
    media_type = content_type.split(";", 1)[0].strip().lower()
    fields: list[str] = []

    def add(path: str) -> None:
        if (len(fields) >= _MAX_FIELDS or not _FIELD.fullmatch(path)
                or any(_SENSITIVE.search(part) for part in path.split("."))):
            return
        if path not in fields:
            fields.append(path)

    if media_type in {"application/json", "application/ld+json"} or media_type.endswith("+json"):
        try:
            document = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            return ()

        def walk(value: object, prefix: str, depth: int) -> None:
            if depth > _MAX_DEPTH or len(fields) >= _MAX_FIELDS:
                return
            if isinstance(value, dict):
                for key, child in value.items():
                    if isinstance(key, str):
                        path = f"{prefix}.{key}" if prefix else key
                        add(path)
                        walk(child, path, depth + 1)
            elif isinstance(value, list):
                for child in value[:_MAX_FIELDS]:
                    walk(child, prefix, depth + 1)

        walk(document, "", 0)
        return tuple(fields)

    if media_type in {"application/xml", "text/xml"} or media_type.endswith("+xml"):
        upper = body.upper()
        if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
            return ()
        try:
            root = ET.fromstring(body)
        except (ET.ParseError, ValueError, RecursionError):
            return ()

        def walk_xml(element: ET.Element, prefix: str, depth: int) -> None:
            if depth > _MAX_DEPTH or len(fields) >= _MAX_FIELDS:
                return
            tag = element.tag.rsplit("}", 1)[-1] if isinstance(element.tag, str) else ""
            path = f"{prefix}.{tag}" if prefix else tag
            if tag:
                add(path)
            for attr in element.attrib:
                add(f"{path}.@{attr}")
            for child in list(element):
                walk_xml(child, path, depth + 1)

        walk_xml(root, "", 0)
        return tuple(fields)
    return ()
