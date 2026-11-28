"""Normalized event schema shared by the API.

A core idea in detection engineering: every agent, whatever OS or log source,
reports events in ONE normalized shape. Detections are then written once
against that shape instead of against each raw log format. (This is the idea
behind schemas like the Elastic Common Schema (ECS) and OSSEM.)

We still keep the original fields in `raw` so no information is lost.

Every field is size-capped and the short fields may not contain control
characters. Some values are chosen by an attacker - the username in a failed
logon is whatever they typed - and end up in alerts, Slack and the console.
A newline or an ANSI escape there could forge extra lines in an alert
(THREAT_MODEL.md, TM-07). Limits keep one key from filling the append-only
log (TM-15).
"""
import json
import re
from datetime import datetime, timezone
from typing import Any, Optional

from pydantic import BaseModel, Field, field_validator

from .config import MAX_BATCH_EVENTS, MAX_RAW_BYTES

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Event(BaseModel):
    # When the activity happened (UTC). Agents should send the log's own time.
    timestamp: datetime = Field(default_factory=_utcnow)
    agent_id: str = Field(max_length=200)            # which agent sent this
    host: str = Field(max_length=255)                # machine the event came from
    source: str = Field(max_length=100)              # "windows_security", "sysmon", ...
    event_type: str = Field(max_length=100)          # normalized, e.g. "authentication_failure"
    user: Optional[str] = Field(default=None, max_length=256)       # account involved
    source_ip: Optional[str] = Field(default=None, max_length=64)   # origin IP
    process: Optional[str] = Field(default=None, max_length=1024)   # process / image path
    message: str = Field(default="", max_length=2000)               # short summary
    raw: dict[str, Any] = Field(default_factory=dict)  # original fields, verbatim

    @field_validator("agent_id", "host", "source", "event_type", "user", "source_ip",
                     "process", "message")
    @classmethod
    def _no_control_chars(cls, value: Optional[str]) -> Optional[str]:
        if value is not None and _CONTROL.search(value):
            raise ValueError("control characters (newlines, escapes...) are not allowed")
        return value

    @field_validator("raw")
    @classmethod
    def _raw_size(cls, value: dict[str, Any]) -> dict[str, Any]:
        if len(json.dumps(value, default=str)) > MAX_RAW_BYTES:
            raise ValueError(f"raw is larger than {MAX_RAW_BYTES} bytes")
        return value


class IngestBatch(BaseModel):
    """Agents ship events in batches to cut down on round-trips."""
    events: list[Event] = Field(max_length=MAX_BATCH_EVENTS)
