"""Validate normalized activity and keep source text out of diagnostics."""

import json
import re
from collections.abc import Iterator
from datetime import datetime
from typing import BinaryIO

from .policy import InputError, identifier
from .signals import LABELS

MAX_LINE_BYTES = 1024 * 1024
_FIELDS = {
    "id",
    "at",
    "actor",
    "host",
    "action",
    "outcome",
    "team",
    "workspace",
    "ai",
    "labels",
    "text",
}
_UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z")


def _unique(pairs: list[tuple[str, object]]) -> dict:
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise InputError("duplicate JSON field")
        obj[key] = value
    return obj


def read_jsonl(source: BinaryIO) -> Iterator[dict]:
    line = 0
    while raw := source.readline(MAX_LINE_BYTES + 1):
        line += 1
        if len(raw) > MAX_LINE_BYTES:
            raise InputError(f"line {line}: exceeds 1 MiB")
        try:
            yield json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        except InputError as error:
            raise InputError(f"line {line}: {error}") from None
        except (ValueError, RecursionError):
            raise InputError(f"line {line}: invalid UTF-8 or JSON") from None


def validate(event: dict, *, inspect_text: bool) -> None:
    if not isinstance(event, dict) or event.keys() - _FIELDS:
        raise InputError("expected an event object with only documented fields")
    for field in ("id", "actor"):
        identifier(event.get(field), field)
    for field in ("team", "workspace"):
        if field in event:
            identifier(event[field], field)
    at = event.get("at")
    if not isinstance(at, str) or not _UTC.fullmatch(at):
        raise InputError("at must be a UTC timestamp ending in Z")
    try:
        datetime.fromisoformat(at)
    except ValueError:
        raise InputError("invalid timestamp") from None
    if "host" not in event:
        raise InputError("missing host")
    if not isinstance(event.get("ai", False), bool):
        raise InputError("ai must be boolean")
    action = event.get("action")
    if action == "visit":
        if {"outcome", "text", "labels"} & event.keys():
            raise InputError("visits cannot include transfer fields")
        return
    if action not in ("prompt", "upload", "api_call"):
        raise InputError("invalid or missing action")
    if event.get("outcome") not in ("sent", "blocked", "unknown"):
        raise InputError("invalid or missing outcome")
    if "labels" in event:
        labels = event["labels"]
        if not isinstance(labels, list) or not all(
            isinstance(label, str) and label in LABELS for label in labels
        ):
            raise InputError("expected an array of supported sensitive labels")
    if "text" in event:
        if not inspect_text:
            raise InputError("omit text or explicitly enable text inspection")
        text = event["text"]
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_LINE_BYTES:
            raise InputError("expected nonempty text of at most 1 Mi characters")
