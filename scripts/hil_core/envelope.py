#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unified P1-06 JSON output envelope and secret redaction."""

from __future__ import annotations

import re
import time
from typing import Any

from . import SCHEMA_VERSION

_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9_\-.~+/=]+", re.IGNORECASE)
_TOKEN_KV_RE = re.compile(r'(["\']?(?:token|authorization|secret|bearer)["\']?\s*[:=]\s*["\']?)([^"\'\s,}]+)', re.IGNORECASE)


def redact_secrets(obj: Any, secrets_to_mask: tuple[str, ...] = ()) -> Any:
    """Recursively redact Bearer tokens and explicit secret strings before output/logging."""
    if isinstance(obj, str):
        out = _BEARER_RE.sub(r"\1<REDACTED>", obj)
        for sec in secrets_to_mask:
            if sec and len(sec) >= 6:
                out = out.replace(sec, "<REDACTED>")
        return out
    if isinstance(obj, list):
        return [redact_secrets(x, secrets_to_mask) for x in obj]
    if isinstance(obj, tuple):
        return [redact_secrets(x, secrets_to_mask) for x in obj]
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in ("token", "bridge_token", "authorization", "auth_header") and isinstance(v, str) and v:
                cleaned[k] = "<REDACTED>"
            else:
                cleaned[k] = redact_secrets(v, secrets_to_mask)
        return cleaned
    return obj


def redact_text_line(line: str, secrets_to_mask: tuple[str, ...] = ()) -> str:
    out = _BEARER_RE.sub(r"\1<REDACTED>", line)
    out = _TOKEN_KV_RE.sub(r"\1<REDACTED>", out)
    for sec in secrets_to_mask:
        if sec and len(sec) >= 6:
            out = out.replace(sec, "<REDACTED>")
    return out


def build_envelope(
    *,
    ok: bool,
    operation: str,
    transport: str = "local",
    status: str | None = None,
    run_id: str | None = None,
    operation_id: str | None = None,
    started_monotonic: float | None = None,
    duration_ms: float | None = None,
    data: Any = None,
    quality: dict[str, Any] | None = None,
    safety: dict[str, Any] | None = None,
    warnings: list[str] | None = None,
    error: dict[str, Any] | None = None,
    artifacts: dict[str, Any] | None = None,
    compat_fields: dict[str, Any] | None = None,
    simulation: bool = False,
) -> dict[str, Any]:
    """Build a backward-compatible P1-06 JSON envelope.

    `compat_fields` are merged at top-level so existing consumers reading
    legacy keys (`bridge`, `checks`, `upload`, `flash`, `capture`, `analyze`,
    `pwron_boot`, `pwron_boot_warning`, etc.) continue working seamlessly.
    """
    if duration_ms is None:
        if started_monotonic is not None:
            duration_ms = round((time.monotonic() - started_monotonic) * 1000.0, 2)
        else:
            duration_ms = 0.0

    resolved_status = status or ("SUCCEEDED" if ok else "FAILED")
    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "ok": bool(ok),
        "run_id": run_id,
        "operation_id": operation_id,
        "operation": operation,
        "status": resolved_status,
        "transport": transport,
        "duration_ms": duration_ms,
        "data": data if data is not None else {},
        "quality": quality if quality is not None else {},
        "safety": safety if safety is not None else {},
        "warnings": list(warnings or []),
        "error": error,
        "artifacts": artifacts if artifacts is not None else {},
    }
    if simulation:
        payload["simulation"] = True
        payload["data_authenticity"] = "MOCK_SIMULATION_NOT_REAL_HARDWARE"
    if compat_fields:
        for k, v in compat_fields.items():
            if k not in payload:
                payload[k] = v
    return redact_secrets(payload)
