#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Persistent Operation Idempotency & Cross-Host Recovery Ledger (P0-08).

Tracks every side-effecting operation with:
  - `run_id`
  - `operation_id`
  - `idempotency_key`
  - `params_fingerprint` (canonical SHA-256 of request parameters)
  - persistent state: PENDING | RUNNING | SUCCEEDED | FAILED | CANCELLED | UNKNOWN

Guarantees:
  - Same `idempotency_key` + same `params_fingerprint` returns cached status/result
    instead of re-executing side-effecting hardware actions (no duplicate flash/PWRON!).
  - Same `idempotency_key` + different `params_fingerprint` is strictly rejected.
  - On Bridge/Runtime restart, any stale PENDING/RUNNING rows are transitioned to
    UNKNOWN (never auto-retried; caller must inspect real hardware state).
"""

from __future__ import annotations

from contextlib import closing
import hashlib
import json
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any

from .errors import HILRuntimeError

OP_STATES = frozenset(("PENDING", "RUNNING", "SUCCEEDED", "FAILED", "CANCELLED", "UNKNOWN"))

# Side-effecting operations that MUST NOT be blindly retried after HTTP timeout
NON_IDEMPOTENT_SIDE_EFFECT_OPS = frozenset(
    ("flash", "power", "ppk2-capture", "pwron", "reset", "i2c-write", "run")
)


def compute_params_fingerprint(operation: str, params: dict[str, Any]) -> str:
    canonical = json.dumps(
        {"operation": operation, "params": params},
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class OperationLedger:
    """SQLite-backed operation ledger shared across Local and Bridge execution."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=15000")
        return conn

    def _init_db(self) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS operations (
                    operation_id TEXT PRIMARY KEY,
                    run_id TEXT,
                    idempotency_key TEXT UNIQUE,
                    operation TEXT NOT NULL,
                    params_fingerprint TEXT NOT NULL,
                    params_json TEXT NOT NULL,
                    state TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    result_json TEXT,
                    error_json TEXT
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_ops_run ON operations(run_id, created_at)"
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        d = dict(row)
        d["params"] = json.loads(d.pop("params_json", "{}"))
        rj = d.pop("result_json", None)
        ej = d.pop("error_json", None)
        d["result"] = json.loads(rj) if rj else None
        d["error"] = json.loads(ej) if ej else None
        return d

    def mark_inflight_unknown_on_startup(self) -> int:
        """On Bridge/Runtime startup, mark any previously RUNNING/PENDING ops as UNKNOWN."""
        now = time.time()
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute(
                """
                UPDATE operations
                SET state='UNKNOWN', updated_at=?,
                    error_json=?
                WHERE state IN ('PENDING', 'RUNNING')
                """,
                (
                    now,
                    json.dumps(
                        {
                            "code": "E_TRANSPORT_TIMEOUT",
                            "message": "Runtime restarted while operation was in-flight; physical side-effect outcome is UNKNOWN. Verify real hardware state before retrying.",
                        }
                    ),
                ),
            )
            conn.execute("COMMIT")
            return cur.rowcount

    def begin(
        self,
        *,
        operation: str,
        params: dict[str, Any],
        run_id: str | None = None,
        operation_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Register or deduplicate an operation.

        Returns `(record, is_replay)`.
        - If `is_replay` is True, the caller MUST NOT re-execute the hardware action;
          return the existing record/result directly (or report RUNNING/UNKNOWN).
        - If `idempotency_key` matches an existing row with DIFFERENT `params_fingerprint`,
          raises `HILRuntimeError('E_WORKSPACE_STATE_INVALID')`.
        """
        fp = compute_params_fingerprint(operation, params)
        op_id = operation_id or f"op_{uuid.uuid4().hex[:12]}"
        idem = idempotency_key or op_id
        now = time.time()

        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = conn.execute(
                    "SELECT * FROM operations WHERE idempotency_key = ?", (idem,)
                ).fetchone()
                if existing is not None:
                    if existing["params_fingerprint"] != fp:
                        conn.execute("ROLLBACK")
                        raise HILRuntimeError(
                            "E_WORKSPACE_STATE_INVALID",
                            f"Idempotency key '{idem}' already bound to different request parameters.",
                            details={
                                "idempotency_key": idem,
                                "existing_operation_id": existing["operation_id"],
                                "existing_fingerprint": existing["params_fingerprint"],
                                "new_fingerprint": fp,
                            },
                            http_status=409,
                        )
                    conn.execute("COMMIT")
                    return self._row_to_dict(existing) or {}, True

                conn.execute(
                    """
                    INSERT INTO operations (
                        operation_id, run_id, idempotency_key, operation,
                        params_fingerprint, params_json, state,
                        created_at, updated_at, result_json, error_json
                    ) VALUES (?, ?, ?, ?, ?, ?, 'RUNNING', ?, ?, NULL, NULL)
                    """,
                    (
                        op_id,
                        run_id,
                        idem,
                        operation,
                        fp,
                        json.dumps(params, ensure_ascii=False),
                        now,
                        now,
                    ),
                )
                conn.execute("COMMIT")
                row = conn.execute(
                    "SELECT * FROM operations WHERE operation_id = ?", (op_id,)
                ).fetchone()
                return self._row_to_dict(row) or {}, False
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    def finish(
        self,
        operation_id: str,
        *,
        state: str,
        result: dict[str, Any] | None = None,
        error: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if state not in OP_STATES:
            raise ValueError(f"Invalid operation state: {state}")
        now = time.time()
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                UPDATE operations
                SET state=?, updated_at=?, result_json=?, error_json=?
                WHERE operation_id=?
                """,
                (
                    state,
                    now,
                    json.dumps(result, ensure_ascii=False) if result is not None else None,
                    json.dumps(error, ensure_ascii=False) if error is not None else None,
                    operation_id,
                ),
            )
            # Prune old completed/failed/cancelled ledger rows (keep latest 50 + all active/UNKNOWN rows)
            conn.execute(
                """
                DELETE FROM operations
                WHERE state IN ('SUCCEEDED', 'FAILED', 'CANCELLED')
                  AND operation_id NOT IN (
                      SELECT operation_id FROM operations
                      WHERE state IN ('SUCCEEDED', 'FAILED', 'CANCELLED')
                      ORDER BY updated_at DESC, rowid DESC
                      LIMIT 50
                  )
                """
            )
            conn.execute("COMMIT")
            row = conn.execute(
                "SELECT * FROM operations WHERE operation_id = ?", (operation_id,)
            ).fetchone()
            return self._row_to_dict(row) or {}

    def get(
        self,
        *,
        operation_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any] | None:
        with closing(self._connect()) as conn:
            if operation_id:
                row = conn.execute(
                    "SELECT * FROM operations WHERE operation_id = ?", (operation_id,)
                ).fetchone()
                return self._row_to_dict(row)
            if idempotency_key:
                row = conn.execute(
                    "SELECT * FROM operations WHERE idempotency_key = ?", (idempotency_key,)
                ).fetchone()
                return self._row_to_dict(row)
        return None

    def list_for_run(self, run_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT * FROM operations WHERE run_id = ? ORDER BY created_at DESC LIMIT ?",
                (run_id, int(limit)),
            ).fetchall()
            return [self._row_to_dict(r) for r in rows if r is not None]
