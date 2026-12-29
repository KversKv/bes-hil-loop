#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cross-process Task-Level Hardware Lease & Fencing Token Manager (P0-03).

Backed by SQLite with WAL + BEGIN IMMEDIATE transactions so BOTH LocalClient
processes and win_lab_bridge.py share identical cross-process hardware exclusivity:
  - Resource groups identified by stable device identities (PPK2 serial, CH9114F serial,
    confirmed COM port) rather than volatile COM numbers alone.
  - Monotonic fencing tokens reject stale tasks/processes after expiry or revoke.
  - Expired leases MUST undergo safe convergence (power-off / GPIO release check)
    before reassignment is permitted.
"""

from __future__ import annotations

from contextlib import closing
import json
import os
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any

from .errors import HILRuntimeError


class HardwareLeaseManager:
    """SQLite-backed cross-process hardware resource lease manager."""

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
                CREATE TABLE IF NOT EXISTS leases (
                    resource_group TEXT PRIMARY KEY,
                    lease_id TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    owner_id TEXT NOT NULL,
                    fencing_token INTEGER NOT NULL,
                    device_identities_json TEXT NOT NULL,
                    acquired_at REAL NOT NULL,
                    renewed_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    state TEXT NOT NULL,
                    convergence_status TEXT NOT NULL DEFAULT 'NOT_NEEDED',
                    notes TEXT DEFAULT ''
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS fence_seq (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    last_token INTEGER NOT NULL
                )
                """
            )
            conn.execute("INSERT OR IGNORE INTO fence_seq (id, last_token) VALUES (1, 0)")

    def _next_fence(self, conn: sqlite3.Connection) -> int:
        conn.execute("UPDATE fence_seq SET last_token = last_token + 1 WHERE id = 1")
        row = conn.execute("SELECT last_token FROM fence_seq WHERE id = 1").fetchone()
        return int(row["last_token"])

    @staticmethod
    def _row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        now = time.time()
        d = dict(row)
        d["device_identities"] = json.loads(d.pop("device_identities_json", "{}"))
        d["expired"] = d["state"] == "ACTIVE" and now > float(d["expires_at"])
        d["ttl_remaining_s"] = round(max(0.0, float(d["expires_at"]) - now), 2)
        return d

    def acquire(
        self,
        *,
        resource_group: str = "default_bench",
        run_id: str,
        owner_id: str | None = None,
        device_identities: dict[str, Any] | None = None,
        ttl_s: float = 600.0,
        converged_callback: Any | None = None,
    ) -> dict[str, Any]:
        """Acquire exclusive lease for a resource group.

        If a previous lease expired and has NOT yet completed safe convergence,
        either invokes `converged_callback()` to converge hardware safely, or
        refuses reassignment until explicit safe convergence is recorded.
        """
        if ttl_s <= 0:
            raise HILRuntimeError("E_DEVICE_LEASE_INVALID", "Lease ttl_s must be > 0")
        owner = owner_id or f"pid-{os.getpid()}"
        ident = device_identities or {}
        now = time.time()

        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute(
                    "SELECT * FROM leases WHERE resource_group = ?", (resource_group,)
                ).fetchone()

                if cur is not None:
                    state = cur["state"]
                    expires_at = float(cur["expires_at"])
                    # Active and not expired
                    if state == "ACTIVE" and now <= expires_at:
                        if cur["run_id"] == run_id:
                            # Idempotent re-acquire by same run: renew
                            new_exp = now + ttl_s
                            conn.execute(
                                "UPDATE leases SET renewed_at=?, expires_at=?, owner_id=? WHERE resource_group=?",
                                (now, new_exp, owner, resource_group),
                            )
                            conn.execute("COMMIT")
                            row = conn.execute(
                                "SELECT * FROM leases WHERE resource_group = ?", (resource_group,)
                            ).fetchone()
                            return self._row_to_dict(row) or {}
                        conn.execute("ROLLBACK")
                        raise HILRuntimeError(
                            "E_DEVICE_BUSY",
                            f"Resource group '{resource_group}' is exclusively leased by run '{cur['run_id']}' until {expires_at:.0f}.",
                            details={"resource_group": resource_group, "holder": self._row_to_dict(cur)},
                            http_status=409,
                        )

                    # Expired ACTIVE lease or EXPIRED_NEEDS_CONVERGENCE must converge first!
                    if state in ("ACTIVE", "EXPIRED_NEEDS_CONVERGENCE") and cur["convergence_status"] != "CONVERGED":
                        conn.execute(
                            "UPDATE leases SET state='EXPIRED_NEEDS_CONVERGENCE', convergence_status='PENDING' WHERE resource_group=?",
                            (resource_group,),
                        )
                        conn.execute("COMMIT")
                        # Perform safe convergence outside DB transaction
                        if converged_callback is None:
                            raise HILRuntimeError(
                                "E_DEVICE_LEASE_INVALID",
                                f"Previous lease '{cur['lease_id']}' on '{resource_group}' expired and requires safe hardware convergence before reassignment.",
                                details={"previous_lease": self._row_to_dict(cur)},
                                http_status=409,
                            )
                        conv_ok = bool(converged_callback(self._row_to_dict(cur)))
                        if not conv_ok:
                            raise HILRuntimeError(
                                "E_SAFETY_UNSAFE_UNKNOWN",
                                f"Safe convergence of expired lease '{cur['lease_id']}' failed; refusing lease reassignment.",
                                details={"previous_lease": self._row_to_dict(cur)},
                                http_status=503,
                            )
                        # Mark converged and re-enter transaction
                        conn.execute("BEGIN IMMEDIATE")
                        conn.execute(
                            "UPDATE leases SET convergence_status='CONVERGED' WHERE resource_group=?",
                            (resource_group,),
                        )

                    elif state == "QUARANTINED":
                        conn.execute("ROLLBACK")
                        raise HILRuntimeError(
                            "E_SAFETY_EMERGENCY_STOP",
                            f"Resource group '{resource_group}' is QUARANTINED after safety fault; clear quarantine after physical inspection.",
                            details={"lease": self._row_to_dict(cur)},
                            http_status=423,
                        )

                fence = self._next_fence(conn)
                lease_id = f"lease_{uuid.uuid4().hex[:12]}"
                conn.execute(
                    """
                    INSERT OR REPLACE INTO leases (
                        resource_group, lease_id, run_id, owner_id, fencing_token,
                        device_identities_json, acquired_at, renewed_at, expires_at,
                        state, convergence_status, notes
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', 'NOT_NEEDED', '')
                    """,
                    (
                        resource_group,
                        lease_id,
                        run_id,
                        owner,
                        fence,
                        json.dumps(ident, ensure_ascii=False),
                        now,
                        now,
                        now + ttl_s,
                    ),
                )
                conn.execute("COMMIT")
                row = conn.execute(
                    "SELECT * FROM leases WHERE resource_group = ?", (resource_group,)
                ).fetchone()
                return self._row_to_dict(row) or {}
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    def renew(
        self,
        *,
        resource_group: str = "default_bench",
        lease_id: str,
        fencing_token: int,
        ttl_s: float = 600.0,
    ) -> dict[str, Any]:
        now = time.time()
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute(
                    "SELECT * FROM leases WHERE resource_group = ?", (resource_group,)
                ).fetchone()
                if cur is None or cur["lease_id"] != lease_id or int(cur["fencing_token"]) != int(fencing_token):
                    conn.execute("ROLLBACK")
                    raise HILRuntimeError(
                        "E_DEVICE_LEASE_INVALID",
                        "Cannot renew lease: lease_id or fencing_token mismatch (stale session).",
                        details={"lease_id": lease_id, "fencing_token": fencing_token},
                        http_status=409,
                    )
                if cur["state"] != "ACTIVE" or now > float(cur["expires_at"]):
                    conn.execute(
                        "UPDATE leases SET state='EXPIRED_NEEDS_CONVERGENCE', convergence_status='PENDING' WHERE resource_group=?",
                        (resource_group,),
                    )
                    conn.execute("COMMIT")
                    raise HILRuntimeError(
                        "E_DEVICE_LEASE_INVALID",
                        f"Lease '{lease_id}' already expired or inactive ({cur['state']}).",
                        http_status=409,
                    )
                conn.execute(
                    "UPDATE leases SET renewed_at=?, expires_at=? WHERE resource_group=?",
                    (now, now + ttl_s, resource_group),
                )
                conn.execute("COMMIT")
                row = conn.execute(
                    "SELECT * FROM leases WHERE resource_group = ?", (resource_group,)
                ).fetchone()
                return self._row_to_dict(row) or {}
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    def validate(
        self,
        *,
        resource_group: str = "default_bench",
        lease_id: str,
        fencing_token: int,
        run_id: str | None = None,
    ) -> dict[str, Any]:
        """Verify lease is ACTIVE, non-expired, and fencing_token matches."""
        now = time.time()
        with closing(self._connect()) as conn:
            cur = conn.execute(
                "SELECT * FROM leases WHERE resource_group = ?", (resource_group,)
            ).fetchone()
            if cur is None:
                raise HILRuntimeError(
                    "E_DEVICE_LEASE_INVALID",
                    f"No active hardware lease for resource group '{resource_group}'.",
                    http_status=409,
                )
            if cur["state"] == "QUARANTINED":
                raise HILRuntimeError(
                    "E_SAFETY_EMERGENCY_STOP",
                    f"Resource group '{resource_group}' is QUARANTINED.",
                    details={"lease": self._row_to_dict(cur)},
                    http_status=423,
                )
            if cur["lease_id"] != lease_id or int(cur["fencing_token"]) != int(fencing_token):
                raise HILRuntimeError(
                    "E_DEVICE_LEASE_INVALID",
                    f"Stale hardware lease/fencing token rejected (got token={fencing_token}, active={cur['fencing_token']}).",
                    details={"expected_lease": cur["lease_id"], "expected_fence": cur["fencing_token"]},
                    http_status=409,
                )
            if run_id is not None and cur["run_id"] != run_id:
                raise HILRuntimeError(
                    "E_DEVICE_LEASE_INVALID",
                    f"Lease belongs to run '{cur['run_id']}', not '{run_id}'.",
                    http_status=409,
                )
            if cur["state"] != "ACTIVE" or now > float(cur["expires_at"]):
                conn.execute(
                    "UPDATE leases SET state='EXPIRED_NEEDS_CONVERGENCE', convergence_status='PENDING' WHERE resource_group=?",
                    (resource_group,),
                )
                raise HILRuntimeError(
                    "E_DEVICE_LEASE_INVALID",
                    f"Hardware lease '{lease_id}' expired; safe convergence required before further operations.",
                    http_status=409,
                )
            return self._row_to_dict(cur) or {}

    def release(
        self,
        *,
        resource_group: str = "default_bench",
        lease_id: str | None = None,
        fencing_token: int | None = None,
        force: bool = False,
        converged: bool = True,
    ) -> dict[str, Any]:
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute(
                    "SELECT * FROM leases WHERE resource_group = ?", (resource_group,)
                ).fetchone()
                if cur is None:
                    conn.execute("COMMIT")
                    return {"released": False, "reason": "no_lease"}
                if not force:
                    if lease_id and cur["lease_id"] != lease_id:
                        conn.execute("ROLLBACK")
                        raise HILRuntimeError("E_DEVICE_LEASE_INVALID", "Cannot release another owner's lease", http_status=409)
                    if fencing_token is not None and int(cur["fencing_token"]) != int(fencing_token):
                        conn.execute("ROLLBACK")
                        raise HILRuntimeError("E_DEVICE_LEASE_INVALID", "Fencing token mismatch on release", http_status=409)
                conv = "CONVERGED" if converged else "PENDING"
                new_state = "RELEASED" if converged else "EXPIRED_NEEDS_CONVERGENCE"
                conn.execute(
                    "UPDATE leases SET state=?, convergence_status=?, expires_at=? WHERE resource_group=?",
                    (new_state, conv, time.time(), resource_group),
                )
                conn.execute("COMMIT")
                row = conn.execute(
                    "SELECT * FROM leases WHERE resource_group = ?", (resource_group,)
                ).fetchone()
                return {"released": True, "lease": self._row_to_dict(row)}
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    def quarantine(self, *, resource_group: str = "default_bench", reason: str) -> dict[str, Any]:
        """Mark resource group QUARANTINED (emergency stop or failed safe convergence) and bump fence."""
        now = time.time()
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            fence = self._next_fence(conn)
            cur = conn.execute("SELECT * FROM leases WHERE resource_group = ?", (resource_group,)).fetchone()
            if cur is None:
                conn.execute(
                    """
                    INSERT INTO leases (
                        resource_group, lease_id, run_id, owner_id, fencing_token,
                        device_identities_json, acquired_at, renewed_at, expires_at,
                        state, convergence_status, notes
                    ) VALUES (?, 'quarantine', 'system', 'supervisor', ?, '{}', ?, ?, ?, 'QUARANTINED', 'PENDING', ?)
                    """,
                    (resource_group, fence, now, now, now, reason),
                )
            else:
                conn.execute(
                    "UPDATE leases SET state='QUARANTINED', fencing_token=?, expires_at=?, notes=? WHERE resource_group=?",
                    (fence, now, reason, resource_group),
                )
            conn.execute("COMMIT")
            row = conn.execute("SELECT * FROM leases WHERE resource_group = ?", (resource_group,)).fetchone()
            return self._row_to_dict(row) or {}

    def clear_quarantine(self, *, resource_group: str = "default_bench", operator_note: str = "") -> dict[str, Any]:
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "UPDATE leases SET state='RELEASED', convergence_status='CONVERGED', notes=? WHERE resource_group=?",
                (f"quarantine_cleared: {operator_note}", resource_group),
            )
            conn.execute("COMMIT")
            row = conn.execute("SELECT * FROM leases WHERE resource_group = ?", (resource_group,)).fetchone()
            return self._row_to_dict(row) or {"resource_group": resource_group, "state": "RELEASED"}

    def query(self, resource_group: str | None = None) -> list[dict[str, Any]]:
        with closing(self._connect()) as conn:
            if resource_group:
                row = conn.execute("SELECT * FROM leases WHERE resource_group = ?", (resource_group,)).fetchone()
                return [self._row_to_dict(row)] if row else []
            rows = conn.execute("SELECT * FROM leases ORDER BY resource_group").fetchall()
            return [self._row_to_dict(r) for r in rows if r is not None]
