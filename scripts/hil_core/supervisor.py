#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Hardware Safety Supervisor, Subprocess Registry & Emergency Stop (P0-02).

Honesty & physical boundary rules:
  - Software supervision is NOT a physical fail-safe guarantee (power loss, OS crash,
    or USB unplug can leave PPK2 energized because PPK2 latches output state).
  - Never fabricate electrical Vsys-OFF verification: PPK2 CLI cannot electrically
    sense VOUT without starting a capture; therefore power-off confirmation is
    honestly tagged `COMMAND_ONLY` (or `UNSAFE_UNKNOWN` if the command fails/times out).
  - `emergency_stop()` MUST preempt normal workflow: it immediately flags emergency,
    terminates all tracked child subprocesses so they drop COM/USB handles, then
    executes safe power-off + GPIO Hi-Z release with bounded timeout and quarantines
    the hardware lease.
"""

from __future__ import annotations

import json
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .envelope import redact_secrets


class SubprocessRegistry:
    """Thread-safe registry of live child hardware CLI processes for preemption/cleanup."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._procs: dict[int, tuple[subprocess.Popen[str], str]] = {}

    def register(self, proc: subprocess.Popen[str], label: str) -> None:
        with self._lock:
            self._procs[proc.pid] = (proc, label)

    def unregister(self, proc: subprocess.Popen[str]) -> None:
        with self._lock:
            self._procs.pop(proc.pid, None)

    def active_count(self) -> int:
        with self._lock:
            return len(self._procs)

    def terminate_all(self, grace_s: float = 2.0) -> list[dict[str, Any]]:
        """Forcefully terminate all running hardware subprocesses (non-blocking preemption)."""
        with self._lock:
            items = list(self._procs.items())
        terminated: list[dict[str, Any]] = []
        for pid, (proc, label) in items:
            entry: dict[str, Any] = {"pid": pid, "label": label, "action": "already_exited"}
            if proc.poll() is None:
                try:
                    proc.terminate()
                    try:
                        proc.wait(timeout=grace_s)
                        entry["action"] = "terminated"
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        try:
                            proc.wait(timeout=1.0)
                        except subprocess.TimeoutExpired:
                            pass
                        entry["action"] = "killed"
                except OSError as exc:
                    entry["action"] = f"terminate_error:{exc}"
            for pipe in (proc.stdout, proc.stderr, proc.stdin):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass
            terminated.append(entry)
        with self._lock:
            for pid, _ in items:
                self._procs.pop(pid, None)
        return terminated


class SafetySupervisor:
    """Tracks heartbeat, power-on duration, audit log, and preemptive emergency stop."""

    def __init__(
        self,
        *,
        audit_log_path: Path,
        max_continuous_power_on_s: float = 600.0,
        heartbeat_timeout_s: float = 300.0,
        power_off_fn: Callable[[], dict[str, Any]] | None = None,
        gpio_hiz_fn: Callable[[], dict[str, Any]] | None = None,
        quarantine_fn: Callable[[str], dict[str, Any]] | None = None,
    ) -> None:
        self.audit_log_path = Path(audit_log_path).resolve()
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        self.max_continuous_power_on_s = float(max_continuous_power_on_s)
        self.heartbeat_timeout_s = float(heartbeat_timeout_s)
        self._power_off_fn = power_off_fn
        self._gpio_hiz_fn = gpio_hiz_fn
        self._quarantine_fn = quarantine_fn

        self.subprocesses = SubprocessRegistry()
        self._state_lock = threading.Lock()
        self._audit_lock = threading.Lock()
        self._power_on_since: float | None = None
        self._last_vdd_mv: int | None = None
        self._last_power_mode: str = "source"
        self._last_heartbeat: float = time.time()
        self._active_run_id: str | None = None
        self._emergency_event = threading.Event()
        self._emergency_record: dict[str, Any] | None = None
        self._safe_state: str = "UNKNOWN_INITIAL"  # SAFE_COMMAND_ONLY | UNSAFE_UNKNOWN | ENERGIZED | UNKNOWN_INITIAL
        self._watchdog_stop = threading.Event()
        self._watchdog_thread: threading.Thread | None = None

    def audit(self, event: str, data: dict[str, Any]) -> None:
        record = {
            "ts": time.time(),
            "event": event,
            "data": redact_secrets(data),
        }
        line = json.dumps(record, ensure_ascii=False)
        with self._audit_lock:
            with open(self.audit_log_path, "a", encoding="utf-8") as f:
                f.write(line + "\n")

    def bind_callbacks(
        self,
        *,
        power_off_fn: Callable[[], dict[str, Any]],
        gpio_hiz_fn: Callable[[], dict[str, Any]],
        quarantine_fn: Callable[[str], dict[str, Any]],
    ) -> None:
        self._power_off_fn = power_off_fn
        self._gpio_hiz_fn = gpio_hiz_fn
        self._quarantine_fn = quarantine_fn

    def start_watchdog(self, poll_interval_s: float = 5.0) -> None:
        if self._watchdog_thread is not None and self._watchdog_thread.is_alive():
            return
        self._watchdog_stop.clear()

        def _loop() -> None:
            while not self._watchdog_stop.wait(poll_interval_s):
                self.check_timers()

        self._watchdog_thread = threading.Thread(target=_loop, name="hil-safety-watchdog", daemon=True)
        self._watchdog_thread.start()

    def stop_watchdog(self) -> None:
        self._watchdog_stop.set()
        if self._watchdog_thread is not None:
            self._watchdog_thread.join(timeout=2.0)

    def record_heartbeat(self, run_id: str | None = None) -> dict[str, Any]:
        now = time.time()
        with self._state_lock:
            self._last_heartbeat = now
            if run_id:
                self._active_run_id = run_id
            power_elapsed = (now - self._power_on_since) if self._power_on_since is not None else 0.0
        return {
            "ok": True,
            "ts": now,
            "run_id": self._active_run_id,
            "emergency_active": self._emergency_event.is_set(),
            "safe_state": self._safe_state,
            "power_on_elapsed_s": round(power_elapsed, 2),
            "max_continuous_power_on_s": self.max_continuous_power_on_s,
            "heartbeat_timeout_s": self.heartbeat_timeout_s,
        }

    def note_power_state(self, *, energized: bool, vdd_mv: int | None = None, mode: str = "source") -> None:
        now = time.time()
        with self._state_lock:
            if energized:
                if self._power_on_since is None:
                    self._power_on_since = now
                self._last_vdd_mv = vdd_mv
                self._last_power_mode = mode
                self._safe_state = "ENERGIZED"
            else:
                self._power_on_since = None
                self._safe_state = "SAFE_COMMAND_ONLY"
        self.audit("power_state_change", {"energized": energized, "vdd_mv": vdd_mv, "mode": mode})

    def is_emergency_active(self) -> bool:
        return self._emergency_event.is_set()

    def check_timers(self) -> dict[str, Any] | None:
        """Check max continuous power-on duration and heartbeat timeout while energized."""
        now = time.time()
        trigger_reason: str | None = None
        with self._state_lock:
            if self._power_on_since is not None:
                on_dur = now - self._power_on_since
                if on_dur > self.max_continuous_power_on_s:
                    trigger_reason = (
                        f"max_continuous_power_on_s exceeded ({on_dur:.1f}s > {self.max_continuous_power_on_s:.1f}s)"
                    )
                elif (now - self._last_heartbeat) > self.heartbeat_timeout_s:
                    trigger_reason = (
                        f"heartbeat_timeout_s exceeded while DUT energized ({now - self._last_heartbeat:.1f}s > {self.heartbeat_timeout_s:.1f}s)"
                    )
        if trigger_reason and not self._emergency_event.is_set():
            return self.emergency_stop(reason=trigger_reason, source="watchdog")
        return None

    def emergency_stop(self, *, reason: str, source: str = "user") -> dict[str, Any]:
        """Preempt active workflow, terminate child hardware CLIs, cut Vsys, release GPIOs to Hi-Z, and quarantine."""
        self._emergency_event.set()
        ts = time.time()
        self.audit("emergency_stop_triggered", {"reason": reason, "source": source})

        # 1. Preempt: terminate all tracked hardware subprocesses immediately (do NOT wait for _hw_lock)
        terminated = self.subprocesses.terminate_all(grace_s=1.5)

        # 2. Quarantine hardware lease so stale sessions cannot re-enter after power-off
        quarantine_res: dict[str, Any] = {"quarantined": False}
        if self._quarantine_fn is not None:
            try:
                quarantine_res = {"quarantined": True, "lease": self._quarantine_fn(f"emergency_stop:{reason}")}
            except Exception as exc:
                quarantine_res = {"quarantined": False, "error": str(exc)}

        # 3. Release GPIOs to Hi-Z first (prevents active key hold / back-power)
        gpio_res: dict[str, Any] = {"ok": False, "verification": "UNVERIFIED", "error": "no gpio callback"}
        if self._gpio_hiz_fn is not None:
            try:
                gpio_res = self._gpio_hiz_fn()
            except Exception as exc:
                gpio_res = {"ok": False, "verification": "UNVERIFIED", "error": str(exc)}

        # 4. Cut PPK2 Vsys power
        power_res: dict[str, Any] = {"ok": False, "verification": "UNVERIFIED", "error": "no power_off callback"}
        if self._power_off_fn is not None:
            try:
                power_res = self._power_off_fn()
            except Exception as exc:
                power_res = {"ok": False, "verification": "UNVERIFIED", "error": str(exc)}

        power_ok = bool(power_res.get("ok"))
        gpio_ok = bool(gpio_res.get("ok"))
        if power_ok and gpio_ok:
            safe_status = "SAFE_COMMAND_ONLY"
            manual_required = False
            notes = (
                "Vsys power-off command and CH9114F Hi-Z release succeeded. "
                "NOTE: PPK2 CLI does not provide electrical VOUT voltage readback (COMMAND_ONLY); "
                "verify physically if abnormal current or USB fault occurred."
            )
        else:
            safe_status = "UNSAFE_UNKNOWN"
            manual_required = True
            notes = (
                "CRITICAL: Hardware safe state COULD NOT BE CONFIRMED (UNSAFE_UNKNOWN). "
                "MANUAL INSPECTION REQUIRED: physically verify DUT Vsys is disconnected and CH9114F wires are safe."
            )

        with self._state_lock:
            self._safe_state = safe_status
            if power_ok:
                self._power_on_since = None
            record = {
                "triggered_at": ts,
                "reason": reason,
                "source": source,
                "terminated_subprocesses": terminated,
                "quarantine": quarantine_res,
                "gpio_release": gpio_res,
                "power_off": power_res,
                "safe_state": safe_status,
                "vsys_off_verification": "COMMAND_ONLY" if power_ok else "UNSAFE_UNKNOWN",
                "gpio_hiz_verification": gpio_res.get("verification", "REGISTER_READBACK" if gpio_ok else "UNSAFE_UNKNOWN"),
                "manual_inspection_required": manual_required,
                "notes": notes,
            }
            self._emergency_record = record

        self.audit("emergency_stop_completed", record)
        return record

    def clear_emergency(self, operator_note: str = "") -> dict[str, Any]:
        with self._state_lock:
            self._emergency_event.clear()
            self._emergency_record = None
            self._last_heartbeat = time.time()
        self.audit("emergency_cleared", {"operator_note": operator_note})
        return {"ok": True, "emergency_active": False, "operator_note": operator_note}

    def snapshot(self) -> dict[str, Any]:
        now = time.time()
        with self._state_lock:
            power_elapsed = (now - self._power_on_since) if self._power_on_since is not None else 0.0
            return {
                "emergency_active": self._emergency_event.is_set(),
                "safe_state": self._safe_state,
                "energized": self._power_on_since is not None,
                "power_on_elapsed_s": round(power_elapsed, 2),
                "max_continuous_power_on_s": self.max_continuous_power_on_s,
                "last_vdd_mv": self._last_vdd_mv,
                "last_power_mode": self._last_power_mode,
                "heartbeat_age_s": round(now - self._last_heartbeat, 2),
                "heartbeat_timeout_s": self.heartbeat_timeout_s,
                "active_subprocesses": self.subprocesses.active_count(),
                "emergency_record": self._emergency_record,
                "software_supervision_disclaimer": (
                    "Software watchdog & emergency-stop reduce risk during normal operation, "
                    "but are NOT a physical fail-safe guarantee against OS crash, power loss, or USB disconnect."
                ),
            }
