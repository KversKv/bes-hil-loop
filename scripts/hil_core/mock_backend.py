#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Controlled Mock / Simulation Transport for Hardware-Free & Fault-Injection Testing (P2-1).

Supports 16 explicit simulation scenarios:
  - normal
  - pmu_off
  - pwron_failed
  - flash_sync_failed
  - flash_verify_failed
  - usb_disconnected
  - uart_busy
  - i2c_failed
  - auth_failed
  - http_response_lost
  - upload_hash_mismatch
  - current_overlimit
  - incomplete_samples
  - lease_expired
  - agent_crash
  - unsafe_unknown

EVERY Mock response carries `"simulation": True` and
`"data_authenticity": "MOCK_SIMULATION_NOT_REAL_HARDWARE"` so Mock outputs can
NEVER be mistaken for or accepted as real hardware verification!
"""

from __future__ import annotations

import hashlib
import time
import uuid
from pathlib import Path
from typing import Any

from . import PROTOCOL_VERSION, RUNTIME_VERSION
from .analysis import classify_boot_status, extract_physical_timing
from .board_profile import DEFAULT_BOARD_PROFILE, validate_board_profile
from .errors import HILRuntimeError, make_error
from .policy import HardwarePolicyEngine, Stage0Approval

MOCK_SCENARIOS = frozenset(
    (
        "normal",
        "pmu_off",
        "pwron_failed",
        "flash_sync_failed",
        "flash_verify_failed",
        "usb_disconnected",
        "uart_busy",
        "i2c_failed",
        "auth_failed",
        "http_response_lost",
        "upload_hash_mismatch",
        "current_overlimit",
        "incomplete_samples",
        "lease_expired",
        "agent_crash",
        "unsafe_unknown",
    )
)


class MockHardwareClient:
    """Deterministic Mock/Simulation transport implementing the same client interface as LocalClient & BridgeClient."""

    def __init__(
        self,
        *,
        scenario: str = "normal",
        board_profile: dict[str, Any] | None = None,
        approval: Stage0Approval | None = None,
        require_approval: bool = False,
    ) -> None:
        if scenario not in MOCK_SCENARIOS:
            raise ValueError(f"Unknown mock scenario {scenario!r}; expected one of {sorted(MOCK_SCENARIOS)}")
        self.scenario = scenario
        self.profile = validate_board_profile(board_profile or DEFAULT_BOARD_PROFILE)
        self.policy = HardwarePolicyEngine(
            board_profile=self.profile,
            approval=approval,
            require_approval=require_approval,
        )
        self._artifacts: dict[str, dict[str, Any]] = {}
        self._ops: dict[str, dict[str, Any]] = {}

    def _tag(self, payload: dict[str, Any]) -> dict[str, Any]:
        payload["simulation"] = True
        payload["mock_scenario"] = self.scenario
        payload["data_authenticity"] = "MOCK_SIMULATION_NOT_REAL_HARDWARE"
        return payload

    def _check_global_faults(self, op: str) -> dict[str, Any] | None:
        if self.scenario == "auth_failed":
            return self._tag({"ok": False, "http_status": 401, "error": make_error("E_AUTH_UNAUTHORIZED")})
        if self.scenario == "usb_disconnected":
            return self._tag({"ok": False, "error": make_error("E_DEVICE_NOT_FOUND", "Simulated USB disconnect")})
        if self.scenario == "lease_expired" and op != "health":
            return self._tag({"ok": False, "error": make_error("E_DEVICE_LEASE_INVALID", "Simulated lease expiry")})
        if self.scenario == "agent_crash" and op != "health":
            return self._tag({"ok": False, "error": make_error("E_TRANSPORT_TIMEOUT", "Simulated agent crash / connection reset")})
        return None

    def health(self) -> dict[str, Any]:
        fault = self._check_global_faults("health")
        if fault:
            return fault
        return self._tag(
            {
                "ok": True,
                "transport": "mock",
                "runtime_version": RUNTIME_VERSION,
                "protocol_version": PROTOCOL_VERSION,
                "hostname": "mock-lab-host",
                "platform": "MockOS-Simulation",
                "skills": {
                    k: {"available": True, "cli": f"mock://{k}"}
                    for k in ("bes-download", "ch9114f-gpio", "ppk2-debug", "bes-chip-debug", "i2c-reg")
                },
            }
        )

    def capabilities(self) -> dict[str, Any]:
        return self._tag(
            {
                "ok": True,
                "non_invasive": True,
                "hardware_capabilities": {
                    "gpio_hiz_config_readback": "SIMULATED",
                    "gpio_hardware_timed_pulse": "UNSUPPORTED",
                    "ppk2_digital_channels_d0_d7": "SIMULATED",
                    "ppk2_live_current_limit_trip": "UNSUPPORTED",
                    "ppk2_vout_voltage_readback": "UNSUPPORTED",
                    "dldtool_flash_readback_verify": "UNSUPPORTED",
                },
            }
        )

    def upload(self, local_path: Path, remote_name: str | None = None) -> dict[str, Any]:
        fault = self._check_global_faults("upload")
        if fault:
            return fault
        p = Path(local_path)
        raw = p.read_bytes() if p.is_file() else b"MOCK_BES_FIRMWARE_BIN"
        sha = hashlib.sha256(raw).hexdigest()
        if self.scenario == "upload_hash_mismatch":
            return self._tag(
                {
                    "ok": False,
                    "error": make_error(
                        "E_FLASH_INTEGRITY_MISMATCH",
                        f"Simulated SHA-256 mismatch for {remote_name or p.name}",
                        details={"expected_sha256": sha, "actual_sha256": "0" * 64},
                    ),
                }
            )
        aid = f"mock_art_{uuid.uuid4().hex[:8]}"
        rec = {
            "ok": True,
            "transport": "mock",
            "artifact_id": aid,
            "path": f"mock://staging/{remote_name or p.name}",
            "filename": remote_name or p.name,
            "size": len(raw),
            "sha256": sha,
        }
        self._artifacts[aid] = rec
        return self._tag(rec)

    def run(self, skill: str, args: list[str], timeout: float = 120.0, **kwargs: Any) -> dict[str, Any]:
        _ = timeout, kwargs
        fault = self._check_global_faults("run")
        if fault:
            return fault
        # Enforce real policy even in Mock mode!
        subcmd, _ = self.policy.validate_skill_command(skill, args)
        if self.scenario == "uart_busy" and skill == "bes-download" and subcmd in ("serial-peek", "flash"):
            return self._tag({"ok": False, "error": make_error("E_DEVICE_BUSY", "Simulated COM port busy (Access is denied)")})
        if self.scenario == "i2c_failed" and skill in ("i2c-reg", "bes-chip-debug"):
            return self._tag({"ok": False, "error": make_error("E_I2C_ACCESS_FAILED", "Simulated CH341 USB-I2C failure")})

        if skill == "bes-download" and subcmd == "doctor":
            return self._tag({"ok": True, "parsed": {"ok": True, "dldtool_exists": True, "mock": True}})
        if skill == "bes-download" and subcmd == "ports":
            return self._tag({"ok": True, "parsed": {"ok": True, "ports": [{"port": "COM4", "description": "Mock UART"}]}})
        if skill == "bes-download" and subcmd == "inspect-bin":
            return self._tag({"ok": True, "parsed": {"ok": True, "chip": "1700", "sha256": "mock_sha"}})
        if skill == "bes-download" and subcmd == "serial-peek":
            return self._tag(
                {
                    "ok": True,
                    "parsed": {
                        "ok": True,
                        "lines": ["0/ [BOOT] BES1700 ROM", "15/ [APP] main_entry started"],
                        "matched": True,
                    },
                }
            )
        if skill == "ch9114f-gpio" and subcmd == "list":
            return self._tag({"ok": True, "parsed": {"ok": True, "devices": [{"port": "MOCK_COM41", "serial_number": "MOCK-CH9114F"}]}})
        if skill == "ppk2-debug" and subcmd == "list":
            return self._tag({"ok": True, "parsed": {"ok": True, "devices": [{"port": "MOCK_PPK2", "serial": "MOCK0001"}]}})
        if skill == "ppk2-debug" and subcmd == "info":
            return self._tag({"ok": True, "parsed": {"ok": True, "port": "MOCK_PPK2", "serial": "MOCK0001", "sample_rate_hz": 100000}})
        if skill == "ppk2-debug" and subcmd == "power":
            if self.scenario == "unsafe_unknown" and "--state" in args and "off" in args:
                return self._tag({"ok": False, "error": make_error("E_SAFETY_UNSAFE_UNKNOWN", "Simulated power-off command timeout")})
            return self._tag({"ok": True, "parsed": {"ok": True, "dut_power_on": "on" in args}})
        return self._tag({"ok": True, "skill": skill, "args": args, "parsed": {"ok": True, "mock": True}})

    def flash_power_cycle(self, cfg: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        fault = self._check_global_faults("flash")
        if fault:
            return fault
        idem = kwargs.get("idempotency_key")
        if idem and idem in self._ops:
            return self._tag({"ok": True, "replayed": True, **self._ops[idem]})
        if self.scenario == "http_response_lost":
            self._ops[idem or "last"] = {"operation_id": f"mock_op_{uuid.uuid4().hex[:6]}", "state": "SUCCEEDED"}
            return self._tag({"ok": False, "error": make_error("E_TRANSPORT_TIMEOUT", "Simulated HTTP response lost after flash")})
        if self.scenario == "flash_sync_failed":
            return self._tag({"ok": False, "error": make_error("E_FLASH_SYNC_TIMEOUT", "Simulated BootROM waiting_sync timeout")})
        if self.scenario == "flash_verify_failed":
            return self._tag({"ok": False, "error": make_error("E_FLASH_FAILED", "Simulated PROGRAMMING FAILED / CRC error")})
        if self.scenario == "pwron_failed":
            return self._tag({"ok": False, "error": make_error("E_DEVICE_NOT_FOUND", "Simulated CH9114F PWRON pulse failure")})
        if self.scenario == "uart_busy":
            return self._tag({"ok": False, "error": make_error("E_DEVICE_BUSY", "Simulated download COM busy")})

        res = self._tag(
            {
                "ok": True,
                "mode": cfg.get("mode", "vsys-pwron"),
                "artifact_id": cfg.get("artifact_id"),
                "bin_path": cfg.get("bin_path"),
                "flash": {"ok": True, "returncode": 0, "parsed": {"ok": True, "state": "succeeded"}},
                "physical_timing": extract_physical_timing(
                    requested_pwron_ms=cfg.get("pwron_ms", 100),
                    pwron_command_result={"width_ms_measured": 102.4},
                ),
            }
        )
        if idem:
            self._ops[idem] = res
        return res

    def power_with_pwron(self, cfg: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        _ = kwargs
        fault = self._check_global_faults("power")
        if fault:
            return fault
        if self.scenario == "unsafe_unknown" and cfg.get("state") == "off":
            return self._tag(
                {
                    "ok": False,
                    "vsys_verification": "UNSAFE_UNKNOWN",
                    "error": make_error("E_SAFETY_UNSAFE_UNKNOWN", "Simulated Vsys power-off failure"),
                }
            )
        if self.scenario == "pwron_failed" and cfg.get("state") == "on":
            return self._tag({"ok": False, "error": make_error("E_DEVICE_NOT_FOUND", "Simulated PWRON pulse failure")})
        return self._tag(
            {
                "ok": True,
                "boot_mode": cfg.get("boot_mode", "vsys-pwron"),
                "power": {"ok": True, "state": cfg.get("state"), "vdd_mv": cfg.get("vdd_mv", 3800)},
                "pwron_boot": {"ok": True, "width_ms_measured": 101.8} if cfg.get("pwron_pin") else None,
            }
        )

    def boot_and_peek(self, cfg: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        _ = kwargs
        fault = self._check_global_faults("boot-log")
        if fault:
            return fault
        port = self.policy.validate_com_port(str(cfg["port"]), purpose="log")
        if self.scenario == "uart_busy":
            return self._tag({"ok": False, "error": make_error("E_DEVICE_BUSY", "Simulated log COM busy")})
        if self.scenario == "pwron_failed":
            return self._tag({"ok": False, "error": make_error("E_DEVICE_NOT_FOUND", "Simulated PWRON pulse failure")})
        lines = [] if self.scenario == "pmu_off" else ["0/ [BOOT] BES1700 ROM", "18/ [APP] main_entry started"]
        warnings: list[str] = []
        hint: str | None = None
        if not lines:
            hint = (
                f"Captured 0 bytes on confirmed log port {port} after cold boot. "
                "Do NOT poll unconfirmed COM ports or sweep baud rates; check DEBUG_PORT=1, boot_mode, or clock init."
            )
            warnings.append(hint)
        out = {
            "ok": True,
            "boot_mode": cfg.get("boot_mode", "vsys-pwron"),
            "port": port,
            "baud": int(cfg.get("baud", 921600)),
            "lines_captured": len(lines),
            "serial_peek": {"ok": True, "parsed": {"ok": True, "lines": lines, "bytes_read": sum(len(x) for x in lines)}},
            "pwron_boot": {"ok": True, "width_ms_measured": 101.2} if cfg.get("boot_mode") != "power-only" else None,
            "warnings": warnings,
        }
        if hint:
            out["zero_bytes_triage_hint"] = hint
        return self._tag(out)

    def capture_with_pwron(self, cfg: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        _ = kwargs
        fault = self._check_global_faults("ppk2-capture")
        if fault:
            return fault
        if self.scenario == "pwron_failed":
            return self._tag({"ok": False, "pwron_boot": {"ok": False, "error": "Simulated CH9114F failure"}})

        vdd_mv = int(cfg.get("vdd_mv", 3800))
        dur_ms = float(cfg.get("duration", 5.0)) * 1000.0
        clean = self.scenario != "incomplete_samples"
        cov_pct = 82.5 if self.scenario == "incomplete_samples" else 100.0
        ev_counts = {"gap": 12} if self.scenario == "incomplete_samples" else {}

        if self.scenario == "pmu_off":
            curr = {"mean_ma": 0.003, "median_ma": 0.003, "min_ma": 0.002, "p5_ma": 0.002, "p95_ma": 0.004, "p99_ma": 0.004, "max_ma": 0.005, "coverage_pct": cov_pct, "charge_mc": 0.015, "estimated_energy_mj": 0.057}
            bursts = {"count": 0, "items": []}
            profile = [{"t_start_ms": i * 500.0, "t_end_ms": (i + 1) * 500.0, "avg_ma": 0.003, "max_ma": 0.005} for i in range(10)]
        elif self.scenario == "current_overlimit":
            curr = {"mean_ma": 620.0, "median_ma": 615.0, "min_ma": 580.0, "p5_ma": 590.0, "p95_ma": 650.0, "p99_ma": 680.0, "max_ma": 720.0, "coverage_pct": cov_pct, "charge_mc": 3100.0, "estimated_energy_mj": 11780.0}
            bursts = {"count": 1, "items": [{"start_ms": 600.0, "end_ms": 4900.0, "mean_ma": 620.0}]}
            profile = [{"t_start_ms": i * 500.0, "t_end_ms": (i + 1) * 500.0, "avg_ma": 620.0, "max_ma": 720.0} for i in range(10)]
        else:
            curr = {"mean_ma": 0.42, "median_ma": 0.05, "min_ma": 0.012, "p5_ma": 0.015, "p95_ma": 4.8, "p99_ma": 9.2, "max_ma": 12.5, "coverage_pct": cov_pct, "charge_mc": 2.1, "estimated_energy_mj": 7.98}
            bursts = {
                "count": 4,
                "items": [
                    {"start_ms": 1000.0, "end_ms": 1031.0, "duration_ms": 31.0, "mean_ma": 6.2},
                    {"start_ms": 2030.0, "end_ms": 2061.0, "duration_ms": 31.0, "mean_ma": 6.1},
                    {"start_ms": 3060.0, "end_ms": 3091.0, "duration_ms": 31.0, "mean_ma": 6.3},
                    {"start_ms": 4090.0, "end_ms": 4121.0, "duration_ms": 31.0, "mean_ma": 6.2},
                ],
            }
            profile = [{"t_start_ms": i * 500.0, "t_end_ms": (i + 1) * 500.0, "avg_ma": 0.42, "max_ma": 12.5} for i in range(10)]

        analysis = {
            "session": {
                "session_dir": "mock://Results/PPK2_MOCK0001",
                "mode": cfg.get("mode", "source"),
                "vdd_mv": vdd_mv,
                "sample_rate_hz": 100000,
                "total_duration_ms": dur_ms,
                "logic_verified": not bool(cfg.get("unverified_logic", False)),
            },
            "quality": {
                "clean": clean,
                "valid_i_coverage_pct": cov_pct,
                "event_counts": ev_counts,
                "placeholder_hold_ms": 0.0,
                "startup_trimmed_samples": 1024,
            },
            "current": curr,
            "bursts": bursts,
            "digital": [],
            "profile": profile,
        }
        pwron_res = {"ok": True, "width_ms_measured": 101.5} if cfg.get("pwron_pin") else None
        timing = extract_physical_timing(
            requested_pwron_ms=cfg.get("pwron_ms", 100) if cfg.get("pwron_pin") else None,
            pwron_command_result=pwron_res,
            ppk2_analysis=analysis,
            power_on_after_ms=cfg.get("power_on_after_ms"),
        )
        boot = classify_boot_status(
            power_mode=str(cfg.get("mode", "source")),
            vsys_energized=True,
            pwron_attempted=bool(cfg.get("pwron_pin")),
            pwron_ok=True if cfg.get("pwron_pin") else None,
            pwron_timing=timing,
            ppk2_analysis=analysis,
            board_profile=self.profile,
        )
        out: dict[str, Any] = {
            "ok": True,
            "capture": {"ok": True, "parsed": {"ok": True, "analysis": analysis}},
            "analyze": {"ok": True, "parsed": analysis},
            "pwron_boot": pwron_res,
            "pwron_trigger_source": "mock_simulation",
            "physical_timing": timing,
            "boot_status": boot,
        }
        if boot.get("status") == "PMU_OFF_SUSPECTED":
            out["pwron_boot_warning"] = boot["warnings"][0]
        return self._tag(out)

    def query_ppk2_windows(self, cfg: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        _ = kwargs
        fault = self._check_global_faults("ppk2-windows")
        if fault:
            return fault
        windows = cfg.get("windows") or []
        items: list[dict[str, Any]] = []
        for idx, spec in enumerate(windows):
            st = float(spec["start_ms"])
            en = float(spec["end_ms"])
            dur = max(0.0, en - st)
            entry: dict[str, Any] = {
                "index": idx,
                "ok": en > st,
                "session_dir": "mock://Results/PPK2_MOCK0001",
                "time_ref": str(spec.get("time_ref", cfg.get("time_ref", "absolute"))),
                "window": {
                    "start_ms": st,
                    "end_ms": en,
                    "duration_ms": round(dur, 4),
                    "sample_count": int(round(dur * 100.0)),
                },
                "current": {
                    "min_ma": 0.015,
                    "mean_ma": 0.42,
                    "max_ma": 6.2,
                    "coverage_pct": 100.0,
                },
                "digital": [],
                "edges": [],
                "edges_truncated": False,
                "profile": [],
            }
            if spec.get("label") is not None:
                entry["label"] = str(spec["label"])
            if en <= st:
                entry["error"] = "end_ms must be > start_ms"
            items.append(entry)
        return self._tag(
            {
                "ok": all(i["ok"] for i in items) and bool(items),
                "execution_mode": "mock_in_process",
                "session_dir": "mock://Results/PPK2_MOCK0001",
                "time_ref": str(cfg.get("time_ref", "absolute")),
                "count": len(items),
                "elapsed_s": 0.001,
                "windows": items,
            }
        )

    def emergency_stop(
        self,
        *,
        reason: str = "operator",
        source: str = "mock",
        ch9114f_port: str | None = None,
    ) -> dict[str, Any]:
        if self.scenario == "unsafe_unknown":
            return self._tag(
                {
                    "ok": False,
                    "safety": {
                        "safe_state": "UNSAFE_UNKNOWN",
                        "vsys_off_verification": "UNSAFE_UNKNOWN",
                        "manual_inspection_required": True,
                        "reason": reason,
                        "source": source,
                        "ch9114f_port": ch9114f_port,
                    },
                    "error": make_error("E_SAFETY_UNSAFE_UNKNOWN", "Simulated safe shutdown failure"),
                }
            )
        return self._tag(
            {
                "ok": True,
                "safety": {
                    "safe_state": "SAFE_COMMAND_ONLY",
                    "vsys_off_verification": "COMMAND_ONLY",
                    "gpio_hiz_verification": "REGISTER_READBACK",
                    "manual_inspection_required": False,
                    "reason": reason,
                    "source": source,
                    "ch9114f_port": ch9114f_port,
                },
            }
        )

    def heartbeat(self, run_id: str | None = None) -> dict[str, Any]:
        return self._tag({"ok": True, "ts": time.time(), "run_id": run_id, "emergency_active": False})

    def bind_approval(self, approval: Stage0Approval, board_profile: dict[str, Any] | None = None) -> dict[str, Any]:
        if board_profile is not None:
            self.board_profile = validate_board_profile(board_profile)
            self.policy.profile = self.board_profile
        self.policy.approval = approval
        return self._tag({"ok": True, "approval": approval.to_dict(), "board_profile_id": self.board_profile.get("profile_id")})

    def op_status(self, *, operation_id: str | None = None, idempotency_key: str | None = None) -> dict[str, Any]:
        return self._tag(
            {
                "ok": True,
                "operation": {
                    "operation_id": operation_id or f"mock_op_{uuid.uuid4().hex[:8]}",
                    "idempotency_key": idempotency_key,
                    "state": "SUCCEEDED",
                },
            }
        )

    def lease_acquire(self, req: dict[str, Any]) -> dict[str, Any]:
        now = time.time()
        ttl = float(req.get("ttl_s", 600.0))
        return self._tag(
            {
                "ok": True,
                "lease": {
                    "resource_group": str(req.get("resource_group", "default_bench")),
                    "lease_id": f"mock_lease_{uuid.uuid4().hex[:8]}",
                    "run_id": str(req.get("run_id", "mock_run")),
                    "fencing_token": 1,
                    "acquired_at": now,
                    "renewed_at": now,
                    "expires_at": now + ttl,
                    "state": "ACTIVE",
                    "expired": False,
                    "ttl_remaining_s": round(ttl, 2),
                },
            }
        )

    def lease_renew(self, req: dict[str, Any]) -> dict[str, Any]:
        now = time.time()
        ttl = float(req.get("ttl_s", 600.0))
        return self._tag(
            {
                "ok": True,
                "lease": {
                    "resource_group": str(req.get("resource_group", "default_bench")),
                    "lease_id": str(req.get("lease_id", "mock_lease")),
                    "fencing_token": int(req.get("fencing_token", 1)),
                    "renewed_at": now,
                    "expires_at": now + ttl,
                    "state": "ACTIVE",
                    "expired": False,
                    "ttl_remaining_s": round(ttl, 2),
                },
            }
        )

    def lease_release(self, req: dict[str, Any]) -> dict[str, Any]:
        return self._tag(
            {
                "ok": True,
                "released": True,
                "lease": {
                    "resource_group": str(req.get("resource_group", "default_bench")),
                    "lease_id": req.get("lease_id"),
                    "fencing_token": req.get("fencing_token"),
                    "state": "RELEASED",
                    "convergence_status": "CONVERGED",
                },
            }
        )

    def lease_status(self, resource_group: str | None = None) -> dict[str, Any]:
        return self._tag({"ok": True, "leases": []})

    def lease_clear_quarantine(self, resource_group: str = "default_bench", note: str = "") -> dict[str, Any]:
        return self._tag(
            {
                "ok": True,
                "lease": {
                    "resource_group": resource_group,
                    "state": "RELEASED",
                    "convergence_status": "CONVERGED",
                    "notes": f"quarantine_cleared: {note}",
                },
            }
        )
