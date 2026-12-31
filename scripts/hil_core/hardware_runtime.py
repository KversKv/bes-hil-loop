#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unified Hardware Runtime shared by BOTH LocalClient and win_lab_bridge.py (P1-08).

Guarantees Local mode and Bridge mode enforce the EXACT SAME:
  - Skill / subcommand / flag allowlist & safety policy
  - Stage 0 approval TTL & board profile bounds
  - Cross-process Hardware Lease & fencing token validation
  - Controlled artifact_id staging with pre-flash SHA-256 re-verification
  - Operation idempotency ledger & non-idempotent side-effect protection
  - Subprocess registry, timeout termination & preemptive emergency-stop
  - Honest physical timing & multi-evidence boot classification
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from . import PROTOCOL_VERSION, RUNTIME_VERSION
from .analysis import classify_boot_status, extract_physical_timing
from .board_profile import (
    DEFAULT_BOARD_PROFILE,
    NOAPP_TEST_MIN_POST_BOOT_SETTLE_MS,
    resolve_post_boot_settle_ms,
    validate_board_profile,
)
from .envelope import redact_secrets
from .errors import HILRuntimeError, classify_cli_failure, make_error
from .idempotency import OperationLedger
from .inprocess_executor import (
    InProcessSkillExecutor,
    MAX_BATCH_WINDOWS,
    is_hw_free_readonly,
)
from .lease import HardwareLeaseManager
from .policy import (
    HardwarePolicyEngine,
    Stage0Approval,
    ensure_path_within_roots,
    validate_safe_upload_filename,
)
from .supervisor import SafetySupervisor, terminate_process_tree

SKILL_CLI_MAP: dict[str, str] = {
    "bes-download": "bes-download/scripts/bes_download_cli.py",
    "ch9114f-gpio": "ch9114f-gpio/scripts/ch9114f_cli.py",
    "ppk2-debug": "ppk2-debug/scripts/ppk2_cli.py",
    "bes-chip-debug": "bes-chip-debug/scripts/bes_debug_cli.py",
    "i2c-reg": "i2c-reg/scripts/i2c_reg_cli.py",
}

MAX_UPLOAD_BYTES = 64 * 1024 * 1024  # 64 MB
STAGED_LATEST_FILENAME = "staged_latest.bin"
PPK2_LATEST_DIRNAME = "PPK2_latest"


def _rmtree_best_effort(path: Path) -> None:
    """Remove a directory tree on Windows/POSIX with brief retries for transient locks."""
    for attempt in range(4):
        try:
            if not path.exists():
                return
            shutil.rmtree(path)
            return
        except FileNotFoundError:
            return
        except OSError:
            if attempt >= 3:
                return
            time.sleep(0.05)


def auto_detect_skills_dir(explicit: str | None, workdir: Path) -> Path:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser().resolve())
    here = Path(__file__).resolve()
    # scripts/hil_core/hardware_runtime.py -> parents[3] is skills root (.agents/skills)
    if len(here.parents) >= 4:
        candidates.append(here.parents[3])
    candidates.extend(
        [
            workdir / ".agents" / "skills",
            workdir / ".claude" / "skills",
            Path.home() / ".agents" / "skills",
            Path.home() / ".claude" / "skills",
            Path.home() / ".gemini" / "config" / "skills",
        ]
    )
    for cand in candidates:
        if cand.is_dir() and any((cand / rel).is_file() for rel in SKILL_CLI_MAP.values()):
            return cand
    return candidates[0]


def auto_detect_python(explicit: str | None, workdir: Path) -> str:
    if explicit:
        return str(Path(explicit).expanduser().resolve())
    for venv_py in (
        workdir / ".venv" / "Scripts" / "python.exe",
        workdir / ".venv" / "bin" / "python",
    ):
        if venv_py.is_file():
            return str(venv_py)
    return os.path.abspath(sys.executable)


def parse_json_stdout(stdout: str) -> Any:
    text = (stdout or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        for idx in range(len(text) - 1, -1, -1):
            if text[idx] == "{":
                try:
                    return json.loads(text[idx:])
                except json.JSONDecodeError:
                    continue
        return None


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class HardwareRuntime:
    """Single source of truth for deterministic BES hardware execution (Local & Bridge)."""

    def __init__(
        self,
        *,
        token: str = "",
        skills_dir: Path,
        python_exe: str,
        workdir: Path,
        staging_dir: Path,
        state_dir: Path | None = None,
        board_profile: dict[str, Any] | None = None,
        approval: Stage0Approval | None = None,
        require_approval: bool = True,
        require_lease: bool = False,
        start_watchdog: bool = False,
        in_process: bool | None = None,
    ) -> None:
        self.token = token
        self.skills_dir = Path(skills_dir).resolve()
        self.python_exe = str(python_exe)
        self.workdir = Path(workdir).resolve()
        self.staging_dir = Path(staging_dir).resolve()
        self.staging_dir.mkdir(parents=True, exist_ok=True)
        self.inprocess = InProcessSkillExecutor(
            python_exe=self.python_exe,
            workdir=self.workdir,
            enabled=in_process,
        )

        self.state_dir = (Path(state_dir).resolve() if state_dir else (self.workdir / "Results" / "hil_runtime").resolve())
        self.state_dir.mkdir(parents=True, exist_ok=True)

        self.artifacts_db_path = self.state_dir / "artifacts.json"
        self.leases = HardwareLeaseManager(self.state_dir / "leases.sqlite3")
        self.ledger = OperationLedger(self.state_dir / "operations.sqlite3")
        self.ledger.mark_inflight_unknown_on_startup()

        self.board_profile = validate_board_profile(board_profile or DEFAULT_BOARD_PROFILE)
        self.require_lease = require_lease
        self.policy = HardwarePolicyEngine(
            board_profile=self.board_profile,
            approval=approval,
            require_approval=require_approval,
            allowed_output_roots=[self.workdir / "Results", self.state_dir],
            allowed_firmware_roots=[self.staging_dir],
        )

        # Atomic per-operation lock (distinct from task-level cross-process lease!)
        self._hw_lock = threading.Lock()
        self._artifact_lock = threading.Lock()
        self._last_ch9114f_port: str | None = None

        pwr_cfg = self.board_profile["power"]
        safe_cfg = self.board_profile["safety_policy"]
        self.supervisor = SafetySupervisor(
            audit_log_path=self.state_dir / "audit.jsonl",
            max_continuous_power_on_s=float(pwr_cfg["max_continuous_power_on_s"]),
            heartbeat_timeout_s=float(safe_cfg["heartbeat_timeout_s"]),
        )
        self.supervisor.bind_callbacks(
            power_off_fn=self._emergency_power_off,
            gpio_hiz_fn=self._emergency_gpio_hiz,
            quarantine_fn=lambda reason: self.leases.quarantine(resource_group="default_bench", reason=reason),
        )
        if start_watchdog:
            self.supervisor.start_watchdog()

    def set_policy_context(
        self,
        *,
        board_profile: dict[str, Any] | None = None,
        approval: Stage0Approval | None = None,
        require_approval: bool | None = None,
        require_lease: bool | None = None,
    ) -> None:
        if board_profile is not None:
            self.board_profile = validate_board_profile(board_profile)
            self.policy.profile = self.board_profile
            self.supervisor.max_continuous_power_on_s = float(self.board_profile["power"]["max_continuous_power_on_s"])
            self.supervisor.heartbeat_timeout_s = float(self.board_profile["safety_policy"]["heartbeat_timeout_s"])
        if approval is not None:
            self.policy.approval = approval
        if require_approval is not None:
            self.policy.require_approval = require_approval
        if require_lease is not None:
            self.require_lease = require_lease

    def resolve_skill_cli(self, skill: str) -> Path:
        if skill not in SKILL_CLI_MAP:
            raise HILRuntimeError(
                "E_AUTH_POLICY_DENIED",
                f"Skill '{skill}' is not allowed. Allowed: {sorted(SKILL_CLI_MAP.keys())}",
                http_status=403,
            )
        rel = SKILL_CLI_MAP[skill]
        for root in (
            self.skills_dir,
            self.workdir / ".agents" / "skills",
            self.workdir / ".claude" / "skills",
            Path.home() / ".agents" / "skills",
            Path.home() / ".claude" / "skills",
        ):
            cli = root / rel
            if cli.is_file():
                return cli.resolve()
        raise HILRuntimeError(
            "E_DEVICE_NOT_FOUND",
            f"Skill CLI not found for '{skill}' under {self.skills_dir} (expected {rel})",
            http_status=404,
        )

    def available_skills(self) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for skill in sorted(SKILL_CLI_MAP.keys()):
            try:
                cli = self.resolve_skill_cli(skill)
                out[skill] = {"available": True, "cli": str(cli)}
            except HILRuntimeError as exc:
                out[skill] = {"available": False, "error": str(exc)}
        return out

    def warmup_inprocess(self) -> dict[str, bool]:
        """Pre-load eligible in-process skill modules to eliminate first-call import latency."""
        cli_paths: dict[str, Path] = {}
        for skill in SKILL_CLI_MAP:
            try:
                cli_paths[skill] = self.resolve_skill_cli(skill)
            except HILRuntimeError:
                continue
        return self.inprocess.warmup(cli_paths)

    def _build_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"
        i2c_dir = self.skills_dir / "i2c-reg"
        if i2c_dir.is_dir() and "I2C_REG_SKILL_DIR" not in env:
            env["I2C_REG_SKILL_DIR"] = str(i2c_dir)
        return env

    def _check_not_emergency(self) -> None:
        if self.supervisor.is_emergency_active():
            raise HILRuntimeError(
                "E_SAFETY_EMERGENCY_STOP",
                "Emergency stop is active; hardware is quarantined until inspected and cleared.",
                details=self.supervisor.snapshot(),
                http_status=423,
            )

    def _validate_lease_context(self, lease_ctx: dict[str, Any] | None, *, is_read_only: bool) -> None:
        if is_read_only:
            return
        if not self.require_lease and not lease_ctx:
            return
        if not lease_ctx or not lease_ctx.get("lease_id") or lease_ctx.get("fencing_token") is None:
            raise HILRuntimeError(
                "E_DEVICE_LEASE_INVALID",
                "Side-effecting hardware operation requires valid lease_id and fencing_token.",
                http_status=409,
            )
        self.leases.validate(
            resource_group=str(lease_ctx.get("resource_group", "default_bench")),
            lease_id=str(lease_ctx["lease_id"]),
            fencing_token=int(lease_ctx["fencing_token"]),
            run_id=lease_ctx.get("run_id"),
        )

    def _run_subprocess_controlled(
        self,
        cmd: list[str],
        *,
        label: str,
        timeout: float,
    ) -> tuple[int, str, str, bool]:
        """Execute a subprocess with shell=False, registered in SafetySupervisor for preemption."""
        popen_kwargs: dict[str, Any] = {
            "cwd": str(self.workdir),
            "env": self._build_env(),
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "shell": False,
        }
        if os.name != "nt":
            popen_kwargs["start_new_session"] = True
        proc = subprocess.Popen(cmd, **popen_kwargs)
        self.supervisor.subprocesses.register(proc, label)
        timed_out = False
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            # Kill entire process tree (e.g. python -> dldtool.exe) so COM ports never stay locked!
            terminate_process_tree(proc, grace_s=2.0)
            try:
                stdout, stderr = proc.communicate(timeout=2.0)
            except subprocess.TimeoutExpired:
                stdout, stderr = "", ""
        finally:
            self.supervisor.subprocesses.unregister(proc)
        return int(proc.returncode or 0), stdout or "", stderr or "", timed_out

    def _uses_persistent_ppk2_hold(self) -> bool:
        """True in real HardwareRuntime; False in unit-test stubs overriding _raw_exec_skill."""
        return type(self)._raw_exec_skill is HardwareRuntime._raw_exec_skill

    def _start_ppk2_power_hold(
        self,
        *,
        ppk_mode: str,
        vdd_mv: int,
        ppk_port: str | None = None,
        cycle_off_ms: int = 0,
        timeout: float = 25.0,
    ) -> tuple[dict[str, Any], Any]:
        """Start `ppk2-debug power --state on --hold` so PPK2 USB CDC stays open and Vsys never drops.

        Returns `(step_result_dict, close_fn)`. Call `close_fn(power_off=True)` in `finally`.
        """
        cli = self.resolve_skill_cli("ppk2-debug")
        args = ["power", "--mode", ppk_mode, "--vdd-mv", str(vdd_mv), "--state", "on", "--hold"]
        if int(cycle_off_ms) > 0:
            args.extend(["--cycle-off-ms", str(int(cycle_off_ms))])
        if ppk_port:
            args.extend(["--port", str(ppk_port)])
        cmd = [self.python_exe, str(cli), *args]
        t0 = time.monotonic()

        proc = subprocess.Popen(
            cmd,
            cwd=str(self.workdir),
            env=self._build_env(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            shell=False,
        )
        self.supervisor.subprocesses.register(proc, "ppk2-debug:power-hold")
        closed_flag = {"done": False}

        def _close(power_off: bool = True) -> dict[str, Any]:
            if closed_flag["done"]:
                return {"ok": True, "already_closed": True}
            closed_flag["done"] = True
            t_close = time.monotonic()
            try:
                if proc.poll() is None and proc.stdin is not None:
                    try:
                        proc.stdin.write("off\n" if power_off else "keep\n")
                        proc.stdin.flush()
                    except OSError:
                        pass
                    try:
                        proc.stdin.close()
                    except OSError:
                        pass
                try:
                    proc.wait(timeout=6.0)
                except subprocess.TimeoutExpired:
                    terminate_process_tree(proc, grace_s=2.0)
            finally:
                self.supervisor.subprocesses.unregister(proc)
                if power_off:
                    self.supervisor.note_power_state(energized=False, vdd_mv=vdd_mv, mode=ppk_mode)
            return {
                "ok": proc.returncode in (0, None),
                "skill": "ppk2-debug",
                "args": args,
                "returncode": proc.returncode,
                "elapsed_s": round(time.monotonic() - t_close, 3),
                "power_off": bool(power_off),
            }

        ready_box: dict[str, Any] = {}
        ready_ev = threading.Event()

        def _wait_ready_line() -> None:
            assert proc.stdout is not None
            lines: list[str] = []
            for raw_line in proc.stdout:
                line = raw_line.strip()
                if not line:
                    continue
                lines.append(line)
                parsed = parse_json_stdout(line)
                if isinstance(parsed, dict) and ("ready" in parsed or "ok" in parsed):
                    ready_box["parsed"] = parsed
                    ready_ev.set()
                    return
            ready_box["stdout"] = "\n".join(lines)
            ready_ev.set()

        t_reader = threading.Thread(target=_wait_ready_line, daemon=True)
        t_reader.start()
        wait_s = max(timeout, 15.0) + max(0, int(cycle_off_ms)) / 1000.0
        ready_ev.wait(timeout=wait_s)

        parsed = ready_box.get("parsed")
        elapsed = round(time.monotonic() - t0, 3)
        if isinstance(parsed, dict) and parsed.get("ok") and parsed.get("ready"):
            self.supervisor.note_power_state(energized=True, vdd_mv=vdd_mv, mode=ppk_mode)
            return (
                {
                    "ok": True,
                    "skill": "ppk2-debug",
                    "args": args,
                    "returncode": 0,
                    "elapsed_s": elapsed,
                    "parsed": parsed,
                    "holding_port": True,
                    "stdout": None,
                    "stderr": "",
                },
                _close,
            )

        # Startup failed or timed out — clean up process and collect stderr
        _close(power_off=True)
        stderr_text = ""
        try:
            if proc.stderr is not None:
                stderr_text = proc.stderr.read().strip()
        except Exception:
            pass
        err_msg = (
            (parsed.get("error") if isinstance(parsed, dict) else None)
            or stderr_text
            or ready_box.get("stdout")
            or f"ppk2-debug power --hold failed to become ready within {wait_s:.1f}s"
        )
        return (
            {
                "ok": False,
                "skill": "ppk2-debug",
                "args": args,
                "returncode": proc.returncode,
                "elapsed_s": elapsed,
                "parsed": parsed,
                "error": str(err_msg),
                "error_detail": classify_cli_failure("ppk2-debug", str(err_msg), int(proc.returncode or 1)),
                "stderr": stderr_text,
            },
            lambda power_off=True: {"ok": True, "already_closed": True},
        )

    def _raw_exec_skill(
        self,
        skill: str,
        args: list[str],
        *,
        timeout: float = 120.0,
        hold_lock: bool = True,
    ) -> dict[str, Any]:
        """Internal raw execution AFTER policy & lease validation.

        Uses fast in-process execution when eligible and compatible with the
        current Python interpreter (~5-50 ms instead of ~2.3-2.6 s Windows
        `.venv` subprocess cold start), falling back transparently to a
        controlled subprocess otherwise.
        """
        cli = self.resolve_skill_cli(skill)
        subcmd = next((str(a) for a in args if not str(a).startswith("-")), "")
        need_lock = hold_lock and not is_hw_free_readonly(skill, subcmd)

        def _exec() -> dict[str, Any]:
            inproc = self.inprocess.try_exec(skill, args, cli)
            if inproc is not None:
                return inproc

            cmd = [self.python_exe, str(cli), *[str(a) for a in args]]
            t0 = time.monotonic()
            rc, stdout, stderr, timed_out = self._run_subprocess_controlled(
                cmd, label=f"{skill}:{subcmd}", timeout=timeout
            )
            elapsed = round(time.monotonic() - t0, 3)
            if timed_out:
                err = make_error(
                    "E_TRANSPORT_TIMEOUT",
                    f"Command '{skill}' timed out after {timeout}s and was terminated",
                )
                return {
                    "ok": False,
                    "skill": skill,
                    "args": args,
                    "returncode": rc,
                    "timed_out": True,
                    "execution_mode": "subprocess",
                    "error": err["message"],
                    "error_detail": err,
                    "elapsed_s": elapsed,
                    "stdout": stdout,
                    "stderr": stderr.strip(),
                }
            parsed = parse_json_stdout(stdout)
            ok = rc == 0
            if isinstance(parsed, dict) and "ok" in parsed:
                ok = bool(parsed["ok"])
            res: dict[str, Any] = {
                "ok": ok,
                "skill": skill,
                "args": args,
                "returncode": rc,
                "elapsed_s": elapsed,
                "execution_mode": "subprocess",
                "parsed": parsed,
                "stdout": stdout if parsed is None else None,
                "stderr": stderr.strip() if stderr else "",
            }
            if not ok:
                if self.supervisor.is_emergency_active():
                    snap = self.supervisor.snapshot()
                    erec = snap.get("emergency_record") or {}
                    ereason = erec.get("reason") or "safety emergency stop active"
                    esrc = erec.get("source") or "supervisor"
                    msg = f"{skill} interrupted by emergency-stop ({esrc}: {ereason})"
                    res["error"] = msg
                    res["interrupted_by_emergency_stop"] = True
                    res["emergency_record"] = erec
                    res["error_detail"] = make_error(
                        "E_SAFETY_EMERGENCY_STOP",
                        msg,
                        details={"skill": skill, "returncode": rc, "emergency_record": erec},
                    )
                else:
                    diag_lines: list[str] = []
                    if isinstance(parsed, dict):
                        diag = parsed.get("diagnosis")
                        if isinstance(diag, dict) and isinstance(diag.get("error_lines"), list):
                            diag_lines = [str(x).strip() for x in diag["error_lines"] if str(x).strip()]
                    base_msg = (
                        (parsed.get("error") if isinstance(parsed, dict) else None)
                        or res["stderr"]
                        or (stdout[:300] if stdout else f"{skill} failed (rc={rc})")
                    )
                    if diag_lines:
                        diag_summary = "; ".join(diag_lines[:3])
                        msg = f"{base_msg} ({diag_summary})" if diag_summary not in str(base_msg) else str(base_msg)
                    else:
                        msg = str(base_msg)
                    res["error"] = msg
                    res["error_detail"] = classify_cli_failure(skill, msg, rc)
            return res

        if need_lock:
            with self._hw_lock:
                return _exec()
        return _exec()

    # ------------------------------------------------------------------
    # Emergency callbacks (preemptive: do NOT block on _hw_lock)
    # ------------------------------------------------------------------

    def _resolve_ch9114f_port(self, cfg_port: str | None = None) -> str | None:
        """Resolve explicit CH9114F COM port (needed in VDI serial-port passthrough without USB VID/PID)."""
        explicit = str(cfg_port).strip() if cfg_port is not None else ""
        if explicit and explicit.lower() != "auto":
            self._last_ch9114f_port = explicit
            return explicit
        for candidate in (
            os.environ.get("BES_HIL_CH9114F_PORT"),
            (self.board_profile.get("devices", {}).get("gpio", {}) or {}).get("port"),
            self._last_ch9114f_port,
        ):
            if candidate is None:
                continue
            s = str(candidate).strip()
            if s and s.lower() != "auto":
                return s
        return None

    def _ch9114f_cmd(self, base_args: list[str], cfg_port: str | None = None) -> list[str]:
        port = self._resolve_ch9114f_port(cfg_port)
        if port and "--port" not in base_args:
            return [*base_args, "--port", port]
        return list(base_args)

    def _emergency_gpio_hiz(self, cfg_port: str | None = None) -> dict[str, Any]:
        pins = self.board_profile["gpio_control"].get("safe_release_pins", ["D0", "D1", "D6", "D7"])
        pin_csv = ",".join(pins)
        try:
            res = self._raw_exec_skill(
                "ch9114f-gpio",
                self._ch9114f_cmd(["set-many", "--hiz", pin_csv], cfg_port),
                timeout=10.0,
                hold_lock=False,
            )
            parsed = res.get("parsed")
            confirmed = bool(res.get("ok") and isinstance(parsed, dict) and parsed.get("ok") is True)
            return {
                "ok": confirmed,
                "pins": pins,
                "port": (parsed.get("port") if isinstance(parsed, dict) else None) or self._resolve_ch9114f_port(cfg_port),
                "verification": "REGISTER_READBACK" if confirmed else "UNSAFE_UNKNOWN",
                "raw": res,
            }
        except Exception as exc:
            return {"ok": False, "pins": pins, "verification": "UNSAFE_UNKNOWN", "error": str(exc)}

    def _emergency_power_off(self) -> dict[str, Any]:
        vdd_mv = self.supervisor._last_vdd_mv or int(self.board_profile["power"]["default_vdd_mv"])
        mode = self.supervisor._last_power_mode or str(self.board_profile["power"]["default_mode"])
        cmd = ["power", "--mode", mode, "--vdd-mv", str(vdd_mv), "--state", "off"]
        ppk_port = self.board_profile["devices"]["ppk2"].get("port")
        if ppk_port:
            cmd.extend(["--port", str(ppk_port)])
        try:
            res = self._raw_exec_skill("ppk2-debug", cmd, timeout=15.0, hold_lock=False)
            parsed = res.get("parsed")
            confirmed = bool(res.get("ok") and isinstance(parsed, dict) and parsed.get("ok") is True)
            if confirmed:
                self.supervisor.note_power_state(energized=False, vdd_mv=vdd_mv, mode=mode)
            return {
                "ok": confirmed,
                "mode": mode,
                "vdd_mv": vdd_mv,
                "verification": "COMMAND_ONLY" if confirmed else "UNSAFE_UNKNOWN",
                "raw": res,
            }
        except Exception as exc:
            return {"ok": False, "verification": "UNSAFE_UNKNOWN", "error": str(exc)}

    def emergency_stop(
        self,
        *,
        reason: str = "operator_requested",
        source: str = "api",
        ch9114f_port: str | None = None,
    ) -> dict[str, Any]:
        gpio_override = (lambda: self._emergency_gpio_hiz(ch9114f_port)) if ch9114f_port else None
        rec = self.supervisor.emergency_stop(reason=reason, source=source, gpio_hiz_override=gpio_override)
        return {
            "ok": rec["safe_state"] != "UNSAFE_UNKNOWN",
            "emergency_stop": rec,
            "safety": rec,
        }

    # ------------------------------------------------------------------
    # Controlled Firmware Artifact Staging (P0-07: artifact_id + SHA-256)
    # ------------------------------------------------------------------

    def _load_artifacts_index(self) -> dict[str, Any]:
        if not self.artifacts_db_path.is_file():
            return {}
        try:
            return json.loads(self.artifacts_db_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}

    def _save_artifacts_index(self, data: dict[str, Any]) -> None:
        tmp = self.artifacts_db_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        tmp.replace(self.artifacts_db_path)

    def stage_firmware_bytes(
        self,
        raw: bytes,
        *,
        filename: str,
        expected_sha256: str | None = None,
        run_id: str | None = None,
    ) -> dict[str, Any]:
        self.supervisor.touch_activity(source="stage_firmware", run_id=run_id)
        if len(raw) > MAX_UPLOAD_BYTES:
            raise HILRuntimeError(
                "E_AUTH_POLICY_DENIED",
                f"Upload size {len(raw)} exceeds MAX_UPLOAD_BYTES ({MAX_UPLOAD_BYTES})",
                http_status=413,
            )
        safe_name = validate_safe_upload_filename(filename)
        actual_sha = hashlib.sha256(raw).hexdigest()
        if expected_sha256 and actual_sha != expected_sha256.strip().lower():
            raise HILRuntimeError(
                "E_FLASH_INTEGRITY_MISMATCH",
                f"Upload SHA-256 mismatch: expected {expected_sha256}, got {actual_sha}",
                details={"expected_sha256": expected_sha256, "actual_sha256": actual_sha},
                http_status=400,
            )
        artifact_id = f"art_{time.strftime('%Y%m%d_%H%M%S')}_{actual_sha[:10]}_{uuid.uuid4().hex[:4]}"
        target = ensure_path_within_roots(
            self.staging_dir / STAGED_LATEST_FILENAME, [self.staging_dir], label="staging_path"
        )
        tmp = self.staging_dir / f".{STAGED_LATEST_FILENAME}.tmp"
        rec = {
            "artifact_id": artifact_id,
            "run_id": run_id,
            "filename": safe_name,
            "staged_path": str(target),
            "size": len(raw),
            "sha256": actual_sha,
            "uploaded_at": time.time(),
        }
        with self._artifact_lock:
            tmp.write_bytes(raw)
            tmp.replace(target)
            # Full-replacement staging: prune any previous/legacy files so only staged_latest.bin remains
            for stale in self.staging_dir.iterdir():
                if stale.name in (STAGED_LATEST_FILENAME, tmp.name):
                    continue
                try:
                    if stale.is_dir():
                        _rmtree_best_effort(stale)
                    else:
                        stale.unlink(missing_ok=True)
                except OSError:
                    pass
            # Keep only the single latest artifact entry in artifacts.json
            self._save_artifacts_index({artifact_id: rec})

        self.supervisor.audit("artifact_staged", rec)
        return {
            "ok": True,
            "artifact_id": artifact_id,
            "path": str(target),
            "filename": safe_name,
            "size": len(raw),
            "sha256": actual_sha,
        }

    def _clear_ppk2_sessions(self) -> None:
        """Delete previous PPK2_* session directories under Results/ before starting a new capture."""
        results_dir = self.workdir / "Results"
        if not results_dir.is_dir():
            return
        for p in list(results_dir.glob("PPK2_*")):
            if p.is_dir():
                _rmtree_best_effort(p)

    def _consolidate_latest_ppk2_session(self, parsed: Any = None) -> Path | None:
        """Ensure Results/ contains at most ONE PPK2 session directory, normalized to PPK2_latest."""
        results_dir = self.workdir / "Results"
        if not results_dir.is_dir():
            return None
        dirs = [p for p in results_dir.glob("PPK2_*") if p.is_dir()]
        if not dirs:
            return None
        latest_dir = results_dir / PPK2_LATEST_DIRNAME
        dirs.sort(key=lambda p: p.stat().st_mtime, reverse=True)
        newest = dirs[0]
        if newest.resolve() != latest_dir.resolve():
            if latest_dir.exists():
                _rmtree_best_effort(latest_dir)
            try:
                newest.replace(latest_dir)
            except OSError:
                try:
                    shutil.move(str(newest), str(latest_dir))
                except OSError:
                    latest_dir = newest
        for other in dirs:
            if other.exists() and other.resolve() != latest_dir.resolve():
                _rmtree_best_effort(other)
        if isinstance(parsed, dict) and latest_dir.is_dir():
            if "session_dir" in parsed:
                parsed["session_dir"] = str(latest_dir.resolve())
        return latest_dir if latest_dir.is_dir() else None

    def stage_local_firmware(self, local_path: Path, *, remote_name: str | None = None, run_id: str | None = None) -> dict[str, Any]:
        p = Path(local_path).expanduser().resolve()
        if not p.is_file():
            raise HILRuntimeError("E_FLASH_FAILED", f"Firmware file not found: {p}", http_status=404)
        raw = p.read_bytes()
        res = self.stage_firmware_bytes(raw, filename=remote_name or p.name, run_id=run_id)
        res["source_path"] = str(p)
        res["transport"] = "local_staged"
        return res

    def resolve_and_verify_artifact(
        self,
        *,
        artifact_id: str | None = None,
        bin_path: str | None = None,
        expected_sha256: str | None = None,
    ) -> dict[str, Any]:
        """Re-compute SHA-256 right before flashing to prevent TOCTOU tampering (P0-07)."""
        with self._artifact_lock:
            idx = self._load_artifacts_index()

        target_path: Path
        exp_sha = expected_sha256.strip().lower() if expected_sha256 else None
        art_id = artifact_id

        if art_id:
            rec = idx.get(art_id)
            if rec is None:
                raise HILRuntimeError(
                    "E_FLASH_INTEGRITY_MISMATCH",
                    f"Unknown artifact_id: {art_id}",
                    http_status=404,
                )
            target_path = ensure_path_within_roots(rec["staged_path"], [self.staging_dir], label="artifact_path", must_exist=True)
            exp_sha = exp_sha or rec["sha256"]
        elif bin_path:
            # Must reside inside staging_dir (blocks arbitrary host filesystem reads/flashes!)
            cand = Path(bin_path)
            if not cand.is_absolute():
                cand = self.staging_dir / cand.name
            target_path = ensure_path_within_roots(cand, [self.staging_dir], label="bin_path", must_exist=True)
            # Look up recorded hash if present
            for aid, rec in idx.items():
                if Path(rec["staged_path"]).resolve() == target_path:
                    art_id = aid
                    exp_sha = exp_sha or rec["sha256"]
                    break
        else:
            raise HILRuntimeError("E_FLASH_FAILED", "Either artifact_id or staged bin_path is required")

        actual_sha = _sha256_file(target_path)
        if exp_sha and actual_sha != exp_sha:
            self.supervisor.audit(
                "flash_sha256_tamper_blocked",
                {"artifact_id": art_id, "path": str(target_path), "expected": exp_sha, "actual": actual_sha},
            )
            raise HILRuntimeError(
                "E_FLASH_INTEGRITY_MISMATCH",
                f"Pre-flash SHA-256 verification FAILED (possible post-upload modification): expected {exp_sha}, actual {actual_sha}",
                details={"artifact_id": art_id, "expected_sha256": exp_sha, "actual_sha256": actual_sha},
                http_status=409,
            )

        return {
            "artifact_id": art_id,
            "path": str(target_path),
            "sha256": actual_sha,
            "verified": True,
        }

    # ------------------------------------------------------------------
    # Public Policy-Enforced Hardware Operations (shared by Local & Bridge)
    # ------------------------------------------------------------------

    def health(self) -> dict[str, Any]:
        return {
            "ok": True,
            "runtime_version": RUNTIME_VERSION,
            "protocol_version": PROTOCOL_VERSION,
            "hostname": socket.gethostname(),
            "platform": platform.platform(),
            "python": self.python_exe,
            "workdir": str(self.workdir),
            "skills_dir": str(self.skills_dir),
            "staging_dir": str(self.staging_dir),
            "skills": self.available_skills(),
            "in_process": self.inprocess.status_summary(),
            "safety": self.supervisor.snapshot(),
            "leases": self.leases.query(),
        }

    def capabilities(self) -> dict[str, Any]:
        """Non-invasive capability discovery (P1-07) — honest about UNSUPPORTED/UNVERIFIED features."""
        free_mb = round(shutil.disk_usage(str(self.staging_dir)).free / (1024 * 1024), 2)
        staging_writable = os.access(str(self.staging_dir), os.W_OK)
        skills = self.available_skills()
        return {
            "ok": True,
            "non_invasive": True,
            "runtime_version": RUNTIME_VERSION,
            "protocol_version": PROTOCOL_VERSION,
            "skills": skills,
            "hardware_capabilities": {
                "gpio_hiz_config_readback": "SUPPORTED" if skills.get("ch9114f-gpio", {}).get("available") else "UNSUPPORTED",
                "gpio_true_electrical_hiz_sensing": "UNVERIFIED",
                "gpio_hardware_timed_pulse": "UNSUPPORTED",
                "gpio_pulse_timing_mechanism": "HOST_SOFTWARE_SLEEP_WITH_JITTER",
                "ppk2_digital_channels_d0_d7": "SUPPORTED" if skills.get("ppk2-debug", {}).get("available") else "UNSUPPORTED",
                "ppk2_live_current_limit_trip": "UNSUPPORTED",
                "ppk2_vout_voltage_readback": "UNSUPPORTED",
                "ppk2_power_off_verification": "COMMAND_ONLY",
                "dldtool_flash_readback_verify": "UNSUPPORTED",
                "dldtool_programmer_burn_status": "SUPPORTED" if skills.get("bes-download", {}).get("available") else "UNSUPPORTED",
                "i2c_register_access": "SUPPORTED" if skills.get("i2c-reg", {}).get("available") else "UNSUPPORTED",
            },
            "storage": {
                "staging_dir": str(self.staging_dir),
                "staging_writable": staging_writable,
                "free_disk_mb": free_mb,
            },
            "in_process": self.inprocess.status_summary(),
            "safety": self.supervisor.snapshot(),
        }

    def query_ppk2_windows(
        self,
        cfg: dict[str, Any],
        *,
        run_id: str | None = None,
    ) -> dict[str, Any]:
        """Batch-query multiple PPK2 windows in a single call with one CaptureReader open."""
        self.supervisor.touch_activity(source="ppk2_windows", run_id=run_id)
        windows = cfg.get("windows")
        if not isinstance(windows, list) or not windows:
            raise HILRuntimeError("E_AUTH_POLICY_DENIED", "'windows' must be a non-empty list of {start_ms, end_ms}")
        if len(windows) > MAX_BATCH_WINDOWS:
            raise HILRuntimeError(
                "E_AUTH_POLICY_DENIED",
                f"Batch window count {len(windows)} exceeds limit {MAX_BATCH_WINDOWS}",
            )
        normalized_windows: list[dict[str, Any]] = []
        for idx, item in enumerate(windows):
            if not isinstance(item, dict) or "start_ms" not in item or "end_ms" not in item:
                raise HILRuntimeError(
                    "E_AUTH_POLICY_DENIED",
                    f"windows[{idx}] must be an object containing numeric 'start_ms' and 'end_ms'",
                )
            st = float(item["start_ms"])
            en = float(item["end_ms"])
            entry: dict[str, Any] = {"start_ms": st, "end_ms": en}
            for opt in ("label", "time_ref", "buckets", "raw_samples", "max_raw"):
                if item.get(opt) is not None:
                    entry[opt] = item[opt]
            normalized_windows.append(entry)

        time_ref = str(cfg.get("time_ref", "absolute"))
        if time_ref not in ("absolute", "session", "trigger"):
            raise HILRuntimeError("E_AUTH_POLICY_DENIED", f"Invalid time_ref: {time_ref!r}")
        session = cfg.get("session")
        if session is not None:
            session_s = str(session).strip()
            if ".." in Path(session_s).parts:
                raise HILRuntimeError("E_AUTH_POLICY_DENIED", f"Path traversal rejected in session: {session_s!r}")
            session = session_s or None

        buckets = int(cfg.get("buckets", 80))
        channels = cfg.get("channels")
        raw_samples = bool(cfg.get("raw_samples", False))
        max_raw = int(cfg.get("max_raw", 300))
        timeout = float(cfg.get("timeout", 60.0))

        # Validate read-only permission through policy engine
        self.policy.validate_skill_command("ppk2-debug", ["window", "--latest", "--start-ms", "0", "--end-ms", "1"])
        cli = self.resolve_skill_cli("ppk2-debug")
        res = self.inprocess.query_ppk2_windows(
            cli,
            windows=normalized_windows,
            session=session,
            time_ref=time_ref,
            buckets=buckets,
            channels=str(channels) if channels is not None else None,
            raw_samples=raw_samples,
            max_raw=max_raw,
            env=self._build_env(),
            timeout=timeout,
        )
        self.supervisor.audit(
            "ppk2_windows_batch",
            {
                "run_id": run_id,
                "count": len(normalized_windows),
                "execution_mode": res.get("execution_mode"),
                "ok": bool(res.get("ok")),
            },
        )
        return res

    def run_skill(
        self,
        skill: str,
        args: list[str],
        *,
        timeout: float = 120.0,
        hold_lock: bool = True,
        run_id: str | None = None,
        operation_id: str | None = None,
        idempotency_key: str | None = None,
        lease_ctx: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self.supervisor.touch_activity(source=f"run_skill:{skill}", run_id=run_id)
        subcmd, is_ro = self.policy.validate_skill_command(skill, args)
        if not is_ro:
            self._check_not_emergency()
            self._validate_lease_context(lease_ctx, is_read_only=False)

        # Idempotency tracking for side-effecting calls
        op_rec: dict[str, Any] | None = None
        if not is_ro and idempotency_key:
            op_rec, is_replay = self.ledger.begin(
                operation=f"run:{skill}:{subcmd}",
                params={"skill": skill, "args": args},
                run_id=run_id,
                operation_id=operation_id,
                idempotency_key=idempotency_key,
            )
            if is_replay:
                return {
                    "ok": op_rec["state"] == "SUCCEEDED",
                    "replayed": True,
                    "operation_id": op_rec["operation_id"],
                    "operation_state": op_rec["state"],
                    **(op_rec["result"] if isinstance(op_rec.get("result"), dict) else {}),
                }

        self.supervisor.audit("run_skill", {"skill": skill, "subcommand": subcmd, "is_read_only": is_ro, "run_id": run_id})
        exec_args = list(args)
        is_ppk2_capture = skill == "ppk2-debug" and subcmd == "capture"
        if is_ppk2_capture:
            results_dir = self.workdir / "Results"
            results_dir.mkdir(parents=True, exist_ok=True)
            if "--out-dir" not in exec_args:
                exec_args.extend(["--out-dir", str(results_dir / PPK2_LATEST_DIRNAME)])
            self._clear_ppk2_sessions()
        res = self._raw_exec_skill(skill, exec_args, timeout=timeout, hold_lock=hold_lock)
        if is_ppk2_capture:
            self._consolidate_latest_ppk2_session(res.get("parsed"))

        # Update supervisor power tracking if ppk2 power/capture
        if skill == "ppk2-debug" and res.get("ok"):
            if subcmd == "power":
                st_val = None
                for i, t in enumerate(args):
                    if t == "--state" and i + 1 < len(args):
                        st_val = args[i + 1]
                if st_val == "on":
                    self.supervisor.note_power_state(energized=True)
                elif st_val == "off":
                    self.supervisor.note_power_state(energized=False)
            elif subcmd == "capture" and "--keep-power" in args:
                self.supervisor.note_power_state(energized=True)

        if op_rec is not None:
            self.ledger.finish(
                op_rec["operation_id"],
                state="SUCCEEDED" if res.get("ok") else "FAILED",
                result=res,
                error=res.get("error_detail"),
            )
            res["operation_id"] = op_rec["operation_id"]
        return res

    def flash_power_cycle(
        self,
        cfg: dict[str, Any],
        *,
        run_id: str | None = None,
        operation_id: str | None = None,
        idempotency_key: str | None = None,
        lease_ctx: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self._check_not_emergency()
        self.supervisor.touch_activity(source="flash", run_id=run_id)
        self.policy.check_approval("flash")
        self._validate_lease_context(lease_ctx, is_read_only=False)

        mode = str(cfg.get("mode", self.board_profile["flash"]["default_mode"]))
        if mode not in self.board_profile["flash"]["allowed_modes"]:
            raise HILRuntimeError("E_AUTH_POLICY_DENIED", f"Flash mode '{mode}' not allowed by board profile", http_status=403)

        port = self.policy.validate_com_port(str(cfg["port"]), purpose="download")
        vdd_mv = int(cfg.get("vdd_mv", self.board_profile["power"]["default_vdd_mv"]))
        ppk_mode = str(cfg.get("ppk_mode", self.board_profile["power"]["default_mode"]))
        self.policy.validate_voltage(vdd_mv, ppk_mode)

        pwron_pin = self.policy.validate_gpio_pin(cfg.get("pwron_pin", self.board_profile["gpio_control"]["pwron"]["pin"]))
        pwron_active = str(cfg.get("pwron_active", self.board_profile["gpio_control"]["pwron"]["active"]))
        if pwron_active not in ("high", "low"):
            raise HILRuntimeError("E_AUTH_POLICY_DENIED", f"Invalid pwron_active: {pwron_active!r}")
        pwron_ms = int(cfg.get("pwron_ms", self.board_profile["gpio_control"]["pwron"]["default_ms"]))
        warnings = self.policy.validate_pwron_ms(pwron_ms)

        reset_pin = str(cfg.get("reset_pin", self.board_profile["gpio_control"]["reset"]["pin"]))
        reset_active = str(cfg.get("reset_active", self.board_profile["gpio_control"]["reset"]["active"]))
        reset_ms = int(cfg.get("reset_ms", self.board_profile["gpio_control"]["reset"]["default_ms"]))
        default_trigger_mode = (
            "reset-powerkey"
            if self.board_profile["gpio_control"]["reset"].get("wired", False)
            else "powerkey"
        )
        trigger_mode = str(cfg.get("trigger_mode") or default_trigger_mode)
        if mode == "ch9114f" and trigger_mode in ("reset", "reset-powerkey"):
            reset_pin = self.policy.validate_gpio_pin(reset_pin)

        # Re-verify artifact SHA-256 right before flash (P0-07)
        art = self.resolve_and_verify_artifact(
            artifact_id=cfg.get("artifact_id"),
            bin_path=cfg.get("bin_path"),
            expected_sha256=cfg.get("expected_sha256"),
        )
        bin_path = art["path"]

        # Idempotency check BEFORE touching hardware (P0-08)
        idem_params = {
            "mode": mode,
            "port": port,
            "sha256": art["sha256"],
            "vdd_mv": vdd_mv,
            "ppk_mode": ppk_mode,
            "pwron_pin": pwron_pin,
            "pwron_active": pwron_active,
            "pwron_ms": pwron_ms,
        }
        op_rec, is_replay = self.ledger.begin(
            operation="flash",
            params=idem_params,
            run_id=run_id,
            operation_id=operation_id,
            idempotency_key=idempotency_key,
        )
        if is_replay:
            return {
                "ok": op_rec["state"] == "SUCCEEDED",
                "replayed": True,
                "operation_id": op_rec["operation_id"],
                "operation_state": op_rec["state"],
                **(op_rec["result"] if isinstance(op_rec.get("result"), dict) else {}),
            }

        pgm_rate = int(cfg.get("pgm_rate", self.board_profile["flash"]["default_pgm_rate"]))
        reboot = bool(cfg.get("reboot", True))
        chip = cfg.get("chip")
        programmer = cfg.get("programmer") or self.board_profile["flash"].get("programmer")
        timeout = float(cfg.get("timeout", 45.0))
        ppk_port = cfg.get("ppk_port") or self.board_profile["devices"]["ppk2"].get("port")
        ch9114f_port = self._resolve_ch9114f_port(cfg.get("ch9114f_port"))
        discharge_ms = int(cfg.get("discharge_ms", 800))
        sync_wait_ms = int(cfg.get("sync_wait_ms", 800))
        pwron_delay_ms = int(cfg.get("pwron_delay_ms", self.board_profile["gpio_control"]["pwron"]["delay_after_vsys_ms"]))

        flash_args = ["flash", "--port", port, bin_path, "--timeout", str(timeout)]
        if pgm_rate and pgm_rate > 0:
            flash_args.extend(["--pgm-rate", str(pgm_rate)])
        if reboot:
            flash_args.append("--reboot")
        if chip:
            flash_args.extend(["--chip", str(chip)])
        if programmer:
            flash_args.extend(["--programmer", str(programmer)])

        self.supervisor.audit("flash_begin", {"operation_id": op_rec["operation_id"], "mode": mode, "port": port, "sha256": art["sha256"]})

        try:
            if mode == "ch9114f":
                flash_args.extend(
                    [
                        "--trigger", "ch9114f",
                        "--trigger-mode", trigger_mode,
                        "--powerkey-pin", pwron_pin,
                        "--powerkey-active", pwron_active,
                        "--powerkey-ms", str(pwron_ms),
                        "--trigger-delay", "0.25",
                    ]
                )
                if trigger_mode in ("reset", "reset-powerkey"):
                    flash_args.extend(
                        [
                            "--reset-pin", reset_pin,
                            "--reset-active", reset_active,
                            "--reset-ms", str(reset_ms),
                        ]
                    )
                else:
                    # Single clean cold-boot PWRON pulse after dldtool prints `Wait for SYNC started`
                    flash_args.extend(["--trigger-retries", str(int(cfg.get("trigger_retries", 0)))])
                if ch9114f_port:
                    flash_args.extend(["--ch9114f-port", ch9114f_port])
                flash_res = self._raw_exec_skill("bes-download", flash_args, timeout=timeout + 15.0)
                out = {
                    "ok": bool(flash_res.get("ok")),
                    "mode": mode,
                    "artifact_id": art["artifact_id"],
                    "bin_path": bin_path,
                    "bin_sha256": art["sha256"],
                    "flash": flash_res,
                    "flash_verify_capability": "UNSUPPORTED_BY_DLDTOOL_PROGRAMMER_CRC_ONLY",
                    "warnings": warnings,
                    "operation_id": op_rec["operation_id"],
                }
            elif mode == "direct":
                flash_res = self._raw_exec_skill("bes-download", flash_args, timeout=timeout + 15.0)
                out = {
                    "ok": bool(flash_res.get("ok")),
                    "mode": mode,
                    "artifact_id": art["artifact_id"],
                    "bin_path": bin_path,
                    "bin_sha256": art["sha256"],
                    "flash": flash_res,
                    "flash_verify_capability": "UNSUPPORTED_BY_DLDTOOL_PROGRAMMER_CRC_ONLY",
                    "warnings": warnings,
                    "operation_id": op_rec["operation_id"],
                }
            else:
                steps: list[dict[str, Any]] = []
                ppk_base = ["power", "--mode", ppk_mode, "--vdd-mv", str(vdd_mv)]
                if ppk_port:
                    ppk_base.extend(["--port", str(ppk_port)])

                with self._hw_lock:
                    pwron_res: dict[str, Any] | None = None
                    if self._uses_persistent_ppk2_hold():
                        # Persistent PPK2 USB CDC hold: Nordic PPK2 firmware cuts VOUT when its
                        # serial port closes, so keep PPK2 open for the entire download session.
                        if mode == "vsys-pwron":
                            # Exact 5-step sequence:
                            # 1. Release PWRON to Hi-Z (no PWRON signal) & cold-cycle + hold Vsys ON
                            # 2. Launch dldtool.exe until it prints `Wait for SYNC started`
                            # 3. Pulse PWRON (default 100 ms -> Hi-Z) inside bes-download once SYNC wait starts
                            # 4. Complete download while Vsys remains stably energized
                            # 5. Cleanly power down PPK2 on exit
                            r_hiz = self._raw_exec_skill(
                                "ch9114f-gpio",
                                self._ch9114f_cmd(["set", pwron_pin, "hiz"], ch9114f_port),
                                timeout=10.0,
                                hold_lock=False,
                            )
                            steps.append({"step": "pwron_ensure_hiz", "result": r_hiz})

                            r_hold_on, close_ppk2 = self._start_ppk2_power_hold(
                                ppk_mode=ppk_mode,
                                vdd_mv=vdd_mv,
                                ppk_port=str(ppk_port) if ppk_port else None,
                                cycle_off_ms=discharge_ms,
                                timeout=25.0,
                            )
                            steps.append({"step": "ppk2_power_hold_on", "result": r_hold_on})
                            if not r_hold_on.get("ok"):
                                out = {
                                    "ok": False,
                                    "error": r_hold_on.get("error") or "Failed to energize & hold PPK2 Vsys power",
                                    "steps": steps,
                                    "operation_id": op_rec["operation_id"],
                                }
                                self.ledger.finish(op_rec["operation_id"], state="FAILED", result=out, error=make_error("E_POWER_CONTROL_FAILED"))
                                return out

                            try:
                                if pwron_delay_ms > 0:
                                    time.sleep(pwron_delay_ms / 1000.0)
                                sync_trigger_delay_s = round(max(0.1, min(1.0, sync_wait_ms / 1000.0 if sync_wait_ms <= 500 else 0.25)), 3)
                                vsys_flash_args = [
                                    *flash_args,
                                    "--trigger", "ch9114f",
                                    "--trigger-mode", "powerkey",
                                    "--powerkey-pin", pwron_pin,
                                    "--powerkey-active", pwron_active,
                                    "--powerkey-ms", str(pwron_ms),
                                    "--trigger-delay", str(sync_trigger_delay_s),
                                    "--trigger-retries", "0",
                                ]
                                if ch9114f_port:
                                    vsys_flash_args.extend(["--ch9114f-port", ch9114f_port])
                                flash_res = self._raw_exec_skill(
                                    "bes-download", vsys_flash_args, timeout=timeout + 15.0, hold_lock=False
                                )
                                steps.append({"step": "bes_download_flash", "result": flash_res})
                                parsed_fl = flash_res.get("parsed") if isinstance(flash_res.get("parsed"), dict) else {}
                                trig_evs = parsed_fl.get("trigger_events") if isinstance(parsed_fl, dict) else None
                                if isinstance(trig_evs, list) and trig_evs:
                                    pwron_res = {
                                        "ok": bool(trig_evs[0].get("ok")),
                                        "parsed": {
                                            "ok": bool(trig_evs[0].get("ok")),
                                            "width_ms_requested": float(pwron_ms),
                                            "width_ms_measured": round(float(trig_evs[0].get("elapsed_s", 0.0)) * 1000.0, 2),
                                            "trigger_event": trig_evs[0],
                                        },
                                    }
                                    steps.append({"step": "pwron_pulse", "result": pwron_res})
                            finally:
                                r_close = close_ppk2(power_off=True)
                                steps.append({"step": "ppk2_power_hold_release", "result": r_close})
                        else:
                            # vsys-pwron-hold with persistent PPK2 Vsys hold across the entire download
                            r_off = self._raw_exec_skill("ppk2-debug", [*ppk_base, "--state", "off"], timeout=20.0, hold_lock=False)
                            steps.append({"step": "ppk2_power_off", "result": r_off})
                            if not r_off.get("ok"):
                                out = {
                                    "ok": False,
                                    "error": "Failed to cut PPK2 Vsys power",
                                    "steps": steps,
                                    "operation_id": op_rec["operation_id"],
                                }
                                self.ledger.finish(op_rec["operation_id"], state="FAILED", result=out, error=make_error("E_POWER_CONTROL_FAILED"))
                                return out
                            self.supervisor.note_power_state(energized=False, vdd_mv=vdd_mv, mode=ppk_mode)
                            time.sleep(discharge_ms / 1000.0)

                            flash_holder: dict[str, Any] = {}

                            def _run_flash_hold() -> None:
                                flash_holder["res"] = self._raw_exec_skill(
                                    "bes-download", flash_args, timeout=timeout + 15.0, hold_lock=False
                                )

                            t_flash = threading.Thread(target=_run_flash_hold, daemon=True)
                            t_flash.start()
                            close_ppk2 = lambda power_off=True: {"ok": True, "already_closed": True}
                            try:
                                time.sleep(sync_wait_ms / 1000.0)
                                r_hold = self._raw_exec_skill(
                                    "ch9114f-gpio",
                                    self._ch9114f_cmd(["set", pwron_pin, pwron_active], ch9114f_port),
                                    timeout=10.0,
                                    hold_lock=False,
                                )
                                steps.append({"step": "pwron_hold_active", "result": r_hold})
                                r_on, close_ppk2 = self._start_ppk2_power_hold(
                                    ppk_mode=ppk_mode,
                                    vdd_mv=vdd_mv,
                                    ppk_port=str(ppk_port) if ppk_port else None,
                                    cycle_off_ms=0,
                                    timeout=25.0,
                                )
                                t_vsys_up = time.monotonic()
                                steps.append({"step": "ppk2_power_hold_on", "result": r_on})
                                time.sleep(pwron_ms / 1000.0)
                                r_rel = self._raw_exec_skill(
                                    "ch9114f-gpio",
                                    self._ch9114f_cmd(["set", pwron_pin, "hiz"], ch9114f_port),
                                    timeout=10.0,
                                    hold_lock=False,
                                )
                                hold_elapsed_ms = round((time.monotonic() - t_vsys_up) * 1000.0, 2)
                                if isinstance(r_rel.get("parsed"), dict):
                                    r_rel["parsed"]["width_ms_measured"] = hold_elapsed_ms
                                if hold_elapsed_ms >= 500.0:
                                    warnings.append(
                                        f"vsys-pwron-hold kept PWRON asserted for ~{hold_elapsed_ms:.0f} ms after Vsys rose "
                                        f"(requested {pwron_ms} ms); >=500-1000 ms can trigger BES PWRKEY long-press / 'Switch to I2C'. "
                                        "Avoid `--no-inprocess` on win_lab_bridge.py so CH9114F release runs in-process (~15 ms)."
                                    )
                                steps.append({"step": "pwron_release_hiz", "result": r_rel})
                                pwron_res = r_rel
                                t_flash.join(timeout=timeout + 20.0)
                            finally:
                                r_safe = self._raw_exec_skill(
                                    "ch9114f-gpio",
                                    self._ch9114f_cmd(["set", pwron_pin, "hiz"], ch9114f_port),
                                    timeout=10.0,
                                    hold_lock=False,
                                )
                                if not r_safe.get("ok"):
                                    warnings.append("CRITICAL: PWRON Hi-Z release in finally failed; pin state UNSAFE_UNKNOWN.")
                                r_close = close_ppk2(power_off=True)
                                steps.append({"step": "ppk2_power_hold_release", "result": r_close})
                            flash_res = flash_holder.get("res", {"ok": False, "error": "Flash thread did not complete before timeout"})
                            steps.append({"step": "bes_download_flash", "result": flash_res})
                    else:
                        # Unit-test / stubbed `_raw_exec_skill` path
                        r_off = self._raw_exec_skill("ppk2-debug", [*ppk_base, "--state", "off"], timeout=20.0, hold_lock=False)
                        steps.append({"step": "ppk2_power_off", "result": r_off})
                        if not r_off.get("ok"):
                            out = {
                                "ok": False,
                                "error": "Failed to cut PPK2 Vsys power",
                                "steps": steps,
                                "operation_id": op_rec["operation_id"],
                            }
                            self.ledger.finish(op_rec["operation_id"], state="FAILED", result=out, error=make_error("E_POWER_CONTROL_FAILED"))
                            return out
                        self.supervisor.note_power_state(energized=False, vdd_mv=vdd_mv, mode=ppk_mode)
                        time.sleep(discharge_ms / 1000.0)

                        flash_holder = {}

                        def _run_flash() -> None:
                            flash_holder["res"] = self._raw_exec_skill(
                                "bes-download", flash_args, timeout=timeout + 15.0, hold_lock=False
                            )

                        t_flash = threading.Thread(target=_run_flash, daemon=True)
                        t_flash.start()
                        try:
                            time.sleep(sync_wait_ms / 1000.0)
                            if mode == "vsys-pwron-hold":
                                r_hold = self._raw_exec_skill(
                                    "ch9114f-gpio",
                                    self._ch9114f_cmd(["set", pwron_pin, pwron_active], ch9114f_port),
                                    timeout=10.0,
                                    hold_lock=False,
                                )
                                steps.append({"step": "pwron_hold_active", "result": r_hold})
                                r_on = self._raw_exec_skill("ppk2-debug", [*ppk_base, "--state", "on"], timeout=20.0, hold_lock=False)
                                steps.append({"step": "ppk2_power_on", "result": r_on})
                                if r_on.get("ok"):
                                    self.supervisor.note_power_state(energized=True, vdd_mv=vdd_mv, mode=ppk_mode)
                                time.sleep(pwron_ms / 1000.0)
                                r_rel = self._raw_exec_skill(
                                    "ch9114f-gpio",
                                    self._ch9114f_cmd(["set", pwron_pin, "hiz"], ch9114f_port),
                                    timeout=10.0,
                                    hold_lock=False,
                                )
                                steps.append({"step": "pwron_release_hiz", "result": r_rel})
                                pwron_res = r_rel
                            else:
                                r_on = self._raw_exec_skill("ppk2-debug", [*ppk_base, "--state", "on"], timeout=20.0, hold_lock=False)
                                steps.append({"step": "ppk2_power_on", "result": r_on})
                                if r_on.get("ok"):
                                    self.supervisor.note_power_state(energized=True, vdd_mv=vdd_mv, mode=ppk_mode)
                                    time.sleep(pwron_delay_ms / 1000.0)
                                    pwron_res = self._raw_exec_skill(
                                        "ch9114f-gpio",
                                        self._ch9114f_cmd(
                                            ["pulse", pwron_pin, "--active", pwron_active, "--ms", str(pwron_ms), "--release", "hiz"],
                                            ch9114f_port,
                                        ),
                                        timeout=15.0,
                                        hold_lock=False,
                                    )
                                    steps.append({"step": "pwron_pulse", "result": pwron_res})
                        finally:
                            if mode == "vsys-pwron-hold":
                                r_safe = self._raw_exec_skill(
                                    "ch9114f-gpio",
                                    self._ch9114f_cmd(["set", pwron_pin, "hiz"], ch9114f_port),
                                    timeout=10.0,
                                    hold_lock=False,
                                )
                                if not r_safe.get("ok"):
                                    warnings.append("CRITICAL: PWRON Hi-Z release in finally failed; pin state UNSAFE_UNKNOWN.")

                        t_flash.join(timeout=timeout + 20.0)
                        flash_res = flash_holder.get("res", {"ok": False, "error": "Flash thread did not complete before timeout"})
                        steps.append({"step": "bes_download_flash", "result": flash_res})

                    interrupted_by_estop = bool(
                        not flash_res.get("ok")
                        and (flash_res.get("interrupted_by_emergency_stop") or self.supervisor.is_emergency_active())
                    )
                    if not flash_res.get("ok") and mode == "vsys-pwron" and not interrupted_by_estop:
                        raw_err = json.dumps(flash_res, ensure_ascii=False).lower()
                        if any(tok in raw_err for tok in ("sync", "timeout", "waiting_sync")):
                            warnings.append(
                                "vsys-pwron failed BootROM sync; some BES boards require PWRON asserted "
                                "during the Vsys ramp — retry with --mode vsys-pwron-hold."
                            )

                    timing = extract_physical_timing(
                        requested_pwron_ms=pwron_ms,
                        pwron_command_result=pwron_res,
                    )
                    out = {
                        "ok": bool(flash_res.get("ok")),
                        "mode": mode,
                        "artifact_id": art["artifact_id"],
                        "bin_path": bin_path,
                        "bin_sha256": art["sha256"],
                        "flash": flash_res,
                        "steps": steps,
                        "physical_timing": timing,
                        "flash_verify_capability": "UNSUPPORTED_BY_DLDTOOL_PROGRAMMER_CRC_ONLY",
                        "warnings": warnings,
                        "operation_id": op_rec["operation_id"],
                    }
                    if interrupted_by_estop:
                        snap = self.supervisor.snapshot()
                        erec = snap.get("emergency_record") or {}
                        out["interrupted_by_emergency_stop"] = True
                        out["safety"] = snap
                        out["error"] = make_error(
                            "E_SAFETY_EMERGENCY_STOP",
                            str(flash_res.get("error") or f"Flash interrupted by emergency-stop ({erec.get('reason', 'unknown')})"),
                            details={"emergency_record": erec},
                        )
                    if warnings:
                        out["pwron_warning"] = warnings[0]

            finish_err = None
            if not out.get("ok"):
                fl_detail = out.get("flash", {}).get("error_detail") if isinstance(out.get("flash"), dict) else None
                if isinstance(out.get("error"), dict):
                    finish_err = out["error"]
                elif isinstance(fl_detail, dict) and fl_detail.get("code"):
                    finish_err = fl_detail
                    out["error"] = fl_detail
                else:
                    finish_err = make_error("E_FLASH_FAILED", str(out.get("flash", {}).get("error") or "Flash failed"))
            self.ledger.finish(
                op_rec["operation_id"],
                state="SUCCEEDED" if out.get("ok") else "FAILED",
                result=out,
                error=finish_err,
            )
            return out
        except Exception as exc:
            self.ledger.finish(op_rec["operation_id"], state="FAILED", error=make_error("E_FLASH_FAILED", str(exc)))
            raise

    def power_with_pwron(
        self,
        cfg: dict[str, Any],
        *,
        run_id: str | None = None,
        operation_id: str | None = None,
        idempotency_key: str | None = None,
        lease_ctx: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        state = str(cfg["state"])
        self.supervisor.touch_activity(source=f"power:{state}", run_id=run_id)
        if state != "off":
            self._check_not_emergency()
            self.policy.check_approval("power")
            self._validate_lease_context(lease_ctx, is_read_only=False)

        mode = str(cfg.get("mode", self.board_profile["power"]["default_mode"]))
        vdd_mv = int(cfg.get("vdd_mv", self.board_profile["power"]["default_vdd_mv"]))
        if state != "off":
            self.policy.validate_voltage(vdd_mv, mode)

        ppk_port = cfg.get("port") or self.board_profile["devices"]["ppk2"].get("port")
        ch9114f_port = self._resolve_ch9114f_port(cfg.get("ch9114f_port"))
        boot_mode = str(cfg.get("boot_mode", "vsys-pwron"))
        if boot_mode not in ("vsys-pwron", "vsys-pwron-hold"):
            raise HILRuntimeError("E_AUTH_POLICY_DENIED", f"Unsupported boot_mode: {boot_mode!r}")
        pwron_pin = cfg.get("pwron_pin")
        pwron_active = str(cfg.get("pwron_active", self.board_profile["gpio_control"]["pwron"]["active"]))
        pwron_ms = int(cfg.get("pwron_ms", self.board_profile["gpio_control"]["pwron"]["default_ms"]))
        pwron_delay_ms = int(cfg.get("pwron_delay_ms", self.board_profile["gpio_control"]["pwron"]["delay_after_vsys_ms"]))
        post_boot_wait_ms = float(cfg.get("post_boot_wait_ms") or 0.0)
        if post_boot_wait_ms < 0:
            raise HILRuntimeError("E_AUTH_POLICY_DENIED", "post_boot_wait_ms must be >= 0")
        warnings: list[str] = []
        if state == "on" and pwron_pin:
            pwron_pin = self.policy.validate_gpio_pin(pwron_pin)
            warnings = self.policy.validate_pwron_ms(pwron_ms)

        op_rec, is_replay = self.ledger.begin(
            operation="power",
            params={
                "mode": mode,
                "vdd_mv": vdd_mv,
                "state": state,
                "boot_mode": boot_mode,
                "pwron_pin": pwron_pin,
                "pwron_ms": pwron_ms,
            },
            run_id=run_id,
            operation_id=operation_id,
            idempotency_key=idempotency_key,
        )
        if is_replay:
            return {
                "ok": op_rec["state"] == "SUCCEEDED",
                "replayed": True,
                "operation_id": op_rec["operation_id"],
                "operation_state": op_rec["state"],
                **(op_rec["result"] if isinstance(op_rec.get("result"), dict) else {}),
            }

        ppk_cmd = ["power", "--mode", mode, "--vdd-mv", str(vdd_mv), "--state", state]
        if ppk_port:
            ppk_cmd.extend(["--port", str(ppk_port)])

        with self._hw_lock:
            if state == "on" and pwron_pin and boot_mode == "vsys-pwron-hold":
                r_hold: dict[str, Any] = {}
                r_pow: dict[str, Any] = {}
                r_rel: dict[str, Any] = {}
                try:
                    r_hold = self._raw_exec_skill(
                        "ch9114f-gpio",
                        self._ch9114f_cmd(["set", str(pwron_pin), pwron_active], ch9114f_port),
                        timeout=10.0,
                        hold_lock=False,
                    )
                    r_pow = self._raw_exec_skill("ppk2-debug", ppk_cmd, timeout=25.0, hold_lock=False)
                    t_vsys_up = time.monotonic()
                    if r_pow.get("ok"):
                        self.supervisor.note_power_state(energized=True, vdd_mv=vdd_mv, mode=mode)
                    time.sleep(pwron_ms / 1000.0)
                    r_rel = self._raw_exec_skill(
                        "ch9114f-gpio",
                        self._ch9114f_cmd(["set", str(pwron_pin), "hiz"], ch9114f_port),
                        timeout=10.0,
                        hold_lock=False,
                    )
                    hold_elapsed_ms = round((time.monotonic() - t_vsys_up) * 1000.0, 2)
                    if isinstance(r_rel.get("parsed"), dict):
                        r_rel["parsed"]["width_ms_measured"] = hold_elapsed_ms
                    if hold_elapsed_ms >= 500.0:
                        warnings.append(
                            f"vsys-pwron-hold kept PWRON asserted for ~{hold_elapsed_ms:.0f} ms after Vsys rose "
                            f"(requested {pwron_ms} ms); >=500-1000 ms can trigger BES PWRKEY long-press / 'Switch to I2C'. "
                            "Avoid `--no-inprocess` on win_lab_bridge.py so CH9114F release runs in-process (~15 ms)."
                        )
                finally:
                    r_safe = self._raw_exec_skill(
                        "ch9114f-gpio",
                        self._ch9114f_cmd(["set", str(pwron_pin), "hiz"], ch9114f_port),
                        timeout=10.0,
                        hold_lock=False,
                    )
                    if not r_safe.get("ok"):
                        warnings.append("CRITICAL: PWRON Hi-Z release in finally failed; pin state UNSAFE_UNKNOWN.")
                if r_hold.get("ok") and r_pow.get("ok") and r_rel.get("ok") and post_boot_wait_ms > 0:
                    time.sleep(post_boot_wait_ms / 1000.0)
                timing = extract_physical_timing(requested_pwron_ms=pwron_ms, pwron_command_result=r_rel)
                out = {
                    "ok": bool(r_hold.get("ok") and r_pow.get("ok") and r_rel.get("ok")),
                    "boot_mode": boot_mode,
                    "post_boot_wait_ms": post_boot_wait_ms,
                    "power": r_pow,
                    "pwron_boot": {"ok": bool(r_hold.get("ok") and r_rel.get("ok")), "hold": r_hold, "release": r_rel},
                    "physical_timing": timing,
                    "warnings": warnings,
                    "operation_id": op_rec["operation_id"],
                }
                if warnings:
                    out["pwron_warning"] = warnings[0]
                self.ledger.finish(op_rec["operation_id"], state="SUCCEEDED" if out.get("ok") else "FAILED", result=out)
                return out

            r_pow = self._raw_exec_skill("ppk2-debug", ppk_cmd, timeout=25.0, hold_lock=False)
            if r_pow.get("ok"):
                self.supervisor.note_power_state(energized=(state == "on"), vdd_mv=vdd_mv, mode=mode)
            if not r_pow.get("ok") or state != "on" or not pwron_pin:
                out = {
                    **r_pow,
                    "operation_id": op_rec["operation_id"],
                    "vsys_verification": "COMMAND_ONLY" if r_pow.get("ok") else "UNSAFE_UNKNOWN",
                }
                self.ledger.finish(op_rec["operation_id"], state="SUCCEEDED" if out.get("ok") else "FAILED", result=out)
                return out

            if pwron_delay_ms > 0:
                time.sleep(pwron_delay_ms / 1000.0)
            r_pk = self._raw_exec_skill(
                "ch9114f-gpio",
                self._ch9114f_cmd(
                    ["pulse", str(pwron_pin), "--active", pwron_active, "--ms", str(pwron_ms), "--release", "hiz"],
                    ch9114f_port,
                ),
                timeout=15.0,
                hold_lock=False,
            )
            if r_pow.get("ok") and r_pk.get("ok") and post_boot_wait_ms > 0:
                time.sleep(post_boot_wait_ms / 1000.0)
            timing = extract_physical_timing(requested_pwron_ms=pwron_ms, pwron_command_result=r_pk)
            out = {
                "ok": bool(r_pow.get("ok") and r_pk.get("ok")),
                "boot_mode": boot_mode,
                "post_boot_wait_ms": post_boot_wait_ms,
                "power": r_pow,
                "pwron_boot": r_pk,
                "physical_timing": timing,
                "warnings": warnings,
                "operation_id": op_rec["operation_id"],
            }
            if warnings:
                out["pwron_warning"] = warnings[0]
            self.ledger.finish(op_rec["operation_id"], state="SUCCEEDED" if out.get("ok") else "FAILED", result=out)
            return out

    def boot_and_peek(
        self,
        cfg: dict[str, Any],
        *,
        run_id: str | None = None,
        operation_id: str | None = None,
        idempotency_key: str | None = None,
        lease_ctx: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Atomically capture cold-boot UART logs while controlling Vsys + PWRON inside _hw_lock.

        Solves the global hardware lock deadlock where separate `serial-peek` and
        `power --state on --pwron-pin ...` calls cannot overlap over the Bridge.
        Supports `vsys-pwron`, `vsys-pwron-hold`, and `power-only`.
        """
        self._check_not_emergency()
        self.supervisor.touch_activity(source="boot-log", run_id=run_id)
        self.policy.check_approval("power")
        self._validate_lease_context(lease_ctx, is_read_only=False)

        port = self.policy.validate_com_port(str(cfg["port"]), purpose="log")
        baud = int(cfg.get("baud", self.board_profile["uart"].get("log_baud", 921600)))
        duration = float(cfg.get("duration", 4.0))
        until = cfg.get("until")
        save_log = cfg.get("save_log")
        if save_log and self.policy.allowed_output_roots:
            ensure_path_within_roots(save_log, self.policy.allowed_output_roots, label="--save-log")

        mode = str(cfg.get("mode", self.board_profile["power"]["default_mode"]))
        vdd_mv = int(cfg.get("vdd_mv", self.board_profile["power"]["default_vdd_mv"]))
        self.policy.validate_voltage(vdd_mv, mode)
        ppk_port = cfg.get("ppk_port") or self.board_profile["devices"]["ppk2"].get("port")
        ch9114f_port = self._resolve_ch9114f_port(cfg.get("ch9114f_port"))

        boot_mode = str(cfg.get("boot_mode", "vsys-pwron"))
        if boot_mode not in ("vsys-pwron", "vsys-pwron-hold", "power-only"):
            raise HILRuntimeError("E_AUTH_POLICY_DENIED", f"Unsupported boot_mode: {boot_mode!r}")

        pwron_pin = cfg.get("pwron_pin")
        pwron_active = str(cfg.get("pwron_active", self.board_profile["gpio_control"]["pwron"]["active"]))
        pwron_ms = int(cfg.get("pwron_ms", self.board_profile["gpio_control"]["pwron"]["default_ms"]))
        discharge_ms = int(cfg.get("discharge_ms", 800))
        peek_ready_ms = int(cfg.get("peek_ready_ms", 600))
        pwron_delay_ms = int(cfg.get("pwron_delay_ms", self.board_profile["gpio_control"]["pwron"]["delay_after_vsys_ms"]))
        skip_power_cycle = bool(cfg.get("skip_power_cycle", False))

        warnings: list[str] = []
        if boot_mode != "power-only":
            if not pwron_pin:
                pwron_pin = self.board_profile["gpio_control"]["pwron"]["pin"]
            pwron_pin = self.policy.validate_gpio_pin(pwron_pin)
            warnings = self.policy.validate_pwron_ms(pwron_ms)

        op_rec, is_replay = self.ledger.begin(
            operation="boot-log",
            params={
                "port": port,
                "baud": baud,
                "duration": duration,
                "mode": mode,
                "vdd_mv": vdd_mv,
                "boot_mode": boot_mode,
                "pwron_pin": pwron_pin,
                "pwron_ms": pwron_ms,
            },
            run_id=run_id,
            operation_id=operation_id,
            idempotency_key=idempotency_key,
        )
        if is_replay:
            return {
                "ok": op_rec["state"] == "SUCCEEDED",
                "replayed": True,
                "operation_id": op_rec["operation_id"],
                "operation_state": op_rec["state"],
                **(op_rec["result"] if isinstance(op_rec.get("result"), dict) else {}),
            }

        peek_cmd = ["serial-peek", "--port", port, "--baud", str(baud), "--duration", str(duration)]
        if until:
            peek_cmd.extend(["--until", str(until)])
        if save_log:
            peek_cmd.extend(["--save-log", str(save_log)])

        ppk_base = ["power", "--mode", mode, "--vdd-mv", str(vdd_mv)]
        if ppk_port:
            ppk_base.extend(["--port", str(ppk_port)])

        steps: list[dict[str, Any]] = []
        pwron_res: dict[str, Any] | None = None
        with self._hw_lock:
            if self._uses_persistent_ppk2_hold():
                close_ppk2 = lambda power_off=True: {"ok": True, "already_closed": True}
                peek_holder: dict[str, Any] = {}

                def _run_peek_hold() -> None:
                    peek_holder["res"] = self._raw_exec_skill(
                        "bes-download", peek_cmd, timeout=duration + 25.0, hold_lock=False
                    )

                try:
                    if boot_mode == "vsys-pwron":
                        r_hiz = self._raw_exec_skill(
                            "ch9114f-gpio",
                            self._ch9114f_cmd(["set", str(pwron_pin), "hiz"], ch9114f_port),
                            timeout=10.0,
                            hold_lock=False,
                        )
                        steps.append({"step": "pwron_ensure_hiz", "result": r_hiz})
                        r_on, close_ppk2 = self._start_ppk2_power_hold(
                            ppk_mode=mode,
                            vdd_mv=vdd_mv,
                            ppk_port=str(ppk_port) if ppk_port else None,
                            cycle_off_ms=0 if skip_power_cycle else discharge_ms,
                            timeout=25.0,
                        )
                        steps.append({"step": "ppk2_power_hold_on", "result": r_on})
                        if not r_on.get("ok"):
                            out = {
                                "ok": False,
                                "error": r_on.get("error") or "Failed to energize & hold PPK2 Vsys power for boot-log",
                                "steps": steps,
                                "operation_id": op_rec["operation_id"],
                            }
                            self.ledger.finish(op_rec["operation_id"], state="FAILED", result=out, error=make_error("E_POWER_CONTROL_FAILED"))
                            return out
                        if pwron_delay_ms > 0:
                            time.sleep(pwron_delay_ms / 1000.0)
                        t_peek = threading.Thread(target=_run_peek_hold, daemon=True)
                        t_peek.start()
                        if peek_ready_ms > 0:
                            time.sleep(peek_ready_ms / 1000.0)
                        pwron_res = self._raw_exec_skill(
                            "ch9114f-gpio",
                            self._ch9114f_cmd(
                                ["pulse", str(pwron_pin), "--active", pwron_active, "--ms", str(pwron_ms), "--release", "hiz"],
                                ch9114f_port,
                            ),
                            timeout=15.0,
                            hold_lock=False,
                        )
                        steps.append({"step": "pwron_pulse", "result": pwron_res})
                        t_peek.join(timeout=duration + 30.0)
                    elif boot_mode == "vsys-pwron-hold":
                        if not skip_power_cycle:
                            r_off = self._raw_exec_skill("ppk2-debug", [*ppk_base, "--state", "off"], timeout=20.0, hold_lock=False)
                            steps.append({"step": "ppk2_power_off", "result": r_off})
                            if not r_off.get("ok"):
                                out = {
                                    "ok": False,
                                    "error": "Failed to cut PPK2 Vsys power before cold-boot log capture",
                                    "steps": steps,
                                    "operation_id": op_rec["operation_id"],
                                }
                                self.ledger.finish(op_rec["operation_id"], state="FAILED", result=out, error=make_error("E_POWER_CONTROL_FAILED"))
                                return out
                            self.supervisor.note_power_state(energized=False, vdd_mv=vdd_mv, mode=mode)
                            if discharge_ms > 0:
                                time.sleep(discharge_ms / 1000.0)
                        t_peek = threading.Thread(target=_run_peek_hold, daemon=True)
                        t_peek.start()
                        if peek_ready_ms > 0:
                            time.sleep(peek_ready_ms / 1000.0)
                        r_hold = self._raw_exec_skill(
                            "ch9114f-gpio",
                            self._ch9114f_cmd(["set", str(pwron_pin), pwron_active], ch9114f_port),
                            timeout=10.0,
                            hold_lock=False,
                        )
                        steps.append({"step": "pwron_hold_active", "result": r_hold})
                        r_on, close_ppk2 = self._start_ppk2_power_hold(
                            ppk_mode=mode,
                            vdd_mv=vdd_mv,
                            ppk_port=str(ppk_port) if ppk_port else None,
                            cycle_off_ms=0,
                            timeout=25.0,
                        )
                        t_vsys_up = time.monotonic()
                        steps.append({"step": "ppk2_power_hold_on", "result": r_on})
                        time.sleep(pwron_ms / 1000.0)
                        r_rel = self._raw_exec_skill(
                            "ch9114f-gpio",
                            self._ch9114f_cmd(["set", str(pwron_pin), "hiz"], ch9114f_port),
                            timeout=10.0,
                            hold_lock=False,
                        )
                        hold_elapsed_ms = round((time.monotonic() - t_vsys_up) * 1000.0, 2)
                        if isinstance(r_rel.get("parsed"), dict):
                            r_rel["parsed"]["width_ms_measured"] = hold_elapsed_ms
                        if hold_elapsed_ms >= 500.0:
                            warnings.append(
                                f"vsys-pwron-hold kept PWRON asserted for ~{hold_elapsed_ms:.0f} ms after Vsys rose "
                                f"(requested {pwron_ms} ms); >=500-1000 ms can trigger BES PWRKEY long-press / 'Switch to I2C'. "
                                "Avoid `--no-inprocess` on win_lab_bridge.py so CH9114F release runs in-process (~15 ms)."
                            )
                        steps.append({"step": "pwron_release_hiz", "result": r_rel})
                        pwron_res = {
                            "ok": bool(r_hold.get("ok") and r_rel.get("ok")),
                            "width_ms_measured": hold_elapsed_ms,
                            "hold": r_hold,
                            "release": r_rel,
                        }
                        t_peek.join(timeout=duration + 30.0)
                    else:
                        t_peek = threading.Thread(target=_run_peek_hold, daemon=True)
                        t_peek.start()
                        if peek_ready_ms > 0:
                            time.sleep(peek_ready_ms / 1000.0)
                        r_on, close_ppk2 = self._start_ppk2_power_hold(
                            ppk_mode=mode,
                            vdd_mv=vdd_mv,
                            ppk_port=str(ppk_port) if ppk_port else None,
                            cycle_off_ms=0 if skip_power_cycle else discharge_ms,
                            timeout=25.0,
                        )
                        steps.append({"step": "ppk2_power_hold_on", "result": r_on})
                        t_peek.join(timeout=duration + 30.0)
                finally:
                    if boot_mode == "vsys-pwron-hold":
                        r_safe = self._raw_exec_skill(
                            "ch9114f-gpio",
                            self._ch9114f_cmd(["set", str(pwron_pin), "hiz"], ch9114f_port),
                            timeout=10.0,
                            hold_lock=False,
                        )
                        if not r_safe.get("ok"):
                            warnings.append("CRITICAL: PWRON Hi-Z release in finally failed; pin state UNSAFE_UNKNOWN.")
                    r_close = close_ppk2(power_off=True)
                    steps.append({"step": "ppk2_power_hold_release", "result": r_close})
            else:
                if not skip_power_cycle:
                    r_off = self._raw_exec_skill("ppk2-debug", [*ppk_base, "--state", "off"], timeout=20.0, hold_lock=False)
                    steps.append({"step": "ppk2_power_off", "result": r_off})
                    if not r_off.get("ok"):
                        out = {
                            "ok": False,
                            "error": "Failed to cut PPK2 Vsys power before cold-boot log capture",
                            "steps": steps,
                            "operation_id": op_rec["operation_id"],
                        }
                        self.ledger.finish(op_rec["operation_id"], state="FAILED", result=out, error=make_error("E_POWER_CONTROL_FAILED"))
                        return out
                    self.supervisor.note_power_state(energized=False, vdd_mv=vdd_mv, mode=mode)
                    if discharge_ms > 0:
                        time.sleep(discharge_ms / 1000.0)

                peek_holder = {}

                def _run_peek() -> None:
                    peek_holder["res"] = self._raw_exec_skill(
                        "bes-download", peek_cmd, timeout=duration + 25.0, hold_lock=False
                    )

                t_peek = threading.Thread(target=_run_peek, daemon=True)
                t_peek.start()

                try:
                    if peek_ready_ms > 0:
                        time.sleep(peek_ready_ms / 1000.0)

                    if boot_mode == "vsys-pwron-hold":
                        r_hold = self._raw_exec_skill(
                            "ch9114f-gpio",
                            self._ch9114f_cmd(["set", str(pwron_pin), pwron_active], ch9114f_port),
                            timeout=10.0,
                            hold_lock=False,
                        )
                        steps.append({"step": "pwron_hold_active", "result": r_hold})
                        r_on = self._raw_exec_skill("ppk2-debug", [*ppk_base, "--state", "on"], timeout=20.0, hold_lock=False)
                        steps.append({"step": "ppk2_power_on", "result": r_on})
                        if r_on.get("ok"):
                            self.supervisor.note_power_state(energized=True, vdd_mv=vdd_mv, mode=mode)
                        time.sleep(pwron_ms / 1000.0)
                        r_rel = self._raw_exec_skill(
                            "ch9114f-gpio",
                            self._ch9114f_cmd(["set", str(pwron_pin), "hiz"], ch9114f_port),
                            timeout=10.0,
                            hold_lock=False,
                        )
                        steps.append({"step": "pwron_release_hiz", "result": r_rel})
                        pwron_res = {"ok": bool(r_hold.get("ok") and r_rel.get("ok")), "hold": r_hold, "release": r_rel}
                    elif boot_mode == "vsys-pwron":
                        r_on = self._raw_exec_skill("ppk2-debug", [*ppk_base, "--state", "on"], timeout=20.0, hold_lock=False)
                        steps.append({"step": "ppk2_power_on", "result": r_on})
                        if r_on.get("ok"):
                            self.supervisor.note_power_state(energized=True, vdd_mv=vdd_mv, mode=mode)
                            if pwron_delay_ms > 0:
                                time.sleep(pwron_delay_ms / 1000.0)
                            pwron_res = self._raw_exec_skill(
                                "ch9114f-gpio",
                                self._ch9114f_cmd(
                                    ["pulse", str(pwron_pin), "--active", pwron_active, "--ms", str(pwron_ms), "--release", "hiz"],
                                    ch9114f_port,
                                ),
                                timeout=15.0,
                                hold_lock=False,
                            )
                            steps.append({"step": "pwron_pulse", "result": pwron_res})
                    else:
                        r_on = self._raw_exec_skill("ppk2-debug", [*ppk_base, "--state", "on"], timeout=20.0, hold_lock=False)
                        steps.append({"step": "ppk2_power_on", "result": r_on})
                        if r_on.get("ok"):
                            self.supervisor.note_power_state(energized=True, vdd_mv=vdd_mv, mode=mode)
                finally:
                    if boot_mode == "vsys-pwron-hold":
                        r_safe = self._raw_exec_skill(
                            "ch9114f-gpio",
                            self._ch9114f_cmd(["set", str(pwron_pin), "hiz"], ch9114f_port),
                            timeout=10.0,
                            hold_lock=False,
                        )
                        if not r_safe.get("ok"):
                            warnings.append("CRITICAL: PWRON Hi-Z release in finally failed; pin state UNSAFE_UNKNOWN.")

                t_peek.join(timeout=duration + 30.0)
            peek_res = peek_holder.get("res", {"ok": False, "error": "serial-peek thread did not complete before timeout"})
            steps.append({"step": "serial_peek", "result": peek_res})

            parsed_peek = peek_res.get("parsed") if isinstance(peek_res.get("parsed"), dict) else {}
            lines = parsed_peek.get("lines") or []
            raw_bytes = int(parsed_peek.get("bytes_read") or parsed_peek.get("bytes") or 0)
            lines_captured = len(lines) if isinstance(lines, list) else 0
            zero_bytes_triage_hint: str | None = None
            if peek_res.get("ok") and lines_captured == 0 and raw_bytes == 0:
                zero_bytes_triage_hint = (
                    f"Captured 0 bytes on confirmed log port {port} @ {baud} bps after cold boot ({boot_mode}). "
                    "Do NOT blindly poll unconfirmed COM ports or sweep baud rates (921600/1M/2M). "
                    "Verify: (1) build used DEBUG_PORT=1 (without UART1_IOMUX_INDEX override) if sharing DL_COM, "
                    "(2) try --boot-mode vsys-pwron-hold if board boots on Vsys ramp, "
                    "(3) check clock source/UART init or query chip state via `bes-chip-debug detect`."
                )
                warnings.append(zero_bytes_triage_hint)

            boot_ok = all(s["result"].get("ok") for s in steps if s["step"] != "serial_peek")
            out = {
                "ok": bool(peek_res.get("ok") and boot_ok),
                "boot_mode": boot_mode,
                "port": port,
                "baud": baud,
                "lines_captured": lines_captured,
                "serial_peek": peek_res,
                "pwron_boot": pwron_res,
                "steps": steps,
                "physical_timing": extract_physical_timing(
                    requested_pwron_ms=pwron_ms if boot_mode != "power-only" else None,
                    pwron_command_result=pwron_res,
                ),
                "warnings": warnings,
                "operation_id": op_rec["operation_id"],
            }
            if zero_bytes_triage_hint:
                out["zero_bytes_triage_hint"] = zero_bytes_triage_hint
            self.ledger.finish(op_rec["operation_id"], state="SUCCEEDED" if out.get("ok") else "FAILED", result=out)
            return out

    def capture_with_pwron(
        self,
        cfg: dict[str, Any],
        *,
        run_id: str | None = None,
        operation_id: str | None = None,
        idempotency_key: str | None = None,
        lease_ctx: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self._check_not_emergency()
        self.supervisor.touch_activity(source="ppk2-capture", run_id=run_id)
        self.policy.check_approval("ppk2-capture")
        self._validate_lease_context(lease_ctx, is_read_only=False)

        mode = str(cfg.get("mode", self.board_profile["power"]["default_mode"]))
        vdd_mv = int(cfg.get("vdd_mv", self.board_profile["power"]["default_vdd_mv"]))
        self.policy.validate_voltage(vdd_mv, mode)

        duration = float(cfg.get("duration", 5.0))
        settle_ms = int(cfg.get("settle_ms", 500))
        power = str(cfg.get("power", "on"))
        power_on_after_ms = cfg.get("power_on_after_ms")
        ppk_port = cfg.get("port") or self.board_profile["devices"]["ppk2"].get("port")
        ch9114f_port = self._resolve_ch9114f_port(cfg.get("ch9114f_port"))
        unverified_logic = bool(cfg.get("unverified_logic", False))
        keep_power = bool(cfg.get("keep_power", False))
        analyze_buckets = int(cfg.get("analyze_buckets", 0))
        boot_mode = str(cfg.get("boot_mode", "vsys-pwron"))
        if boot_mode not in ("vsys-pwron", "vsys-pwron-hold"):
            raise HILRuntimeError("E_AUTH_POLICY_DENIED", f"Unsupported boot_mode: {boot_mode!r}")
        pwron_pin = cfg.get("pwron_pin")
        pwron_active = str(cfg.get("pwron_active", self.board_profile["gpio_control"]["pwron"]["active"]))
        pwron_ms = int(cfg.get("pwron_ms", self.board_profile["gpio_control"]["pwron"]["default_ms"]))
        pwron_delay_ms = int(cfg.get("pwron_delay_ms", self.board_profile["gpio_control"]["pwron"]["capture_delay_after_vsys_ms"]))
        build_variant = str(cfg.get("build_variant", "release"))
        mc_eff = dict(self.board_profile.get("measurement_contract") or {})
        if cfg.get("scenario"):
            mc_eff["scenario"] = str(cfg["scenario"])
        if cfg.get("post_boot_wait_ms") is not None:
            mc_eff["post_boot_settle_ms"] = float(cfg["post_boot_wait_ms"])
        if cfg.get("ready_log_pattern") is not None:
            mc_eff["ready_log_pattern"] = str(cfg["ready_log_pattern"])
        scenario, post_boot_settle_ms = resolve_post_boot_settle_ms(mc_eff)
        ready_log_pattern = mc_eff.get("ready_log_pattern")
        warnings: list[str] = []
        if (
            scenario == "noapp_test"
            and cfg.get("post_boot_wait_ms") is not None
            and float(cfg["post_boot_wait_ms"]) < NOAPP_TEST_MIN_POST_BOOT_SETTLE_MS
        ):
            warnings.append(
                f"noapp_test requires >= {NOAPP_TEST_MIN_POST_BOOT_SETTLE_MS:.0f} ms post-boot settle; "
                f"clamped requested {cfg['post_boot_wait_ms']} ms to {post_boot_settle_ms:.0f} ms."
            )
        if pwron_pin:
            pwron_pin = self.policy.validate_gpio_pin(pwron_pin)
            warnings.extend(self.policy.validate_pwron_ms(pwron_ms))
            # vsys-pwron-hold requires Vsys OFF at measurement start so PWRON is asserted before ramp
            if boot_mode == "vsys-pwron-hold" and power_on_after_ms is None:
                power_on_after_ms = 200.0

        boot_offset_ms = 0.0
        if pwron_pin:
            boot_offset_ms = max(0.0, float(power_on_after_ms or 0.0)) + max(0.0, float(pwron_ms))
            if boot_mode != "vsys-pwron-hold":
                boot_offset_ms += max(0.0, float(pwron_delay_ms))
        recommended_steady_start_ms = round(boot_offset_ms + post_boot_settle_ms, 2)
        if duration * 1000.0 <= recommended_steady_start_ms:
            warnings.append(
                f"Capture duration ({duration * 1000.0:.0f} ms) does not exceed boot + post_boot_settle_ms "
                f"({recommended_steady_start_ms:.0f} ms for scenario='{scenario}'); extend --duration so steady-state "
                "power is measured strictly AFTER post-boot stabilization."
            )

        op_rec, is_replay = self.ledger.begin(
            operation="ppk2-capture",
            params={
                "mode": mode,
                "vdd_mv": vdd_mv,
                "duration": duration,
                "power": power,
                "power_on_after_ms": power_on_after_ms,
                "boot_mode": boot_mode,
                "pwron_pin": pwron_pin,
                "pwron_ms": pwron_ms,
            },
            run_id=run_id,
            operation_id=operation_id,
            idempotency_key=idempotency_key,
        )
        if is_replay:
            return {
                "ok": op_rec["state"] == "SUCCEEDED",
                "replayed": True,
                "operation_id": op_rec["operation_id"],
                "operation_state": op_rec["state"],
                **(op_rec["result"] if isinstance(op_rec.get("result"), dict) else {}),
            }

        cap_cmd = [
            "capture",
            "--mode", mode,
            "--vdd-mv", str(vdd_mv),
            "--duration", str(duration),
            "--settle-ms", str(settle_ms),
        ]
        if power_on_after_ms is not None:
            cap_cmd.extend(["--power-on-after-ms", str(power_on_after_ms)])
        else:
            cap_cmd.extend(["--power", power])
        if ppk_port:
            cap_cmd.extend(["--port", str(ppk_port)])
        if unverified_logic:
            cap_cmd.append("--unverified-logic")
        if keep_power:
            cap_cmd.append("--keep-power")
        if analyze_buckets > 0:
            cap_cmd.extend(["--buckets", str(min(500, analyze_buckets))])

        cap_timeout = duration + 45.0
        results_dir = self.workdir / "Results"
        results_dir.mkdir(parents=True, exist_ok=True)
        if "--out-dir" not in cap_cmd:
            cap_cmd.extend(["--out-dir", str(results_dir / PPK2_LATEST_DIRNAME)])

        with self._hw_lock:
            pwron_res: dict[str, Any] | None = None
            trigger_source = "not_requested"
            # Full-replacement PPK2 session: clear previous PPK2_* dirs before starting capture
            self._clear_ppk2_sessions()

            if pwron_pin:
                existing_sessions = (
                    {p.name for p in results_dir.glob("PPK2_*") if p.is_dir()}
                    if results_dir.is_dir()
                    else set()
                )
                cap_holder: dict[str, Any] = {}

                def _run_cap() -> None:
                    cap_holder["res"] = self._raw_exec_skill("ppk2-debug", cap_cmd, timeout=cap_timeout, hold_lock=False)

                t_cap = threading.Thread(target=_run_cap, daemon=True)
                t_cap.start()
                self.supervisor.note_power_state(energized=True, vdd_mv=vdd_mv, mode=mode)

                trigger_source = "fallback_timer"
                fallback_s = 1.5 + max(0, settle_ms) / 1000.0
                deadline = time.monotonic() + min(12.0, max(fallback_s + 2.0, 4.0))
                while t_cap.is_alive() and time.monotonic() < deadline:
                    if results_dir.is_dir():
                        cur = {p.name for p in results_dir.glob("PPK2_*") if p.is_dir()}
                        if cur - existing_sessions:
                            trigger_source = "session_dir_detected"
                            break
                    time.sleep(0.05)

                if t_cap.is_alive():
                    if boot_mode == "vsys-pwron-hold":
                        # Assert PWRON BEFORE Vsys ramps (power_on_after_ms), hold across ramp + pwron_ms, release Hi-Z
                        r_hold: dict[str, Any] = {}
                        r_rel: dict[str, Any] = {}
                        try:
                            r_hold = self._raw_exec_skill(
                                "ch9114f-gpio",
                                self._ch9114f_cmd(["set", str(pwron_pin), pwron_active], ch9114f_port),
                                timeout=10.0,
                                hold_lock=False,
                            )
                            hold_total_ms = max(0.0, float(power_on_after_ms or 0.0)) + max(0, pwron_ms)
                            if hold_total_ms > 0:
                                time.sleep(hold_total_ms / 1000.0)
                            r_rel = self._raw_exec_skill(
                                "ch9114f-gpio",
                                self._ch9114f_cmd(["set", str(pwron_pin), "hiz"], ch9114f_port),
                                timeout=10.0,
                                hold_lock=False,
                            )
                            pwron_res = {
                                "ok": bool(r_hold.get("ok") and r_rel.get("ok")),
                                "boot_mode": "vsys-pwron-hold",
                                "hold": r_hold,
                                "release": r_rel,
                            }
                        finally:
                            r_safe = self._raw_exec_skill(
                                "ch9114f-gpio",
                                self._ch9114f_cmd(["set", str(pwron_pin), "hiz"], ch9114f_port),
                                timeout=10.0,
                                hold_lock=False,
                            )
                            if not r_safe.get("ok"):
                                warnings.append("CRITICAL: PWRON Hi-Z release in finally failed; pin state UNSAFE_UNKNOWN.")
                    else:
                        extra_wait_ms = max(0.0, float(power_on_after_ms or 0.0)) + max(0, pwron_delay_ms)
                        if extra_wait_ms > 0:
                            time.sleep(extra_wait_ms / 1000.0)
                        if t_cap.is_alive():
                            pwron_res = self._raw_exec_skill(
                                "ch9114f-gpio",
                                self._ch9114f_cmd(
                                    ["pulse", str(pwron_pin), "--active", pwron_active, "--ms", str(pwron_ms), "--release", "hiz"],
                                    ch9114f_port,
                                ),
                                timeout=15.0,
                                hold_lock=False,
                            )
                        else:
                            pwron_res = {"ok": False, "error": "Capture exited before PWRON pulse"}
                else:
                    pwron_res = {"ok": False, "error": "Capture exited before session started"}

                t_cap.join(timeout=cap_timeout + 15.0)
                cap_res = cap_holder.get("res", {"ok": False, "error": "Capture thread did not complete before timeout"})
            else:
                if power == "unchanged" and cfg.get("post_boot_wait_ms") is not None and float(cfg["post_boot_wait_ms"]) > 0:
                    time.sleep(max(post_boot_settle_ms, float(cfg["post_boot_wait_ms"])) / 1000.0)
                cap_res = self._raw_exec_skill("ppk2-debug", cap_cmd, timeout=cap_timeout, hold_lock=False)

            self.supervisor.note_power_state(energized=keep_power, vdd_mv=vdd_mv, mode=mode)
            self._consolidate_latest_ppk2_session(cap_res.get("parsed"))

            ana_res: dict[str, Any] | None = None
            inline_analysis = (
                cap_res["parsed"].get("analysis")
                if isinstance(cap_res.get("parsed"), dict)
                else None
            )
            if cap_res.get("ok") and analyze_buckets > 0:
                inline_profile = (
                    inline_analysis.get("profile")
                    if isinstance(inline_analysis, dict)
                    else None
                )
                if isinstance(inline_analysis, dict) and isinstance(inline_profile, list) and len(inline_profile) > 0:
                    # Reuse inline capture analysis directly (already generated with `--buckets <analyze_buckets>`)
                    ana_res = {
                        "ok": True,
                        "skill": "ppk2-debug",
                        "args": ["analyze", "--latest", "--buckets", str(analyze_buckets)],
                        "returncode": 0,
                        "elapsed_s": 0.0,
                        "execution_mode": "inline_capture",
                        "parsed": inline_analysis,
                        "stdout": None,
                        "stderr": "",
                    }
                else:
                    ana_res = self._raw_exec_skill(
                        "ppk2-debug", ["analyze", "--latest", "--buckets", str(analyze_buckets)], timeout=45.0, hold_lock=False
                    )

            # Extract analysis dict for multi-evidence boot classification & physical timing
            ppk_analysis = None
            if isinstance(ana_res, dict) and isinstance(ana_res.get("parsed"), dict):
                ppk_analysis = ana_res["parsed"]
            elif isinstance(cap_res.get("parsed"), dict):
                ppk_analysis = cap_res["parsed"].get("analysis")

            boot_cfg = self.board_profile["boot_evidence"]
            timing = extract_physical_timing(
                requested_pwron_ms=pwron_ms if pwron_pin else None,
                pwron_command_result=pwron_res,
                ppk2_analysis=ppk_analysis,
                pwron_logic_channel=boot_cfg.get("pwron_logic_channel"),
                reset_logic_channel=boot_cfg.get("reset_logic_channel"),
                boot_marker_channel=boot_cfg.get("boot_marker_logic_channel"),
                power_on_after_ms=power_on_after_ms,
            )
            boot_status = classify_boot_status(
                power_mode=mode,
                vsys_energized=(power != "off"),
                pwron_attempted=bool(pwron_pin),
                pwron_ok=bool(pwron_res.get("ok")) if isinstance(pwron_res, dict) else None,
                pwron_timing=timing,
                ppk2_analysis=ppk_analysis,
                build_variant=build_variant,
                board_profile=self.board_profile,
            )
            warnings.extend(boot_status.get("warnings", []))

            overall_ok = bool(cap_res.get("ok"))
            if pwron_res is not None:
                overall_ok = overall_ok and bool(pwron_res.get("ok"))
            if ana_res is not None:
                overall_ok = overall_ok and bool(ana_res.get("ok"))

            out: dict[str, Any] = {
                "ok": overall_ok,
                "boot_mode": boot_mode if pwron_pin else None,
                "post_boot_settle": {
                    "scenario": scenario,
                    "min_post_boot_settle_ms": post_boot_settle_ms,
                    "recommended_steady_start_ms": recommended_steady_start_ms,
                    "ready_log_pattern": ready_log_pattern,
                    "ask_user_wait_or_log_marker": scenario in ("ibrt", "complex"),
                },
                "capture": cap_res,
                "pwron_boot": pwron_res,
                "pwron_trigger_source": trigger_source,
                "physical_timing": timing,
                "boot_status": boot_status,
                "warnings": warnings,
                "operation_id": op_rec["operation_id"],
            }
            if ana_res is not None:
                out["analyze"] = ana_res
            if boot_status.get("status") == "PMU_OFF_SUSPECTED":
                out["pwron_boot_warning"] = (
                    boot_status["warnings"][0]
                    if boot_status.get("warnings")
                    else "PMU_OFF_SUSPECTED: verify Vsys + 100 ms PWRON boot pulse before editing firmware."
                )

            self.ledger.finish(op_rec["operation_id"], state="SUCCEEDED" if overall_ok else "FAILED", result=out)
            return out

    def safe_shutdown(
        self,
        *,
        vdd_mv: int | None = None,
        mode: str | None = None,
        ch9114f_port: str | None = None,
    ) -> dict[str, Any]:
        """Explicit Stage 6 / cleanup safe power-off + GPIO Hi-Z release with honest status."""
        if vdd_mv is not None:
            self.supervisor._last_vdd_mv = vdd_mv
        if mode is not None:
            self.supervisor._last_power_mode = mode
        with self._hw_lock:
            gpio_res = self._emergency_gpio_hiz(ch9114f_port)
            pwr_res = self._emergency_power_off()
        safe_ok = bool(gpio_res.get("ok") and pwr_res.get("ok"))
        return {
            "ok": safe_ok,
            "safe_state": "SAFE_COMMAND_ONLY" if safe_ok else "UNSAFE_UNKNOWN",
            "vsys_state": "OFF_COMMAND_ONLY" if pwr_res.get("ok") else "UNSAFE_UNKNOWN",
            "gpio_state": "HIZ_REGISTER_READBACK" if gpio_res.get("ok") else "UNSAFE_UNKNOWN",
            "manual_inspection_required": not safe_ok,
            "power_off": pwr_res,
            "gpio_release": gpio_res,
        }
