#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unified JSON-first HIL Orchestration CLI for `bes-hil-loop` (v2.0).

Supports THREE transports seamlessly with the exact same CLI & security policy:
  1. Local Windows + Samba Mount Mode (`--transport local`, auto-selected on Windows):
     Runs directly on Windows via `hil_core.HardwareRuntime` (ZERO tunnel, identical
     policy/lease/idempotency/SHA-256 enforcement as Bridge!).
  2. Remote Linux + Bridge Tunnel Mode (`--transport bridge`, auto-selected on Linux/macOS):
     Communicates with `win_lab_bridge.py` over `ssh -R` / VS Code RemoteForward.
     Never executes Windows `.exe`/`.dll` on Linux.
  3. Controlled Mock / Simulation Mode (`--transport mock --mock-scenario <name>`):
     Hardware-free simulation & fault-injection testing. Every output carries explicit
     `simulation: true` markers and can NEVER pass real hardware acceptance.

Pure Python stdlib — zero pip installs. Stdout emits ONLY machine-parseable UTF-8 JSON.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from hil_core import PROTOCOL_VERSION, RUNTIME_VERSION, SCHEMA_VERSION  # noqa: E402
from hil_core.analysis import (  # noqa: E402
    classify_boot_status,
    compare_baseline_and_candidate,
    evaluate_acceptance,
    recommend_capture_duration_s,
)
from hil_core.board_profile import (  # noqa: E402
    DEFAULT_BOARD_PROFILE,
    load_board_profile,
    validate_board_profile,
)
from hil_core.envelope import build_envelope, redact_secrets  # noqa: E402
from hil_core.errors import HILRuntimeError, make_error  # noqa: E402
from hil_core.mock_backend import MOCK_SCENARIOS, MockHardwareClient  # noqa: E402
from hil_core.policy import Stage0Approval  # noqa: E402
from hil_core.state_machine import RunContext, atomic_write_json  # noqa: E402
from hil_core.workspace import (  # noqa: E402
    DebugManifestManager,
    capture_workspace_baseline,
    generate_final_report,
    record_build_provenance,
)

DEFAULT_BRIDGE_PORT = 18765
DEFAULT_BRIDGE_URL = f"http://127.0.0.1:{DEFAULT_BRIDGE_PORT}"
DEFAULT_VDD_MV = 3800
__author__ = "KversK"
TOKEN_FILE = Path.home() / ".bes_hil_bridge.token"
PORT_FILE = Path.home() / ".bes_hil_bridge.port"

_LAST_DANCE_CARD = """\
+======================================================================+
|   BES-HIL-LOOP // THE LAST DANCE                         by KversK   |
+======================================================================+
|  I(mA)  PPK II 100 kS/s · Final Session · quality.clean = true       |
|   96M |      ############  <- 燃尽峰值 (Full Throttle · All-In)      |
|   48M |    ##            ##                                          |
|   24M |  ##                ##                                        |
|  0.00 +--^------------------^--------------------------► t (ms)      |
|       |  Vsys=3.8V  PWRON=100ms   git diff clean    Vsys OFF / Hi-Z  |
+======================================================================+
|  [Stack   ]  CH9114F · dldtool · PPK2 · I2C · Bridge  -->  ALL PASS  |
|  [Battery ]  Remaining: 0.00 uC  (燃尽了 · Burned to the Last uA)    |
|  [Sign-off]  "最后一次 100 ms PWRON，最后一条干净的电流曲线。        |
|               闭环已跑通，Vsys 已安全下电，引脚已归 Hi-Z。           |
|               这是我的最后一舞——燃尽了，江湖再见。"                  |
|                                                    —— KversK         |
+======================================================================+"""


def _resolve_bridge_url(cli_url: str | None) -> str:
    if cli_url:
        return cli_url.strip()
    env_url = os.environ.get("BES_HIL_BRIDGE_URL", "").strip()
    if env_url:
        return env_url
    env_port = os.environ.get("BES_HIL_BRIDGE_PORT", "").strip()
    if env_port.isdigit():
        return f"http://127.0.0.1:{env_port}"
    if PORT_FILE.is_file():
        file_port = PORT_FILE.read_text(encoding="utf-8").strip()
        if file_port.isdigit():
            return f"http://127.0.0.1:{file_port}"
    return DEFAULT_BRIDGE_URL


def _resolve_token(cli_token: str | None, cli_token_file: str | None = None) -> str:
    if cli_token:
        return cli_token.strip()
    env_tok = os.environ.get("BES_HIL_BRIDGE_TOKEN", "").strip()
    if env_tok:
        return env_tok
    tf_str = cli_token_file or os.environ.get("BES_HIL_BRIDGE_TOKEN_FILE", "").strip()
    tf = Path(tf_str).expanduser() if tf_str else TOKEN_FILE
    if tf.is_file():
        tok = tf.read_text(encoding="utf-8").strip()
        if tok:
            return tok
    return ""


def _default_runs_dir(args: argparse.Namespace) -> Path:
    if getattr(args, "runs_dir", None):
        return Path(args.runs_dir).expanduser().resolve()
    env_dir = os.environ.get("BES_HIL_RUNS_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    wd = Path(args.workdir).expanduser().resolve() if getattr(args, "workdir", None) else Path.cwd().resolve()
    return (wd / "Results" / "hil_runs").resolve()


class LocalClient:
    """Direct in-process Windows runner reusing the EXACT SAME HardwareRuntime as win_lab_bridge."""

    def __init__(
        self,
        *,
        workdir: str | None = None,
        skills_dir: str | None = None,
        python_exe: str | None = None,
        board_profile: dict[str, Any] | None = None,
        approval: Stage0Approval | None = None,
        require_approval: bool = False,
        require_lease: bool = False,
    ) -> None:
        if platform.system() != "Windows":
            raise HILRuntimeError(
                "E_TRANSPORT_PROTOCOL",
                "Local transport is Windows-only; Linux MUST use --transport bridge (or --transport mock) and never execute Windows .exe/.dll.",
            )
        from hil_core.hardware_runtime import (  # noqa: E402
            HardwareRuntime,
            auto_detect_python,
            auto_detect_skills_dir,
        )

        wd = Path(workdir).expanduser().resolve() if workdir else Path.cwd().resolve()
        sd = auto_detect_skills_dir(skills_dir, wd)
        py = auto_detect_python(python_exe, wd)
        staging = (wd / "Results" / "hil_bins").resolve()
        self.runtime = HardwareRuntime(
            token="",
            skills_dir=sd,
            python_exe=py,
            workdir=wd,
            staging_dir=staging,
            board_profile=board_profile,
            approval=approval,
            require_approval=require_approval,
            require_lease=require_lease,
        )

    def health(self) -> dict[str, Any]:
        h = self.runtime.health()
        h["transport"] = "local"
        return h

    def capabilities(self) -> dict[str, Any]:
        return self.runtime.capabilities()

    def upload(self, local_path: Path, remote_name: str | None = None, run_id: str | None = None) -> dict[str, Any]:
        return self.runtime.stage_local_firmware(local_path, remote_name=remote_name, run_id=run_id)

    def run(
        self,
        skill: str,
        args: list[str],
        timeout: float = 120.0,
        *,
        run_id: str | None = None,
        operation_id: str | None = None,
        idempotency_key: str | None = None,
        lease_ctx: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self.runtime.run_skill(
            skill,
            args,
            timeout=timeout,
            run_id=run_id,
            operation_id=operation_id,
            idempotency_key=idempotency_key,
            lease_ctx=lease_ctx,
        )

    def flash_power_cycle(self, cfg: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        return self.runtime.flash_power_cycle(cfg, **kwargs)

    def power_with_pwron(self, cfg: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        return self.runtime.power_with_pwron(cfg, **kwargs)

    def boot_and_peek(self, cfg: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        return self.runtime.boot_and_peek(cfg, **kwargs)

    def capture_with_pwron(self, cfg: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        return self.runtime.capture_with_pwron(cfg, **kwargs)

    def query_ppk2_windows(self, cfg: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        return self.runtime.query_ppk2_windows(cfg, run_id=kwargs.get("run_id"))

    def safe_shutdown(self, *, vdd_mv: int | None = None, mode: str | None = None) -> dict[str, Any]:
        return self.runtime.safe_shutdown(vdd_mv=vdd_mv, mode=mode)

    def emergency_stop(self, *, reason: str = "operator", source: str = "local_cli") -> dict[str, Any]:
        return self.runtime.emergency_stop(reason=reason, source=source)

    def heartbeat(self, run_id: str | None = None) -> dict[str, Any]:
        return self.runtime.supervisor.record_heartbeat(run_id=run_id)

    def op_status(self, *, operation_id: str | None = None, idempotency_key: str | None = None) -> dict[str, Any]:
        rec = self.runtime.ledger.get(operation_id=operation_id, idempotency_key=idempotency_key)
        if rec is None:
            raise HILRuntimeError("E_WORKSPACE_STATE_INVALID", "Operation not found")
        return {"ok": True, "operation": rec}

    def lease_acquire(self, req: dict[str, Any]) -> dict[str, Any]:
        lease = self.runtime.leases.acquire(
            resource_group=str(req.get("resource_group", "default_bench")),
            run_id=str(req["run_id"]),
            owner_id=req.get("owner_id"),
            device_identities=req.get("device_identities"),
            ttl_s=float(req.get("ttl_s", 600.0)),
            converged_callback=lambda _prev: bool(self.runtime.safe_shutdown().get("ok")),
        )
        return {"ok": True, "lease": lease}

    def lease_renew(self, req: dict[str, Any]) -> dict[str, Any]:
        lease = self.runtime.leases.renew(
            resource_group=str(req.get("resource_group", "default_bench")),
            lease_id=str(req["lease_id"]),
            fencing_token=int(req["fencing_token"]),
            ttl_s=float(req.get("ttl_s", 600.0)),
        )
        return {"ok": True, "lease": lease}

    def lease_release(self, req: dict[str, Any]) -> dict[str, Any]:
        return {"ok": True, **self.runtime.leases.release(**req)}

    def lease_status(self, resource_group: str | None = None) -> dict[str, Any]:
        return {"ok": True, "leases": self.runtime.leases.query(resource_group)}

    def lease_clear_quarantine(self, resource_group: str = "default_bench", note: str = "") -> dict[str, Any]:
        self.runtime.supervisor.clear_emergency(operator_note=note)
        return {"ok": True, "lease": self.runtime.leases.clear_quarantine(resource_group=resource_group, operator_note=note)}


class BridgeClient:
    """HTTP client talking to `win_lab_bridge.py` over an `ssh -R` / RemoteForward tunnel."""

    def __init__(self, base_url: str, token: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token

    def _headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        h = {"Authorization": f"Bearer {self.token}"}
        if extra:
            h.update(extra)
        return h

    def _request_json(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        timeout: float = 120.0,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        data = None
        headers = self._headers(extra_headers)
        if payload is not None:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(body)
                if isinstance(parsed, dict):
                    parsed.setdefault("http_status", exc.code)
                    return parsed
            except json.JSONDecodeError:
                pass
            if exc.code == 401:
                return {
                    "ok": False,
                    "http_status": 401,
                    "error": make_error("E_AUTH_UNAUTHORIZED"),
                }
            return {"ok": False, "http_status": exc.code, "error": make_error("E_TRANSPORT_PROTOCOL", body or str(exc))}
        except TimeoutError as exc:
            # NEVER auto-retry side-effecting HTTP timeout! Report UNKNOWN clearly (P0-08).
            return {
                "ok": False,
                "status": "UNKNOWN",
                "error": make_error(
                    "E_TRANSPORT_TIMEOUT",
                    f"HTTP request to {path} timed out ({exc}); side-effect outcome is UNKNOWN. Query `op-status` before retrying.",
                ),
            }
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, TimeoutError):
                return {
                    "ok": False,
                    "status": "UNKNOWN",
                    "error": make_error(
                        "E_TRANSPORT_TIMEOUT",
                        f"HTTP request to {path} timed out; query `op-status` before retrying.",
                    ),
                }
            return {
                "ok": False,
                "error": make_error(
                    "E_TRANSPORT_UNREACHABLE",
                    f"Cannot reach Windows Lab Bridge at {self.base_url}: {exc.reason}",
                ),
            }

    def health(self) -> dict[str, Any]:
        res = self._request_json("GET", "/health", timeout=10.0)
        if isinstance(res, dict):
            res.setdefault("transport", "bridge")
        return res

    def capabilities(self) -> dict[str, Any]:
        return self._request_json("GET", "/capabilities", timeout=15.0)

    def upload(self, local_path: Path, remote_name: str | None = None, run_id: str | None = None) -> dict[str, Any]:
        if not local_path.is_file():
            return {"ok": False, "error": make_error("E_FLASH_FAILED", f"Local file not found: {local_path}")}
        raw = local_path.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        fname = remote_name or local_path.name
        url = f"{self.base_url}/upload"
        extra = {
            "Content-Type": "application/octet-stream",
            "X-Filename": fname,
            "X-Sha256": sha,
        }
        if run_id:
            extra["X-Run-Id"] = run_id
        req = urllib.request.Request(url, data=raw, headers=self._headers(extra), method="POST")
        try:
            with urllib.request.urlopen(req, timeout=60.0) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(body)
                if isinstance(parsed, dict):
                    parsed.setdefault("http_status", exc.code)
                    return parsed
            except json.JSONDecodeError:
                pass
            return {"ok": False, "http_status": exc.code, "error": make_error("E_TRANSPORT_PROTOCOL", body)}
        except urllib.error.URLError as exc:
            return {"ok": False, "error": make_error("E_TRANSPORT_UNREACHABLE", f"Upload failed: {exc.reason}")}

    def _pack_ctx(self, payload: dict[str, Any], kwargs: dict[str, Any]) -> dict[str, Any]:
        out = dict(payload)
        for k in ("run_id", "operation_id", "idempotency_key"):
            if kwargs.get(k) is not None:
                out[k] = kwargs[k]
        lctx = kwargs.get("lease_ctx")
        if isinstance(lctx, dict):
            for lk in ("resource_group", "lease_id", "fencing_token"):
                if lctx.get(lk) is not None:
                    out[lk] = lctx[lk]
        return out

    def run(self, skill: str, args: list[str], timeout: float = 120.0, **kwargs: Any) -> dict[str, Any]:
        payload = self._pack_ctx({"skill": skill, "args": args, "timeout": timeout}, kwargs)
        return self._request_json("POST", "/run", payload, timeout=timeout + 15.0)

    def flash_power_cycle(self, cfg: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        timeout = float(cfg.get("timeout", 45.0))
        return self._request_json("POST", "/flash-power-cycle", self._pack_ctx(cfg, kwargs), timeout=timeout + 30.0)

    def power_with_pwron(self, cfg: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        return self._request_json("POST", "/power-with-pwron", self._pack_ctx(cfg, kwargs), timeout=45.0)

    def boot_and_peek(self, cfg: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        duration = float(cfg.get("duration", 4.0))
        return self._request_json("POST", "/boot-log", self._pack_ctx(cfg, kwargs), timeout=duration + 45.0)

    def capture_with_pwron(self, cfg: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        duration = float(cfg.get("duration", 5.0))
        return self._request_json("POST", "/capture-with-pwron", self._pack_ctx(cfg, kwargs), timeout=duration + 75.0)

    def query_ppk2_windows(self, cfg: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        timeout = float(cfg.get("timeout", 60.0))
        return self._request_json("POST", "/ppk2-windows", self._pack_ctx(cfg, kwargs), timeout=timeout + 15.0)

    def safe_shutdown(self, *, vdd_mv: int | None = None, mode: str | None = None) -> dict[str, Any]:
        return self._request_json("POST", "/safe-shutdown", {"vdd_mv": vdd_mv, "mode": mode}, timeout=30.0)

    def emergency_stop(self, *, reason: str = "operator", source: str = "bridge_cli") -> dict[str, Any]:
        return self._request_json("POST", "/emergency-stop", {"reason": reason, "source": source}, timeout=30.0)

    def heartbeat(self, run_id: str | None = None) -> dict[str, Any]:
        return self._request_json("POST", "/heartbeat", {"run_id": run_id}, timeout=10.0)

    def bind_approval(self, approval: Stage0Approval, board_profile: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._request_json(
            "POST", "/approval", {"approval": approval.to_dict(), "board_profile": board_profile}, timeout=15.0
        )

    def op_status(self, *, operation_id: str | None = None, idempotency_key: str | None = None) -> dict[str, Any]:
        params = {}
        if operation_id:
            params["operation_id"] = operation_id
        if idempotency_key:
            params["idempotency_key"] = idempotency_key
        q = urllib.parse.urlencode(params)
        return self._request_json("GET", f"/op-status?{q}", timeout=15.0)

    def lease_acquire(self, req: dict[str, Any]) -> dict[str, Any]:
        return self._request_json("POST", "/lease/acquire", req, timeout=30.0)

    def lease_renew(self, req: dict[str, Any]) -> dict[str, Any]:
        return self._request_json("POST", "/lease/renew", req, timeout=15.0)

    def lease_release(self, req: dict[str, Any]) -> dict[str, Any]:
        return self._request_json("POST", "/lease/release", req, timeout=15.0)

    def lease_status(self, resource_group: str | None = None) -> dict[str, Any]:
        q = f"?resource_group={urllib.parse.quote(resource_group)}" if resource_group else ""
        return self._request_json("GET", f"/leases{q}", timeout=15.0)

    def lease_clear_quarantine(self, resource_group: str = "default_bench", note: str = "") -> dict[str, Any]:
        return self._request_json("POST", "/lease/clear-quarantine", {"resource_group": resource_group, "note": note}, timeout=15.0)


def _emit(payload: dict[str, Any], compact: bool) -> int:
    safe = redact_secrets(payload)
    if compact:
        print(json.dumps(safe, ensure_ascii=False, separators=(",", ":")))
    else:
        print(json.dumps(safe, ensure_ascii=False, indent=2))
    return 0 if safe.get("ok") else 1


def _op_kwargs(args: argparse.Namespace) -> dict[str, Any]:
    out: dict[str, Any] = {
        "run_id": getattr(args, "run_id", None),
        "operation_id": getattr(args, "operation_id", None),
        "idempotency_key": getattr(args, "idempotency_key", None),
    }
    lid = getattr(args, "lease_id", None)
    ft = getattr(args, "fencing_token", None)
    if lid or ft is not None:
        out["lease_ctx"] = {
            "resource_group": getattr(args, "resource_group", "default_bench"),
            "lease_id": lid,
            "fencing_token": ft,
            "run_id": getattr(args, "run_id", None),
        }
    return out


# ---------------------------------------------------------------------------
# Hardware & Workflow Subcommand Implementations
# ---------------------------------------------------------------------------

def cmd_doctor(client: Any, args: argparse.Namespace) -> dict[str, Any]:
    health = client.health()
    if not health.get("ok"):
        return {"ok": False, "bridge": health, "error": health.get("error")}

    checks: dict[str, Any] = {
        "bes-download:doctor": client.run("bes-download", ["doctor"], timeout=20.0),
        "bes-download:ports": client.run("bes-download", ["ports"], timeout=20.0),
        "ch9114f-gpio:list": client.run("ch9114f-gpio", ["list"], timeout=20.0),
        "ppk2-debug:list": client.run("ppk2-debug", ["list"], timeout=20.0),
        "ppk2-debug:info": client.run("ppk2-debug", ["info"], timeout=20.0),
    }
    if args.include_i2c:
        checks["i2c-reg:doctor"] = client.run("i2c-reg", ["doctor"], timeout=20.0)

    explicit_ch9114f = getattr(args, "ch9114f_port", None) or os.environ.get("BES_HIL_CH9114F_PORT")
    ch_list_parsed = (checks["ch9114f-gpio:list"].get("parsed") or {}) if isinstance(checks["ch9114f-gpio:list"], dict) else {}
    ch_devices = ch_list_parsed.get("devices") if isinstance(ch_list_parsed, dict) else None
    ch_auto_found = bool(ch_devices)
    ch9114f_port_required = False
    warnings: list[str] = []

    if not ch_auto_found:
        if explicit_ch9114f and str(explicit_ch9114f).strip().lower() != "auto":
            checks["ch9114f-gpio:info"] = client.run(
                "ch9114f-gpio", ["info", "--port", str(explicit_ch9114f).strip()], timeout=20.0
            )
            ch_auto_found = bool(checks["ch9114f-gpio:info"].get("ok"))
        else:
            ch9114f_port_required = True
            visible_ports = ch_list_parsed.get("available_com_ports")
            if not visible_ports:
                dl_ports = (checks["bes-download:ports"].get("parsed") or {}).get("ports")
                visible_ports = dl_ports if isinstance(dl_ports, list) else []
            warnings.append(
                "CH9114F could not be auto-detected by USB VID/PID (common in VDI serial-port passthrough / 串口穿透). "
                f"Visible COM ports: {visible_ports}. Ask the user to specify the CH9114F COM port explicitly via "
                "--ch9114f-port COMx (or set BES_HIL_CH9114F_PORT / board_profile devices.gpio.port)."
            )

    overall_ok = all(
        checks[k].get("ok")
        for k in ("bes-download:doctor", "bes-download:ports", "ch9114f-gpio:list", "ppk2-debug:list")
    )
    if "ch9114f-gpio:info" in checks:
        overall_ok = overall_ok and bool(checks["ch9114f-gpio:info"].get("ok"))
    caps = client.capabilities() if hasattr(client, "capabilities") else {}
    out: dict[str, Any] = {
        "ok": overall_ok,
        "non_invasive": True,
        "bridge": health,
        "checks": checks,
        "capabilities": caps,
        "ch9114f_auto_detected": bool(ch_devices),
        "ch9114f_port_required": ch9114f_port_required,
        "warnings": warnings,
    }
    if ch9114f_port_required:
        out["action_required"] = warnings[0]
    return out


def cmd_capabilities(client: Any, _args: argparse.Namespace) -> dict[str, Any]:
    return client.capabilities()


def cmd_upload(client: Any, args: argparse.Namespace) -> dict[str, Any]:
    return client.upload(
        Path(args.bin_path).expanduser().resolve(),
        remote_name=args.remote_name,
    )


def cmd_run(client: Any, args: argparse.Namespace) -> dict[str, Any]:
    skill_args = list(args.skill_args)
    if skill_args and skill_args[0] == "--":
        skill_args = skill_args[1:]
    return client.run(args.skill, skill_args, timeout=args.timeout, **_op_kwargs(args))


def cmd_flash(client: Any, args: argparse.Namespace) -> dict[str, Any]:
    local_bin = Path(args.bin_path).expanduser().resolve()
    up = client.upload(local_bin, remote_name=args.remote_name)
    if not up.get("ok"):
        return {"ok": False, "stage": "upload", "upload": up, "error": up.get("error")}

    inspect = client.run("bes-download", ["inspect-bin", up["path"]], timeout=20.0)

    cfg: dict[str, Any] = {
        "port": args.port,
        "artifact_id": up.get("artifact_id"),
        "bin_path": up["path"],
        "expected_sha256": up.get("sha256"),
        "reboot": not args.no_reboot,
        "timeout": args.timeout,
        "discharge_ms": args.discharge_ms,
        "sync_wait_ms": args.sync_wait_ms,
    }
    optional_map = {
        "mode": args.mode,
        "pgm_rate": args.pgm_rate,
        "vdd_mv": args.vdd_mv,
        "ppk_mode": args.ppk_mode,
        "pwron_pin": args.pwron_pin,
        "pwron_active": args.pwron_active,
        "pwron_ms": args.pwron_ms,
        "reset_pin": args.reset_pin,
        "reset_active": args.reset_active,
        "reset_ms": args.reset_ms,
        "pwron_delay_ms": args.pwron_delay_ms,
        "chip": args.chip,
        "programmer": args.programmer,
        "ppk_port": args.ppk_port,
        "ch9114f_port": getattr(args, "ch9114f_port", None),
        "trigger_mode": args.trigger_mode,
    }
    for key, val in optional_map.items():
        if val is not None:
            cfg[key] = val

    flash_res = client.flash_power_cycle(cfg, **_op_kwargs(args))
    return {
        "ok": bool(flash_res.get("ok")),
        "upload": up,
        "inspect_bin": inspect.get("parsed") or inspect,
        "flash": flash_res,
        "operation_id": flash_res.get("operation_id"),
        "warnings": flash_res.get("warnings", []),
        "error": flash_res.get("error") if not flash_res.get("ok") else None,
    }


def cmd_power(client: Any, args: argparse.Namespace) -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "state": args.state,
        "boot_mode": args.boot_mode,
        "pwron_pin": args.pwron_pin if args.state == "on" else None,
    }
    for key, val in (
        ("mode", args.mode),
        ("vdd_mv", args.vdd_mv),
        ("pwron_active", args.pwron_active),
        ("pwron_ms", args.pwron_ms),
        ("pwron_delay_ms", args.pwron_delay_ms),
        ("port", args.port),
        ("ch9114f_port", getattr(args, "ch9114f_port", None)),
    ):
        if val is not None:
            cfg[key] = val
    return client.power_with_pwron(cfg, **_op_kwargs(args))


def cmd_boot_log(client: Any, args: argparse.Namespace) -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "port": args.port,
        "duration": args.duration,
        "until": args.until,
        "save_log": args.save_log,
        "boot_mode": args.boot_mode,
        "discharge_ms": args.discharge_ms,
        "peek_ready_ms": args.peek_ready_ms,
        "skip_power_cycle": args.skip_power_cycle,
    }
    for key, val in (
        ("baud", args.baud),
        ("mode", args.ppk_mode),
        ("vdd_mv", args.vdd_mv),
        ("pwron_pin", args.pwron_pin),
        ("pwron_active", args.pwron_active),
        ("pwron_ms", args.pwron_ms),
        ("pwron_delay_ms", args.pwron_delay_ms),
        ("ppk_port", args.ppk_port),
        ("ch9114f_port", getattr(args, "ch9114f_port", None)),
    ):
        if val is not None:
            cfg[key] = val
    return client.boot_and_peek(cfg, **_op_kwargs(args))


def cmd_serial_peek(client: Any, args: argparse.Namespace) -> dict[str, Any]:
    cmd = ["serial-peek", "--port", args.port, "--baud", str(args.baud), "--duration", str(args.duration)]
    if args.until:
        cmd.extend(["--until", args.until])
    if args.save_log:
        cmd.extend(["--save-log", args.save_log])
    return client.run("bes-download", cmd, timeout=args.duration + 25.0, **_op_kwargs(args))


def _parse_windows_spec(
    windows_csv: str | None = None,
    windows_json: str | None = None,
    windows_file: str | None = None,
) -> list[dict[str, Any]]:
    """Parse batch window specs from CSV (`[label=]start:end,...`), JSON string, or JSON file."""
    specs: list[dict[str, Any]] = []
    if windows_file:
        raw = json.loads(Path(windows_file).expanduser().read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            raise HILRuntimeError("E_AUTH_POLICY_DENIED", "--windows-file must contain a JSON array")
        specs.extend(raw)
    if windows_json:
        raw = json.loads(windows_json)
        if not isinstance(raw, list):
            raise HILRuntimeError("E_AUTH_POLICY_DENIED", "--windows-json must be a JSON array")
        specs.extend(raw)
    if windows_csv:
        for token in windows_csv.split(","):
            tok = token.strip()
            if not tok:
                continue
            label: str | None = None
            if "=" in tok:
                label_part, range_part = tok.split("=", 1)
                label = label_part.strip() or None
            else:
                range_part = tok
            if ":" not in range_part:
                raise HILRuntimeError(
                    "E_AUTH_POLICY_DENIED",
                    f"Invalid window spec {tok!r}; expected '[label=]start_ms:end_ms'",
                )
            s_str, e_str = range_part.split(":", 1)
            entry: dict[str, Any] = {"start_ms": float(s_str.strip()), "end_ms": float(e_str.strip())}
            if label is not None:
                entry["label"] = label
            specs.append(entry)
    return specs


def _resolve_capture_duration(args: argparse.Namespace) -> tuple[float, str]:
    """Resolve one-shot capture duration from CLI flags or board profile."""
    if getattr(args, "duration", None) is not None:
        return float(args.duration), "explicit_cli"

    profile = (
        load_board_profile(args.board_profile)
        if getattr(args, "board_profile", None)
        else None
    )
    mc = (profile or {}).get("measurement_contract") or {}
    ac = (profile or {}).get("acceptance_contract") or {}

    steady_cycles = getattr(args, "steady_cycles", None)
    if steady_cycles is not None:
        period_ms = (
            float(args.target_period_ms)
            if getattr(args, "target_period_ms", None) is not None
            else ac.get("target_period_ms")
        )
        if getattr(args, "cold_boot_overhead_s", None) is not None:
            overhead_s = float(args.cold_boot_overhead_s)
        elif getattr(args, "pwron_pin", None):
            overhead_s = float(mc.get("cold_boot_overhead_s", 3.5))
        else:
            overhead_s = 1.0
        dur = recommend_capture_duration_s(
            period_ms,
            desired_steady_cycles=int(steady_cycles),
            cold_boot_overhead_s=overhead_s,
        )
        return dur, "auto_steady_cycles"

    if mc.get("recommended_duration_s") is not None:
        return float(mc["recommended_duration_s"]), "board_profile_recommended"
    if mc.get("duration_s") is not None:
        return float(mc["duration_s"]), "board_profile_duration"
    return 5.0, "default"


def cmd_ppk2_capture(client: Any, args: argparse.Namespace) -> dict[str, Any]:
    duration, duration_source = _resolve_capture_duration(args)
    cfg: dict[str, Any] = {
        "power": args.power,
        "power_on_after_ms": args.power_on_after_ms,
        "duration": duration,
        "settle_ms": args.settle_ms,
        "unverified_logic": args.unverified_logic,
        "keep_power": args.keep_power,
        "analyze_buckets": args.analyze_buckets,
        "boot_mode": args.boot_mode,
        "pwron_pin": args.pwron_pin,
        "build_variant": getattr(args, "build_variant", "release"),
    }
    for key, val in (
        ("mode", args.mode),
        ("vdd_mv", args.vdd_mv),
        ("pwron_active", args.pwron_active),
        ("pwron_ms", args.pwron_ms),
        ("pwron_delay_ms", args.pwron_delay_ms),
        ("port", args.port),
        ("ch9114f_port", getattr(args, "ch9114f_port", None)),
    ):
        if val is not None:
            cfg[key] = val
    res = client.capture_with_pwron(cfg, **_op_kwargs(args))
    if isinstance(res, dict):
        res.setdefault("requested_duration_s", duration)
        res.setdefault("duration_source", duration_source)
    return res


def cmd_ppk2_windows(client: Any, args: argparse.Namespace) -> dict[str, Any]:
    windows = _parse_windows_spec(
        windows_csv=getattr(args, "windows", None),
        windows_json=getattr(args, "windows_json", None),
        windows_file=getattr(args, "windows_file", None),
    )
    if not windows:
        raise HILRuntimeError(
            "E_AUTH_POLICY_DENIED",
            "Specify at least one window via --windows, --windows-json, or --windows-file",
        )
    cfg: dict[str, Any] = {
        "session": args.session,
        "time_ref": getattr(args, "time_ref", "absolute"),
        "buckets": int(getattr(args, "buckets", 80)),
        "channels": args.channels,
        "raw_samples": bool(args.raw_samples),
        "max_raw": int(getattr(args, "max_raw", 300)),
        "windows": windows,
    }
    return client.query_ppk2_windows(cfg, **_op_kwargs(args))


def cmd_ppk2_window(client: Any, args: argparse.Namespace) -> dict[str, Any]:
    if getattr(args, "windows", None) or getattr(args, "windows_json", None) or getattr(args, "windows_file", None):
        return cmd_ppk2_windows(client, args)
    if args.start_ms is None or args.end_ms is None:
        raise HILRuntimeError(
            "E_AUTH_POLICY_DENIED",
            "ppk2-window requires --start-ms and --end-ms (or batch --windows / --windows-json / --windows-file)",
        )
    cmd = ["window"]
    if args.session:
        cmd.append(args.session)
    else:
        cmd.append("--latest")
    cmd.extend(["--start-ms", str(args.start_ms), "--end-ms", str(args.end_ms)])
    if getattr(args, "time_ref", None) and args.time_ref != "absolute":
        cmd.extend(["--time-ref", args.time_ref])
    if getattr(args, "buckets", None) is not None:
        cmd.extend(["--buckets", str(args.buckets)])
    if args.channels:
        cmd.extend(["--channels", args.channels])
    if args.raw_samples:
        cmd.append("--raw-samples")
    return client.run("ppk2-debug", cmd, timeout=45.0, **_op_kwargs(args))


# ---------------------------------------------------------------------------
# P0/P1 Run Lifecycle, Lease, Safety, Manifest & Acceptance Subcommands
# ---------------------------------------------------------------------------

def cmd_init(args: argparse.Namespace) -> dict[str, Any]:
    profile = load_board_profile(args.board_profile) if args.board_profile else validate_board_profile(DEFAULT_BOARD_PROFILE)
    budget_overrides = json.loads(Path(args.budget_file).read_text(encoding="utf-8")) if args.budget_file else None
    runs_root = _default_runs_dir(args)
    approval: Stage0Approval | None = None
    if args.approval_file:
        approval = Stage0Approval.from_dict(json.loads(Path(args.approval_file).read_text(encoding="utf-8")))
    elif args.confirm_all_safety:
        now = time.time()
        rid = args.run_id or f"run_{time.strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
        args.run_id = rid
        approval = Stage0Approval(
            approval_id=f"appr_{uuid.uuid4().hex[:10]}",
            run_id=rid,
            board_profile_id=profile["profile_id"],
            granted_at=now,
            expires_at=now + float(profile["safety_policy"]["approval_ttl_s"]),
            safety_confirmations={
                "pwron_reset_wiring": True,
                "ppk2_vsys_path": True,
                "download_debug_ready": True,
            },
            allowed_vdd_min_mv=int(profile["power"]["min_vdd_mv"]),
            allowed_vdd_max_mv=int(profile["power"]["max_vdd_mv"]),
            allowed_gpio_pins=set(profile["gpio_control"]["allowed_output_pins"]),
            allowed_com_ports={
                str(p).upper()
                for p in (profile["uart"].get("download_com"), profile["uart"].get("log_com"))
                if p
            },
        )
    ctx = RunContext.create(
        runs_root,
        goal=args.goal,
        topology=args.transport,
        board_profile=profile,
        budget_limits=budget_overrides,
        baseline_mode=args.baseline_mode,
        run_id=args.run_id,
        approval=approval,
    )
    return {"ok": True, "run_id": ctx.run_id, "run_dir": str(ctx.run_dir), "state": ctx.read_state()}


def cmd_status(args: argparse.Namespace) -> dict[str, Any]:
    ctx = RunContext.load(_default_runs_dir(args), args.run_id)
    return {"ok": True, "run": ctx.read_run_meta(), "state": ctx.read_state()}


def cmd_stage(args: argparse.Namespace) -> dict[str, Any]:
    ctx = RunContext.load(_default_runs_dir(args), args.run_id)
    st = ctx.transition(args.to, step=args.step or "")
    return {"ok": True, "state": st}


def cmd_resume(client: Any, args: argparse.Namespace) -> dict[str, Any]:
    ctx = RunContext.load(_default_runs_dir(args), args.run_id)
    doc = cmd_doctor(client, argparse.Namespace(include_i2c=False))
    leases = client.lease_status().get("leases", []) if hasattr(client, "lease_status") else []
    rec = ctx.prepare_resume(doctor_result=doc, lease_status=leases, pending_ops=[])
    return {"ok": rec["can_resume_automatically"], "resume": rec, "state": ctx.read_state()}


def cmd_abort(client: Any, args: argparse.Namespace) -> dict[str, Any]:
    ctx = RunContext.load(_default_runs_dir(args), args.run_id)
    shutdown = client.emergency_stop(reason=f"abort:{args.reason}", source="runner_abort")
    safe_state = (shutdown.get("safety") or {}).get("safe_state", "UNSAFE_UNKNOWN")
    st = ctx.abort(args.reason, safety_outcome=safe_state)
    return {"ok": True, "state": st, "safety": shutdown.get("safety")}


def cmd_report(args: argparse.Namespace) -> dict[str, Any]:
    ctx = RunContext.load(_default_runs_dir(args), args.run_id)
    acc = json.loads(Path(args.acceptance_json).read_text(encoding="utf-8")) if args.acceptance_json else None
    rep = generate_final_report(ctx, final_acceptance=acc)
    return {"ok": True, **rep}


def cmd_baseline(args: argparse.Namespace) -> dict[str, Any]:
    ctx = RunContext.load(_default_runs_dir(args), args.run_id)
    base = capture_workspace_baseline(Path(args.repo_dir), ctx)
    return {"ok": True, "baseline": base}


def cmd_manifest(args: argparse.Namespace) -> dict[str, Any]:
    ctx = RunContext.load(_default_runs_dir(args), args.run_id)
    mgr = DebugManifestManager(ctx)
    if args.manifest_action == "list":
        return {"ok": True, "manifest": mgr.load()}
    if args.manifest_action == "add":
        entry = mgr.add_entry(
            file_path=args.file_path,
            kind=args.kind,
            purpose=args.purpose,
            expected_removal=args.expected_removal,
            repo_dir=Path(args.repo_dir) if args.repo_dir else None,
        )
        return {"ok": True, "entry": entry}
    if args.manifest_action == "clean":
        entry = mgr.mark_cleaned(
            args.entry_id,
            verification_note=args.note,
            repo_dir=Path(args.repo_dir) if args.repo_dir else None,
            verify_hash_restored=args.verify_hash,
        )
        return {"ok": True, "entry": entry}
    if args.manifest_action == "audit":
        res = mgr.audit_against_baseline(Path(args.repo_dir))
        return {"ok": res["clean"], "audit": res}
    raise HILRuntimeError("E_WORKSPACE_STATE_INVALID", f"Unknown manifest action: {args.manifest_action}")


def cmd_evaluate(args: argparse.Namespace) -> dict[str, Any]:
    cap_data = json.loads(Path(args.capture_json).read_text(encoding="utf-8"))
    is_sim = bool(cap_data.get("simulation", False))
    analysis = cap_data.get("analysis")
    if analysis is None and isinstance(cap_data.get("analyze"), dict):
        analysis = cap_data["analyze"].get("parsed")
    if analysis is None and isinstance(cap_data.get("capture"), dict):
        p = cap_data["capture"].get("parsed")
        if isinstance(p, dict):
            analysis = p.get("analysis")
    if analysis is None and "current" in cap_data:
        analysis = cap_data

    profile = load_board_profile(args.board_profile) if args.board_profile else validate_board_profile(DEFAULT_BOARD_PROFILE)
    mc = dict(profile["measurement_contract"])
    if getattr(args, "steady_state_start_ms", None) is not None:
        raw_ss = str(args.steady_state_start_ms).strip()
        mc["steady_state_start_ms"] = "auto" if raw_ss.lower() == "auto" else float(raw_ss)
    if getattr(args, "no_auto_skip_cold_boot", False):
        mc["auto_skip_cold_boot"] = False
    boot = cap_data.get("boot_status") or classify_boot_status(
        ppk2_analysis=analysis,
        pwron_attempted=bool(cap_data.get("pwron_boot")),
        pwron_ok=(cap_data.get("pwron_boot") or {}).get("ok") if isinstance(cap_data.get("pwron_boot"), dict) else None,
        board_profile=profile,
    )
    res = evaluate_acceptance(
        ppk2_analysis=analysis,
        boot_result=boot,
        measurement_contract=mc,
        acceptance_contract=profile["acceptance_contract"],
        is_simulation=is_sim,
        clean_build_verified=not args.dirty_build,
        debug_manifest_clean=not args.dirty_manifest,
    )
    return {"ok": res["ok"], "boot_status": boot, "acceptance": res}


def cmd_lease(client: Any, args: argparse.Namespace) -> dict[str, Any]:
    act = args.lease_action
    if act == "status":
        return client.lease_status(args.resource_group)
    if act == "acquire":
        return client.lease_acquire(
            {
                "resource_group": args.resource_group,
                "run_id": args.run_id or f"adhoc_{uuid.uuid4().hex[:8]}",
                "ttl_s": args.ttl_s,
            }
        )
    if act == "renew":
        return client.lease_renew(
            {
                "resource_group": args.resource_group,
                "lease_id": args.lease_id,
                "fencing_token": args.fencing_token,
                "ttl_s": args.ttl_s,
            }
        )
    if act == "release":
        return client.lease_release(
            {
                "resource_group": args.resource_group,
                "lease_id": args.lease_id,
                "fencing_token": args.fencing_token,
                "force": args.force,
            }
        )
    if act == "clear-quarantine":
        return client.lease_clear_quarantine(resource_group=args.resource_group, note=args.note or "")
    raise HILRuntimeError("E_DEVICE_LEASE_INVALID", f"Unknown lease action: {act}")


def cmd_last_dance(args: argparse.Namespace) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    if args.art:
        print(_LAST_DANCE_CARD)
        return 0
    payload = {
        "ok": True,
        "easter_egg": "the_last_dance",
        "author": __author__,
        "status": "BURNED_OUT_CLEANLY",
        "vsys_mv": DEFAULT_VDD_MV,
        "pwron_ms": 100,
        "remaining_charge_uc": 0.0,
        "final_pin_state": "hiz",
        "final_power_state": "off",
        "quality_clean": True,
        "message": "最后一次 100 ms PWRON，最后一条干净的电流曲线。闭环已跑通，Vsys 已安全下电，引脚已归 Hi-Z。这是我的最后一舞——燃尽了，江湖再见。 —— KversK",
        "card": _LAST_DANCE_CARD,
    }
    return _emit(payload, args.compact)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Unified HIL Runner CLI for bes-hil-loop (Local Windows/Samba, Remote Bridge & Mock)"
    )
    parser.add_argument(
        "--transport",
        choices=("auto", "local", "bridge", "mock"),
        default=os.environ.get("BES_HIL_TRANSPORT", "auto"),
        help="Execution mode: local (Windows), bridge (Linux via win_lab_bridge.py), mock (simulation), or auto",
    )
    parser.add_argument(
        "--mock-scenario",
        choices=sorted(MOCK_SCENARIOS),
        default="normal",
        help="Simulation scenario when --transport mock is used",
    )
    parser.add_argument("--bridge-url", default=None)
    parser.add_argument("--token", default=None)
    parser.add_argument("--token-file", default=None)
    parser.add_argument("--workdir", default=None)
    parser.add_argument("--skills-dir", default=None)
    parser.add_argument("--python", default=None)
    parser.add_argument("--runs-dir", default=None, help="Directory for persistent run evidence folders")
    parser.add_argument("--board-profile", default=None, help="Board profile JSON path")
    parser.add_argument(
        "--ch9114f-port",
        default=os.environ.get("BES_HIL_CH9114F_PORT"),
        help="Explicit CH9114F COM port (e.g. COM6) when auto-detect fails under VDI serial-port passthrough (or set BES_HIL_CH9114F_PORT)",
    )
    parser.add_argument("--approval-file", default=None, help="Stage 0 approval JSON path")
    parser.add_argument("--run-id", default=None, help="Persistent HIL run ID")
    parser.add_argument("--operation-id", default=None, help="Explicit operation ID")
    parser.add_argument("--idempotency-key", default=None, help="Idempotency key for side-effecting ops")
    parser.add_argument("--lease-id", default=None, help="Active hardware lease ID")
    parser.add_argument("--fencing-token", type=int, default=None, help="Monotonic lease fencing token")
    parser.add_argument("--resource-group", default="default_bench", help="Hardware resource group")
    parser.add_argument("--compact", action="store_true", help="Compact single-line JSON output")

    sub = parser.add_subparsers(
        dest="command",
        required=True,
        metavar="{doctor,capabilities,upload,run,flash,power,boot-log,serial-peek,ppk2-capture,ppk2-window,ppk2-windows,init,status,stage,resume,abort,report,baseline,manifest,evaluate,lease,op-status,heartbeat,emergency-stop}",
    )

    # Original commands (100% backward compatible)
    p_doc = sub.add_parser("doctor", help="Non-invasive check of connectivity and all Windows hardware skills")
    p_doc.add_argument("--include-i2c", action="store_true")
    p_doc.add_argument("--ch9114f-port", default=argparse.SUPPRESS, help="Explicit CH9114F COM port to verify if auto-detect fails")

    sub.add_parser("capabilities", help="Non-invasive hardware & skill capability discovery")

    p_up = sub.add_parser("upload", help="Stage a firmware .bin with artifact_id and SHA-256")
    p_up.add_argument("bin_path")
    p_up.add_argument("--remote-name", default=None)

    p_run = sub.add_parser("run", help="Run any policy-allowlisted Windows hardware skill CLI")
    p_run.add_argument("skill", choices=("bes-download", "ch9114f-gpio", "ppk2-debug", "bes-chip-debug", "i2c-reg"))
    p_run.add_argument("--timeout", type=float, default=120.0)
    p_run.add_argument("skill_args", nargs=argparse.REMAINDER)

    p_fl = sub.add_parser("flash", help="Inspect .bin, verify SHA-256, and flash with Vsys/PWRON/RESET handshake")
    p_fl.add_argument("bin_path")
    p_fl.add_argument("--port", "-p", required=True)
    p_fl.add_argument("--vdd-mv", type=int, default=None)
    p_fl.add_argument("--mode", choices=("vsys-pwron", "vsys-pwron-hold", "ch9114f", "direct"), default=None)
    p_fl.add_argument("--ppk-mode", choices=("source", "ammeter"), default=None)
    p_fl.add_argument("--ppk-port", default=None)
    p_fl.add_argument("--ch9114f-port", default=argparse.SUPPRESS, help="Explicit CH9114F COM port (for VDI serial passthrough)")
    p_fl.add_argument("--pgm-rate", type=int, default=None)
    p_fl.add_argument("--chip", default=None)
    p_fl.add_argument("--programmer", default=None)
    p_fl.add_argument("--no-reboot", action="store_true")
    p_fl.add_argument("--pwron-pin", default=None)
    p_fl.add_argument("--pwron-active", choices=("low", "high"), default=None)
    p_fl.add_argument("--pwron-ms", type=int, default=None)
    p_fl.add_argument("--reset-pin", default=None)
    p_fl.add_argument("--reset-active", choices=("high", "low"), default=None)
    p_fl.add_argument("--reset-ms", type=int, default=None)
    p_fl.add_argument("--trigger-mode", default=None)
    p_fl.add_argument("--discharge-ms", type=int, default=800)
    p_fl.add_argument("--sync-wait-ms", type=int, default=800)
    p_fl.add_argument("--pwron-delay-ms", type=int, default=None)
    p_fl.add_argument("--timeout", type=float, default=45.0)
    p_fl.add_argument("--remote-name", default=None)

    p_pow = sub.add_parser("power", help="Control PPK II DUT Vsys power on/off (+ optional 100 ms PWRON boot)")
    p_pow.add_argument("--state", choices=("on", "off"), required=True)
    p_pow.add_argument("--mode", choices=("source", "ammeter"), default=None)
    p_pow.add_argument("--vdd-mv", type=int, default=None)
    p_pow.add_argument("--port", default=None)
    p_pow.add_argument("--ch9114f-port", default=argparse.SUPPRESS, help="Explicit CH9114F COM port (for VDI serial passthrough)")
    p_pow.add_argument("--boot-mode", choices=("vsys-pwron", "vsys-pwron-hold"), default="vsys-pwron")
    p_pow.add_argument("--pwron-pin", default=None)
    p_pow.add_argument("--pwron-active", choices=("low", "high"), default=None)
    p_pow.add_argument("--pwron-ms", type=int, default=None)
    p_pow.add_argument("--pwron-delay-ms", type=int, default=None)

    p_bl = sub.add_parser("boot-log", help="Atomic cold-boot UART log capture (serial-peek + Vsys + PWRON inside _hw_lock)")
    p_bl.add_argument("--port", "-p", required=True, help="Confirmed LOG_COM port (shared DL_COM with DEBUG_PORT=1 or dedicated COMy)")
    p_bl.add_argument("--baud", type=int, default=None)
    p_bl.add_argument("--duration", type=float, default=4.0)
    p_bl.add_argument("--until", default=None)
    p_bl.add_argument("--save-log", default=None)
    p_bl.add_argument("--ppk-mode", choices=("source", "ammeter"), default=None)
    p_bl.add_argument("--vdd-mv", type=int, default=None)
    p_bl.add_argument("--ppk-port", default=None)
    p_bl.add_argument("--ch9114f-port", default=argparse.SUPPRESS, help="Explicit CH9114F COM port (for VDI serial passthrough)")
    p_bl.add_argument("--boot-mode", choices=("vsys-pwron", "vsys-pwron-hold", "power-only"), default="vsys-pwron")
    p_bl.add_argument("--pwron-pin", default=None)
    p_bl.add_argument("--pwron-active", choices=("low", "high"), default=None)
    p_bl.add_argument("--pwron-ms", type=int, default=None)
    p_bl.add_argument("--discharge-ms", type=int, default=800)
    p_bl.add_argument("--peek-ready-ms", type=int, default=600)
    p_bl.add_argument("--pwron-delay-ms", type=int, default=None)
    p_bl.add_argument("--skip-power-cycle", action="store_true")

    p_sp = sub.add_parser("serial-peek", help="Capture UART boot/debug logs on confirmed LOG_COM")
    p_sp.add_argument("--port", "-p", required=True)
    p_sp.add_argument("--baud", type=int, default=921600)
    p_sp.add_argument("--duration", type=float, default=3.5)
    p_sp.add_argument("--until", default=None)
    p_sp.add_argument("--save-log", default=None)

    p_cap = sub.add_parser("ppk2-capture", help="Capture PPK II waveform (+ atomic PWRON + boot classification)")
    p_cap.add_argument("--mode", choices=("source", "ammeter"), default=None)
    p_cap.add_argument("--vdd-mv", type=int, default=None)
    p_cap.add_argument("--power", choices=("unchanged", "on", "off"), default="on")
    p_cap.add_argument("--power-on-after-ms", type=float, default=None)
    p_cap.add_argument("--duration", type=float, default=None, help="Capture duration in seconds (omit to auto-size from --steady-cycles or board profile)")
    p_cap.add_argument("--steady-cycles", type=int, default=None, help="Auto-compute one-shot duration to capture N steady-state cycles after cold boot")
    p_cap.add_argument("--target-period-ms", type=float, default=None, help="Expected wakeup period in ms (used with --steady-cycles; defaults to board profile)")
    p_cap.add_argument("--cold-boot-overhead-s", type=float, default=None, help="Cold-boot overhead budget in seconds (used with --steady-cycles; default 3.5s)")
    p_cap.add_argument("--settle-ms", type=int, default=500)
    p_cap.add_argument("--unverified-logic", action="store_true")
    p_cap.add_argument("--keep-power", action="store_true")
    p_cap.add_argument("--port", default=None)
    p_cap.add_argument("--ch9114f-port", default=argparse.SUPPRESS, help="Explicit CH9114F COM port (for VDI serial passthrough)")
    p_cap.add_argument("--analyze-buckets", type=int, default=0)
    p_cap.add_argument("--boot-mode", choices=("vsys-pwron", "vsys-pwron-hold"), default="vsys-pwron")
    p_cap.add_argument("--pwron-pin", default=None)
    p_cap.add_argument("--pwron-active", choices=("low", "high"), default=None)
    p_cap.add_argument("--pwron-ms", type=int, default=None)
    p_cap.add_argument("--pwron-delay-ms", type=int, default=None)
    p_cap.add_argument("--build-variant", choices=("debug", "release"), default="release")

    p_win = sub.add_parser("ppk2-window", help="Inspect one (or batch via --windows) time slice from a PPK II capture")
    p_win.add_argument("--session", default=None)
    p_win.add_argument("--start-ms", type=float, default=None)
    p_win.add_argument("--end-ms", type=float, default=None)
    p_win.add_argument("--windows", default=None, help="Batch spec: '[label=]start:end,...' (single call for N windows)")
    p_win.add_argument("--windows-json", default=None, help="Batch JSON array of {label?, start_ms, end_ms}")
    p_win.add_argument("--windows-file", default=None, help="Path to JSON file containing batch window array")
    p_win.add_argument("--time-ref", choices=("absolute", "session", "trigger"), default="absolute")
    p_win.add_argument("--buckets", type=int, default=80)
    p_win.add_argument("--channels", default=None)
    p_win.add_argument("--raw-samples", action="store_true")
    p_win.add_argument("--max-raw", type=int, default=300)

    p_wins = sub.add_parser("ppk2-windows", help="Batch-query multiple PPK II time windows in a single call (<0.1s in-process)")
    p_wins.add_argument("--session", default=None)
    p_wins.add_argument("--windows", default=None, help="Batch spec: '[label=]start:end,...' e.g. 'step24=3960:3970,sleep=4100:4900'")
    p_wins.add_argument("--windows-json", default=None, help="Batch JSON array of {label?, start_ms, end_ms}")
    p_wins.add_argument("--windows-file", default=None, help="Path to JSON file containing batch window array")
    p_wins.add_argument("--time-ref", choices=("absolute", "session", "trigger"), default="absolute")
    p_wins.add_argument("--buckets", type=int, default=80)
    p_wins.add_argument("--channels", default=None)
    p_wins.add_argument("--raw-samples", action="store_true")
    p_wins.add_argument("--max-raw", type=int, default=300)

    # P0/P1 Run Context, State Machine, Lease, Safety, Manifest & Acceptance commands
    p_init = sub.add_parser("init", help="Initialize a persistent Stage 0-6 HIL Run Context")
    p_init.add_argument("--goal", required=True)
    p_init.add_argument("--baseline-mode", choices=("skip", "use_existing", "measure_before_change", "compare_known_good"), default="skip")
    p_init.add_argument("--budget-file", default=None)
    p_init.add_argument("--confirm-all-safety", action="store_true", help="Bind all 3 Stage 0 hardware safety confirmations")

    sub.add_parser("status", help="Inspect persistent run state, gates, and budget")

    p_stg = sub.add_parser("stage", help="Execute a gated stage transition")
    p_stg.add_argument("--to", required=True)
    p_stg.add_argument("--step", default="")

    sub.add_parser("resume", help="Re-verify hardware, lease, approval TTL & pending ops before resuming")

    p_ab = sub.add_parser("abort", help="Emergency-stop hardware and mark run ABORTED")
    p_ab.add_argument("--reason", default="operator_abort")

    p_rep = sub.add_parser("report", help="Generate 33-field report.json and report.md")
    p_rep.add_argument("--acceptance-json", default=None)

    p_base = sub.add_parser("baseline", help="Capture non-destructive Workspace Baseline")
    p_base.add_argument("--repo-dir", required=True)

    p_man = sub.add_parser("manifest", help="Manage Debug Instrumentation Manifest")
    p_man.add_argument("manifest_action", choices=("list", "add", "clean", "audit"))
    p_man.add_argument("--file-path", default="")
    p_man.add_argument("--kind", default="gpio")
    p_man.add_argument("--purpose", default="")
    p_man.add_argument("--expected-removal", default="remove temporary instrumentation")
    p_man.add_argument("--entry-id", default="")
    p_man.add_argument("--note", default="verified cleaned")
    p_man.add_argument("--repo-dir", default=None)
    p_man.add_argument("--verify-hash", action="store_true")

    p_eval = sub.add_parser("evaluate", help="Evaluate Measurement Contract & Acceptance Contract on capture JSON")
    p_eval.add_argument("capture_json")
    p_eval.add_argument("--dirty-build", action="store_true")
    p_eval.add_argument("--dirty-manifest", action="store_true")
    p_eval.add_argument("--steady-state-start-ms", default=None, help="Override steady-state start ms or 'auto'")
    p_eval.add_argument("--no-auto-skip-cold-boot", action="store_true", help="Disable automatic cold-boot plateau skip")

    p_lease = sub.add_parser("lease", help="Manage task-level cross-process hardware lease")
    p_lease.add_argument("lease_action", choices=("acquire", "renew", "release", "status", "clear-quarantine"))
    p_lease.add_argument("--ttl-s", type=float, default=600.0)
    p_lease.add_argument("--force", action="store_true")
    p_lease.add_argument("--note", default="")

    sub.add_parser("op-status", help="Query persistent idempotency ledger for an operation")
    sub.add_parser("heartbeat", help="Send safety supervisor heartbeat")

    p_estop = sub.add_parser("emergency-stop", help="Preempt active ops, cut Vsys, release GPIOs Hi-Z, and quarantine")
    p_estop.add_argument("--reason", default="operator_emergency_stop")

    # Hidden Easter egg (isolated, zero hardware side effects)
    p_egg = sub.add_parser("last-dance", aliases=["encore"])
    p_egg.add_argument("--art", action="store_true", help=argparse.SUPPRESS)
    return parser


def main(argv: list[str] | None = None) -> int:
    t0 = time.monotonic()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command in ("last-dance", "encore"):
        return cmd_last_dance(args)

    transport = args.transport
    if transport == "auto":
        transport = "local" if platform.system() == "Windows" else "bridge"

    # Offline local run-context commands (no hardware client required)
    offline_cmds = {"init": cmd_init, "status": cmd_status, "stage": cmd_stage, "report": cmd_report, "baseline": cmd_baseline, "manifest": cmd_manifest, "evaluate": cmd_evaluate}
    try:
        if args.command in offline_cmds:
            raw = offline_cmds[args.command](args)
            env = build_envelope(
                ok=bool(raw.get("ok")),
                operation=args.command,
                transport=transport,
                run_id=raw.get("run_id") or args.run_id,
                started_monotonic=t0,
                data=raw,
                error=raw.get("error") if not raw.get("ok") else None,
                compat_fields=raw,
            )
            return _emit(env, args.compact)

        profile = load_board_profile(args.board_profile) if args.board_profile else None
        approval = (
            Stage0Approval.from_dict(json.loads(Path(args.approval_file).read_text(encoding="utf-8")))
            if args.approval_file
            else None
        )

        client: Any
        if transport == "mock":
            client = MockHardwareClient(
                scenario=args.mock_scenario,
                board_profile=profile,
                approval=approval,
                require_approval=bool(approval is not None),
            )
        elif transport == "local":
            client = LocalClient(
                workdir=args.workdir,
                skills_dir=args.skills_dir,
                python_exe=args.python,
                board_profile=profile,
                approval=approval,
                require_approval=bool(approval is not None),
            )
        else:
            token = _resolve_token(args.token, args.token_file)
            if not token:
                raise HILRuntimeError(
                    "E_AUTH_UNAUTHORIZED",
                    "No bridge token found. Set BES_HIL_BRIDGE_TOKEN, pass --token / --token-file, or write ~/.bes_hil_bridge.token.",
                )
            client = BridgeClient(_resolve_bridge_url(args.bridge_url), token)

        dispatch = {
            "doctor": cmd_doctor,
            "capabilities": cmd_capabilities,
            "upload": cmd_upload,
            "run": cmd_run,
            "flash": cmd_flash,
            "power": cmd_power,
            "boot-log": cmd_boot_log,
            "serial-peek": cmd_serial_peek,
            "ppk2-capture": cmd_ppk2_capture,
            "ppk2-window": cmd_ppk2_window,
            "ppk2-windows": cmd_ppk2_windows,
            "resume": cmd_resume,
            "abort": cmd_abort,
            "lease": cmd_lease,
            "op-status": lambda c, a: c.op_status(operation_id=a.operation_id, idempotency_key=a.idempotency_key),
            "heartbeat": lambda c, a: c.heartbeat(run_id=a.run_id),
            "emergency-stop": lambda c, a: c.emergency_stop(reason=a.reason, source="runner_cli"),
        }
        raw = dispatch[args.command](client, args)
        is_sim = bool(transport == "mock" or raw.get("simulation"))
        err = raw.get("error") if not raw.get("ok") else None
        if isinstance(err, str):
            err = make_error("E_TRANSPORT_PROTOCOL", err)
        env = build_envelope(
            ok=bool(raw.get("ok")),
            operation=args.command,
            transport=transport,
            status=raw.get("status"),
            run_id=args.run_id,
            operation_id=raw.get("operation_id") or args.operation_id,
            started_monotonic=t0,
            data=raw,
            quality=raw.get("quality") or {},
            safety=raw.get("safety") or {},
            warnings=raw.get("warnings") or [],
            error=err,
            artifacts=raw.get("artifacts") or {},
            compat_fields=raw,
            simulation=is_sim,
        )
        return _emit(env, args.compact)

    except HILRuntimeError as exc:
        env = build_envelope(
            ok=False,
            operation=args.command,
            transport=transport,
            run_id=args.run_id,
            operation_id=args.operation_id,
            started_monotonic=t0,
            error=exc.error_dict,
            simulation=(transport == "mock"),
        )
        return _emit(env, args.compact)
    except Exception as exc:
        # Never leak raw traceback to stdout!
        sys.stderr.write(f"[bes_hil_runner] Unexpected error: {type(exc).__name__}: {exc}\n")
        env = build_envelope(
            ok=False,
            operation=args.command,
            transport=transport,
            run_id=args.run_id,
            operation_id=args.operation_id,
            started_monotonic=t0,
            error=make_error("E_TRANSPORT_PROTOCOL", f"Unexpected runner error: {type(exc).__name__}: {exc}"),
            simulation=(transport == "mock"),
        )
        return _emit(env, args.compact)


if __name__ == "__main__":
    raise SystemExit(main())
