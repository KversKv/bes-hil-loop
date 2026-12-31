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
    resolve_post_boot_settle_ms,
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

    def safe_shutdown(
        self,
        *,
        vdd_mv: int | None = None,
        mode: str | None = None,
        ch9114f_port: str | None = None,
    ) -> dict[str, Any]:
        return self.runtime.safe_shutdown(vdd_mv=vdd_mv, mode=mode, ch9114f_port=ch9114f_port)

    def emergency_stop(
        self,
        *,
        reason: str = "operator",
        source: str = "local_cli",
        ch9114f_port: str | None = None,
    ) -> dict[str, Any]:
        return self.runtime.emergency_stop(reason=reason, source=source, ch9114f_port=ch9114f_port)

    def heartbeat(self, run_id: str | None = None) -> dict[str, Any]:
        return self.runtime.supervisor.record_heartbeat(run_id=run_id)

    def bind_approval(self, approval: Stage0Approval, board_profile: dict[str, Any] | None = None) -> dict[str, Any]:
        self.runtime.set_policy_context(board_profile=board_profile, approval=approval)
        return {"ok": True, "approval": approval.to_dict(), "board_profile_id": self.runtime.board_profile.get("profile_id")}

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

    def safe_shutdown(
        self,
        *,
        vdd_mv: int | None = None,
        mode: str | None = None,
        ch9114f_port: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"vdd_mv": vdd_mv, "mode": mode}
        if ch9114f_port:
            payload["ch9114f_port"] = ch9114f_port
        return self._request_json("POST", "/safe-shutdown", payload, timeout=30.0)

    def emergency_stop(
        self,
        *,
        reason: str = "operator",
        source: str = "bridge_cli",
        ch9114f_port: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"reason": reason, "source": source}
        if ch9114f_port:
            payload["ch9114f_port"] = ch9114f_port
        return self._request_json("POST", "/emergency-stop", payload, timeout=30.0)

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


def _trim_tail_lines(text: str | None, max_lines: int = 10, max_chars: int = 1200) -> list[str]:
    if not text:
        return []
    lines = [ln.rstrip() for ln in str(text).splitlines() if ln.strip()]
    tail = lines[-max_lines:]
    out: list[str] = []
    total = 0
    for ln in tail:
        if len(ln) > 200:
            ln = ln[:197] + "..."
        if total + len(ln) > max_chars and out:
            break
        out.append(ln)
        total += len(ln)
    return out


def _extract_current_summary(analysis: Any) -> dict[str, Any] | None:
    if not isinstance(analysis, dict):
        return None
    cur = analysis.get("current") if isinstance(analysis.get("current"), dict) else {}
    if not cur:
        return None
    keys = ("mean_ma", "median_ma", "min_ma", "p5_ma", "p25_ma", "p75_ma", "p95_ma", "p99_ma", "max_ma", "coverage_pct")
    return {k: cur[k] for k in keys if k in cur and cur[k] is not None}


def _summarize_window_item(w: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k in ("label", "start_ms", "end_ms", "sample_count", "coverage_pct"):
        if k in w and w[k] is not None:
            out[k] = w[k]
    cur = w.get("current") if isinstance(w.get("current"), dict) else w
    for k in ("mean_ma", "median_ma", "min_ma", "p5_ma", "p25_ma", "p75_ma", "p95_ma", "p99_ma", "max_ma"):
        if k in cur and cur[k] is not None:
            out[k] = cur[k]
    return out


def _build_summary_payload(command: str | None, env: dict[str, Any]) -> dict[str, Any]:
    """Build a flat, non-duplicated, LLM-friendly summary payload while full data stays on disk."""
    op = str(command or env.get("operation") or "")
    raw = env.get("data") if isinstance(env.get("data"), dict) else env
    out: dict[str, Any] = {
        "ok": bool(env.get("ok")),
        "operation": op,
        "status": env.get("status"),
        "transport": env.get("transport"),
        "duration_ms": env.get("duration_ms"),
    }
    if env.get("run_id"):
        out["run_id"] = env["run_id"]
    if env.get("operation_id"):
        out["operation_id"] = env["operation_id"]
    if env.get("simulation"):
        out["simulation"] = True
        out["data_authenticity"] = env.get("data_authenticity", "MOCK_SIMULATION_NOT_REAL_HARDWARE")

    if op == "doctor":
        checks = raw.get("checks") if isinstance(raw.get("checks"), dict) else {}
        out["skills_ok"] = {k: bool(v.get("ok")) for k, v in checks.items() if isinstance(v, dict)}
        ports_parsed = ((checks.get("bes-download:ports") or {}).get("parsed") or {}) if isinstance(checks.get("bes-download:ports"), dict) else {}
        raw_ports = ports_parsed.get("ports") if isinstance(ports_parsed, dict) else []
        ports_compact: list[str] = []
        if isinstance(raw_ports, list):
            for p in raw_ports:
                if isinstance(p, dict):
                    ports_compact.append(str(p.get("device") or p.get("port") or p))
                else:
                    ports_compact.append(str(p))
        ppk_parsed = ((checks.get("ppk2-debug:list") or {}).get("parsed") or {}) if isinstance(checks.get("ppk2-debug:list"), dict) else {}
        ppk_devs = ppk_parsed.get("devices") if isinstance(ppk_parsed, dict) else []
        out["ports"] = ports_compact
        out["ppk2_count"] = len(ppk_devs) if isinstance(ppk_devs, list) else 0
        if isinstance(ppk_devs, list) and ppk_devs and isinstance(ppk_devs[0], dict):
            out["ppk2_serial"] = ppk_devs[0].get("serial") or ppk_devs[0].get("serial_number")
            out["ppk2_port"] = ppk_devs[0].get("port") or ppk_devs[0].get("device")
        out["ch9114f_auto_detected"] = bool(raw.get("ch9114f_auto_detected"))
        out["ch9114f_port_required"] = bool(raw.get("ch9114f_port_required"))
        if raw.get("action_required"):
            out["action_required"] = raw["action_required"]

    elif op == "init":
        st = raw.get("state") if isinstance(raw.get("state"), dict) else {}
        out["run_id"] = raw.get("run_id") or out.get("run_id")
        out["run_dir"] = raw.get("run_dir")
        out["stage"] = st.get("stage")
        out["gates"] = st.get("gates")
        if "bridge_synced" in raw:
            out["bridge_synced"] = bool(raw["bridge_synced"])

    elif op in ("status", "stage"):
        st = raw.get("state") if isinstance(raw.get("state"), dict) else {}
        out["stage"] = st.get("stage")
        if st.get("step"):
            out["step"] = st.get("step")
        out["gates"] = st.get("gates")
        b = st.get("budget") if isinstance(st.get("budget"), dict) else {}
        if b:
            out["budget_usage"] = b.get("usage")
            out["budget_limits"] = b.get("limits")
        if st.get("task_outcome") is not None:
            out["task_outcome"] = st.get("task_outcome")
        if st.get("hardware_safety_outcome") is not None:
            out["hardware_safety_outcome"] = st.get("hardware_safety_outcome")

    elif op == "lease":
        lease = raw.get("lease") if isinstance(raw.get("lease"), dict) else {}
        for k in ("lease_id", "fencing_token", "resource_group", "expires_at", "state"):
            if k in lease and lease[k] is not None:
                out[k] = lease[k]
        for k in ("released", "quarantined", "cleared"):
            if k in raw:
                out[k] = raw[k]

    elif op == "baseline":
        base = raw.get("baseline") if isinstance(raw.get("baseline"), dict) else {}
        for k in ("repo_dir", "branch", "head_commit", "dirty_file_count"):
            if k in base and base[k] is not None:
                out[k] = base[k]
        dirty = base.get("dirty_files")
        if isinstance(dirty, list):
            out["dirty_count"] = len(dirty)
            if dirty:
                out["dirty_files"] = dirty[:10]

    elif op == "manifest":
        if isinstance(raw.get("entry"), dict):
            ent = raw["entry"]
            out["entry"] = {k: ent.get(k) for k in ("id", "file_path", "kind", "change_class", "cleaned") if k in ent}
        if isinstance(raw.get("audit"), dict):
            aud = raw["audit"]
            out["clean"] = bool(aud.get("clean"))
            out["uncleaned_count"] = len(aud.get("uncleaned_entries") or [])
            if aud.get("unexpected_modified_files"):
                out["unexpected_modified_files"] = aud["unexpected_modified_files"][:10]
        if isinstance(raw.get("manifest"), dict):
            ents = raw["manifest"].get("entries") or []
            out["entries_count"] = len(ents)
            out["uncleaned_count"] = sum(1 for e in ents if isinstance(e, dict) and not e.get("cleaned"))

    elif op == "record-build":
        bld = raw.get("build") if isinstance(raw.get("build"), dict) else {}
        for k in ("build_id", "bin_sha256", "bin_size", "clean_build", "git_commit", "diff_hash", "returncode"):
            if k in bld and bld[k] is not None:
                out[k] = bld[k]

    elif op == "flash":
        up = raw.get("upload") if isinstance(raw.get("upload"), dict) else {}
        fl = raw.get("flash") if isinstance(raw.get("flash"), dict) else {}
        out["artifact_id"] = up.get("artifact_id") or fl.get("artifact_id")
        out["bin_sha256"] = up.get("sha256") or fl.get("bin_sha256")
        out["mode"] = fl.get("mode")
        out["port"] = fl.get("port")
        if fl.get("elapsed_s") is not None:
            out["elapsed_s"] = fl.get("elapsed_s")
        if raw.get("saved_flash_json"):
            out["saved_flash_json"] = raw["saved_flash_json"]

    elif op == "boot-log":
        for k in ("port", "baud", "boot_mode", "lines_captured", "matched", "saved_boot_log_json"):
            if k in raw and raw[k] is not None:
                out[k] = raw[k]
        log_text = raw.get("text") or raw.get("log_text")
        if not log_text and isinstance(raw.get("peek"), dict):
            pk = raw["peek"].get("parsed") if isinstance(raw["peek"].get("parsed"), dict) else raw["peek"]
            log_text = pk.get("text") or pk.get("output") or pk.get("stdout")
        tail = _trim_tail_lines(log_text, max_lines=10, max_chars=1200)
        if tail:
            out["tail_lines"] = tail

    elif op == "ppk2-capture":
        cap_parsed = ((raw.get("capture") or {}).get("parsed") or {}) if isinstance(raw.get("capture"), dict) else {}
        ana_parsed = ((raw.get("analyze") or {}).get("parsed") or {}) if isinstance(raw.get("analyze"), dict) else {}
        analysis = ana_parsed if isinstance(ana_parsed, dict) and ana_parsed.get("current") else (
            cap_parsed.get("analysis") if isinstance(cap_parsed, dict) else None
        )
        if isinstance(cap_parsed, dict) and cap_parsed.get("session_dir"):
            out["session_dir"] = cap_parsed["session_dir"]
        if raw.get("requested_duration_s") is not None:
            out["requested_duration_s"] = raw["requested_duration_s"]
        if isinstance(raw.get("boot_status"), dict):
            bs = raw["boot_status"]
            out["boot_status"] = {k: bs.get(k) for k in ("status", "confidence", "reasons") if bs.get(k) is not None}
        if isinstance(raw.get("post_boot_settle"), dict):
            pbs = raw["post_boot_settle"]
            out["post_boot_settle"] = {
                k: pbs.get(k)
                for k in ("scenario", "min_post_boot_settle_ms", "recommended_steady_start_ms")
                if pbs.get(k) is not None
            }
        cur_sum = _extract_current_summary(analysis)
        if cur_sum:
            out["current"] = cur_sum
        if isinstance(analysis, dict):
            q = analysis.get("quality") if isinstance(analysis.get("quality"), dict) else {}
            if "clean" in q:
                out["quality_clean"] = bool(q["clean"])
            b = analysis.get("bursts") if isinstance(analysis.get("bursts"), dict) else {}
            if "count" in b:
                out["bursts_count"] = b["count"]
        if raw.get("saved_capture_json"):
            out["saved_capture_json"] = raw["saved_capture_json"]

    elif op in ("ppk2-windows", "ppk2-window"):
        if raw.get("session_dir"):
            out["session_dir"] = raw["session_dir"]
        wins = raw.get("windows")
        if isinstance(wins, list):
            out["count"] = len(wins)
            out["windows"] = [_summarize_window_item(w) for w in wins if isinstance(w, dict)]
        else:
            out["window"] = _summarize_window_item(raw)

    elif op == "evaluate":
        acc = raw.get("acceptance") if isinstance(raw.get("acceptance"), dict) else {}
        bs = raw.get("boot_status") if isinstance(raw.get("boot_status"), dict) else {}
        out["verdict"] = acc.get("verdict")
        if raw.get("eval_mode"):
            out["eval_mode"] = raw["eval_mode"]
        if bs:
            out["boot_status"] = {k: bs.get(k) for k in ("status", "confidence") if bs.get(k) is not None}
        m = acc.get("metrics") if isinstance(acc.get("metrics"), dict) else {}
        if m:
            metric_keys = (
                "steady_mean_ma", "mean_ma", "median_ma", "min_ma",
                "deep_sleep_ma", "active_ma", "max_ma",
                "cycle_period_ms", "duty_cycle", "window_duration_ms", "warmup_excluded_ms",
            )
            out["metrics"] = {k: m[k] for k in metric_keys if k in m and m[k] is not None}
        failed_checks = [c for c in (acc.get("checks") or []) if isinstance(c, dict) and not c.get("passed")]
        if failed_checks:
            out["failed_checks"] = failed_checks
        for rk in ("invalid_reasons", "fail_reasons", "inconclusive_reasons"):
            if acc.get(rk):
                out[rk] = acc[rk]
        if acc.get("simulation_rejected"):
            out["simulation_rejected"] = True

    elif op == "report":
        rep = raw.get("report") if isinstance(raw.get("report"), dict) else {}
        out["report_json"] = raw.get("report_json")
        out["report_md"] = raw.get("report_md")
        for k in (
            "13_final_firmware_sha256",
            "19_mean_current_ma",
            "20_deep_sleep_current_ma",
            "21_active_current_ma",
            "28_final_vsys_state",
            "29_final_pwron_reset_state",
            "31_hardware_lease_release",
            "33_final_verdict",
        ):
            if k in rep and rep[k] is not None:
                out[k] = rep[k]

    elif op == "run-cycle":
        for k in (
            "label",
            "steps_completed",
            "failed_step",
            "bin_sha256",
            "boot_status",
            "boot_log_lines",
            "boot_log_tail",
            "session_dir",
            "current",
            "windows",
            "verdict",
            "eval_mode",
            "eval_metrics",
            "saved_files",
        ):
            if k in raw and raw[k] is not None:
                out[k] = raw[k]

    elif op == "prepare":
        for k in (
            "run_id",
            "run_dir",
            "stage",
            "steps_completed",
            "failed_step",
            "ports",
            "ppk2_count",
            "ppk2_serial",
            "ch9114f_auto_detected",
            "ch9114f_port_required",
            "action_required",
            "bridge_synced",
            "lease_id",
            "fencing_token",
            "baseline",
        ):
            if k in raw and raw[k] is not None:
                out[k] = raw[k]

    elif op == "run-matrix":
        for k in (
            "total_count",
            "passed_count",
            "failed_count",
            "stopped_early",
            "saved_matrix_json",
            "rows",
        ):
            if k in raw and raw[k] is not None:
                out[k] = raw[k]

    elif op == "finalize":
        for k in (
            "stage",
            "steps_completed",
            "failed_step",
            "manifest_clean",
            "vsys_state",
            "gpio_state",
            "lease_released",
            "report_json",
            "report_md",
            "13_final_firmware_sha256",
            "19_mean_current_ma",
            "33_final_verdict",
        ):
            if k in raw and raw[k] is not None:
                out[k] = raw[k]

    else:
        for k in ("state", "safety", "artifact_id", "sha256", "saved_flash_json", "saved_capture_json"):
            if k in raw and raw[k] is not None:
                out[k] = raw[k]

    warnings = env.get("warnings") or raw.get("warnings")
    if warnings:
        out["warnings"] = warnings
    if not env.get("ok") and env.get("error"):
        out["error"] = env["error"]
    return out


def _emit(payload: dict[str, Any], compact: bool, *, summary: bool = False, command: str | None = None) -> int:
    safe = redact_secrets(payload)
    if summary:
        safe = redact_secrets(_build_summary_payload(command, safe))
        print(json.dumps(safe, ensure_ascii=False, separators=(",", ":")))
    elif compact:
        print(json.dumps(safe, ensure_ascii=False, separators=(",", ":")))
    else:
        print(json.dumps(safe, ensure_ascii=False, indent=2))
    return 0 if safe.get("ok") else 1


def _try_load_run_context(args: argparse.Namespace) -> RunContext | None:
    """Load persistent RunContext when --run-id points to an initialized run (best-effort)."""
    rid = getattr(args, "run_id", None)
    if not rid:
        return None
    runs_root = _default_runs_dir(args)
    try:
        return RunContext.load(runs_root, rid)
    except HILRuntimeError:
        return None


def _persist_run_evidence(command: str, args: argparse.Namespace, raw: dict[str, Any]) -> None:
    """Automatically bind CLI hardware/evaluation outcomes into RunContext evidence_chain & gates."""
    ctx = _try_load_run_context(args)
    if ctx is None:
        return

    if command == "doctor":
        if raw.get("ok"):
            ctx.update_gate("doctor_passed", True)
        if isinstance(raw.get("capabilities"), dict) and raw["capabilities"]:
            atomic_write_json(ctx.capabilities_file, raw["capabilities"])
        ctx.log_event(
            "doctor_checked",
            {
                "ok": bool(raw.get("ok")),
                "ch9114f_auto_detected": raw.get("ch9114f_auto_detected"),
                "ch9114f_port_required": raw.get("ch9114f_port_required"),
            },
        )
    elif command == "lease":
        act = getattr(args, "lease_action", None)
        if raw.get("ok"):
            if act in ("acquire", "renew"):
                ctx.set_lease(raw.get("lease"))
            elif act == "release":
                ctx.set_lease(raw.get("lease"))
                ctx.update_safety_state(lease_released=bool(raw.get("released", True)))
    elif command == "flash":
        op_id = str(raw.get("operation_id") or f"flash_{uuid.uuid4().hex[:8]}")
        flash_file = ctx.run_dir / "flash" / f"{op_id}.json"
        atomic_write_json(flash_file, raw)
        up = raw.get("upload") if isinstance(raw.get("upload"), dict) else {}
        if up.get("ok") and up.get("artifact_id"):
            ctx.record_evidence(
                "artifacts",
                {
                    "artifact_id": up.get("artifact_id"),
                    "filename": up.get("filename"),
                    "sha256": up.get("sha256"),
                    "size": up.get("size"),
                },
            )
        fl = raw.get("flash") if isinstance(raw.get("flash"), dict) else {}
        ctx.record_evidence(
            "flashes",
            {
                "operation_id": op_id,
                "ok": bool(raw.get("ok")),
                "mode": fl.get("mode") or getattr(args, "mode", None),
                "port": getattr(args, "port", None),
                "artifact_id": up.get("artifact_id") or fl.get("artifact_id"),
                "bin_sha256": up.get("sha256") or fl.get("bin_sha256"),
                "evidence_file": str(flash_file),
                "error": raw.get("error"),
            },
        )
        ctx.record_budget_usage("flash_attempts", 1)
        raw.setdefault("saved_flash_json", str(flash_file))
    elif command == "run":
        if getattr(args, "skill", None) == "ch9114f-gpio" and raw.get("ok"):
            parsed = raw.get("parsed") if isinstance(raw.get("parsed"), dict) else {}
            cmd_name = parsed.get("command")
            if cmd_name == "set" and parsed.get("action") == "hiz" and (parsed.get("after") or {}).get("mode") == "hiz":
                ctx.update_safety_state(gpio_state="HIZ_REGISTER_READBACK")
            elif cmd_name == "set-many" and parsed.get("hiz"):
                pins = parsed.get("pins") or []
                if pins and all(isinstance(p, dict) and p.get("mode") == "hiz" for p in pins):
                    ctx.update_safety_state(gpio_state="HIZ_REGISTER_READBACK")
    elif command == "boot-log":
        op_id = str(raw.get("operation_id") or f"bootlog_{uuid.uuid4().hex[:8]}")
        log_file = ctx.run_dir / "logs" / f"{op_id}.json"
        atomic_write_json(log_file, raw)
        ctx.log_event(
            "boot_log_captured",
            {
                "operation_id": op_id,
                "ok": bool(raw.get("ok")),
                "port": raw.get("port"),
                "baud": raw.get("baud"),
                "boot_mode": raw.get("boot_mode"),
                "lines_captured": raw.get("lines_captured"),
                "evidence_file": str(log_file),
            },
        )
        raw.setdefault("saved_boot_log_json", str(log_file))
    elif command == "ppk2-capture":
        op_id = str(raw.get("operation_id") or f"cap_{uuid.uuid4().hex[:8]}")
        cap_file = ctx.run_dir / "captures" / f"{op_id}.json"
        atomic_write_json(cap_file, raw)
        cap_parsed = (raw.get("capture") or {}).get("parsed") if isinstance(raw.get("capture"), dict) else {}
        ctx.record_evidence(
            "captures",
            {
                "operation_id": op_id,
                "ok": bool(raw.get("ok")),
                "boot_mode": raw.get("boot_mode"),
                "boot_status": raw.get("boot_status"),
                "requested_duration_s": raw.get("requested_duration_s"),
                "session_dir": cap_parsed.get("session_dir") if isinstance(cap_parsed, dict) else None,
                "keep_power": bool(getattr(args, "keep_power", False)),
                "simulation": bool(raw.get("simulation", False)),
                "evidence_file": str(cap_file),
            },
        )
        ctx.record_budget_usage("capture_attempts", 1)
        if raw.get("ok"):
            if getattr(args, "keep_power", False):
                ctx.update_safety_state(
                    vsys_state="ENERGIZED_KEEP_POWER",
                    hardware_safety_outcome="ENERGIZED",
                    safe_shutdown_confirmed=False,
                )
            else:
                ctx.update_safety_state(
                    vsys_state="OFF_COMMAND_ONLY",
                    hardware_safety_outcome="SAFE_COMMAND_ONLY",
                    safe_shutdown_confirmed=True,
                )
        raw.setdefault("saved_capture_json", str(cap_file))
    elif command == "power":
        st_arg = getattr(args, "state", None)
        if raw.get("ok"):
            if st_arg == "off":
                ctx.update_safety_state(
                    vsys_state="OFF_COMMAND_ONLY",
                    hardware_safety_outcome="SAFE_COMMAND_ONLY",
                    safe_shutdown_confirmed=True,
                )
            elif st_arg == "on":
                ctx.update_safety_state(
                    vsys_state="ENERGIZED",
                    hardware_safety_outcome="ENERGIZED",
                    safe_shutdown_confirmed=False,
                )
    elif command == "emergency-stop":
        saf = raw.get("safety") if isinstance(raw.get("safety"), dict) else {}
        safe_state = str(saf.get("safe_state") or "UNSAFE_UNKNOWN")
        ctx.update_safety_state(
            vsys_state="OFF_COMMAND_ONLY" if saf.get("vsys_off_verification") == "COMMAND_ONLY" else "UNSAFE_UNKNOWN",
            gpio_state=str(saf.get("gpio_hiz_verification") or "UNSAFE_UNKNOWN"),
            hardware_safety_outcome=safe_state,
            safe_shutdown_confirmed=(safe_state == "SAFE_COMMAND_ONLY"),
        )
    elif command == "run-cycle":
        ctx.log_event(
            "run_cycle_finished",
            {
                "label": raw.get("label"),
                "ok": bool(raw.get("ok")),
                "steps_completed": raw.get("steps_completed", []),
                "failed_step": raw.get("failed_step"),
                "bin_sha256": raw.get("bin_sha256"),
                "verdict": raw.get("verdict"),
                "saved_files": raw.get("saved_files", {}),
            },
        )
    elif command == "run-matrix":
        op_id = f"matrix_{uuid.uuid4().hex[:8]}"
        mat_file = ctx.run_dir / f"{op_id}.json"
        atomic_write_json(mat_file, raw)
        raw.setdefault("saved_matrix_json", str(mat_file))
        ctx.log_event(
            "run_matrix_finished",
            {
                "ok": bool(raw.get("ok")),
                "total_count": raw.get("total_count"),
                "passed_count": raw.get("passed_count"),
                "failed_count": raw.get("failed_count"),
                "matrix_file": str(mat_file),
            },
        )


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


_RUNNER_ONLY_FLAGS_DISALLOWED_IN_SKILL_ARGS = frozenset(
    (
        "--compact",
        "--run-id",
        "--runs-dir",
        "--board-profile",
        "--approval-file",
        "--idempotency-key",
        "--operation-id",
        "--lease-id",
        "--fencing-token",
        "--resource-group",
        "--bridge-url",
        "--token",
        "--token-file",
        "--transport",
    )
)


def cmd_run(client: Any, args: argparse.Namespace) -> dict[str, Any]:
    skill_args = list(args.skill_args)
    if skill_args and skill_args[0] == "--":
        skill_args = skill_args[1:]
    misplaced = [tok for tok in skill_args if tok.split("=", 1)[0] in _RUNNER_ONLY_FLAGS_DISALLOWED_IN_SKILL_ARGS]
    if misplaced:
        raise HILRuntimeError(
            "E_AUTH_POLICY_DENIED",
            f"Runner flag(s) {misplaced} cannot be passed after `run {args.skill}` / `--` (they would be forwarded to {args.skill}). "
            f"Place Runner options BEFORE `run {args.skill}`, e.g. `bes_hil_runner.py --run-id <ID> --compact run {args.skill} -- ...`.",
            details={"skill": args.skill, "misplaced_flags": misplaced, "skill_args": skill_args},
        )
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
        ("post_boot_wait_ms", getattr(args, "post_boot_wait_ms", None)),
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
            mc_eff = dict(mc)
            if getattr(args, "scenario", None):
                mc_eff["scenario"] = args.scenario
            if getattr(args, "post_boot_wait_ms", None) is not None:
                mc_eff["post_boot_settle_ms"] = float(args.post_boot_wait_ms)
            _, settle_ms = resolve_post_boot_settle_ms(mc_eff)
            # Default 3.5s cold_boot_overhead_s already includes 500ms noapp_test settle;
            # add extra settle delta for ibrt/complex or custom longer waits.
            overhead_s += max(0.0, settle_ms - 500.0) / 1000.0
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
        ("scenario", getattr(args, "scenario", None)),
        ("post_boot_wait_ms", getattr(args, "post_boot_wait_ms", None)),
        ("ready_log_pattern", getattr(args, "ready_log_pattern", None)),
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
    if getattr(args, "percentiles", False):
        cfg: dict[str, Any] = {
            "session": args.session,
            "time_ref": getattr(args, "time_ref", "absolute"),
            "buckets": int(getattr(args, "buckets", 80)),
            "channels": args.channels,
            "raw_samples": bool(args.raw_samples),
            "max_raw": int(getattr(args, "max_raw", 300)),
            "windows": [{"start_ms": float(args.start_ms), "end_ms": float(args.end_ms)}],
        }
        batch = client.query_ppk2_windows(cfg, **_op_kwargs(args))
        wins = batch.get("windows") if isinstance(batch, dict) else None
        if batch.get("ok") and isinstance(wins, list) and wins:
            return {**wins[0], "execution_mode": batch.get("execution_mode"), "elapsed_s": batch.get("elapsed_s")}
        return batch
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

def _apply_init_profile_overrides(profile: dict[str, Any], args: argparse.Namespace) -> dict[str, Any]:
    """Apply explicit Stage 0 CLI UART/logging overrides to board profile before validation."""
    dl_com = getattr(args, "download_com", None)
    log_mode = getattr(args, "log_mode", None)
    log_com = getattr(args, "log_com", None)
    log_debug_port = getattr(args, "log_debug_port", None)
    ch_port = getattr(args, "ch9114f_port", None)
    changed = False
    uart = dict(profile.get("uart") or {})
    if dl_com:
        uart["download_com"] = dl_com
        changed = True
    if log_mode:
        uart["log_mode"] = log_mode
        changed = True
    if log_com:
        uart["log_com"] = log_com
        changed = True
    elif log_mode == "shared_download" and uart.get("download_com"):
        uart["log_com"] = uart["download_com"]
        changed = True
    if log_debug_port is not None:
        uart["log_debug_port"] = int(log_debug_port)
        changed = True
    elif log_mode == "shared_download" and uart.get("log_debug_port") is None:
        uart["log_debug_port"] = int((profile.get("sdk") or {}).get("debug_port_shared_download_value", 1))
        changed = True
    if changed:
        profile = dict(profile)
        profile["uart"] = uart
    if ch_port and str(ch_port).strip().lower() != "auto":
        profile = dict(profile)
        devs = dict(profile.get("devices") or {})
        gpio = dict(devs.get("gpio") or {})
        gpio["port"] = str(ch_port).strip()
        devs["gpio"] = gpio
        profile["devices"] = devs
        changed = True
    return validate_board_profile(profile) if changed else profile


def cmd_init(args: argparse.Namespace, client: Any | None = None) -> dict[str, Any]:
    profile = load_board_profile(args.board_profile) if args.board_profile else validate_board_profile(DEFAULT_BOARD_PROFILE)
    profile = _apply_init_profile_overrides(profile, args)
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
    out: dict[str, Any] = {
        "ok": True,
        "run_id": ctx.run_id,
        "run_dir": str(ctx.run_dir),
        "board_profile_file": str(ctx.profile_file),
        "state": ctx.read_state(),
    }
    if client is not None and approval is not None and hasattr(client, "bind_approval"):
        bind_res = client.bind_approval(approval, profile)
        out["bridge_bind"] = bind_res
        out["bridge_synced"] = bool(bind_res.get("ok"))
        if not bind_res.get("ok"):
            out["ok"] = False
            out["error"] = bind_res.get("error") or make_error("E_TRANSPORT_PROTOCOL", "Failed to sync approval/profile to Bridge")
    return out


def cmd_bind_approval(client: Any, args: argparse.Namespace) -> dict[str, Any]:
    ctx = _try_load_run_context(args)
    approval: Stage0Approval | None = None
    profile: dict[str, Any] | None = None
    if args.approval_file:
        approval = Stage0Approval.from_dict(json.loads(Path(args.approval_file).read_text(encoding="utf-8")))
    elif ctx is not None:
        approval = ctx.read_approval()
    if args.board_profile:
        profile = load_board_profile(args.board_profile)
    elif ctx is not None:
        profile = ctx.read_board_profile()
    if profile is not None:
        profile = _apply_init_profile_overrides(profile, args)
        if ctx is not None:
            atomic_write_json(ctx.profile_file, profile)
    if approval is None:
        raise HILRuntimeError(
            "E_AUTH_APPROVAL_REQUIRED",
            "No Stage 0 approval found to bind; pass --run-id (initialized with --confirm-all-safety) or --approval-file.",
        )
    res = client.bind_approval(approval, profile)
    if ctx is not None:
        ctx.log_event(
            "approval_bound_to_runtime",
            {
                "ok": bool(res.get("ok")),
                "approval_id": approval.approval_id,
                "board_profile_id": (profile or {}).get("profile_id"),
            },
        )
    return {"ok": bool(res.get("ok")), "bind": res, "approval_id": approval.approval_id, "board_profile_id": (profile or {}).get("profile_id"), "error": res.get("error") if not res.get("ok") else None}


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
    shutdown = client.emergency_stop(
        reason=f"abort:{args.reason}",
        source="runner_abort",
        ch9114f_port=getattr(args, "ch9114f_port", None),
    )
    safe_state = (shutdown.get("safety") or {}).get("safe_state", "UNSAFE_UNKNOWN")
    st = ctx.abort(args.reason, safety_outcome=safe_state)
    return {"ok": True, "state": st, "safety": shutdown.get("safety")}


def cmd_record_build(args: argparse.Namespace) -> dict[str, Any]:
    ctx = RunContext.load(_default_runs_dir(args), args.run_id)
    repo_dir: Path | None = Path(args.repo_dir).expanduser().resolve() if args.repo_dir else None
    if repo_dir is None and ctx.baseline_file.is_file():
        try:
            base = json.loads(ctx.baseline_file.read_text(encoding="utf-8"))
            if base.get("repo_dir"):
                repo_dir = Path(base["repo_dir"]).expanduser().resolve()
        except (OSError, json.JSONDecodeError):
            pass
    log_text = ""
    if getattr(args, "log_file", None):
        log_text = Path(args.log_file).expanduser().read_text(encoding="utf-8", errors="replace")
    rec = record_build_provenance(
        ctx,
        build_cmd=args.build_cmd,
        returncode=args.returncode,
        bin_path=args.bin_path,
        repo_dir=repo_dir,
        toolchain_version=args.toolchain_version,
        programmer=args.programmer,
        elf_path=args.elf_path,
        map_path=args.map_path,
        clean_build=bool(args.clean_build),
        iteration_id=args.iteration_id,
        log_text=log_text,
    )
    return {"ok": bool(rec.get("ok")), "build": rec}


def cmd_report(args: argparse.Namespace) -> dict[str, Any]:
    ctx = RunContext.load(_default_runs_dir(args), args.run_id)
    acc = json.loads(Path(args.acceptance_json).read_text(encoding="utf-8")) if args.acceptance_json else None
    func_changes = list(getattr(args, "functional_change", None) or [])
    notes = list(getattr(args, "note", None) or [])
    rep = generate_final_report(
        ctx,
        final_acceptance=acc,
        functional_changes_summary=func_changes or None,
        notes=notes or None,
    )
    return {"ok": True, **rep}


def cmd_baseline(args: argparse.Namespace) -> dict[str, Any]:
    ctx = RunContext.load(_default_runs_dir(args), args.run_id)
    base = capture_workspace_baseline(Path(args.repo_dir), ctx)
    return {"ok": True, "baseline": base}


def cmd_manifest(args: argparse.Namespace) -> dict[str, Any]:
    ctx = RunContext.load(_default_runs_dir(args), args.run_id)
    mgr = DebugManifestManager(ctx)
    repo_dir = Path(args.repo_dir) if getattr(args, "repo_dir", None) else None
    if args.manifest_action == "list":
        return {"ok": True, "manifest": mgr.load()}
    if args.manifest_action == "add":
        patch_text = getattr(args, "patch", "") or ""
        if not patch_text and getattr(args, "patch_file", None):
            patch_text = Path(args.patch_file).expanduser().read_text(encoding="utf-8", errors="replace")
        entry = mgr.add_entry(
            file_path=args.file_path,
            kind=args.kind,
            purpose=args.purpose,
            patch=patch_text,
            iteration_id=getattr(args, "iteration_id", None),
            expected_removal=args.expected_removal,
            change_class=getattr(args, "change_class", "DEBUG_INSTRUMENTATION"),
            before_hash=getattr(args, "before_hash", None),
            repo_dir=repo_dir,
        )
        return {"ok": True, "entry": entry}
    if args.manifest_action == "clean":
        entry = mgr.mark_cleaned(
            args.entry_id,
            verification_note=args.note,
            repo_dir=repo_dir,
            verify_hash_restored=args.verify_hash,
        )
        return {"ok": True, "entry": entry}
    if args.manifest_action == "audit":
        res = mgr.audit_against_baseline(repo_dir)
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

    ctx = _try_load_run_context(args)
    if args.board_profile:
        profile = load_board_profile(args.board_profile)
    elif ctx is not None:
        profile = ctx.read_board_profile()
    else:
        profile = validate_board_profile(DEFAULT_BOARD_PROFILE)
    mc = dict(profile["measurement_contract"])
    ac = dict(profile["acceptance_contract"])
    eval_mode = str(getattr(args, "eval_mode", "periodic") or "periodic")
    if eval_mode == "steady_dc":
        mc["min_complete_cycles"] = 0
        mc["duration_s"] = min(float(mc.get("duration_s", 5.0)), 3.0)
        ac["target_period_ms"] = None
        ac["max_deep_sleep_ma"] = None
        ac["max_steady_mean_ma"] = getattr(args, "max_steady_mean_ma", None)
    elif getattr(args, "max_steady_mean_ma", None) is not None:
        ac["max_steady_mean_ma"] = float(args.max_steady_mean_ma)
    if getattr(args, "max_peak_ma", None) is not None:
        ac["max_peak_ma"] = float(args.max_peak_ma)
    if getattr(args, "scenario", None):
        mc["scenario"] = args.scenario
    if getattr(args, "post_boot_wait_ms", None) is not None:
        mc["post_boot_settle_ms"] = float(args.post_boot_wait_ms)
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
        acceptance_contract=ac,
        is_simulation=is_sim,
        clean_build_verified=not args.dirty_build,
        debug_manifest_clean=not args.dirty_manifest,
    )
    if ctx is not None:
        ctx.record_evidence(
            "acceptances",
            {
                "capture_json": str(Path(args.capture_json).expanduser().resolve()),
                "eval_mode": eval_mode,
                "verdict": res.get("verdict"),
                "ok": bool(res.get("ok")),
                "metrics": res.get("metrics"),
                "checks": res.get("checks", []),
                "invalid_reasons": res.get("invalid_reasons", []),
                "fail_reasons": res.get("fail_reasons", []),
                "inconclusive_reasons": res.get("inconclusive_reasons", []),
                "simulation_rejected": bool(res.get("simulation_rejected", False)),
            },
        )
        ctx.update_gate("final_acceptance_passed", bool(res.get("ok") and res.get("verdict") == "PASS"))
    return {"ok": res["ok"], "eval_mode": eval_mode, "boot_status": boot, "acceptance": res}


def cmd_run_cycle(client: Any, args: argparse.Namespace) -> dict[str, Any]:
    """Composite single-variant hardware loop: [record-build] -> flash -> [boot-log] -> ppk2-capture -> [ppk2-windows] -> [evaluate]."""
    label = getattr(args, "label", None) or Path(args.bin_path).stem
    steps_completed: list[str] = []
    saved_files: dict[str, str] = {}
    warnings: list[str] = []
    base_ikey = getattr(args, "idempotency_key", None)

    out: dict[str, Any] = {
        "ok": False,
        "label": label,
        "steps_completed": steps_completed,
        "failed_step": None,
        "saved_files": saved_files,
        "warnings": warnings,
    }

    # 1. Optional build provenance recording
    if getattr(args, "build_cmd", None) and getattr(args, "run_id", None):
        bld_ns = argparse.Namespace(
            runs_dir=args.runs_dir,
            run_id=args.run_id,
            build_cmd=args.build_cmd,
            returncode=0,
            bin_path=args.bin_path,
            repo_dir=getattr(args, "repo_dir", None),
            toolchain_version=getattr(args, "toolchain_version", None),
            programmer=getattr(args, "programmer", None),
            elf_path=None,
            map_path=None,
            clean_build=bool(getattr(args, "clean_build", False)),
            iteration_id=getattr(args, "iteration_id", None) or label,
            log_file=None,
        )
        bld_res = cmd_record_build(bld_ns)
        out["build"] = bld_res.get("build")
        if not bld_res.get("ok"):
            out["failed_step"] = "record-build"
            out["error"] = bld_res.get("error") or make_error("E_FIRMWARE_BUILD_FAILED", "record-build failed")
            return out
        out["bin_sha256"] = (bld_res.get("build") or {}).get("bin_sha256")
        steps_completed.append("record-build")

    # 2. Flash
    fl_ns = argparse.Namespace(
        runs_dir=args.runs_dir,
        run_id=args.run_id,
        operation_id=None,
        idempotency_key=f"{base_ikey}:flash" if base_ikey else None,
        lease_id=args.lease_id,
        fencing_token=args.fencing_token,
        resource_group=args.resource_group,
        ch9114f_port=args.ch9114f_port,
        bin_path=args.bin_path,
        port=args.port,
        vdd_mv=args.vdd_mv,
        mode=args.mode,
        ppk_mode=args.ppk_mode,
        ppk_port=args.ppk_port,
        pgm_rate=args.pgm_rate,
        chip=args.chip,
        programmer=args.programmer,
        no_reboot=bool(getattr(args, "no_reboot", False)),
        pwron_pin=args.pwron_pin,
        pwron_active=args.pwron_active,
        pwron_ms=args.pwron_ms,
        reset_pin=args.reset_pin,
        reset_active=args.reset_active,
        reset_ms=args.reset_ms,
        trigger_mode=getattr(args, "trigger_mode", None),
        discharge_ms=args.discharge_ms,
        sync_wait_ms=args.sync_wait_ms,
        pwron_delay_ms=args.pwron_delay_ms,
        timeout=args.flash_timeout,
        remote_name=getattr(args, "remote_name", None),
    )
    fl_res = cmd_flash(client, fl_ns)
    _persist_run_evidence("flash", fl_ns, fl_res)
    out["flash"] = fl_res
    if fl_res.get("warnings"):
        warnings.extend(fl_res["warnings"])
    if fl_res.get("saved_flash_json"):
        saved_files["flash"] = fl_res["saved_flash_json"]
    up = fl_res.get("upload") if isinstance(fl_res.get("upload"), dict) else {}
    if up.get("sha256"):
        out["bin_sha256"] = up["sha256"]
    if not fl_res.get("ok"):
        out["failed_step"] = "flash"
        out["error"] = fl_res.get("error") or make_error("E_FLASH_FAILED", "flash failed in run-cycle")
        return out
    steps_completed.append("flash")

    # 3. Optional cold-boot UART log capture
    if getattr(args, "boot_log", False) or getattr(args, "boot_log_port", None):
        bl_port = getattr(args, "boot_log_port", None) or args.port
        bl_ns = argparse.Namespace(
            runs_dir=args.runs_dir,
            run_id=args.run_id,
            operation_id=None,
            idempotency_key=f"{base_ikey}:boot-log" if base_ikey else None,
            lease_id=args.lease_id,
            fencing_token=args.fencing_token,
            resource_group=args.resource_group,
            ch9114f_port=args.ch9114f_port,
            port=bl_port,
            baud=args.boot_log_baud,
            duration=args.boot_log_duration,
            until=args.boot_log_until,
            save_log=None,
            ppk_mode=args.ppk_mode,
            vdd_mv=args.vdd_mv,
            ppk_port=args.ppk_port,
            boot_mode=args.boot_mode,
            pwron_pin=args.pwron_pin,
            pwron_active=args.pwron_active,
            pwron_ms=args.pwron_ms,
            discharge_ms=args.discharge_ms,
            peek_ready_ms=args.peek_ready_ms,
            pwron_delay_ms=args.pwron_delay_ms,
            skip_power_cycle=False,
        )
        bl_res = cmd_boot_log(client, bl_ns)
        _persist_run_evidence("boot-log", bl_ns, bl_res)
        out["boot_log"] = bl_res
        if bl_res.get("saved_boot_log_json"):
            saved_files["boot_log"] = bl_res["saved_boot_log_json"]
        out["boot_log_lines"] = bl_res.get("lines_captured")
        log_text = bl_res.get("text") or bl_res.get("log_text")
        if not log_text and isinstance(bl_res.get("peek"), dict):
            pk = bl_res["peek"].get("parsed") if isinstance(bl_res["peek"].get("parsed"), dict) else bl_res["peek"]
            log_text = pk.get("text") or pk.get("output") or pk.get("stdout")
        tail = _trim_tail_lines(log_text, max_lines=8, max_chars=800)
        if tail:
            out["boot_log_tail"] = tail
        if not bl_res.get("ok"):
            if getattr(args, "boot_log_best_effort", False):
                warnings.append(f"boot-log failed (best-effort): {(bl_res.get('error') or {}).get('message', 'unknown')}")
            else:
                out["failed_step"] = "boot-log"
                out["error"] = bl_res.get("error") or make_error("E_UART_NO_OUTPUT", "boot-log failed in run-cycle")
                return out
        else:
            steps_completed.append("boot-log")

    # 4. Atomic PPK II capture
    cap_ns = argparse.Namespace(
        runs_dir=args.runs_dir,
        run_id=args.run_id,
        board_profile=args.board_profile,
        operation_id=None,
        idempotency_key=f"{base_ikey}:capture" if base_ikey else None,
        lease_id=args.lease_id,
        fencing_token=args.fencing_token,
        resource_group=args.resource_group,
        ch9114f_port=args.ch9114f_port,
        mode=args.ppk_mode or "source",
        vdd_mv=args.vdd_mv,
        power="on",
        power_on_after_ms=args.power_on_after_ms,
        duration=args.duration,
        steady_cycles=args.steady_cycles,
        target_period_ms=args.target_period_ms,
        cold_boot_overhead_s=args.cold_boot_overhead_s,
        settle_ms=args.settle_ms,
        unverified_logic=bool(args.unverified_logic),
        keep_power=bool(args.keep_power),
        port=args.ppk_port,
        analyze_buckets=args.analyze_buckets,
        boot_mode=args.boot_mode,
        pwron_pin=args.pwron_pin,
        pwron_active=args.pwron_active,
        pwron_ms=args.pwron_ms,
        pwron_delay_ms=args.pwron_delay_ms,
        scenario=args.scenario,
        post_boot_wait_ms=args.post_boot_wait_ms,
        ready_log_pattern=args.ready_log_pattern,
        build_variant=args.build_variant,
    )
    cap_res = cmd_ppk2_capture(client, cap_ns)
    _persist_run_evidence("ppk2-capture", cap_ns, cap_res)
    out["capture"] = cap_res
    if cap_res.get("warnings"):
        warnings.extend(cap_res["warnings"])
    if cap_res.get("saved_capture_json"):
        saved_files["capture"] = cap_res["saved_capture_json"]
    if cap_res.get("simulation"):
        out["simulation"] = True

    cap_parsed = ((cap_res.get("capture") or {}).get("parsed") or {}) if isinstance(cap_res.get("capture"), dict) else {}
    ana_parsed = ((cap_res.get("analyze") or {}).get("parsed") or {}) if isinstance(cap_res.get("analyze"), dict) else {}
    analysis = ana_parsed if isinstance(ana_parsed, dict) and ana_parsed.get("current") else (
        cap_parsed.get("analysis") if isinstance(cap_parsed, dict) else None
    )
    session_dir = cap_parsed.get("session_dir") if isinstance(cap_parsed, dict) else None
    if session_dir:
        out["session_dir"] = session_dir
    if isinstance(cap_res.get("boot_status"), dict):
        bs = cap_res["boot_status"]
        out["boot_status"] = {k: bs.get(k) for k in ("status", "confidence", "reasons") if bs.get(k) is not None}
    cur_sum = _extract_current_summary(analysis)
    if cur_sum:
        out["current"] = cur_sum

    if not cap_res.get("ok"):
        out["failed_step"] = "ppk2-capture"
        out["error"] = cap_res.get("error") or make_error("E_CAPTURE_FAILED", "ppk2-capture failed in run-cycle")
        return out
    steps_completed.append("ppk2-capture")

    # 5. Optional batch window slicing (<0.1s in-process)
    if getattr(args, "windows", None) or getattr(args, "windows_json", None) or getattr(args, "windows_file", None):
        win_ns = argparse.Namespace(
            runs_dir=args.runs_dir,
            run_id=args.run_id,
            operation_id=None,
            idempotency_key=None,
            lease_id=args.lease_id,
            fencing_token=args.fencing_token,
            resource_group=args.resource_group,
            session=session_dir,
            windows=args.windows,
            windows_json=args.windows_json,
            windows_file=args.windows_file,
            time_ref=args.time_ref,
            buckets=args.window_buckets,
            channels=None,
            raw_samples=False,
            max_raw=300,
        )
        win_res = cmd_ppk2_windows(client, win_ns)
        out["windows_raw"] = win_res
        if win_res.get("ok") and isinstance(win_res.get("windows"), list):
            out["windows"] = [_summarize_window_item(w) for w in win_res["windows"] if isinstance(w, dict)]
            steps_completed.append("ppk2-windows")
        else:
            out["failed_step"] = "ppk2-windows"
            out["error"] = win_res.get("error") or make_error("E_CAPTURE_FAILED", "ppk2-windows failed in run-cycle")
            return out

    # 6. Optional acceptance evaluation
    if getattr(args, "evaluate", False):
        cap_json_path = saved_files.get("capture")
        tmp_cap_path: Path | None = None
        if not cap_json_path:
            tmp_cap_path = Path(os.environ.get("TEMP") or "/tmp") / f"bes_hil_cycle_{uuid.uuid4().hex[:8]}.json"
            atomic_write_json(tmp_cap_path, cap_res)
            cap_json_path = str(tmp_cap_path)
        try:
            ev_ns = argparse.Namespace(
                runs_dir=args.runs_dir,
                run_id=args.run_id,
                board_profile=args.board_profile,
                capture_json=cap_json_path,
                dirty_build=bool(args.dirty_build),
                dirty_manifest=bool(args.dirty_manifest),
                scenario=args.scenario,
                post_boot_wait_ms=args.post_boot_wait_ms,
                steady_state_start_ms=args.steady_state_start_ms,
                no_auto_skip_cold_boot=bool(args.no_auto_skip_cold_boot),
                eval_mode=args.eval_mode,
                max_steady_mean_ma=args.max_steady_mean_ma,
                max_peak_ma=args.max_peak_ma,
            )
            ev_res = cmd_evaluate(ev_ns)
        finally:
            if tmp_cap_path is not None:
                try:
                    tmp_cap_path.unlink(missing_ok=True)
                except OSError:
                    pass
        out["evaluate"] = ev_res
        acc = ev_res.get("acceptance") if isinstance(ev_res.get("acceptance"), dict) else {}
        out["verdict"] = acc.get("verdict")
        out["eval_mode"] = ev_res.get("eval_mode")
        m = acc.get("metrics") if isinstance(acc.get("metrics"), dict) else {}
        out["eval_metrics"] = {
            k: m[k]
            for k in ("steady_mean_ma", "mean_ma", "median_ma", "min_ma", "deep_sleep_ma", "active_ma", "max_ma", "cycle_period_ms", "window_duration_ms")
            if k in m and m[k] is not None
        }
        steps_completed.append("evaluate")
        if not ev_res.get("ok"):
            out["failed_step"] = "evaluate"
            out["ok"] = False
            return out

    out["ok"] = True
    return out


def _parse_variants_spec(
    variants_csv: str | None = None,
    variants_json: str | None = None,
    variants_file: str | None = None,
) -> list[dict[str, Any]]:
    """Parse variant specs for `run-matrix` from CSV (`label=bin_path[|build_cmd],...`), JSON, or file."""
    if variants_file:
        data = json.loads(Path(variants_file).expanduser().read_text(encoding="utf-8"))
        if not isinstance(data, list) or not data:
            raise HILRuntimeError("E_AUTH_POLICY_DENIED", "--variants-file must contain a non-empty JSON array")
        return [dict(item) for item in data if isinstance(item, dict)]
    if variants_json:
        data = json.loads(variants_json)
        if not isinstance(data, list) or not data:
            raise HILRuntimeError("E_AUTH_POLICY_DENIED", "--variants-json must be a non-empty JSON array")
        return [dict(item) for item in data if isinstance(item, dict)]
    if variants_csv:
        items: list[dict[str, Any]] = []
        for token in str(variants_csv).split(","):
            tok = token.strip()
            if not tok:
                continue
            build_cmd: str | None = None
            if "|" in tok:
                tok, build_cmd = tok.split("|", 1)
                tok = tok.strip()
                build_cmd = build_cmd.strip() or None
            if "=" in tok:
                label, bin_path = tok.split("=", 1)
                label = label.strip()
                bin_path = bin_path.strip()
            else:
                bin_path = tok
                label = Path(bin_path).stem
            if not bin_path:
                raise HILRuntimeError("E_AUTH_POLICY_DENIED", f"Empty bin_path in --variants token: {token!r}")
            entry: dict[str, Any] = {"label": label or Path(bin_path).stem, "bin_path": bin_path}
            if build_cmd:
                entry["build_cmd"] = build_cmd
            items.append(entry)
        return items
    return []


def cmd_prepare(client: Any, args: argparse.Namespace) -> dict[str, Any]:
    """One-shot Stage 0-1 bootstrap: doctor -> init (+ optional sync-bridge) -> lease acquire -> [baseline] -> stage 1."""
    steps_completed: list[str] = []
    warnings: list[str] = []
    out: dict[str, Any] = {
        "ok": False,
        "steps_completed": steps_completed,
        "failed_step": None,
        "warnings": warnings,
    }

    # 1. Non-invasive doctor probe
    doc_ns = argparse.Namespace(
        include_i2c=bool(getattr(args, "include_i2c", False)),
        ch9114f_port=getattr(args, "ch9114f_port", None),
    )
    doc = cmd_doctor(client, doc_ns)
    out["doctor"] = doc
    if doc.get("warnings"):
        warnings.extend(doc["warnings"])

    checks = doc.get("checks") if isinstance(doc.get("checks"), dict) else {}
    ports_parsed = ((checks.get("bes-download:ports") or {}).get("parsed") or {}) if isinstance(checks.get("bes-download:ports"), dict) else {}
    raw_ports = ports_parsed.get("ports") if isinstance(ports_parsed, dict) else []
    ports_compact: list[str] = []
    if isinstance(raw_ports, list):
        for p in raw_ports:
            ports_compact.append(str(p.get("device") or p.get("port") or p) if isinstance(p, dict) else str(p))
    ppk_parsed = ((checks.get("ppk2-debug:list") or {}).get("parsed") or {}) if isinstance(checks.get("ppk2-debug:list"), dict) else {}
    ppk_devs = ppk_parsed.get("devices") if isinstance(ppk_parsed, dict) else []
    out["ports"] = ports_compact
    out["ppk2_count"] = len(ppk_devs) if isinstance(ppk_devs, list) else 0
    if isinstance(ppk_devs, list) and ppk_devs and isinstance(ppk_devs[0], dict):
        out["ppk2_serial"] = ppk_devs[0].get("serial") or ppk_devs[0].get("serial_number")
    out["ch9114f_auto_detected"] = bool(doc.get("ch9114f_auto_detected"))
    out["ch9114f_port_required"] = bool(doc.get("ch9114f_port_required"))
    if doc.get("action_required"):
        out["action_required"] = doc["action_required"]

    if not doc.get("ok") or doc.get("ch9114f_port_required"):
        out["failed_step"] = "doctor"
        out["error"] = doc.get("error") or make_error(
            "E_DEVICE_NOT_FOUND",
            doc.get("action_required") or "Pre-flight doctor check failed before init",
        )
        return out
    steps_completed.append("doctor")

    # 2. Init persistent RunContext (+ bind approval/profile to Bridge/runtime when requested)
    init_client = client if getattr(args, "sync_bridge", False) else None
    init_res = cmd_init(args, client=init_client)
    out["init"] = init_res
    if not init_res.get("ok"):
        out["failed_step"] = "init"
        out["error"] = init_res.get("error") or make_error("E_AUTH_APPROVAL_REQUIRED", "init failed in prepare")
        return out
    rid = init_res["run_id"]
    args.run_id = rid
    out["run_id"] = rid
    out["run_dir"] = init_res.get("run_dir")
    if "bridge_synced" in init_res:
        out["bridge_synced"] = bool(init_res["bridge_synced"])
    steps_completed.append("init")

    # Persist doctor gate/capabilities into newly created RunContext
    _persist_run_evidence("doctor", args, doc)

    # 3. Lease acquire (only when safety confirmations are bound unless --skip-lease)
    if not getattr(args, "skip_lease", False) and (getattr(args, "confirm_all_safety", False) or getattr(args, "approval_file", None)):
        lease_res = client.lease_acquire(
            {
                "resource_group": args.resource_group,
                "run_id": rid,
                "ttl_s": float(getattr(args, "ttl_s", 600.0)),
            }
        )
        out["lease"] = lease_res
        lease_ns = argparse.Namespace(runs_dir=args.runs_dir, run_id=rid, lease_action="acquire")
        _persist_run_evidence("lease", lease_ns, lease_res)
        if not lease_res.get("ok"):
            out["failed_step"] = "lease"
            out["error"] = lease_res.get("error") or make_error("E_DEVICE_LEASE_BUSY", "Failed to acquire hardware lease")
            return out
        lobj = lease_res.get("lease") if isinstance(lease_res.get("lease"), dict) else {}
        out["lease_id"] = lobj.get("lease_id")
        out["fencing_token"] = lobj.get("fencing_token")
        steps_completed.append("lease-acquire")

    # 4. Optional workspace baseline capture
    if getattr(args, "repo_dir", None):
        ctx = RunContext.load(_default_runs_dir(args), rid)
        base = capture_workspace_baseline(Path(args.repo_dir), ctx)
        dirty = base.get("dirty_files") if isinstance(base.get("dirty_files"), list) else []
        out["baseline"] = {
            "repo_dir": base.get("repo_dir"),
            "branch": base.get("branch"),
            "head_commit": base.get("head_commit"),
            "dirty_count": len(dirty),
        }
        steps_completed.append("baseline")

    # 5. Advance STAGE_0_INTAKE -> STAGE_1_PREPARE_AND_EDIT when Stage 0 approval is bound
    ctx = RunContext.load(_default_runs_dir(args), rid)
    st = ctx.read_state()
    if st.get("stage") == "STAGE_0_INTAKE" and (getattr(args, "confirm_all_safety", False) or getattr(args, "approval_file", None)):
        st = ctx.transition("STAGE_1_PREPARE_AND_EDIT", step="prepared_via_one_shot")
        steps_completed.append("stage-1")
    out["stage"] = st.get("stage")
    out["ok"] = True
    return out


def cmd_run_matrix(client: Any, args: argparse.Namespace) -> dict[str, Any]:
    """Run N firmware variants sequentially in one invocation and return a compact comparison table."""
    variants = _parse_variants_spec(
        variants_csv=getattr(args, "variants", None),
        variants_json=getattr(args, "variants_json", None),
        variants_file=getattr(args, "variants_file", None),
    )
    if not variants:
        raise HILRuntimeError("E_AUTH_POLICY_DENIED", "Specify at least one variant via --variants, --variants-json, or --variants-file")

    # Auto-inherit active lease from RunContext if omitted on CLI
    lease_id = args.lease_id
    fencing_token = args.fencing_token
    if (not lease_id or fencing_token is None) and args.run_id:
        ctx = _try_load_run_context(args)
        if ctx is not None:
            linfo = (ctx.read_state() or {}).get("lease")
            if isinstance(linfo, dict):
                lease_id = lease_id or linfo.get("lease_id")
                if fencing_token is None and linfo.get("fencing_token") is not None:
                    fencing_token = int(linfo["fencing_token"])

    rows: list[dict[str, Any]] = []
    details: list[dict[str, Any]] = []
    warnings: list[str] = []
    passed = 0
    failed = 0
    stopped_early = False
    base_ikey = getattr(args, "idempotency_key", None)
    stop_on_error = not bool(getattr(args, "continue_on_error", False))

    for idx, item in enumerate(variants):
        label = str(item.get("label") or Path(str(item.get("bin_path") or f"v{idx}")).stem)
        bin_path = str(item.get("bin_path") or "").strip()
        if not bin_path:
            raise HILRuntimeError("E_AUTH_POLICY_DENIED", f"Variant #{idx} ({label}) missing 'bin_path'")

        want_boot_log = bool(item.get("boot_log")) if "boot_log" in item else (
            bool(args.boot_log) or (bool(getattr(args, "boot_log_first_only", False)) and idx == 0)
        )
        v_ns = argparse.Namespace(
            runs_dir=args.runs_dir,
            run_id=args.run_id,
            board_profile=args.board_profile,
            operation_id=None,
            idempotency_key=f"{base_ikey}:{label}" if base_ikey else None,
            lease_id=lease_id,
            fencing_token=fencing_token,
            resource_group=args.resource_group,
            ch9114f_port=args.ch9114f_port,
            bin_path=bin_path,
            port=args.port,
            label=label,
            build_cmd=item.get("build_cmd") or getattr(args, "build_cmd", None),
            repo_dir=getattr(args, "repo_dir", None),
            toolchain_version=getattr(args, "toolchain_version", None),
            clean_build=bool(item.get("clean_build", getattr(args, "clean_build", False))),
            iteration_id=label,
            vdd_mv=args.vdd_mv,
            mode=args.mode,
            boot_mode=args.boot_mode,
            ppk_mode=args.ppk_mode,
            ppk_port=args.ppk_port,
            pgm_rate=args.pgm_rate,
            chip=args.chip,
            programmer=args.programmer,
            no_reboot=bool(args.no_reboot),
            pwron_pin=args.pwron_pin,
            pwron_active=args.pwron_active,
            pwron_ms=args.pwron_ms,
            pwron_delay_ms=args.pwron_delay_ms,
            reset_pin=args.reset_pin,
            reset_active=args.reset_active,
            reset_ms=args.reset_ms,
            trigger_mode=args.trigger_mode,
            discharge_ms=args.discharge_ms,
            sync_wait_ms=args.sync_wait_ms,
            flash_timeout=args.flash_timeout,
            remote_name=None,
            boot_log=want_boot_log,
            boot_log_port=item.get("boot_log_port") or (args.boot_log_port if want_boot_log else None),
            boot_log_baud=args.boot_log_baud,
            boot_log_duration=float(item.get("boot_log_duration", args.boot_log_duration)),
            boot_log_until=item.get("boot_log_until", args.boot_log_until),
            boot_log_best_effort=bool(args.boot_log_best_effort),
            peek_ready_ms=args.peek_ready_ms,
            power_on_after_ms=args.power_on_after_ms,
            duration=float(item["duration"]) if item.get("duration") is not None else args.duration,
            steady_cycles=item.get("steady_cycles", args.steady_cycles),
            target_period_ms=item.get("target_period_ms", args.target_period_ms),
            cold_boot_overhead_s=args.cold_boot_overhead_s,
            settle_ms=args.settle_ms,
            unverified_logic=bool(args.unverified_logic),
            keep_power=False,
            analyze_buckets=args.analyze_buckets,
            scenario=item.get("scenario") or args.scenario,
            post_boot_wait_ms=item.get("post_boot_wait_ms", args.post_boot_wait_ms),
            ready_log_pattern=item.get("ready_log_pattern", args.ready_log_pattern),
            build_variant=args.build_variant,
            windows=item.get("windows") if item.get("windows") is not None else args.windows,
            windows_json=None,
            windows_file=None,
            window_buckets=args.window_buckets,
            time_ref=args.time_ref,
            evaluate=bool(item.get("evaluate", args.evaluate)),
            eval_mode=item.get("eval_mode") or args.eval_mode,
            steady_state_start_ms=args.steady_state_start_ms,
            no_auto_skip_cold_boot=bool(args.no_auto_skip_cold_boot),
            max_steady_mean_ma=item.get("max_steady_mean_ma", args.max_steady_mean_ma),
            max_peak_ma=item.get("max_peak_ma", args.max_peak_ma),
            dirty_build=bool(args.dirty_build),
            dirty_manifest=bool(args.dirty_manifest),
        )
        cyc = cmd_run_cycle(client, v_ns)
        details.append(cyc)

        cur = cyc.get("current") if isinstance(cyc.get("current"), dict) else {}
        bs = cyc.get("boot_status") if isinstance(cyc.get("boot_status"), dict) else {}
        row: dict[str, Any] = {
            "label": label,
            "ok": bool(cyc.get("ok")),
            "bin_sha256": (str(cyc.get("bin_sha256"))[:12] if cyc.get("bin_sha256") else None),
            "boot_status": bs.get("status"),
        }
        for mk in ("mean_ma", "median_ma", "min_ma", "max_ma"):
            if mk in cur and cur[mk] is not None:
                row[mk] = cur[mk]
        if isinstance(cyc.get("windows"), list) and cyc["windows"]:
            win_map: dict[str, Any] = {}
            for w in cyc["windows"]:
                wl = str(w.get("label") or f"{w.get('start_ms')}:{w.get('end_ms')}")
                win_map[wl] = {
                    k: w[k]
                    for k in ("mean_ma", "median_ma", "p5_ma", "p95_ma", "min_ma", "max_ma")
                    if k in w and w[k] is not None
                }
            row["windows"] = win_map
        if cyc.get("verdict"):
            row["verdict"] = cyc["verdict"]
        if cyc.get("boot_log_lines") is not None:
            row["boot_log_lines"] = cyc["boot_log_lines"]
        if not cyc.get("ok"):
            failed += 1
            row["failed_step"] = cyc.get("failed_step")
            err = cyc.get("error") if isinstance(cyc.get("error"), dict) else {}
            if err.get("code"):
                row["error_code"] = err["code"]
            if err.get("message"):
                row["error_message"] = str(err["message"])[:180]
        else:
            passed += 1
        rows.append(row)

        if not cyc.get("ok") and stop_on_error:
            stopped_early = True
            break

    overall_ok = (failed == 0)
    out: dict[str, Any] = {
        "ok": overall_ok,
        "total_count": len(variants),
        "passed_count": passed,
        "failed_count": failed,
        "stopped_early": stopped_early,
        "rows": rows,
        "variants": details,
        "warnings": warnings,
    }
    if any(isinstance(d, dict) and d.get("simulation") for d in details):
        out["simulation"] = True
    if not overall_ok:
        first_fail = next((d for d in details if not d.get("ok")), {})
        out["error"] = first_fail.get("error") or make_error("E_CAPTURE_FAILED", f"run-matrix had {failed} failed variant(s)")
    return out


def cmd_finalize(client: Any, args: argparse.Namespace) -> dict[str, Any]:
    """One-shot Stage 5/6 closeout: [manifest clean] -> manifest audit -> power off -> [GPIO Hi-Z] -> lease release -> stage -> report."""
    if not args.run_id:
        raise HILRuntimeError("E_WORKSPACE_STATE_INVALID", "finalize requires --run-id")
    ctx = RunContext.load(_default_runs_dir(args), args.run_id)
    mgr = DebugManifestManager(ctx)
    repo_dir = Path(args.repo_dir) if getattr(args, "repo_dir", None) else None

    steps_completed: list[str] = []
    warnings: list[str] = []
    failed_step: str | None = None
    first_error: dict[str, Any] | None = None

    # 1. Optional manifest clean entries
    for entry_id in list(getattr(args, "clean_entry", None) or []):
        mgr.mark_cleaned(
            entry_id,
            verification_note=getattr(args, "clean_note", "verified cleaned"),
            repo_dir=repo_dir,
            verify_hash_restored=not bool(getattr(args, "no_verify_hash", False)),
        )
        steps_completed.append(f"manifest-clean:{entry_id}")

    # 2. Manifest audit (never skip safe power-off/lease-release even if audit fails!)
    audit = mgr.audit_against_baseline(repo_dir)
    manifest_clean = bool(audit.get("clean"))
    steps_completed.append("manifest-audit")
    if not manifest_clean:
        failed_step = "manifest-audit"
        first_error = make_error("E_WORKSPACE_STATE_INVALID", "Debug manifest is not clean; remove remaining temporary debug edits")

    # 3. Safe Vsys power off (ALWAYS execute for hardware safety)
    pow_ns = argparse.Namespace(
        runs_dir=args.runs_dir,
        run_id=args.run_id,
        operation_id=None,
        idempotency_key=None,
        lease_id=args.lease_id,
        fencing_token=args.fencing_token,
        resource_group=args.resource_group,
        ch9114f_port=args.ch9114f_port,
        state="off",
        mode=args.ppk_mode or "source",
        vdd_mv=args.vdd_mv,
        port=args.ppk_port,
        boot_mode="vsys-pwron",
        pwron_pin=None,
        pwron_active=None,
        pwron_ms=None,
        pwron_delay_ms=None,
        post_boot_wait_ms=None,
    )
    pow_res = cmd_power(client, pow_ns)
    _persist_run_evidence("power", pow_ns, pow_res)
    if pow_res.get("ok"):
        steps_completed.append("power-off")
    elif failed_step is None:
        failed_step = "power-off"
        first_error = pow_res.get("error") or make_error("E_POWER_CONTROL_FAILED", "Safe Vsys power-off failed")

    # 4. Optional GPIO Hi-Z release
    hiz_pins = [p.strip() for p in str(getattr(args, "hiz_pins", "") or "").split(",") if p.strip()]
    if hiz_pins:
        for pin in hiz_pins:
            g_args = ["set", pin, "hiz"]
            if args.ch9114f_port:
                g_args.extend(["--port", args.ch9114f_port])
            g_res = client.run("ch9114f-gpio", g_args, timeout=20.0, **_op_kwargs(args))
            g_ns = argparse.Namespace(runs_dir=args.runs_dir, run_id=args.run_id, skill="ch9114f-gpio")
            _persist_run_evidence("run", g_ns, g_res)
            if g_res.get("ok"):
                steps_completed.append(f"gpio-hiz:{pin}")
            else:
                warnings.append(f"GPIO Hi-Z release failed for {pin}")

    # 5. Lease release (auto-inherits lease_id & fencing_token from RunContext if omitted)
    st_now = ctx.read_state()
    linfo = st_now.get("lease") if isinstance(st_now.get("lease"), dict) else {}
    lease_id = args.lease_id or linfo.get("lease_id")
    fencing_token = args.fencing_token if args.fencing_token is not None else linfo.get("fencing_token")
    lease_res: dict[str, Any] | None = None
    if lease_id:
        lease_res = client.lease_release(
            {
                "resource_group": args.resource_group,
                "lease_id": lease_id,
                "fencing_token": fencing_token,
                "force": bool(getattr(args, "force_release", False)),
            }
        )
        l_ns = argparse.Namespace(runs_dir=args.runs_dir, run_id=args.run_id, lease_action="release")
        _persist_run_evidence("lease", l_ns, lease_res)
        if lease_res.get("ok"):
            steps_completed.append("lease-release")
        else:
            warnings.append(f"Lease release warning: {(lease_res.get('error') or {}).get('message', 'failed')}")

    # 6. Best-effort legal stage progression toward COMPLETED
    if not getattr(args, "no_advance_stage", False):
        cur_stage = ctx.read_state().get("stage")
        chain = ["STAGE_5_CLEANUP", "STAGE_6_FINAL_ACCEPTANCE", "COMPLETED"]
        for target_stage in chain:
            cur_stage = ctx.read_state().get("stage")
            if cur_stage == target_stage:
                continue
            try:
                ctx.transition(target_stage, step="finalize")
                steps_completed.append(f"stage:{target_stage}")
            except HILRuntimeError as exc:
                if getattr(args, "strict_stage", False) and failed_step is None:
                    failed_step = f"stage:{target_stage}"
                    first_error = exc.error_dict
                else:
                    warnings.append(f"Skipped stage transition to {target_stage}: {exc.error_dict.get('message')}")
                break

    # 7. Generate 33-field final report
    acc = json.loads(Path(args.acceptance_json).read_text(encoding="utf-8")) if getattr(args, "acceptance_json", None) else None
    rep = generate_final_report(
        ctx,
        final_acceptance=acc,
        functional_changes_summary=list(getattr(args, "functional_change", None) or []) or None,
        notes=list(getattr(args, "note", None) or []) or None,
    )
    steps_completed.append("report")
    final_st = ctx.read_state()
    rep_data = rep.get("report") if isinstance(rep.get("report"), dict) else {}
    fs = final_st.get("final_safety") if isinstance(final_st.get("final_safety"), dict) else {}

    out: dict[str, Any] = {
        "ok": failed_step is None,
        "steps_completed": steps_completed,
        "failed_step": failed_step,
        "manifest_clean": manifest_clean,
        "audit": audit,
        "power_off": pow_res,
        "lease_release": lease_res,
        "stage": final_st.get("stage"),
        "vsys_state": fs.get("vsys_state", rep_data.get("28_final_vsys_state")),
        "gpio_state": fs.get("gpio_state", rep_data.get("29_final_pwron_reset_state")),
        "lease_released": fs.get("lease_released", rep_data.get("31_hardware_lease_release")),
        "report_json": rep.get("report_json"),
        "report_md": rep.get("report_md"),
        "13_final_firmware_sha256": rep_data.get("13_final_firmware_sha256"),
        "19_mean_current_ma": rep_data.get("19_mean_current_ma"),
        "33_final_verdict": rep_data.get("33_final_verdict"),
        "report": rep_data,
        "warnings": warnings,
    }
    if first_error is not None:
        out["error"] = first_error
    return out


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


def _env_truthy(name: str) -> bool:
    val = (os.environ.get(name) or "").strip().lower()
    return val in ("1", "true", "yes", "on")


def _apply_common_defaults(args: argparse.Namespace) -> argparse.Namespace:
    """Apply defaults for shared options (kept as argparse.SUPPRESS on common parent so
    both `<runner> --run-id X <cmd>` and `<runner> <cmd> --run-id X` work identically)."""
    defaults: dict[str, Any] = {
        "runs_dir": None,
        "board_profile": None,
        "ch9114f_port": os.environ.get("BES_HIL_CH9114F_PORT"),
        "approval_file": None,
        "run_id": None,
        "operation_id": None,
        "idempotency_key": None,
        "lease_id": None,
        "fencing_token": None,
        "resource_group": "default_bench",
        "compact": False,
        "summary": _env_truthy("BES_HIL_SUMMARY"),
        "full": False,
    }
    for key, val in defaults.items():
        if not hasattr(args, key):
            setattr(args, key, val)
    if getattr(args, "full", False):
        args.summary = False
    return args


class _HILArgumentParser(argparse.ArgumentParser):
    """ArgumentParser with allow_abbrev=False and automatic common-option default population."""

    def parse_args(self, args: Any = None, namespace: Any = None) -> argparse.Namespace:  # type: ignore[override]
        ns = super().parse_args(args, namespace)
        return _apply_common_defaults(ns)


def build_parser() -> argparse.ArgumentParser:
    # Shared runner options accepted BOTH before and after any subcommand!
    # Uses default=argparse.SUPPRESS so subparsers never overwrite root-level values.
    common = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    common.add_argument("--runs-dir", default=argparse.SUPPRESS, help="Directory for persistent run evidence folders")
    common.add_argument("--board-profile", default=argparse.SUPPRESS, help="Board profile JSON path")
    common.add_argument(
        "--ch9114f-port",
        default=argparse.SUPPRESS,
        help="Explicit CH9114F COM port (e.g. COM6) when auto-detect fails under VDI serial-port passthrough (or set BES_HIL_CH9114F_PORT)",
    )
    common.add_argument("--approval-file", default=argparse.SUPPRESS, help="Stage 0 approval JSON path")
    common.add_argument("--run-id", default=argparse.SUPPRESS, help="Persistent HIL run ID")
    common.add_argument("--operation-id", default=argparse.SUPPRESS, help="Explicit operation ID")
    common.add_argument("--idempotency-key", default=argparse.SUPPRESS, help="Idempotency key for side-effecting ops")
    common.add_argument("--lease-id", default=argparse.SUPPRESS, help="Active hardware lease ID")
    common.add_argument("--fencing-token", type=int, default=argparse.SUPPRESS, help="Monotonic lease fencing token")
    common.add_argument("--resource-group", default=argparse.SUPPRESS, help="Hardware resource group")
    common.add_argument("--compact", action="store_true", default=argparse.SUPPRESS, help="Compact single-line JSON output")
    common.add_argument(
        "--summary",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit concise flat single-line JSON summary (full artifacts still saved to disk; or set BES_HIL_SUMMARY=1)",
    )
    common.add_argument(
        "--full",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Force full v2.0 JSON envelope output (overrides BES_HIL_SUMMARY=1)",
    )

    parser = _HILArgumentParser(
        description="Unified HIL Runner CLI for bes-hil-loop (Local Windows/Samba, Remote Bridge & Mock)",
        parents=[common],
        allow_abbrev=False,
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

    sub = parser.add_subparsers(
        dest="command",
        required=True,
        metavar="{prepare,run-matrix,finalize,run-cycle,doctor,capabilities,upload,run,flash,power,boot-log,serial-peek,ppk2-capture,ppk2-window,ppk2-windows,init,bind-approval,status,stage,resume,abort,record-build,report,baseline,manifest,evaluate,lease,op-status,heartbeat,emergency-stop}",
    )

    def _add_sub(name: str, **kwargs: Any) -> argparse.ArgumentParser:
        kwargs.setdefault("parents", [common])
        kwargs.setdefault("allow_abbrev", False)
        return sub.add_parser(name, **kwargs)

    # Original commands (100% backward compatible, now accepting common flags before OR after subcommand)
    p_doc = _add_sub("doctor", help="Non-invasive check of connectivity and all Windows hardware skills")
    p_doc.add_argument("--include-i2c", action="store_true")

    _add_sub("capabilities", help="Non-invasive hardware & skill capability discovery")

    p_up = _add_sub("upload", help="Stage a firmware .bin with artifact_id and SHA-256")
    p_up.add_argument("bin_path")
    p_up.add_argument("--remote-name", default=None)

    p_run = _add_sub("run", help="Run any policy-allowlisted Windows hardware skill CLI")
    p_run.add_argument("skill", choices=("bes-download", "ch9114f-gpio", "ppk2-debug", "bes-chip-debug", "i2c-reg"))
    p_run.add_argument("--timeout", type=float, default=120.0)
    p_run.add_argument("skill_args", nargs=argparse.REMAINDER)

    p_fl = _add_sub("flash", help="Inspect .bin, verify SHA-256, and flash with Vsys/PWRON/RESET handshake")
    p_fl.add_argument("bin_path")
    p_fl.add_argument("--port", "-p", required=True)
    p_fl.add_argument("--vdd-mv", type=int, default=None)
    p_fl.add_argument("--mode", choices=("vsys-pwron", "vsys-pwron-hold", "ch9114f", "direct"), default=None)
    p_fl.add_argument("--ppk-mode", choices=("source", "ammeter"), default=None)
    p_fl.add_argument("--ppk-port", default=None)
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

    p_pow = _add_sub("power", help="Control PPK II DUT Vsys power on/off (+ optional 100 ms PWRON boot)")
    p_pow.add_argument("--state", choices=("on", "off"), required=True)
    p_pow.add_argument("--mode", choices=("source", "ammeter"), default=None)
    p_pow.add_argument("--vdd-mv", type=int, default=None)
    p_pow.add_argument("--port", default=None)
    p_pow.add_argument("--boot-mode", choices=("vsys-pwron", "vsys-pwron-hold"), default="vsys-pwron")
    p_pow.add_argument("--pwron-pin", default=None)
    p_pow.add_argument("--pwron-active", choices=("low", "high"), default=None)
    p_pow.add_argument("--pwron-ms", type=int, default=None)
    p_pow.add_argument("--pwron-delay-ms", type=int, default=None)
    p_pow.add_argument("--post-boot-wait-ms", type=float, default=None, help="Post-boot settle wait in ms after PWRON release (e.g. 500 for noapp_test, >=1000 for ibrt)")

    p_bl = _add_sub("boot-log", help="Atomic cold-boot UART log capture (serial-peek + Vsys + PWRON inside _hw_lock)")
    p_bl.add_argument("--port", "-p", required=True, help="Confirmed LOG_COM port (shared DL_COM with DEBUG_PORT=1 or dedicated COMy)")
    p_bl.add_argument("--baud", type=int, default=None)
    p_bl.add_argument("--duration", type=float, default=4.0)
    p_bl.add_argument("--until", default=None)
    p_bl.add_argument("--save-log", default=None)
    p_bl.add_argument("--ppk-mode", choices=("source", "ammeter"), default=None)
    p_bl.add_argument("--vdd-mv", type=int, default=None)
    p_bl.add_argument("--ppk-port", default=None)
    p_bl.add_argument("--boot-mode", choices=("vsys-pwron", "vsys-pwron-hold", "power-only"), default="vsys-pwron")
    p_bl.add_argument("--pwron-pin", default=None)
    p_bl.add_argument("--pwron-active", choices=("low", "high"), default=None)
    p_bl.add_argument("--pwron-ms", type=int, default=None)
    p_bl.add_argument("--discharge-ms", type=int, default=800)
    p_bl.add_argument("--peek-ready-ms", type=int, default=600)
    p_bl.add_argument("--pwron-delay-ms", type=int, default=None)
    p_bl.add_argument("--skip-power-cycle", action="store_true")

    p_sp = _add_sub("serial-peek", help="Capture UART boot/debug logs on confirmed LOG_COM")
    p_sp.add_argument("--port", "-p", required=True)
    p_sp.add_argument("--baud", type=int, default=921600)
    p_sp.add_argument("--duration", type=float, default=3.5)
    p_sp.add_argument("--until", default=None)
    p_sp.add_argument("--save-log", default=None)

    p_cap = _add_sub("ppk2-capture", help="Capture PPK II waveform (+ atomic PWRON + boot classification)")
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
    p_cap.add_argument("--analyze-buckets", type=int, default=0)
    p_cap.add_argument("--boot-mode", choices=("vsys-pwron", "vsys-pwron-hold"), default="vsys-pwron")
    p_cap.add_argument("--pwron-pin", default=None)
    p_cap.add_argument("--pwron-active", choices=("low", "high"), default=None)
    p_cap.add_argument("--pwron-ms", type=int, default=None)
    p_cap.add_argument("--pwron-delay-ms", type=int, default=None)
    p_cap.add_argument("--scenario", choices=("noapp_test", "ibrt", "complex"), default=None, help="Power test scenario (noapp_test: >=500ms post-boot settle; ibrt/complex: default >=1000ms)")
    p_cap.add_argument("--post-boot-wait-ms", type=float, default=None, help="Minimum post-boot settle wait in ms before steady-state power measurement")
    p_cap.add_argument("--ready-log-pattern", default=None, help="Optional UART log readiness marker for ibrt/complex scenarios")
    p_cap.add_argument("--build-variant", choices=("debug", "release"), default="release")

    p_win = _add_sub("ppk2-window", help="Inspect one (or batch via --windows) time slice from a PPK II capture")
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
    p_win.add_argument("--percentiles", action="store_true", help="Include p5/p25/median/p75/p95/p99 percentiles in single-window output")

    p_wins = _add_sub("ppk2-windows", help="Batch-query multiple PPK II time windows in a single call (<0.1s in-process, includes percentiles)")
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
    p_init = _add_sub("init", help="Initialize a persistent Stage 0-6 HIL Run Context")
    p_init.add_argument("--goal", required=True)
    p_init.add_argument("--baseline-mode", choices=("skip", "use_existing", "measure_before_change", "compare_known_good"), default="skip")
    p_init.add_argument("--budget-file", default=None)
    p_init.add_argument("--confirm-all-safety", action="store_true", help="Bind all 3 Stage 0 hardware safety confirmations")
    p_init.add_argument("--download-com", default=None, help="Override board profile uart.download_com (e.g. COM4)")
    p_init.add_argument("--log-mode", choices=("none", "shared_download", "dedicated"), default=None, help="Override board profile uart.log_mode")
    p_init.add_argument("--log-com", default=None, help="Override board profile uart.log_com (defaults to download_com when shared_download)")
    p_init.add_argument("--log-debug-port", type=int, default=None, help="Override board profile uart.log_debug_port (defaults to 1 when shared_download)")
    p_init.add_argument("--sync-bridge", action="store_true", help="Immediately push approval & board profile to Windows Lab Bridge (/approval)")

    p_bind = _add_sub("bind-approval", help="Push run approval & board profile to Windows Lab Bridge / active runtime")
    p_bind.add_argument("--download-com", default=None, help="Optional uart.download_com override before binding")
    p_bind.add_argument("--log-mode", choices=("none", "shared_download", "dedicated"), default=None, help="Optional uart.log_mode override before binding")
    p_bind.add_argument("--log-com", default=None, help="Optional uart.log_com override before binding")
    p_bind.add_argument("--log-debug-port", type=int, default=None, help="Optional uart.log_debug_port override before binding")

    _add_sub("status", help="Inspect persistent run state, gates, and budget")

    p_stg = _add_sub("stage", help="Execute a gated stage transition")
    p_stg.add_argument("--to", required=True)
    p_stg.add_argument("--step", default="")

    _add_sub("resume", help="Re-verify hardware, lease, approval TTL & pending ops before resuming")

    p_ab = _add_sub("abort", help="Emergency-stop hardware and mark run ABORTED")
    p_ab.add_argument("--reason", default="operator_abort")

    p_bld = _add_sub("record-build", help="Record Stage 2/6 firmware build provenance into RunContext evidence chain")
    p_bld.add_argument("--build-cmd", required=True)
    p_bld.add_argument("--returncode", type=int, default=0)
    p_bld.add_argument("--bin-path", default=None)
    p_bld.add_argument("--repo-dir", default=None, help="SDK repo path (defaults to workspace_baseline repo_dir)")
    p_bld.add_argument("--toolchain-version", default=None)
    p_bld.add_argument("--programmer", default=None)
    p_bld.add_argument("--elf-path", default=None)
    p_bld.add_argument("--map-path", default=None)
    p_bld.add_argument("--clean-build", action="store_true", help="Mark as clean Stage 6 build (sets clean_build_verified gate when ok)")
    p_bld.add_argument("--iteration-id", default=None)
    p_bld.add_argument("--log-file", default=None)

    p_rep = _add_sub("report", help="Generate 33-field report.json and report.md")
    p_rep.add_argument("--acceptance-json", default=None)
    p_rep.add_argument("--functional-change", action="append", default=[], help="Summary line for field 8_functional_changes (repeatable)")
    p_rep.add_argument("--note", action="append", default=[], help="Optional report note / historical reference annotation (repeatable)")

    p_base = _add_sub("baseline", help="Capture non-destructive Workspace Baseline")
    p_base.add_argument("--repo-dir", required=True)

    p_man = _add_sub("manifest", help="Manage Debug Instrumentation Manifest")
    p_man.add_argument("manifest_action", choices=("list", "add", "clean", "audit"))
    p_man.add_argument("--file-path", default="")
    p_man.add_argument("--kind", default="gpio")
    p_man.add_argument("--change-class", choices=("DEBUG_INSTRUMENTATION", "EXPERIMENTAL_CHANGE", "FUNCTIONAL_CHANGE", "USER_EXISTING"), default="DEBUG_INSTRUMENTATION")
    p_man.add_argument("--purpose", default="")
    p_man.add_argument("--before-hash", default=None, help="Optional explicit pre-edit SHA-256 (auto-computed if omitted)")
    p_man.add_argument("--patch", default="", help="Optional inline patch text (auto-captured from git diff if omitted)")
    p_man.add_argument("--patch-file", default=None, help="Optional path to unified diff / patch file")
    p_man.add_argument("--iteration-id", default=None)
    p_man.add_argument("--expected-removal", default="remove temporary instrumentation")
    p_man.add_argument("--entry-id", default="")
    p_man.add_argument("--note", default="verified cleaned")
    p_man.add_argument("--repo-dir", default=None, help="SDK repo path (auto-inherited from baseline if omitted)")
    p_man.add_argument("--verify-hash", action="store_true")

    p_eval = _add_sub("evaluate", help="Evaluate Measurement Contract & Acceptance Contract on capture JSON")
    p_eval.add_argument("capture_json")
    p_eval.add_argument("--dirty-build", action="store_true")
    p_eval.add_argument("--dirty-manifest", action="store_true")
    p_eval.add_argument("--scenario", choices=("noapp_test", "ibrt", "complex"), default=None, help="Override measurement scenario (noapp_test: >=500ms; ibrt/complex: default >=1000ms)")
    p_eval.add_argument("--post-boot-wait-ms", type=float, default=None, help="Override minimum post-boot settle ms")
    p_eval.add_argument("--steady-state-start-ms", default=None, help="Override steady-state start ms or 'auto'")
    p_eval.add_argument("--no-auto-skip-cold-boot", action="store_true", help="Disable automatic cold-boot plateau skip")
    p_eval.add_argument("--eval-mode", choices=("periodic", "steady_dc"), default="periodic", help="Evaluation mode: periodic (wakeup cycles, default) or steady_dc (constant WFI/Maxpower load)")
    p_eval.add_argument("--max-steady-mean-ma", type=float, default=None, help="Optional override for acceptance_contract.max_steady_mean_ma")
    p_eval.add_argument("--max-peak-ma", type=float, default=None, help="Optional override for acceptance_contract.max_peak_ma")

    p_cyc = _add_sub("run-cycle", help="Composite hardware loop: [record-build] -> flash -> [boot-log] -> ppk2-capture -> [ppk2-windows] -> [evaluate]")
    p_cyc.add_argument("bin_path")
    p_cyc.add_argument("--port", "-p", required=True, help="Confirmed download COM port (e.g. COM4)")
    p_cyc.add_argument("--label", default=None, help="Variant label (e.g. wfi_24m, maxpwr_96m)")
    p_cyc.add_argument("--build-cmd", default=None, help="Optional build command to record via record-build before flashing")
    p_cyc.add_argument("--repo-dir", default=None, help="SDK repo path for record-build")
    p_cyc.add_argument("--toolchain-version", default=None)
    p_cyc.add_argument("--clean-build", action="store_true")
    p_cyc.add_argument("--iteration-id", default=None)
    p_cyc.add_argument("--vdd-mv", type=int, default=3800)
    p_cyc.add_argument("--mode", choices=("vsys-pwron", "vsys-pwron-hold", "ch9114f", "direct"), default="vsys-pwron", help="Flash mode")
    p_cyc.add_argument("--boot-mode", choices=("vsys-pwron", "vsys-pwron-hold"), default="vsys-pwron", help="Boot mode for boot-log and ppk2-capture")
    p_cyc.add_argument("--ppk-mode", choices=("source", "ammeter"), default="source")
    p_cyc.add_argument("--ppk-port", default=None)
    p_cyc.add_argument("--pgm-rate", type=int, default=None)
    p_cyc.add_argument("--chip", default=None)
    p_cyc.add_argument("--programmer", default=None)
    p_cyc.add_argument("--no-reboot", action="store_true")
    p_cyc.add_argument("--pwron-pin", default=None)
    p_cyc.add_argument("--pwron-active", choices=("low", "high"), default=None)
    p_cyc.add_argument("--pwron-ms", type=int, default=None)
    p_cyc.add_argument("--pwron-delay-ms", type=int, default=None)
    p_cyc.add_argument("--reset-pin", default=None)
    p_cyc.add_argument("--reset-active", choices=("high", "low"), default=None)
    p_cyc.add_argument("--reset-ms", type=int, default=None)
    p_cyc.add_argument("--trigger-mode", default=None)
    p_cyc.add_argument("--discharge-ms", type=int, default=800)
    p_cyc.add_argument("--sync-wait-ms", type=int, default=800)
    p_cyc.add_argument("--flash-timeout", type=float, default=45.0)
    p_cyc.add_argument("--remote-name", default=None)
    p_cyc.add_argument("--boot-log", action="store_true", help="Run atomic cold-boot UART log capture between flash and ppk2-capture")
    p_cyc.add_argument("--boot-log-port", default=None, help="LOG_COM port for boot-log (defaults to --port when --boot-log is set)")
    p_cyc.add_argument("--boot-log-baud", type=int, default=921600)
    p_cyc.add_argument("--boot-log-duration", type=float, default=4.0)
    p_cyc.add_argument("--boot-log-until", default=None)
    p_cyc.add_argument("--boot-log-best-effort", action="store_true", help="Continue to ppk2-capture even if boot-log returns non-ok")
    p_cyc.add_argument("--peek-ready-ms", type=int, default=600)
    p_cyc.add_argument("--power-on-after-ms", type=float, default=50.0)
    p_cyc.add_argument("--duration", type=float, default=None)
    p_cyc.add_argument("--steady-cycles", type=int, default=None)
    p_cyc.add_argument("--target-period-ms", type=float, default=None)
    p_cyc.add_argument("--cold-boot-overhead-s", type=float, default=None)
    p_cyc.add_argument("--settle-ms", type=int, default=500)
    p_cyc.add_argument("--unverified-logic", action="store_true")
    p_cyc.add_argument("--keep-power", action="store_true")
    p_cyc.add_argument("--analyze-buckets", type=int, default=120)
    p_cyc.add_argument("--scenario", choices=("noapp_test", "ibrt", "complex"), default="noapp_test")
    p_cyc.add_argument("--post-boot-wait-ms", type=float, default=None)
    p_cyc.add_argument("--ready-log-pattern", default=None)
    p_cyc.add_argument("--build-variant", choices=("debug", "release"), default="release")
    p_cyc.add_argument("--windows", default=None, help="Optional batch window CSV after capture: '[label=]start:end,...'")
    p_cyc.add_argument("--windows-json", default=None)
    p_cyc.add_argument("--windows-file", default=None)
    p_cyc.add_argument("--window-buckets", type=int, default=40)
    p_cyc.add_argument("--time-ref", choices=("absolute", "session", "trigger"), default="absolute")
    p_cyc.add_argument("--evaluate", action="store_true", help="Run acceptance evaluation on the saved capture")
    p_cyc.add_argument("--eval-mode", choices=("periodic", "steady_dc"), default="periodic")
    p_cyc.add_argument("--steady-state-start-ms", default=None)
    p_cyc.add_argument("--no-auto-skip-cold-boot", action="store_true")
    p_cyc.add_argument("--max-steady-mean-ma", type=float, default=None)
    p_cyc.add_argument("--max-peak-ma", type=float, default=None)
    p_cyc.add_argument("--dirty-build", action="store_true")
    p_cyc.add_argument("--dirty-manifest", action="store_true")

    p_prep = _add_sub("prepare", help="One-shot Stage 0-1 bootstrap: doctor -> init -> lease acquire -> [baseline] -> stage 1")
    p_prep.add_argument("--goal", required=True)
    p_prep.add_argument("--baseline-mode", choices=("skip", "use_existing", "measure_before_change", "compare_known_good"), default="skip")
    p_prep.add_argument("--budget-file", default=None)
    p_prep.add_argument("--confirm-all-safety", action="store_true", help="Bind all 3 Stage 0 hardware safety confirmations")
    p_prep.add_argument("--download-com", default=None)
    p_prep.add_argument("--log-mode", choices=("none", "shared_download", "dedicated"), default=None)
    p_prep.add_argument("--log-com", default=None)
    p_prep.add_argument("--log-debug-port", type=int, default=None)
    p_prep.add_argument("--sync-bridge", action="store_true")
    p_prep.add_argument("--include-i2c", action="store_true")
    p_prep.add_argument("--ttl-s", type=float, default=600.0)
    p_prep.add_argument("--skip-lease", action="store_true")
    p_prep.add_argument("--repo-dir", default=None, help="Optional SDK repo dir to capture workspace baseline in the same call")

    p_mat = _add_sub("run-matrix", help="Run N variants sequentially in one call and return a compact comparison table")
    p_mat.add_argument("--variants", default=None, help="CSV spec: 'label=bin_path[|build_cmd],...'")
    p_mat.add_argument("--variants-json", default=None, help="JSON array of {label, bin_path, build_cmd?, windows?, duration?, boot_log?}")
    p_mat.add_argument("--variants-file", default=None, help="Path to JSON file containing variant specs")
    p_mat.add_argument("--port", "-p", required=True, help="Confirmed download COM port (e.g. COM4)")
    p_mat.add_argument("--build-cmd", default=None)
    p_mat.add_argument("--repo-dir", default=None)
    p_mat.add_argument("--toolchain-version", default=None)
    p_mat.add_argument("--clean-build", action="store_true")
    p_mat.add_argument("--vdd-mv", type=int, default=3800)
    p_mat.add_argument("--mode", choices=("vsys-pwron", "vsys-pwron-hold", "ch9114f", "direct"), default="vsys-pwron")
    p_mat.add_argument("--boot-mode", choices=("vsys-pwron", "vsys-pwron-hold"), default="vsys-pwron")
    p_mat.add_argument("--ppk-mode", choices=("source", "ammeter"), default="source")
    p_mat.add_argument("--ppk-port", default=None)
    p_mat.add_argument("--pgm-rate", type=int, default=None)
    p_mat.add_argument("--chip", default=None)
    p_mat.add_argument("--programmer", default=None)
    p_mat.add_argument("--no-reboot", action="store_true")
    p_mat.add_argument("--pwron-pin", default=None)
    p_mat.add_argument("--pwron-active", choices=("low", "high"), default=None)
    p_mat.add_argument("--pwron-ms", type=int, default=None)
    p_mat.add_argument("--pwron-delay-ms", type=int, default=None)
    p_mat.add_argument("--reset-pin", default=None)
    p_mat.add_argument("--reset-active", choices=("high", "low"), default=None)
    p_mat.add_argument("--reset-ms", type=int, default=None)
    p_mat.add_argument("--trigger-mode", default=None)
    p_mat.add_argument("--discharge-ms", type=int, default=800)
    p_mat.add_argument("--sync-wait-ms", type=int, default=800)
    p_mat.add_argument("--flash-timeout", type=float, default=45.0)
    p_mat.add_argument("--boot-log", action="store_true", help="Run boot-log on every variant")
    p_mat.add_argument("--boot-log-first-only", action="store_true", help="Run boot-log on the first variant only")
    p_mat.add_argument("--boot-log-port", default=None)
    p_mat.add_argument("--boot-log-baud", type=int, default=921600)
    p_mat.add_argument("--boot-log-duration", type=float, default=3.5)
    p_mat.add_argument("--boot-log-until", default=None)
    p_mat.add_argument("--boot-log-best-effort", action="store_true")
    p_mat.add_argument("--peek-ready-ms", type=int, default=600)
    p_mat.add_argument("--power-on-after-ms", type=float, default=50.0)
    p_mat.add_argument("--duration", type=float, default=4.0)
    p_mat.add_argument("--steady-cycles", type=int, default=None)
    p_mat.add_argument("--target-period-ms", type=float, default=None)
    p_mat.add_argument("--cold-boot-overhead-s", type=float, default=None)
    p_mat.add_argument("--settle-ms", type=int, default=500)
    p_mat.add_argument("--unverified-logic", action="store_true")
    p_mat.add_argument("--analyze-buckets", type=int, default=120)
    p_mat.add_argument("--scenario", choices=("noapp_test", "ibrt", "complex"), default="noapp_test")
    p_mat.add_argument("--post-boot-wait-ms", type=float, default=None)
    p_mat.add_argument("--ready-log-pattern", default=None)
    p_mat.add_argument("--build-variant", choices=("debug", "release"), default="release")
    p_mat.add_argument("--windows", default=None, help="Shared window CSV for every variant: '[label=]start:end,...'")
    p_mat.add_argument("--window-buckets", type=int, default=40)
    p_mat.add_argument("--time-ref", choices=("absolute", "session", "trigger"), default="absolute")
    p_mat.add_argument("--evaluate", action="store_true")
    p_mat.add_argument("--eval-mode", choices=("periodic", "steady_dc"), default="steady_dc")
    p_mat.add_argument("--steady-state-start-ms", default=None)
    p_mat.add_argument("--no-auto-skip-cold-boot", action="store_true")
    p_mat.add_argument("--max-steady-mean-ma", type=float, default=None)
    p_mat.add_argument("--max-peak-ma", type=float, default=None)
    p_mat.add_argument("--dirty-build", action="store_true")
    p_mat.add_argument("--dirty-manifest", action="store_true")
    p_mat.add_argument("--continue-on-error", action="store_true", help="Continue remaining variants if one fails")

    p_fin = _add_sub("finalize", help="One-shot Stage 5/6 closeout: [manifest clean] -> audit -> power off -> [Hi-Z] -> lease release -> stage -> report")
    p_fin.add_argument("--repo-dir", default=None)
    p_fin.add_argument("--clean-entry", action="append", default=[], help="Optional manifest entry ID to mark cleaned before audit (repeatable)")
    p_fin.add_argument("--clean-note", default="verified cleaned")
    p_fin.add_argument("--no-verify-hash", action="store_true")
    p_fin.add_argument("--ppk-mode", choices=("source", "ammeter"), default="source")
    p_fin.add_argument("--vdd-mv", type=int, default=3800)
    p_fin.add_argument("--ppk-port", default=None)
    p_fin.add_argument("--hiz-pins", default=None, help="Optional comma-separated CH9114F pins to release Hi-Z (e.g. D0 or D0,D1)")
    p_fin.add_argument("--force-release", action="store_true")
    p_fin.add_argument("--no-advance-stage", action="store_true")
    p_fin.add_argument("--strict-stage", action="store_true")
    p_fin.add_argument("--acceptance-json", default=None)
    p_fin.add_argument("--functional-change", action="append", default=[])
    p_fin.add_argument("--note", action="append", default=[])

    p_lease = _add_sub("lease", help="Manage task-level cross-process hardware lease")
    p_lease.add_argument("lease_action", choices=("acquire", "renew", "release", "status", "clear-quarantine"))
    p_lease.add_argument("--ttl-s", type=float, default=600.0)
    p_lease.add_argument("--force", action="store_true")
    p_lease.add_argument("--note", default="")

    _add_sub("op-status", help="Query persistent idempotency ledger for an operation")
    _add_sub("heartbeat", help="Send safety supervisor heartbeat")

    p_estop = _add_sub("emergency-stop", help="Preempt active ops, cut Vsys, release GPIOs Hi-Z, and quarantine")
    p_estop.add_argument("--reason", default="operator_emergency_stop")

    # Hidden Easter egg (isolated, zero hardware side effects)
    p_egg = _add_sub("last-dance", aliases=["encore"])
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

    # Offline local run-context commands (no hardware client required, except `init --sync-bridge`)
    offline_cmds = {
        "status": cmd_status,
        "stage": cmd_stage,
        "record-build": cmd_record_build,
        "report": cmd_report,
        "baseline": cmd_baseline,
        "manifest": cmd_manifest,
        "evaluate": cmd_evaluate,
    }
    try:
        if args.command == "init" and not getattr(args, "sync_bridge", False):
            raw = cmd_init(args)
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
            return _emit(env, args.compact, summary=args.summary, command=args.command)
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
            return _emit(env, args.compact, summary=args.summary, command=args.command)

        if args.board_profile:
            profile = load_board_profile(args.board_profile)
        else:
            ctx_for_prof = _try_load_run_context(args)
            profile = ctx_for_prof.read_board_profile() if ctx_for_prof is not None else None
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
            "prepare": cmd_prepare,
            "run-matrix": cmd_run_matrix,
            "finalize": cmd_finalize,
            "init": lambda c, a: cmd_init(a, client=c),
            "bind-approval": cmd_bind_approval,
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
            "run-cycle": cmd_run_cycle,
            "resume": cmd_resume,
            "abort": cmd_abort,
            "lease": cmd_lease,
            "op-status": lambda c, a: c.op_status(operation_id=a.operation_id, idempotency_key=a.idempotency_key),
            "heartbeat": lambda c, a: c.heartbeat(run_id=a.run_id),
            "emergency-stop": lambda c, a: c.emergency_stop(
                reason=a.reason,
                source="runner_cli",
                ch9114f_port=getattr(a, "ch9114f_port", None),
            ),
        }
        raw = dispatch[args.command](client, args)
        _persist_run_evidence(args.command, args, raw)
        is_sim = bool(transport == "mock" or raw.get("simulation"))
        err = raw.get("error") if not raw.get("ok") else None
        if isinstance(err, str):
            err = make_error("E_TRANSPORT_PROTOCOL", err)
        env = build_envelope(
            ok=bool(raw.get("ok")),
            operation=args.command,
            transport=transport,
            status=raw.get("status"),
            run_id=raw.get("run_id") or args.run_id,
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
        return _emit(env, args.compact, summary=args.summary, command=args.command)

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
        return _emit(env, args.compact, summary=args.summary, command=args.command)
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
        return _emit(env, args.compact, summary=args.summary, command=args.command)


if __name__ == "__main__":
    raise SystemExit(main())
