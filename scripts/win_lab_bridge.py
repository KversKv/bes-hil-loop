#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Hardened Zero-Admin Windows Lab Bridge for `bes-hil-loop`.

Runs on the Windows machine where BES hardware (COMx, CH9114F, Nordic PPK II,
CH341 USB-I2C) and the 5 hardware skills are attached. Listens STRICTLY on
127.0.0.1 (exposed to the Linux build host via `ssh -R` / VS Code RemoteForward)
and authenticates every request with a constant-time Bearer token check.

Pure Python stdlib — zero third-party dependencies, zero admin rights.
Delegates ALL hardware execution, policy enforcement, lease management,
idempotency tracking, artifact SHA-256 verification, and preemptive emergency
stop to `hil_core.HardwareRuntime` (the exact same runtime used by LocalClient).
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import secrets
import signal
import stat
import sys
import threading
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from hil_core.board_profile import load_board_profile  # noqa: E402
from hil_core.envelope import redact_secrets, redact_text_line  # noqa: E402
from hil_core.errors import HILRuntimeError, make_error  # noqa: E402
from hil_core.hardware_runtime import (  # noqa: E402
    MAX_UPLOAD_BYTES,
    SKILL_CLI_MAP,
    HardwareRuntime,
    auto_detect_python as _auto_detect_python,
    auto_detect_skills_dir as _auto_detect_skills_dir,
    parse_json_stdout as _parse_json_stdout,
)
from hil_core.policy import Stage0Approval, validate_safe_upload_filename  # noqa: E402

# Backward-compatible alias for callers importing BridgeRuntime from win_lab_bridge
BridgeRuntime = HardwareRuntime

MAX_JSON_BODY_BYTES = 2 * 1024 * 1024  # 2 MB
MAX_CONCURRENT_REQUESTS = 16


def _safe_filename(name: str) -> str:
    return validate_safe_upload_filename(name)


def _restrict_token_file_permissions(token_file: Path) -> None:
    """Restrict token file permissions where supported (0o600 on POSIX)."""
    try:
        if os.name != "nt":
            os.chmod(token_file, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def make_handler(runtime: HardwareRuntime, max_concurrency: int = MAX_CONCURRENT_REQUESTS):
    concurrency_sem = threading.BoundedSemaphore(max_concurrency)

    class BridgeHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 30.0

        def log_message(self, fmt: str, *args: Any) -> None:
            msg = redact_text_line(fmt % args, (runtime.token,))
            sys.stderr.write(f"[bridge] {self.address_string()} - {msg}\n")
            sys.stderr.flush()

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            safe_payload = redact_secrets(payload, (runtime.token,))
            raw = json.dumps(safe_payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(raw)

        def _check_auth(self) -> bool:
            auth = self.headers.get("Authorization", "")
            expected = f"Bearer {runtime.token}"
            if not runtime.token or not hmac.compare_digest(auth, expected):
                runtime.supervisor.audit("auth_denied", {"client": self.address_string(), "path": self.path})
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"ok": False, "error": make_error("E_AUTH_UNAUTHORIZED")},
                )
                return False
            return True

        def _read_body(self, max_bytes: int = MAX_JSON_BODY_BYTES) -> bytes | None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": make_error("E_TRANSPORT_PROTOCOL", "Invalid Content-Length")},
                )
                return None
            if length < 0 or length > max_bytes:
                self._send_json(
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    {
                        "ok": False,
                        "error": make_error("E_AUTH_POLICY_DENIED", f"Payload size {length} exceeds limit {max_bytes}"),
                    },
                )
                return None
            return self.rfile.read(length) if length > 0 else b""

        def _lease_ctx(self, req: dict[str, Any]) -> dict[str, Any] | None:
            lid = req.get("lease_id") or self.headers.get("X-Lease-Id")
            ft = req.get("fencing_token") if req.get("fencing_token") is not None else self.headers.get("X-Fencing-Token")
            if lid or ft is not None:
                return {
                    "resource_group": req.get("resource_group", "default_bench"),
                    "lease_id": lid,
                    "fencing_token": int(ft) if ft is not None else None,
                    "run_id": req.get("run_id") or self.headers.get("X-Run-Id"),
                }
            return None

        def _handle_exception(self, exc: Exception) -> None:
            if isinstance(exc, HILRuntimeError):
                self._send_json(exc.http_status, {"ok": False, "error": exc.error_dict})
            elif isinstance(exc, KeyError):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": make_error("E_AUTH_POLICY_DENIED", f"Missing required field: {exc}")},
                )
            elif isinstance(exc, ValueError):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": make_error("E_AUTH_POLICY_DENIED", str(exc))},
                )
            else:
                runtime.supervisor.audit("unhandled_bridge_error", {"path": self.path, "error": str(exc)})
                self._send_json(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    {"ok": False, "error": make_error("E_TRANSPORT_PROTOCOL", f"Internal bridge error: {type(exc).__name__}")},
                )

        def do_GET(self) -> None:
            if not self._check_auth():
                return
            acquired = concurrency_sem.acquire(blocking=False)
            if not acquired:
                self._send_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {"ok": False, "error": make_error("E_DEVICE_BUSY", "Bridge concurrency limit reached")},
                )
                return
            try:
                parsed = urllib.parse.urlsplit(self.path)
                route = parsed.path
                qs = urllib.parse.parse_qs(parsed.query)
                runtime.supervisor.touch_activity(source=f"http_get:{route}", run_id=self.headers.get("X-Run-Id"))

                if route == "/health":
                    self._send_json(HTTPStatus.OK, runtime.health())
                elif route == "/capabilities":
                    self._send_json(HTTPStatus.OK, runtime.capabilities())
                elif route == "/leases":
                    rg = qs.get("resource_group", [None])[0]
                    self._send_json(HTTPStatus.OK, {"ok": True, "leases": runtime.leases.query(rg)})
                elif route == "/op-status":
                    op_id = qs.get("operation_id", [None])[0]
                    idem = qs.get("idempotency_key", [None])[0]
                    rec = runtime.ledger.get(operation_id=op_id, idempotency_key=idem)
                    if rec is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": make_error("E_WORKSPACE_STATE_INVALID", "Operation not found")})
                    else:
                        self._send_json(HTTPStatus.OK, {"ok": True, "operation": rec})
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": make_error("E_TRANSPORT_PROTOCOL", f"Unknown path: {route}")})
            except Exception as exc:
                self._handle_exception(exc)
            finally:
                concurrency_sem.release()

        def do_POST(self) -> None:
            if not self._check_auth():
                return

            parsed = urllib.parse.urlsplit(self.path)
            route = parsed.path

            # Emergency-stop bypasses concurrency cap so it can ALWAYS preempt!
            if route == "/emergency-stop":
                body = self._read_body()
                req = {}
                if body:
                    try:
                        req = json.loads(body.decode("utf-8"))
                    except Exception:
                        req = {}
                res = runtime.emergency_stop(
                    reason=str(req.get("reason", "bridge_api_emergency_stop")),
                    source=str(req.get("source", "bridge_client")),
                    ch9114f_port=req.get("ch9114f_port"),
                )
                self._send_json(HTTPStatus.OK, res)
                return

            acquired = concurrency_sem.acquire(blocking=False)
            if not acquired:
                self._send_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {"ok": False, "error": make_error("E_DEVICE_BUSY", "Bridge concurrency limit reached")},
                )
                return
            try:
                if route == "/upload":
                    body = self._read_body(max_bytes=MAX_UPLOAD_BYTES)
                    if body is None:
                        return
                    fname = self.headers.get("X-Filename", "firmware.bin")
                    expected_sha = self.headers.get("X-Sha256", "").strip().lower() or None
                    run_id = self.headers.get("X-Run-Id")
                    runtime.supervisor.touch_activity(source="http_post:/upload", run_id=run_id)
                    res = runtime.stage_firmware_bytes(
                        body, filename=fname, expected_sha256=expected_sha, run_id=run_id
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return

                body = self._read_body()
                if body is None:
                    return
                try:
                    req = json.loads(body.decode("utf-8")) if body else {}
                except Exception as exc:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": make_error("E_TRANSPORT_PROTOCOL", f"Invalid JSON: {exc}")},
                    )
                    return
                if not isinstance(req, dict):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": make_error("E_TRANSPORT_PROTOCOL", "JSON body must be an object")},
                    )
                    return

                run_id = req.get("run_id") or self.headers.get("X-Run-Id")
                op_id = req.get("operation_id") or self.headers.get("X-Operation-Id")
                idem_key = req.get("idempotency_key") or self.headers.get("X-Idempotency-Key")
                lease_ctx = self._lease_ctx(req)
                runtime.supervisor.touch_activity(source=f"http_post:{route}", run_id=run_id)

                if route == "/run":
                    skill = str(req.get("skill", ""))
                    args = req.get("args", [])
                    timeout = float(req.get("timeout", 120.0))
                    if not isinstance(args, list):
                        raise ValueError("'args' must be a list")
                    res = runtime.run_skill(
                        skill,
                        [str(a) for a in args],
                        timeout=timeout,
                        run_id=run_id,
                        operation_id=op_id,
                        idempotency_key=idem_key,
                        lease_ctx=lease_ctx,
                    )
                    self._send_json(HTTPStatus.OK, res)
                elif route == "/flash-power-cycle":
                    res = runtime.flash_power_cycle(
                        req, run_id=run_id, operation_id=op_id, idempotency_key=idem_key, lease_ctx=lease_ctx
                    )
                    self._send_json(HTTPStatus.OK, res)
                elif route == "/power-with-pwron":
                    res = runtime.power_with_pwron(
                        req, run_id=run_id, operation_id=op_id, idempotency_key=idem_key, lease_ctx=lease_ctx
                    )
                    self._send_json(HTTPStatus.OK, res)
                elif route == "/boot-log":
                    res = runtime.boot_and_peek(
                        req, run_id=run_id, operation_id=op_id, idempotency_key=idem_key, lease_ctx=lease_ctx
                    )
                    self._send_json(HTTPStatus.OK, res)
                elif route == "/capture-with-pwron":
                    res = runtime.capture_with_pwron(
                        req, run_id=run_id, operation_id=op_id, idempotency_key=idem_key, lease_ctx=lease_ctx
                    )
                    self._send_json(HTTPStatus.OK, res)
                elif route == "/ppk2-windows":
                    res = runtime.query_ppk2_windows(req, run_id=run_id)
                    self._send_json(HTTPStatus.OK, res)
                elif route == "/safe-shutdown":
                    res = runtime.safe_shutdown(
                        vdd_mv=req.get("vdd_mv"),
                        mode=req.get("mode"),
                        ch9114f_port=req.get("ch9114f_port"),
                    )
                    self._send_json(HTTPStatus.OK, res)
                elif route == "/heartbeat":
                    res = runtime.supervisor.record_heartbeat(run_id=run_id)
                    self._send_json(HTTPStatus.OK, res)
                elif route == "/approval":
                    appr = Stage0Approval.from_dict(req["approval"])
                    profile = req.get("board_profile")
                    runtime.set_policy_context(board_profile=profile, approval=appr)
                    runtime.supervisor.audit("approval_bound", {"approval_id": appr.approval_id, "run_id": appr.run_id})
                    self._send_json(HTTPStatus.OK, {"ok": True, "approval": appr.to_dict()})
                elif route == "/lease/acquire":
                    lease = runtime.leases.acquire(
                        resource_group=str(req.get("resource_group", "default_bench")),
                        run_id=str(req["run_id"]),
                        owner_id=req.get("owner_id"),
                        device_identities=req.get("device_identities"),
                        ttl_s=float(req.get("ttl_s", 600.0)),
                        converged_callback=lambda _prev: bool(runtime.safe_shutdown().get("ok")),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "lease": lease})
                elif route == "/lease/renew":
                    lease = runtime.leases.renew(
                        resource_group=str(req.get("resource_group", "default_bench")),
                        lease_id=str(req["lease_id"]),
                        fencing_token=int(req["fencing_token"]),
                        ttl_s=float(req.get("ttl_s", 600.0)),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "lease": lease})
                elif route == "/lease/release":
                    res = runtime.leases.release(
                        resource_group=str(req.get("resource_group", "default_bench")),
                        lease_id=req.get("lease_id"),
                        fencing_token=req.get("fencing_token"),
                        force=bool(req.get("force", False)),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, **res})
                elif route == "/lease/clear-quarantine":
                    runtime.supervisor.clear_emergency(operator_note=str(req.get("note", "")))
                    res = runtime.leases.clear_quarantine(
                        resource_group=str(req.get("resource_group", "default_bench")),
                        operator_note=str(req.get("note", "")),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "lease": res})
                else:
                    self._send_json(
                        HTTPStatus.NOT_FOUND,
                        {"ok": False, "error": make_error("E_TRANSPORT_PROTOCOL", f"Unknown path: {route}")},
                    )
            except Exception as exc:
                self._handle_exception(exc)
            finally:
                concurrency_sem.release()

    return BridgeHandler


def main() -> int:
    parser = argparse.ArgumentParser(description="Hardened Zero-Admin Windows Lab Bridge for bes-hil-loop")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (strictly 127.0.0.1 loopback only)")
    parser.add_argument("--port", type=int, default=18765, help="Bind port (default: 18765)")
    parser.add_argument("--token", default=None, help="Shared Bearer token (overrides --token-file / env)")
    parser.add_argument("--token-file", default=None, help="Path to shared token file (default: ~/.bes_hil_bridge.token)")
    parser.add_argument("--workdir", default=None, help="Working directory for staging and runtime results (default: current directory)")
    parser.add_argument("--skills-dir", default=None, help="Directory containing the 5 hardware skills")
    parser.add_argument("--python", default=None, help="Python executable for running hardware skills")
    parser.add_argument("--staging-dir", default=None, help="Folder for uploaded firmware .bin files")
    parser.add_argument("--board-profile", default=None, help="Optional board profile JSON path")
    parser.add_argument("--require-approval", action="store_true", help="Strictly require Stage 0 approval record before side-effecting ops")
    parser.add_argument("--require-lease", action="store_true", help="Strictly require task-level hardware lease + fencing token before side-effecting ops")
    parser.add_argument("--no-inprocess", action="store_true", help="Disable in-process skill acceleration (always spawn subprocesses)")
    parser.add_argument("--no-warmup", action="store_true", help="Skip background warmup of in-process skill modules at bridge startup")
    args = parser.parse_args()

    if args.host not in ("127.0.0.1", "localhost", "::1"):
        sys.stderr.write(f"[bridge] REFUSED: non-loopback host '{args.host}' is forbidden for security.\n")
        return 2

    workdir = Path(args.workdir).expanduser().resolve() if args.workdir else Path.cwd().resolve()
    skills_dir = _auto_detect_skills_dir(args.skills_dir, workdir)
    python_exe = _auto_detect_python(args.python, workdir)
    staging_dir = (
        Path(args.staging_dir).expanduser().resolve()
        if args.staging_dir
        else (workdir / "Results" / "hil_bins").resolve()
    )
    board_profile = load_board_profile(args.board_profile) if args.board_profile else None

    token = args.token or os.environ.get("BES_HIL_BRIDGE_TOKEN")
    token_file = (
        Path(args.token_file).expanduser().resolve()
        if args.token_file
        else Path.home() / ".bes_hil_bridge.token"
    )
    if not token:
        if token_file.is_file():
            token = token_file.read_text(encoding="utf-8").strip()
        if not token:
            token = secrets.token_urlsafe(24)
            token_file.parent.mkdir(parents=True, exist_ok=True)
            token_file.write_text(token + "\n", encoding="utf-8")
            _restrict_token_file_permissions(token_file)

    runtime = HardwareRuntime(
        token=token,
        skills_dir=skills_dir,
        python_exe=python_exe,
        workdir=workdir,
        staging_dir=staging_dir,
        board_profile=board_profile,
        require_approval=args.require_approval,
        require_lease=args.require_lease,
        start_watchdog=True,
        in_process=(False if args.no_inprocess else None),
    )

    if runtime.inprocess.enabled and not args.no_warmup:
        threading.Thread(target=runtime.warmup_inprocess, daemon=True, name="hil-inproc-warmup").start()

    server = ThreadingHTTPServer((args.host, args.port), make_handler(runtime))

    def _handle_sig(_signum: int, _frame: Any) -> None:
        sys.stderr.write("[bridge] Signal received; initiating safe shutdown...\n")
        threading.Thread(target=server.shutdown, daemon=True).start()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _handle_sig)
        except (ValueError, OSError):
            pass

    # Never leak raw Bearer token to stdout/logs (P0-07)!
    info = {
        "status": "listening",
        "url": f"http://{args.host}:{args.port}",
        "port": args.port,
        "token": "<REDACTED — stored in token_file>",
        "token_file": str(token_file),
        "ssh_config_hint": f"RemoteForward 127.0.0.1:{args.port} 127.0.0.1:{args.port}",
        "workdir": str(workdir),
        "skills_dir": str(skills_dir),
        "python": python_exe,
        "staging_dir": str(staging_dir),
        "require_approval": bool(args.require_approval),
        "require_lease": bool(args.require_lease),
        "in_process": runtime.inprocess.status_summary(),
        "skills": runtime.available_skills(),
    }
    print(json.dumps(info, indent=2, ensure_ascii=False), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        sys.stderr.write("[bridge] Shutting down...\n")
    finally:
        runtime.supervisor.stop_watchdog()
        if runtime.supervisor.snapshot().get("energized"):
            sys.stderr.write("[bridge] DUT still energized on shutdown; triggering emergency-stop...\n")
            runtime.emergency_stop(reason="bridge_shutdown", source="signal")
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
