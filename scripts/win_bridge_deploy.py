#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""One-Click Windows Lab Bridge Deployer & Lifecycle Manager for `bes-hil-loop`.

Replaces the multi-step manual Windows Bridge setup (dependency checks, port
allocation, token generation/sync, `~/.ssh/config` RemoteForward editing,
stale-process restart, background daemon startup, and health verification)
with a single zero-admin Python entrypoint:

    python scripts/win_bridge_deploy.py              # One-click deploy / restart
    python scripts/win_bridge_deploy.py status       # Live status & health check
    python scripts/win_bridge_deploy.py restart      # Clean restart using saved config
    python scripts/win_bridge_deploy.py stop         # Safe-shutdown & stop bridge
    python scripts/win_bridge_deploy.py logs         # Show recent bridge logs
    python scripts/win_bridge_deploy.py doctor       # Full env + bridge + hardware check

Pure Python stdlib — zero third-party dependencies required to launch, zero
admin rights required, never prints raw Bearer tokens to stdout/logs.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import io
import json
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent
_SKILL_DIR = _SCRIPT_DIR.parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from hil_core.envelope import redact_secrets  # noqa: E402
from hil_core.hardware_runtime import (  # noqa: E402
    SKILL_CLI_MAP,
    auto_detect_python,
    auto_detect_skills_dir,
)

DEFAULT_PORT = 18765
DEFAULT_HOST = "127.0.0.1"
REQUIRED_PYTHON_PACKAGES = [
    ("serial", "pyserial"),
    ("numpy", "numpy"),
]
CORE_SKILLS = ("bes-download", "ch9114f-gpio", "ppk2-debug")
OPTIONAL_SKILLS = ("bes-chip-debug", "i2c-reg")
SUBCOMMANDS = ("deploy", "status", "stop", "restart", "logs", "doctor", "tunnel-watch")

_SSH_MANAGED_MARKER = "# bes-hil-loop-bridge"
_REMOTE_FORWARD_RE = re.compile(
    r"^(?P<indent>[ \t]*)RemoteForward[ \t]+(?P<bind>\S+)[ \t]+(?P<target>\S+)[ \t]*$",
    re.IGNORECASE,
)


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def _default_home_dir(state_dir: str | None = None) -> Path:
    if state_dir:
        p = Path(state_dir).expanduser().resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p
    return Path.home()


def _paths_for(home_dir: Path, ssh_config_override: str | None = None) -> dict[str, Path]:
    ssh_cfg = (
        Path(ssh_config_override).expanduser().resolve()
        if ssh_config_override
        else (home_dir / ".ssh" / "config")
    )
    return {
        "home": home_dir,
        "config": home_dir / ".bes_hil_bridge.config.json",
        "state": home_dir / ".bes_hil_bridge.state.json",
        "token": home_dir / ".bes_hil_bridge.token",
        "port": home_dir / ".bes_hil_bridge.port",
        "log": home_dir / ".bes_hil_bridge.log",
        "tunnel_log": home_dir / ".bes_hil_tunnel.log",
        "tunnel_state": home_dir / ".bes_hil_tunnel.state.json",
        "workdir": home_dir / ".bes_hil_bridge_work",
        "ssh_config": ssh_cfg,
    }


def _restrict_file_permissions(path: Path) -> None:
    try:
        if os.name != "nt":
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def _atomic_write_text(path: Path, text: str, *, secret: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{int(time.time() * 1000)}")
    tmp.write_text(text, encoding="utf-8")
    if secret:
        _restrict_file_permissions(tmp)
    os.replace(tmp, path)
    if secret:
        _restrict_file_permissions(path)


def _read_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_json(path: Path, data: dict[str, Any]) -> None:
    _atomic_write_text(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def _token_fingerprint(token: str) -> str:
    if not token:
        return ""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:12]


def _default_board_profile() -> Path | None:
    cand = _SKILL_DIR / "templates" / "board_profile.bes1700_evb.json"
    return cand if cand.is_file() else None


def _is_port_listening(port: int, host: str = DEFAULT_HOST, timeout: float = 0.4) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            return s.connect_ex((host, port)) == 0
        except OSError:
            return False


def _deterministic_port_for_user(username: str) -> int:
    digest = hashlib.sha256(username.strip().lower().encode("utf-8")).digest()
    offset = int.from_bytes(digest[:2], "big") % 899
    return 18100 + offset


# ---------------------------------------------------------------------------
# Process inspection & safe lifecycle helpers
# ---------------------------------------------------------------------------


def is_pid_running(pid: int | None) -> bool:
    if not pid or pid <= 0:
        return False
    if os.name == "nt":
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong()
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return exit_code.value == STILL_ACTIVE
            return False
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def get_process_cmdline(pid: int) -> str:
    if pid <= 0:
        return ""
    if os.name == "nt":
        try:
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    f"(Get-CimInstance Win32_Process -Filter 'ProcessId={int(pid)}' -ErrorAction SilentlyContinue).CommandLine",
                ],
                capture_output=True,
                text=True,
                timeout=5,
            )
            return (proc.stdout or "").strip()
        except Exception:
            return ""
    proc_cmd = Path(f"/proc/{pid}/cmdline")
    if proc_cmd.is_file():
        try:
            return proc_cmd.read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
        except OSError:
            return ""
    try:
        proc = subprocess.run(["ps", "-p", str(pid), "-o", "args="], capture_output=True, text=True, timeout=5)
        return (proc.stdout or "").strip()
    except Exception:
        return ""


def find_running_bridge_pids(target_port: int | None = None) -> list[dict[str, Any]]:
    """Find running `win_lab_bridge.py` processes on this machine."""
    found: list[dict[str, Any]] = []
    if os.name == "nt":
        ps_cmd = (
            "Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | "
            "Where-Object { $_.CommandLine -like '*win_lab_bridge.py*' } | "
            "Select-Object ProcessId, CommandLine | ConvertTo-Json -Compress"
        )
        try:
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=8,
            )
            raw = (proc.stdout or "").strip()
            if raw:
                items = json.loads(raw)
                if isinstance(items, dict):
                    items = [items]
                for item in items:
                    pid = int(item.get("ProcessId", 0) or 0)
                    cmd = str(item.get("CommandLine", "") or "")
                    if pid and pid != os.getpid():
                        found.append({"pid": pid, "cmdline": cmd, "port": _extract_port_from_cmdline(cmd)})
        except Exception:
            return []
    else:
        try:
            proc = subprocess.run(["ps", "-eo", "pid=,args="], capture_output=True, text=True, timeout=5)
            for line in (proc.stdout or "").splitlines():
                parts = line.strip().split(None, 1)
                if len(parts) != 2 or not parts[0].isdigit():
                    continue
                pid = int(parts[0])
                cmd = parts[1]
                if pid != os.getpid() and "win_lab_bridge.py" in cmd:
                    found.append({"pid": pid, "cmdline": cmd, "port": _extract_port_from_cmdline(cmd)})
        except Exception:
            return []

    if target_port is not None:
        return [item for item in found if item.get("port") == target_port]
    return found


def _extract_port_from_cmdline(cmdline: str) -> int:
    m = re.search(r"--port(?:=|\s+)(\d+)", cmdline)
    if m:
        try:
            return int(m.group(1))
        except ValueError:
            pass
    return DEFAULT_PORT


def terminate_pid(pid: int, *, expected_substring: str | None = None, timeout_s: float = 6.0) -> dict[str, Any]:
    if not is_pid_running(pid):
        return {"ok": True, "pid": pid, "already_stopped": True}

    cmdline = get_process_cmdline(pid)
    if expected_substring and cmdline and expected_substring.lower() not in cmdline.lower():
        return {
            "ok": False,
            "pid": pid,
            "skipped": True,
            "reason": f"PID {pid} command line does not match '{expected_substring}'",
        }

    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True,
                text=True,
                timeout=10,
            )
        except Exception as exc:
            return {"ok": False, "pid": pid, "error": str(exc)}
    else:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            return {"ok": True, "pid": pid, "already_stopped": True}
        except OSError as exc:
            return {"ok": False, "pid": pid, "error": str(exc)}

    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if not is_pid_running(pid):
            return {"ok": True, "pid": pid, "stopped": True}
        time.sleep(0.15)

    if os.name != "nt":
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        time.sleep(0.2)

    return {"ok": not is_pid_running(pid), "pid": pid, "stopped": not is_pid_running(pid)}


# ---------------------------------------------------------------------------
# Bridge HTTP client helpers (zero third-party deps)
# ---------------------------------------------------------------------------


def bridge_http_json(
    url: str,
    token: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    timeout: float = 5.0,
) -> tuple[int, dict[str, Any]]:
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw.strip() else {"ok": True}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw.strip() else {"ok": False}
        except Exception:
            parsed = {"ok": False, "raw": raw[:300]}
        return exc.code, parsed
    except Exception as exc:
        return 0, {"ok": False, "error": str(exc)}


def wait_for_bridge_health(port: int, token: str, *, timeout_s: float = 15.0) -> dict[str, Any]:
    url = f"http://{DEFAULT_HOST}:{port}/health"
    deadline = time.monotonic() + timeout_s
    last_status = 0
    last_body: dict[str, Any] = {}
    while time.monotonic() < deadline:
        status, body = bridge_http_json(url, token, method="GET", timeout=2.0)
        last_status, last_body = status, body
        if status == 200 and body.get("ok") is True:
            return {"ok": True, "http_status": 200, "health": body}
        if status == 401:
            return {"ok": False, "http_status": 401, "error": "Unauthorized (token mismatch with existing listener)", "body": body}
        time.sleep(0.25)
    return {
        "ok": False,
        "http_status": last_status,
        "error": f"Bridge did not become healthy on {url} within {timeout_s:.1f}s",
        "body": last_body,
    }


def safe_shutdown_if_energized(port: int, token: str) -> dict[str, Any]:
    """Before terminating an active bridge, safely power down DUT if energized."""
    status, health = bridge_http_json(f"http://{DEFAULT_HOST}:{port}/health", token, method="GET", timeout=2.5)
    if status != 200 or not health.get("ok"):
        return {"checked": False, "triggered": False}
    energized = bool((health.get("safety") or {}).get("energized"))
    if not energized:
        return {"checked": True, "energized": False, "triggered": False}
    sd_status, sd_body = bridge_http_json(
        f"http://{DEFAULT_HOST}:{port}/safe-shutdown",
        token,
        method="POST",
        payload={},
        timeout=15.0,
    )
    return {"checked": True, "energized": True, "triggered": True, "http_status": sd_status, "result": sd_body}


# ---------------------------------------------------------------------------
# Environment & Dependency checks
# ---------------------------------------------------------------------------


def check_python_dependencies(python_exe: str) -> dict[str, Any]:
    """Verify required Python packages in the target interpreter."""
    code = (
        "import importlib, json; "
        "mods = ['serial', 'numpy']; "
        "res = {}; "
        "\nfor m in mods:\n"
        "  try:\n"
        "    importlib.import_module(m); res[m] = True\n"
        "  except Exception:\n"
        "    res[m] = False\n"
        "print(json.dumps(res))"
    )
    try:
        proc = subprocess.run([python_exe, "-c", code], capture_output=True, text=True, timeout=15)
        parsed = json.loads((proc.stdout or "{}").strip().splitlines()[-1]) if proc.returncode == 0 else {}
    except Exception:
        parsed = {}
    missing = [pip_name for mod_name, pip_name in REQUIRED_PYTHON_PACKAGES if not parsed.get(mod_name)]
    return {
        "ok": len(missing) == 0,
        "python": python_exe,
        "modules": parsed,
        "missing_packages": missing,
    }


def install_python_dependencies(python_exe: str, packages: list[str]) -> dict[str, Any]:
    if not packages:
        return {"ok": True, "installed": [], "skipped": True}
    cmd = [python_exe, "-m", "pip", "install", "--disable-pip-version-check", *packages]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        return {
            "ok": proc.returncode == 0,
            "packages": packages,
            "returncode": proc.returncode,
            "stdout_tail": (proc.stdout or "")[-600:],
            "stderr_tail": (proc.stderr or "")[-600:],
        }
    except Exception as exc:
        return {"ok": False, "packages": packages, "error": str(exc)}


def inspect_skills(skills_dir: Path) -> dict[str, Any]:
    status: dict[str, Any] = {}
    missing_core: list[str] = []
    missing_optional: list[str] = []
    for name, rel in SKILL_CLI_MAP.items():
        script = skills_dir / rel
        available = script.is_file()
        status[name] = {"available": available, "script": str(script)}
        if not available:
            if name in CORE_SKILLS:
                missing_core.append(name)
            else:
                missing_optional.append(name)
    return {
        "ok": len(missing_core) == 0,
        "skills_dir": str(skills_dir),
        "available_count": sum(1 for v in status.values() if v["available"]),
        "total_count": len(SKILL_CLI_MAP),
        "missing_core": missing_core,
        "missing_optional": missing_optional,
        "skills": status,
    }


# ---------------------------------------------------------------------------
# SSH config parsing & idempotent RemoteForward patching
# ---------------------------------------------------------------------------


def _detect_line_ending(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


def _extract_loopback_forward_port(bind: str, target: str) -> int | None:
    bind_m = re.match(r"^(?:127\.0\.0\.1:|localhost:)?(\d+)$", bind, re.IGNORECASE)
    target_m = re.match(r"^(?:127\.0\.0\.1|localhost):(\d+)$", target, re.IGNORECASE)
    if bind_m and target_m:
        try:
            return int(bind_m.group(1))
        except ValueError:
            return None
    return None


def parse_ssh_config_hosts(ssh_config_path: Path) -> list[dict[str, Any]]:
    """Parse non-wildcard Host blocks from ~/.ssh/config."""
    if not ssh_config_path.is_file():
        return []
    text = ssh_config_path.read_text(encoding="utf-8", errors="replace")
    hosts: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None

    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m_host = re.match(r"^Host\s+(.+)$", stripped, re.IGNORECASE)
        if m_host:
            patterns = m_host.group(1).split()
            concrete = [p for p in patterns if "*" not in p and "?" not in p and not p.startswith("!")]
            if concrete:
                current = {
                    "alias": concrete[0],
                    "aliases": concrete,
                    "hostname": None,
                    "user": None,
                    "remote_forward_port": None,
                }
                hosts.append(current)
            else:
                current = None
            continue
        if re.match(r"^Match\s+", stripped, re.IGNORECASE):
            current = None
            continue
        if current is None:
            continue

        m_hn = re.match(r"^HostName\s+(\S+)", stripped, re.IGNORECASE)
        if m_hn and not current["hostname"]:
            current["hostname"] = m_hn.group(1)
            continue
        m_user = re.match(r"^User\s+(\S+)", stripped, re.IGNORECASE)
        if m_user and not current["user"]:
            current["user"] = m_user.group(1)
            continue
        m_rf = _REMOTE_FORWARD_RE.match(line)
        if m_rf:
            port = _extract_loopback_forward_port(m_rf.group("bind"), m_rf.group("target"))
            if port is not None:
                current["remote_forward_port"] = port
    return hosts


def patch_ssh_config(
    ssh_config_path: Path,
    ssh_host: str,
    port: int,
    *,
    previous_port: int | None = None,
) -> dict[str, Any]:
    """Idempotently configure RemoteForward + ServerAlive for `ssh_host` in ~/.ssh/config.

    Never writes inline `#` comments on OpenSSH directive lines (OpenSSH rejects
    trailing comments on RemoteForward). Always backs up existing config first.
    """
    alias_input = ssh_host.strip()
    if not alias_input:
        return {"ok": False, "changed": False, "error": "Empty ssh_host"}

    parsed_user: str | None = None
    parsed_hostname: str | None = None
    target_alias = alias_input
    if "@" in alias_input:
        parsed_user, parsed_hostname = alias_input.split("@", 1)
        target_alias = parsed_hostname

    original = ssh_config_path.read_text(encoding="utf-8", errors="replace") if ssh_config_path.is_file() else ""
    newline = _detect_line_ending(original) if original else ("\r\n" if os.name == "nt" else "\n")
    lines = original.splitlines()

    # Locate matching Host block
    block_start: int | None = None
    block_end: int = len(lines)
    for idx, line in enumerate(lines):
        stripped = line.strip()
        m_host = re.match(r"^Host\s+(.+)$", stripped, re.IGNORECASE)
        if m_host:
            patterns = m_host.group(1).split()
            if block_start is not None:
                block_end = idx
                break
            if target_alias in patterns or alias_input in patterns:
                block_start = idx
        elif block_start is not None and re.match(r"^Match\s+", stripped, re.IGNORECASE):
            block_end = idx
            break

    desired_rf = f"RemoteForward 127.0.0.1:{port} 127.0.0.1:{port}"
    action = "unchanged"

    if block_start is not None:
        block = lines[block_start:block_end]
        indent = "    "
        for b_line in block[1:]:
            m_ind = re.match(r"^([ \t]+)\S", b_line)
            if m_ind:
                indent = m_ind.group(1)
                break

        has_sai = any(re.match(r"^[ \t]*ServerAliveInterval\s+", b, re.IGNORECASE) for b in block[1:])
        has_sacm = any(re.match(r"^[ \t]*ServerAliveCountMax\s+", b, re.IGNORECASE) for b in block[1:])

        rf_line_idx: int | None = None
        for rel_idx in range(1, len(block)):
            b_line = block[rel_idx]
            if rel_idx >= 2 and block[rel_idx - 1].strip() == _SSH_MANAGED_MARKER and _REMOTE_FORWARD_RE.match(b_line):
                rf_line_idx = rel_idx
                break
        if rf_line_idx is None:
            for rel_idx in range(1, len(block)):
                m_rf = _REMOTE_FORWARD_RE.match(block[rel_idx])
                if not m_rf:
                    continue
                existing_port = _extract_loopback_forward_port(m_rf.group("bind"), m_rf.group("target"))
                if existing_port is not None and (
                    existing_port == port
                    or (previous_port is not None and existing_port == previous_port)
                    or (18000 <= existing_port <= 18999)
                ):
                    rf_line_idx = rel_idx
                    break

        new_block = list(block)
        if rf_line_idx is not None:
            expected_line = f"{indent}{desired_rf}"
            if new_block[rf_line_idx].strip().lower() != desired_rf.lower():
                new_block[rf_line_idx] = expected_line
                action = "updated"
        else:
            insert_at = len(new_block)
            while insert_at > 1 and not new_block[insert_at - 1].strip():
                insert_at -= 1
            to_insert = [f"{indent}{_SSH_MANAGED_MARKER}", f"{indent}{desired_rf}"]
            new_block[insert_at:insert_at] = to_insert
            action = "updated"

        if not has_sai or not has_sacm:
            insert_at = len(new_block)
            while insert_at > 1 and not new_block[insert_at - 1].strip():
                insert_at -= 1
            extras: list[str] = []
            if not has_sai:
                extras.append(f"{indent}ServerAliveInterval 30")
            if not has_sacm:
                extras.append(f"{indent}ServerAliveCountMax 3")
            new_block[insert_at:insert_at] = extras
            action = "updated"

        new_lines = lines[:block_start] + new_block + lines[block_end:]
    else:
        new_lines = list(lines)
        if new_lines and new_lines[-1].strip():
            new_lines.append("")
        new_lines.append(f"Host {target_alias}")
        if parsed_hostname:
            new_lines.append(f"    HostName {parsed_hostname}")
        if parsed_user:
            new_lines.append(f"    User {parsed_user}")
        new_lines.append(f"    {_SSH_MANAGED_MARKER}")
        new_lines.append(f"    {desired_rf}")
        new_lines.append("    ServerAliveInterval 30")
        new_lines.append("    ServerAliveCountMax 3")
        action = "added_host"

    new_text = newline.join(new_lines) + newline
    changed = new_text != original
    backup_path: Path | None = None
    if changed:
        ssh_config_path.parent.mkdir(parents=True, exist_ok=True)
        if ssh_config_path.is_file():
            backup_path = ssh_config_path.with_name(f"{ssh_config_path.name}.bes_hil.bak")
            shutil.copy2(ssh_config_path, backup_path)
        _atomic_write_text(ssh_config_path, new_text)

    return {
        "ok": True,
        "changed": changed,
        "action": action if changed else "unchanged",
        "host": target_alias,
        "ssh_config": str(ssh_config_path),
        "backup": str(backup_path) if backup_path else None,
        "remote_forward": desired_rf,
    }


# ---------------------------------------------------------------------------
# Token / Port resolution & Samba / Linux SSH synchronization
# ---------------------------------------------------------------------------


def resolve_or_create_token(
    *,
    cli_token: str | None,
    token_file: Path,
    samba_root: Path | None = None,
) -> dict[str, Any]:
    """Resolve existing token or generate a new one; sync to local + Samba."""
    source = "generated"
    token = (cli_token or "").strip() or os.environ.get("BES_HIL_BRIDGE_TOKEN", "").strip()
    if token:
        source = "cli_or_env"

    samba_token_file = (samba_root / ".bes_hil_bridge.token") if samba_root else None
    if not token and samba_token_file and samba_token_file.is_file():
        candidate = samba_token_file.read_text(encoding="utf-8", errors="replace").strip()
        if candidate:
            token = candidate
            source = "samba_existing"

    if not token and token_file.is_file():
        candidate = token_file.read_text(encoding="utf-8", errors="replace").strip()
        if candidate:
            token = candidate
            source = "local_existing"

    if not token:
        token = secrets.token_urlsafe(24)
        source = "generated"

    _atomic_write_text(token_file, token + "\n", secret=True)

    samba_synced = False
    samba_error: str | None = None
    if samba_token_file is not None:
        try:
            if samba_root and samba_root.exists():
                _atomic_write_text(samba_token_file, token + "\n", secret=True)
                samba_synced = True
            else:
                samba_error = f"Samba root does not exist: {samba_root}"
        except OSError as exc:
            samba_error = str(exc)

    return {
        "token": token,
        "token_file": str(token_file),
        "token_fingerprint": _token_fingerprint(token),
        "source": source,
        "samba_token_file": str(samba_token_file) if samba_token_file else None,
        "samba_synced": samba_synced,
        "samba_error": samba_error,
    }


def sync_port_files(port: int, local_port_file: Path, samba_root: Path | None = None) -> dict[str, Any]:
    _atomic_write_text(local_port_file, f"{port}\n")
    samba_port_file = (samba_root / ".bes_hil_bridge.port") if samba_root else None
    samba_synced = False
    samba_error: str | None = None
    if samba_port_file is not None:
        try:
            if samba_root and samba_root.exists():
                _atomic_write_text(samba_port_file, f"{port}\n")
                samba_synced = True
            else:
                samba_error = f"Samba root does not exist: {samba_root}"
        except OSError as exc:
            samba_error = str(exc)
    return {
        "port": port,
        "local_port_file": str(local_port_file),
        "samba_port_file": str(samba_port_file) if samba_port_file else None,
        "samba_synced": samba_synced,
        "samba_error": samba_error,
    }


def query_remote_linux_port_hint(ssh_host: str) -> dict[str, Any]:
    """Best-effort non-interactive query of remote Linux port file / UID."""
    ssh_exe = shutil.which("ssh")
    if not ssh_exe:
        return {"ok": False, "reason": "ssh executable not found"}
    remote_cmd = (
        "if [ -f ~/.bes_hil_bridge.port ]; then echo PORT=$(cat ~/.bes_hil_bridge.port); fi; "
        "echo UID=$(id -u)"
    )
    try:
        proc = subprocess.run(
            [ssh_exe, "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", ssh_host, remote_cmd],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except Exception as exc:
        return {"ok": False, "reason": str(exc)}
    if proc.returncode != 0:
        return {"ok": False, "reason": (proc.stderr or "").strip() or f"ssh exited {proc.returncode}"}

    existing_port: int | None = None
    uid: int | None = None
    for line in (proc.stdout or "").splitlines():
        if line.startswith("PORT="):
            val = line.split("=", 1)[1].strip()
            if val.isdigit():
                existing_port = int(val)
        elif line.startswith("UID="):
            val = line.split("=", 1)[1].strip()
            if val.isdigit():
                uid = int(val)
    suggested = existing_port or ((18000 + (uid % 1000)) if uid is not None else None)
    return {"ok": True, "existing_port": existing_port, "uid": uid, "suggested_port": suggested}


def sync_to_remote_linux(ssh_host: str, *, token: str, port: int) -> dict[str, Any]:
    """Push token + port to remote Linux over SSH stdin (never exposes token in argv)."""
    ssh_exe = shutil.which("ssh")
    if not ssh_exe:
        return {"ok": False, "skipped": False, "error": "ssh executable not found in PATH"}

    # Pass script via `sh -c '...'` with zero single-quotes inside; pass token & port ONLY on stdin (invisible to `ps`).
    remote_oneliner = (
        "set -e; umask 077; "
        "IFS= read -r BES_TOK; IFS= read -r BES_PORT; "
        'printf "%s\\n" "$BES_TOK" > "$HOME/.bes_hil_bridge.token"; '
        'chmod 600 "$HOME/.bes_hil_bridge.token" 2>/dev/null || true; '
        'printf "%s\\n" "$BES_PORT" > "$HOME/.bes_hil_bridge.port"; '
        "SKILL_FOUND=none; "
        'for d in "$HOME/.agents/skills/bes-hil-loop" "$HOME/.claude/skills/bes-hil-loop"; do '
        '  if [ -f "$d/scripts/bes_hil_runner.py" ]; then SKILL_FOUND="$d"; break; fi; '
        "done; "
        "FWD_CFG=unknown; "
        "if [ -r /etc/ssh/sshd_config ]; then "
        '  FWD_LINE=$(grep -iE "^[[:space:]]*AllowTcpForwarding" /etc/ssh/sshd_config | tail -n 1 || true); '
        '  if [ -n "$FWD_LINE" ]; then FWD_CFG="$FWD_LINE"; fi; '
        "fi; "
        'printf "SYNC_OK=1\\nLINUX_SKILL=%s\\nSSHD_FWD=%s\\n" "$SKILL_FOUND" "$FWD_CFG"'
    )
    try:
        proc = subprocess.run(
            [ssh_exe, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", ssh_host, f"sh -c '{remote_oneliner}'"],
            input=f"{token}\n{port}\n",
            capture_output=True,
            text=True,
            timeout=15,
        )
    except Exception as exc:
        return {"ok": False, "host": ssh_host, "error": str(exc)}

    if proc.returncode != 0:
        return {
            "ok": False,
            "host": ssh_host,
            "returncode": proc.returncode,
            "error": (proc.stderr or "").strip() or f"ssh exited with code {proc.returncode}",
        }

    parsed: dict[str, str] = {}
    for line in (proc.stdout or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            parsed[k.strip()] = v.strip()

    fwd_val = parsed.get("SSHD_FWD", "unknown")
    fwd_warning = "no" in fwd_val.lower() and "allowtcpforwarding" in fwd_val.lower()
    return {
        "ok": parsed.get("SYNC_OK") == "1",
        "host": ssh_host,
        "linux_skill": parsed.get("LINUX_SKILL", "none"),
        "sshd_allow_tcp_forwarding": fwd_val,
        "sshd_forwarding_blocked": fwd_warning,
    }


def sync_skill_to_remote_linux(
    ssh_host: str,
    *,
    skill_dir: Path = _SKILL_DIR,
    remote_dir: str = "~/.agents/skills/bes-hil-loop",
) -> dict[str, Any]:
    """Stream `bes-hil-loop` skill directory to Linux host using stdlib tarfile over SSH."""
    ssh_exe = shutil.which("ssh")
    if not ssh_exe:
        return {"ok": False, "error": "ssh executable not found in PATH"}

    buf = io.BytesIO()
    excluded_parts = {"__pycache__", ".pytest_cache", "Results", ".git"}
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for path in sorted(skill_dir.rglob("*")):
            rel = path.relative_to(skill_dir)
            if any(part in excluded_parts for part in rel.parts):
                continue
            if path.suffix == ".pyc":
                continue
            tf.add(path, arcname=rel.as_posix(), recursive=False)

    # Expand leading ~ on remote Linux side safely
    if remote_dir.startswith("~/"):
        remote_expr = f'"$HOME/{remote_dir[2:]}"'
    else:
        remote_expr = f'"{remote_dir}"'
    remote_cmd = f"mkdir -p {remote_expr} && tar -xzf - -C {remote_expr}"
    try:
        proc = subprocess.run(
            [ssh_exe, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", ssh_host, remote_cmd],
            input=buf.getvalue(),
            capture_output=True,
            timeout=60,
        )
    except Exception as exc:
        return {"ok": False, "host": ssh_host, "remote_dir": remote_dir, "error": str(exc)}

    return {
        "ok": proc.returncode == 0,
        "host": ssh_host,
        "remote_dir": remote_dir,
        "bytes_sent": len(buf.getvalue()),
        "error": (proc.stderr or b"").decode("utf-8", errors="replace").strip() if proc.returncode != 0 else None,
    }


# ---------------------------------------------------------------------------
# Windows Startup folder integration (zero-admin, opt-in)
# ---------------------------------------------------------------------------


def manage_windows_startup(action: str, *, python_exe: str, deploy_script: Path) -> dict[str, Any]:
    if os.name != "nt":
        return {"ok": False, "error": "Windows Startup integration is only supported on Windows"}
    appdata = os.environ.get("APPDATA", "")
    if not appdata:
        return {"ok": False, "error": "APPDATA environment variable not set"}
    startup_dir = Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
    launcher = startup_dir / "bes_hil_bridge_autostart.vbs"
    if action == "remove":
        if launcher.is_file():
            launcher.unlink()
            return {"ok": True, "action": "removed", "path": str(launcher)}
        return {"ok": True, "action": "already_absent", "path": str(launcher)}

    startup_dir.mkdir(parents=True, exist_ok=True)
    py_escaped = str(python_exe).replace('"', '""')
    script_escaped = str(deploy_script.resolve()).replace('"', '""')
    vbs = (
        'Set WshShell = CreateObject("WScript.Shell")\r\n'
        f'WshShell.Run """{py_escaped}"" ""{script_escaped}"" restart --yes", 0, False\r\n'
    )
    _atomic_write_text(launcher, vbs)
    return {"ok": True, "action": "installed", "path": str(launcher)}


# ---------------------------------------------------------------------------
# Bridge & Tunnel launch / stop
# ---------------------------------------------------------------------------


def build_bridge_command(
    *,
    python_exe: str,
    port: int,
    token_file: Path,
    workdir: Path,
    skills_dir: Path,
    board_profile: Path | None = None,
    require_approval: bool = False,
    require_lease: bool = False,
    no_inprocess: bool = False,
    no_warmup: bool = False,
) -> list[str]:
    bridge_script = _SCRIPT_DIR / "win_lab_bridge.py"
    cmd = [
        python_exe,
        str(bridge_script),
        "--host",
        DEFAULT_HOST,
        "--port",
        str(port),
        "--token-file",
        str(token_file),
        "--workdir",
        str(workdir),
        "--skills-dir",
        str(skills_dir),
        "--python",
        python_exe,
    ]
    if board_profile and board_profile.is_file():
        cmd.extend(["--board-profile", str(board_profile)])
    if require_approval:
        cmd.append("--require-approval")
    if require_lease:
        cmd.append("--require-lease")
    if no_inprocess:
        cmd.append("--no-inprocess")
    if no_warmup:
        cmd.append("--no-warmup")
    return cmd


def _spawn_detached(cmd: list[str], *, log_file: Path, cwd: Path) -> subprocess.Popen[Any]:
    log_file.parent.mkdir(parents=True, exist_ok=True)
    cwd.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    env["PYTHONUNBUFFERED"] = "1"

    log_handle = open(log_file, "ab")
    banner = f"\n=== bes-hil-loop bridge start ({time.strftime('%Y-%m-%d %H:%M:%S')}) ===\n".encode("utf-8")
    log_handle.write(banner)
    log_handle.flush()

    kwargs: dict[str, Any] = {
        "cwd": str(cwd),
        "stdin": subprocess.DEVNULL,
        "stdout": log_handle,
        "stderr": subprocess.STDOUT,
        "env": env,
        "close_fds": True,
    }
    if os.name == "nt":
        creationflags = (
            getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
            | getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        )
        kwargs["creationflags"] = creationflags
    else:
        kwargs["start_new_session"] = True

    try:
        return subprocess.Popen(cmd, **kwargs)
    finally:
        log_handle.close()


def stop_bridge_and_tunnel(paths: dict[str, Path], *, target_port: int | None = None) -> dict[str, Any]:
    state = _read_json(paths["state"])
    port = target_port or int(state.get("port") or 0) or None
    token_path = Path(state.get("token_file") or paths["token"])
    token = token_path.read_text(encoding="utf-8", errors="replace").strip() if token_path.is_file() else ""

    safe_sd: dict[str, Any] = {"checked": False, "triggered": False}
    if port and token and _is_port_listening(port):
        safe_sd = safe_shutdown_if_energized(port, token)

    stopped_pids: list[dict[str, Any]] = []
    seen: set[int] = set()

    recorded_pid = state.get("pid")
    if isinstance(recorded_pid, int) and recorded_pid > 0:
        seen.add(recorded_pid)
        stopped_pids.append(terminate_pid(recorded_pid, expected_substring="win_lab_bridge.py"))

    if port is not None:
        for item in find_running_bridge_pids(target_port=port):
            pid = int(item["pid"])
            if pid not in seen:
                seen.add(pid)
                stopped_pids.append(terminate_pid(pid, expected_substring="win_lab_bridge.py"))

    tunnel_stop: dict[str, Any] | None = None
    tunnel_state = _read_json(paths["tunnel_state"])
    tunnel_pid = state.get("tunnel_pid") or tunnel_state.get("supervisor_pid")
    tunnel_ssh_pid = tunnel_state.get("ssh_pid")
    if isinstance(tunnel_pid, int) and tunnel_pid > 0:
        # Backward compatible: older runs stored raw `ssh` PID; newer runs store `tunnel-watch` supervisor PID.
        cmd_line = get_process_cmdline(tunnel_pid).lower()
        expected = "win_bridge_deploy.py" if "win_bridge_deploy.py" in cmd_line else "ssh"
        tunnel_stop = terminate_pid(tunnel_pid, expected_substring=expected)
    if isinstance(tunnel_ssh_pid, int) and tunnel_ssh_pid > 0 and tunnel_ssh_pid != tunnel_pid:
        ssh_stop = terminate_pid(tunnel_ssh_pid, expected_substring="ssh")
        if tunnel_stop is None:
            tunnel_stop = ssh_stop
        else:
            tunnel_stop["ssh_child_stopped"] = ssh_stop

    if paths["tunnel_state"].is_file():
        tunnel_state["state"] = "stopped"
        tunnel_state["supervisor_pid"] = None
        tunnel_state["ssh_pid"] = None
        tunnel_state["stopped_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        _write_json(paths["tunnel_state"], tunnel_state)

    if paths["state"].is_file():
        state["running"] = False
        state["stopped_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        state["pid"] = None
        state["tunnel_pid"] = None
        _write_json(paths["state"], state)

    return {
        "ok": True,
        "port": port,
        "safe_shutdown": safe_sd,
        "bridge_stopped": stopped_pids,
        "tunnel_stopped": tunnel_stop,
    }


def _ssh_config_has_same_remote_forward(ssh_config_path: Path, ssh_host: str, port: int) -> bool:
    for entry in parse_ssh_config_hosts(ssh_config_path):
        if ssh_host in entry.get("aliases", []) and entry.get("remote_forward_port") == port:
            return True
    return False


def run_tunnel_supervisor(
    ssh_host: str,
    port: int,
    paths: dict[str, Path],
    *,
    max_restarts: int | None = None,
    initial_backoff_s: float = 2.0,
    max_backoff_s: float = 30.0,
    healthy_hold_s: float = 2.0,
) -> int:
    """Supervise `ssh -N -R` with keepalive, telemetry, and auto-reconnect backoff."""
    ssh_exe = shutil.which("ssh")
    tunnel_state_path = paths["tunnel_state"]
    log_path = paths["tunnel_log"]
    log_path.parent.mkdir(parents=True, exist_ok=True)

    stop_requested = False
    active_child: subprocess.Popen[Any] | None = None

    def _on_signal(_signum: int, _frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True
        if active_child is not None and active_child.poll() is None:
            try:
                active_child.terminate()
            except OSError:
                pass

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _on_signal)
        except (ValueError, OSError):
            pass

    def _log(msg: str) -> None:
        line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [tunnel-watch] {msg}\n"
        try:
            with open(log_path, "a", encoding="utf-8", errors="replace") as lf:
                lf.write(line)
        except OSError:
            pass

    def _save_state(
        state_name: str,
        *,
        ssh_pid: int | None = None,
        reconnect_count: int = 0,
        last_connected_at: str | None = None,
        last_exit_code: int | None = None,
        last_error: str | None = None,
    ) -> None:
        _write_json(
            tunnel_state_path,
            {
                "state": state_name,
                "supervisor_pid": os.getpid(),
                "ssh_pid": ssh_pid,
                "ssh_host": ssh_host,
                "port": port,
                "reconnect_count": reconnect_count,
                "last_connected_at": last_connected_at,
                "last_exit_code": last_exit_code,
                "last_error": last_error,
                "log_file": str(log_path),
                "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            },
        )

    if not ssh_exe:
        _log("ERROR: ssh executable not found in PATH")
        _save_state("failed", last_error="ssh executable not found in PATH")
        return 1

    # Avoid sending duplicate `-R` if ~/.ssh/config already defines RemoteForward for this exact host & port
    # (duplicate RemoteForward + ExitOnForwardFailure=yes causes OpenSSH to exit immediately).
    ssh_cmd = [
        ssh_exe,
        "-N",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        "TCPKeepAlive=yes",
    ]
    if not _ssh_config_has_same_remote_forward(paths["ssh_config"], ssh_host, port):
        ssh_cmd.extend(["-R", f"127.0.0.1:{port}:127.0.0.1:{port}"])
    ssh_cmd.append(ssh_host)

    reconnect_count = 0
    backoff_s = max(0.05, float(initial_backoff_s))
    last_connected_at: str | None = None

    _log(f"Starting SSH reverse tunnel supervisor for {ssh_host} (127.0.0.1:{port})")
    while not stop_requested:
        start_mono = time.monotonic()
        _save_state(
            "connecting",
            reconnect_count=reconnect_count,
            last_connected_at=last_connected_at,
        )
        try:
            active_child = subprocess.Popen(
                ssh_cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
        except Exception as exc:
            _log(f"Failed to launch ssh: {exc}")
            _save_state(
                "reconnecting",
                reconnect_count=reconnect_count,
                last_connected_at=last_connected_at,
                last_error=str(exc),
            )
            if max_restarts is not None and reconnect_count >= max_restarts:
                break
            reconnect_count += 1
            time.sleep(backoff_s)
            backoff_s = min(max_backoff_s, backoff_s * 2.0)
            continue

        _save_state(
            "connecting",
            ssh_pid=active_child.pid,
            reconnect_count=reconnect_count,
            last_connected_at=last_connected_at,
        )
        marked_connected = False
        while not stop_requested and active_child.poll() is None:
            if not marked_connected and (time.monotonic() - start_mono) >= healthy_hold_s:
                marked_connected = True
                last_connected_at = time.strftime("%Y-%m-%dT%H:%M:%S")
                _log(f"Tunnel active (ssh pid={active_child.pid}, port={port})")
                _save_state(
                    "connected",
                    ssh_pid=active_child.pid,
                    reconnect_count=reconnect_count,
                    last_connected_at=last_connected_at,
                )
            time.sleep(0.2)

        if stop_requested and active_child.poll() is None:
            try:
                active_child.terminate()
                active_child.wait(timeout=3.0)
            except Exception:
                try:
                    active_child.kill()
                except OSError:
                    pass
            break

        rc = active_child.returncode
        stderr_txt = ""
        try:
            if active_child.stderr is not None:
                stderr_txt = (active_child.stderr.read() or "").strip()
        except Exception:
            pass
        active_child = None
        uptime_s = time.monotonic() - start_mono

        err_summary = stderr_txt.splitlines()[-1] if stderr_txt else f"ssh exited with code {rc}"
        if "remote port forwarding failed" in stderr_txt.lower():
            err_summary = (
                f"{err_summary} (remote port {port} may already be forwarded by VS Code Remote-SSH or another session)"
            )
            sleep_s = max(backoff_s, min(max_backoff_s, 15.0))
        else:
            if uptime_s >= 30.0:
                backoff_s = max(0.05, float(initial_backoff_s))
            sleep_s = backoff_s

        _log(f"Tunnel exited (rc={rc}, uptime={uptime_s:.1f}s): {err_summary}")
        if max_restarts is not None and reconnect_count >= max_restarts:
            _save_state(
                "stopped",
                reconnect_count=reconnect_count,
                last_connected_at=last_connected_at,
                last_exit_code=rc,
                last_error=err_summary,
            )
            break

        reconnect_count += 1
        _save_state(
            "reconnecting",
            reconnect_count=reconnect_count,
            last_connected_at=last_connected_at,
            last_exit_code=rc,
            last_error=err_summary,
        )
        _log(f"Reconnecting in {sleep_s:.1f}s (attempt #{reconnect_count})...")
        wake_deadline = time.monotonic() + sleep_s
        while not stop_requested and time.monotonic() < wake_deadline:
            time.sleep(0.2)
        backoff_s = min(max_backoff_s, backoff_s * 2.0)

    _log("Tunnel supervisor stopped.")
    _save_state("stopped", reconnect_count=reconnect_count, last_connected_at=last_connected_at)
    return 0


def start_reverse_tunnel(
    ssh_host: str,
    port: int,
    *,
    python_exe: str,
    paths: dict[str, Path],
    cwd: Path,
) -> dict[str, Any]:
    ssh_exe = shutil.which("ssh")
    if not ssh_exe:
        return {"ok": False, "error": "ssh executable not found in PATH"}
    cmd = [
        python_exe,
        str(Path(__file__).resolve()),
        "tunnel-watch",
        "--ssh-host",
        ssh_host,
        "--port",
        str(port),
        "--state-dir",
        str(paths["home"]),
    ]
    proc = _spawn_detached(cmd, log_file=paths["tunnel_log"], cwd=cwd)

    # Wait briefly for supervisor to reach `connected` or report an immediate failure
    deadline = time.monotonic() + 3.5
    tstate: dict[str, Any] = {}
    while time.monotonic() < deadline:
        tstate = _read_json(paths["tunnel_state"])
        if tstate.get("supervisor_pid") == proc.pid and tstate.get("state") in ("connected", "reconnecting", "failed"):
            break
        if proc.poll() is not None:
            break
        time.sleep(0.2)

    alive = proc.poll() is None and is_pid_running(proc.pid)
    state_name = tstate.get("state") or ("connecting" if alive else "failed")
    ok = alive and state_name in ("connected", "connecting")
    return {
        "ok": ok,
        "pid": proc.pid if alive else None,
        "ssh_pid": tstate.get("ssh_pid"),
        "state": state_name,
        "auto_reconnect": True,
        "host": ssh_host,
        "port": port,
        "log_file": str(paths["tunnel_log"]),
        "error": tstate.get("last_error") if not ok else None,
    }


# ---------------------------------------------------------------------------
# Interactive one-shot prompt (only when TTY + first time + not --yes)
# ---------------------------------------------------------------------------


def _prompt_initial_setup(
    *,
    ssh_hosts: list[dict[str, Any]],
    saved_cfg: dict[str, Any],
    default_port: int,
    cli_ssh_host: str | None,
    cli_port: int | None,
    cli_samba_root: str | None,
    cli_tunnel: bool,
    cli_no_tunnel: bool,
    no_ssh: bool,
) -> tuple[str | None, int, str | None, bool]:
    ssh_host = cli_ssh_host or saved_cfg.get("ssh_host")
    samba_root = cli_samba_root or saved_cfg.get("samba_root")
    port = cli_port or saved_cfg.get("port")
    use_tunnel = True if cli_tunnel else (False if cli_no_tunnel else bool(saved_cfg.get("tunnel", True)))

    if not no_ssh and not ssh_host and ssh_hosts:
        print("\n[Setup] Detected SSH hosts in ~/.ssh/config:")
        default_idx = 1
        for idx, entry in enumerate(ssh_hosts, 1):
            hint = ""
            if entry.get("remote_forward_port"):
                hint = f"  [existing RemoteForward: {entry['remote_forward_port']}]"
                default_idx = idx
            elif entry.get("hostname"):
                hint = f"  ({entry['hostname']})"
            print(f"  [{idx}] {entry['alias']}{hint}")
        print("  [0] Skip SSH setup (Windows Bridge only)")
        ans = input(f"Select Linux SSH host [Enter={default_idx}]: ").strip()
        if ans == "":
            ssh_host = ssh_hosts[default_idx - 1]["alias"]
        elif ans == "0":
            ssh_host = None
        elif ans.isdigit() and 1 <= int(ans) <= len(ssh_hosts):
            ssh_host = ssh_hosts[int(ans) - 1]["alias"]
        else:
            ssh_host = ans

    if ssh_host and not no_ssh and not cli_tunnel and not cli_no_tunnel and not saved_cfg:
        print("\n[Setup] SSH reverse tunnel mode:")
        print("  [1] Built-in background SSH tunnel supervisor (auto-reconnect on drop) [Default]")
        print("  [2] ~/.ssh/config RemoteForward only (for VS Code Remote-SSH without duplicate tunnel)")
        t_ans = input("Select tunnel mode [Enter=1]: ").strip()
        use_tunnel = t_ans != "2"

    if port is None:
        suggested = default_port
        if ssh_host:
            for entry in ssh_hosts:
                if ssh_host in entry.get("aliases", []) and entry.get("remote_forward_port"):
                    suggested = int(entry["remote_forward_port"])
                    break
            else:
                hint = query_remote_linux_port_hint(ssh_host)
                if hint.get("ok") and hint.get("suggested_port"):
                    suggested = int(hint["suggested_port"])
        ans = input(f"Bridge loopback port [Enter={suggested}]: ").strip()
        if ans.isdigit():
            port = int(ans)
        else:
            port = suggested

    if samba_root is None and not saved_cfg:
        ans = input("Optional Samba drive/path for Linux home (e.g. X:\\ , Enter to skip): ").strip()
        samba_root = ans or None

    return ssh_host, int(port), samba_root, use_tunnel


# ---------------------------------------------------------------------------
# Hardware quick probe via running bridge
# ---------------------------------------------------------------------------


def probe_hardware_via_bridge(port: int, token: str) -> dict[str, Any]:
    url = f"http://{DEFAULT_HOST}:{port}/run"
    out: dict[str, Any] = {}
    for label, skill, argv in (
        ("com_ports", "bes-download", ["ports"]),
        ("ch9114f", "ch9114f-gpio", ["list"]),
        ("ppk2", "ppk2-debug", ["list"]),
    ):
        st, body = bridge_http_json(
            url,
            token,
            method="POST",
            payload={"skill": skill, "args": argv, "timeout": 15.0},
            timeout=20.0,
        )
        out[label] = {"ok": st == 200 and bool(body.get("ok")), "result": body.get("parsed") or body}
    return out


# ---------------------------------------------------------------------------
# Core commands: deploy, status, restart, stop, logs, doctor
# ---------------------------------------------------------------------------


def cmd_deploy(args: argparse.Namespace, paths: dict[str, Path], *, reuse_saved_only: bool = False) -> dict[str, Any]:
    saved_cfg = _read_json(paths["config"])
    ssh_hosts = parse_ssh_config_hosts(paths["ssh_config"])

    workdir = (
        Path(args.workdir).expanduser().resolve()
        if args.workdir
        else Path(saved_cfg.get("workdir") or paths["workdir"]).expanduser().resolve()
    )
    workdir.mkdir(parents=True, exist_ok=True)
    python_exe = auto_detect_python(args.python or saved_cfg.get("python"), workdir)
    skills_dir = auto_detect_skills_dir(args.skills_dir or saved_cfg.get("skills_dir"), workdir)

    if args.no_board_profile:
        board_profile: Path | None = None
    elif args.board_profile:
        board_profile = Path(args.board_profile).expanduser().resolve()
    elif saved_cfg.get("board_profile"):
        cand = Path(saved_cfg["board_profile"]).expanduser().resolve()
        board_profile = cand if cand.is_file() else _default_board_profile()
    else:
        board_profile = _default_board_profile()

    # 1. Dependency check (+ auto-install if missing and allowed)
    deps = check_python_dependencies(python_exe)
    dep_install: dict[str, Any] | None = None
    if not deps["ok"] and not args.no_install_deps:
        dep_install = install_python_dependencies(python_exe, deps["missing_packages"])
        deps = check_python_dependencies(python_exe)

    # 2. Skills check
    skills_info = inspect_skills(skills_dir)

    # 3. Resolve SSH host, port, Samba root
    local_port_hint: int | None = None
    if paths["port"].is_file():
        raw_p = paths["port"].read_text(encoding="utf-8", errors="replace").strip()
        if raw_p.isdigit():
            local_port_hint = int(raw_p)

    interactive = (
        sys.stdin.isatty()
        and not args.yes
        and not args.json
        and not reuse_saved_only
        and not saved_cfg
        and args.ssh_host is None
        and args.port is None
    )

    default_port = local_port_hint or DEFAULT_PORT
    if interactive:
        ssh_host, port, samba_root_str, eff_tunnel = _prompt_initial_setup(
            ssh_hosts=ssh_hosts,
            saved_cfg=saved_cfg,
            default_port=default_port,
            cli_ssh_host=args.ssh_host,
            cli_port=args.port,
            cli_samba_root=args.samba_root,
            cli_tunnel=bool(args.tunnel),
            cli_no_tunnel=bool(args.no_tunnel),
            no_ssh=args.no_ssh,
        )
    else:
        ssh_host = None if args.no_ssh else (args.ssh_host or saved_cfg.get("ssh_host"))
        if not args.no_ssh and not ssh_host:
            # Auto-pick unambiguously if exactly one SSH host already has a loopback RemoteForward
            rf_hosts = [h for h in ssh_hosts if h.get("remote_forward_port")]
            if len(rf_hosts) == 1:
                ssh_host = rf_hosts[0]["alias"]
        samba_root_str = args.samba_root if args.samba_root is not None else saved_cfg.get("samba_root")
        if args.no_ssh or args.no_tunnel:
            eff_tunnel = False
        elif args.tunnel:
            eff_tunnel = True
        else:
            eff_tunnel = bool(saved_cfg.get("tunnel", True))

        resolved_port = args.port or saved_cfg.get("port")
        if resolved_port is None and ssh_host:
            for h in ssh_hosts:
                if ssh_host in h.get("aliases", []) and h.get("remote_forward_port"):
                    resolved_port = int(h["remote_forward_port"])
                    break
        if resolved_port is None and local_port_hint:
            resolved_port = local_port_hint
        if resolved_port is None and ssh_host and not args.no_ssh_sync:
            hint = query_remote_linux_port_hint(ssh_host)
            if hint.get("ok") and hint.get("suggested_port"):
                resolved_port = int(hint["suggested_port"])
        port = int(resolved_port or DEFAULT_PORT)

    if not (1024 <= port <= 65535):
        return {"ok": False, "error": f"Invalid port {port}; must be between 1024 and 65535"}

    samba_root = Path(samba_root_str).expanduser() if samba_root_str else None
    token_file = (
        Path(args.token_file).expanduser().resolve()
        if args.token_file
        else Path(saved_cfg.get("token_file") or paths["token"]).expanduser().resolve()
    )

    # 4. Token & port persistence (+ Samba sync)
    tok_info = resolve_or_create_token(cli_token=args.token, token_file=token_file, samba_root=samba_root)
    token = tok_info["token"]
    port_info = sync_port_files(port, paths["port"], samba_root=samba_root)

    # 5. Patch ~/.ssh/config RemoteForward only when NOT using built-in tunnel supervisor
    # (prevents duplicate RemoteForward conflicts between normal SSH/VS Code sessions and `tunnel-watch`).
    ssh_cfg_res: dict[str, Any] = {"skipped": True}
    if ssh_host and not args.no_ssh and not args.no_ssh_config and not eff_tunnel:
        prev_port = saved_cfg.get("port") if isinstance(saved_cfg.get("port"), int) else None
        ssh_cfg_res = patch_ssh_config(paths["ssh_config"], ssh_host, port, previous_port=prev_port)
    elif ssh_host and not args.no_ssh and eff_tunnel:
        ssh_cfg_res = {"skipped": True, "reason": "managed_by_builtin_tunnel_supervisor"}

    # 6. Sync token & port to remote Linux over SSH
    ssh_sync_res: dict[str, Any] = {"skipped": True}
    if ssh_host and not args.no_ssh and not args.no_ssh_sync:
        ssh_sync_res = sync_to_remote_linux(ssh_host, token=token, port=port)

    # 6b. Optional Linux skill deployment
    linux_skill_sync: dict[str, Any] = {"skipped": True}
    if ssh_host and args.sync_linux_skill and not args.no_ssh:
        linux_skill_sync = sync_skill_to_remote_linux(
            ssh_host,
            skill_dir=_SKILL_DIR,
            remote_dir=args.linux_skill_dir,
        )

    # 7. Save reusable config (NEVER store raw token!)
    eff_require_approval = bool(args.require_approval or (reuse_saved_only and saved_cfg.get("require_approval")))
    eff_require_lease = bool(args.require_lease or (reuse_saved_only and saved_cfg.get("require_lease")))
    eff_no_inprocess = bool(args.no_inprocess or (reuse_saved_only and saved_cfg.get("no_inprocess")))
    eff_no_warmup = bool(args.no_warmup or (reuse_saved_only and saved_cfg.get("no_warmup")))
    new_cfg = {
        "port": port,
        "ssh_host": ssh_host,
        "tunnel": bool(eff_tunnel and ssh_host and not args.no_ssh),
        "samba_root": str(samba_root) if samba_root else None,
        "token_file": str(token_file),
        "workdir": str(workdir),
        "skills_dir": str(skills_dir),
        "python": python_exe,
        "board_profile": str(board_profile) if board_profile else None,
        "require_approval": eff_require_approval,
        "require_lease": eff_require_lease,
        "no_inprocess": eff_no_inprocess,
        "no_warmup": eff_no_warmup,
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    _write_json(paths["config"], new_cfg)

    # 8. Optional Windows Startup integration
    startup_res: dict[str, Any] | None = None
    if args.install_startup:
        startup_res = manage_windows_startup("install", python_exe=python_exe, deploy_script=Path(__file__))
    elif args.remove_startup:
        startup_res = manage_windows_startup("remove", python_exe=python_exe, deploy_script=Path(__file__))

    # 9. Stop stale bridge on target/previous port safely
    stop_res = stop_bridge_and_tunnel(paths, target_port=port)
    if _is_port_listening(port):
        # Give OS a short moment to release socket after process exit
        for _ in range(10):
            if not _is_port_listening(port):
                break
            time.sleep(0.2)

    if _is_port_listening(port):
        return {
            "ok": False,
            "error": (
                f"Port 127.0.0.1:{port} is still occupied by a non-bridge process. "
                f"Re-run with --port <other_port> (e.g. --port {port + 1})."
            ),
            "port": port,
            "stop_result": stop_res,
        }

    bridge_cmd = build_bridge_command(
        python_exe=python_exe,
        port=port,
        token_file=token_file,
        workdir=workdir,
        skills_dir=skills_dir,
        board_profile=board_profile,
        require_approval=eff_require_approval,
        require_lease=eff_require_lease,
        no_inprocess=eff_no_inprocess,
        no_warmup=eff_no_warmup,
    )

    # 10. Foreground mode (blocks until Ctrl+C)
    if args.foreground:
        if not args.json:
            print(f"[INFO] Starting Windows Lab Bridge in foreground on http://{DEFAULT_HOST}:{port} (Ctrl+C to stop)...")
        proc = subprocess.run(bridge_cmd, cwd=str(workdir))
        return {"ok": proc.returncode == 0, "mode": "foreground", "returncode": proc.returncode, "port": port}

    # 11. Background daemon launch + live /health check
    proc = _spawn_detached(bridge_cmd, log_file=paths["log"], cwd=workdir)
    health_res = wait_for_bridge_health(port, token, timeout_s=float(args.health_timeout))

    tunnel_res: dict[str, Any] = {"skipped": True}
    if health_res["ok"] and eff_tunnel and ssh_host and not args.no_ssh:
        tunnel_res = start_reverse_tunnel(
            ssh_host,
            port,
            python_exe=python_exe,
            paths=paths,
            cwd=workdir,
        )

    state_data = {
        "running": bool(health_res["ok"]),
        "pid": proc.pid if health_res["ok"] else None,
        "tunnel_pid": tunnel_res.get("pid") if tunnel_res.get("ok") else None,
        "url": f"http://{DEFAULT_HOST}:{port}",
        "port": port,
        "token_file": str(token_file),
        "token_fingerprint": tok_info["token_fingerprint"],
        "workdir": str(workdir),
        "skills_dir": str(skills_dir),
        "python": python_exe,
        "board_profile": str(board_profile) if board_profile else None,
        "ssh_host": ssh_host,
        "log_file": str(paths["log"]),
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    _write_json(paths["state"], state_data)

    hw_probe: dict[str, Any] | None = None
    if health_res["ok"] and args.probe_hw:
        hw_probe = probe_hardware_via_bridge(port, token)

    result = {
        "ok": bool(health_res["ok"]),
        "action": "deploy",
        "url": f"http://{DEFAULT_HOST}:{port}",
        "port": port,
        "pid": proc.pid,
        "log_file": str(paths["log"]),
        "config_file": str(paths["config"]),
        "dependencies": deps,
        "dependency_install": dep_install,
        "skills": skills_info,
        "token": {
            "token_file": tok_info["token_file"],
            "token_fingerprint": tok_info["token_fingerprint"],
            "source": tok_info["source"],
            "samba_synced": tok_info["samba_synced"],
            "samba_token_file": tok_info["samba_token_file"],
            "samba_error": tok_info["samba_error"],
        },
        "port_sync": port_info,
        "ssh_config": ssh_cfg_res,
        "ssh_sync": ssh_sync_res,
        "linux_skill_sync": linux_skill_sync,
        "tunnel": tunnel_res,
        "startup": startup_res,
        "health": health_res,
        "hardware_probe": hw_probe,
        "linux_verify_cmd": "python3 ~/.agents/skills/bes-hil-loop/scripts/bes_hil_runner.py doctor",
    }
    return redact_secrets(result, (token,))


def cmd_status(args: argparse.Namespace, paths: dict[str, Path]) -> dict[str, Any]:
    cfg = _read_json(paths["config"])
    state = _read_json(paths["state"])
    port = int(args.port or state.get("port") or cfg.get("port") or DEFAULT_PORT)
    token_file = Path(args.token_file or state.get("token_file") or cfg.get("token_file") or paths["token"])
    token = token_file.read_text(encoding="utf-8", errors="replace").strip() if token_file.is_file() else ""

    pid = state.get("pid")
    pid_alive = is_pid_running(pid) if isinstance(pid, int) else False
    tunnel_state = _read_json(paths["tunnel_state"])
    tunnel_pid = state.get("tunnel_pid") or tunnel_state.get("supervisor_pid")
    tunnel_alive = is_pid_running(tunnel_pid) if isinstance(tunnel_pid, int) else False
    tunnel_ssh_pid = tunnel_state.get("ssh_pid")
    tunnel_ssh_alive = is_pid_running(tunnel_ssh_pid) if isinstance(tunnel_ssh_pid, int) else False
    listening = _is_port_listening(port)

    health: dict[str, Any] = {"ok": False}
    if listening:
        st, body = bridge_http_json(f"http://{DEFAULT_HOST}:{port}/health", token, method="GET", timeout=3.0)
        health = {"ok": st == 200 and body.get("ok") is True, "http_status": st, "body": body}

    ssh_host = args.ssh_host or cfg.get("ssh_host") or state.get("ssh_host")
    ssh_hosts = parse_ssh_config_hosts(paths["ssh_config"])
    ssh_rf_port: int | None = None
    if ssh_host:
        for h in ssh_hosts:
            if ssh_host in h.get("aliases", []):
                ssh_rf_port = h.get("remote_forward_port")
                break

    res = {
        "ok": bool(health.get("ok")),
        "running": bool(health.get("ok")),
        "url": f"http://{DEFAULT_HOST}:{port}",
        "port": port,
        "listening": listening,
        "pid": pid,
        "pid_alive": pid_alive,
        "tunnel_pid": tunnel_pid,
        "tunnel_alive": tunnel_alive,
        "tunnel_ssh_pid": tunnel_ssh_pid,
        "tunnel_ssh_alive": tunnel_ssh_alive,
        "tunnel_state": tunnel_state.get("state") if tunnel_state else None,
        "tunnel_reconnect_count": tunnel_state.get("reconnect_count", 0) if tunnel_state else 0,
        "tunnel_last_error": tunnel_state.get("last_error") if tunnel_state else None,
        "tunnel_log_file": str(paths["tunnel_log"]),
        "ssh_host": ssh_host,
        "ssh_remote_forward_port": ssh_rf_port,
        "ssh_port_matches": (ssh_rf_port == port) if ssh_rf_port is not None else None,
        "token_file": str(token_file),
        "token_exists": token_file.is_file(),
        "token_fingerprint": _token_fingerprint(token),
        "log_file": str(paths["log"]),
        "started_at": state.get("started_at"),
        "health": health,
    }
    return redact_secrets(res, (token,))


def cmd_logs(args: argparse.Namespace, paths: dict[str, Path]) -> dict[str, Any]:
    log_path = paths["tunnel_log"] if args.tunnel else paths["log"]
    if not log_path.is_file():
        return {"ok": False, "log_file": str(log_path), "error": "Log file does not exist yet", "lines": []}
    all_lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    tail = all_lines[-max(1, int(args.lines)) :]
    return {"ok": True, "log_file": str(log_path), "total_lines": len(all_lines), "lines": tail}


def cmd_doctor(args: argparse.Namespace, paths: dict[str, Path]) -> dict[str, Any]:
    cfg = _read_json(paths["config"])
    workdir = Path(args.workdir or cfg.get("workdir") or paths["workdir"]).expanduser().resolve()
    python_exe = auto_detect_python(args.python or cfg.get("python"), workdir)
    skills_dir = auto_detect_skills_dir(args.skills_dir or cfg.get("skills_dir"), workdir)

    deps = check_python_dependencies(python_exe)
    skills = inspect_skills(skills_dir)
    status = cmd_status(args, paths)

    hw_probe: dict[str, Any] | None = None
    if status.get("ok") and args.probe_hw:
        token_file = Path(status["token_file"])
        token = token_file.read_text(encoding="utf-8", errors="replace").strip() if token_file.is_file() else ""
        hw_probe = probe_hardware_via_bridge(int(status["port"]), token)

    overall_ok = bool(deps["ok"] and skills["ok"] and status["ok"])
    return {
        "ok": overall_ok,
        "platform": platform.platform(),
        "dependencies": deps,
        "skills": skills,
        "bridge": status,
        "hardware_probe": hw_probe,
    }


# ---------------------------------------------------------------------------
# Human-readable rendering
# ---------------------------------------------------------------------------


def _print_deploy_summary(res: dict[str, Any]) -> None:
    print("=" * 68)
    if res.get("ok"):
        print(f"[OK] BES Windows Lab Bridge is RUNNING on {res['url']} (PID {res.get('pid')})")
    else:
        print(f"[ERR] BES Windows Lab Bridge deployment failed: {res.get('error') or res.get('health', {}).get('error')}")
    print("=" * 68)

    deps = res.get("dependencies") or {}
    if deps:
        tag = "[OK]" if deps.get("ok") else "[WARN]"
        miss = ", ".join(deps.get("missing_packages") or []) or "none"
        print(f"{tag} Python       : {deps.get('python')} (missing pkgs: {miss})")

    skills = res.get("skills") or {}
    if skills:
        tag = "[OK]" if skills.get("ok") else "[WARN]"
        print(f"{tag} Skills       : {skills.get('available_count')}/{skills.get('total_count')} in {skills.get('skills_dir')}")
        if skills.get("missing_core"):
            print(f"     [WARN] Missing core skills: {', '.join(skills['missing_core'])}")
        if skills.get("missing_optional"):
            print(f"     [INFO] Optional skills not installed: {', '.join(skills['missing_optional'])}")

    tok = res.get("token") or {}
    if tok:
        print(f"[OK] Token        : {tok.get('token_file')} (sha256:{tok.get('token_fingerprint')}, {tok.get('source')})")
        if tok.get("samba_token_file"):
            stag = "[OK]" if tok.get("samba_synced") else "[WARN]"
            extra = "" if tok.get("samba_synced") else f" ({tok.get('samba_error')})"
            print(f"{stag} Samba Sync   : {tok.get('samba_token_file')}{extra}")

    ssh_cfg = res.get("ssh_config") or {}
    if not ssh_cfg.get("skipped"):
        tag = "[OK]" if ssh_cfg.get("ok") else "[WARN]"
        print(f"{tag} SSH Config   : Host '{ssh_cfg.get('host')}' -> {ssh_cfg.get('remote_forward')} ({ssh_cfg.get('action')})")
        if ssh_cfg.get("changed"):
            print("     [TIP] If VS Code Remote-SSH is already open, reload the Remote-SSH window once to activate RemoteForward.")

    ssh_sync = res.get("ssh_sync") or {}
    if not ssh_sync.get("skipped"):
        if ssh_sync.get("ok"):
            print(f"[OK] Linux Sync   : ~/.bes_hil_bridge.token & .port synced to '{ssh_sync.get('host')}'")
            if ssh_sync.get("linux_skill") == "none":
                print("     [TIP] bes-hil-loop not found on Linux yet; re-run with --sync-linux-skill to push it automatically.")
            else:
                print(f"[OK] Linux Skill  : {ssh_sync.get('linux_skill')}")
            if ssh_sync.get("sshd_forwarding_blocked"):
                print(f"     [WARN] Remote sshd_config has '{ssh_sync.get('sshd_allow_tcp_forwarding')}' — RemoteForward may be blocked!")
        else:
            print(f"[WARN] Linux Sync : Skipped/failed for '{ssh_sync.get('host')}' ({ssh_sync.get('error')})")
            print("     [TIP] Configure SSH key auth or pass --samba-root X:\\ to sync token/port automatically.")

    lss = res.get("linux_skill_sync") or {}
    if not lss.get("skipped"):
        tag = "[OK]" if lss.get("ok") else "[WARN]"
        print(f"{tag} Linux Deploy : {lss.get('remote_dir')} on {lss.get('host')} ({lss.get('bytes_sent', 0)} bytes)")

    tun = res.get("tunnel") or {}
    if not tun.get("skipped"):
        tag = "[OK]" if tun.get("ok") else "[WARN]"
        detail = f"state={tun.get('state')}, auto_reconnect=on" if tun.get("ok") else (tun.get("error") or "failed")
        print(f"{tag} SSH Tunnel   : supervisor_pid={tun.get('pid')} -> {tun.get('host')} ({detail})")
        print(f"     [INFO] Tunnel Log: {tun.get('log_file')}")

    startup = res.get("startup")
    if startup:
        tag = "[OK]" if startup.get("ok") else "[WARN]"
        print(f"{tag} Auto-Start   : {startup.get('action')} ({startup.get('path') or startup.get('error')})")

    print(f"[INFO] Log File   : {res.get('log_file')}")
    print(f"[INFO] Saved Cfg  : {res.get('config_file')}")
    if res.get("ok"):
        print(f"\nNext (on Linux): {res.get('linux_verify_cmd')}")
        print("Manage locally : python scripts/win_bridge_deploy.py [status | restart | stop | logs | doctor]")


def _print_status_summary(res: dict[str, Any]) -> None:
    tag = "[OK] RUNNING" if res.get("running") else "[ERR] STOPPED"
    print(f"{tag} | {res.get('url')} | pid={res.get('pid')} (alive={res.get('pid_alive')})")
    if res.get("ssh_host"):
        match = res.get("ssh_port_matches")
        m_str = "matched" if match else ("MISMATCH" if match is False else "not configured")
        print(f"SSH Host   : {res.get('ssh_host')} (RemoteForward={res.get('ssh_remote_forward_port')}, {m_str})")
    if res.get("tunnel_pid") or res.get("tunnel_state"):
        t_extra = f", reconnects={res.get('tunnel_reconnect_count', 0)}"
        if res.get("tunnel_last_error"):
            t_extra += f", last_err={res.get('tunnel_last_error')}"
        print(
            f"SSH Tunnel : state={res.get('tunnel_state')} supervisor_pid={res.get('tunnel_pid')} "
            f"(alive={res.get('tunnel_alive')}) ssh_pid={res.get('tunnel_ssh_pid')} (alive={res.get('tunnel_ssh_alive')}){t_extra}"
        )
    print(f"Token File : {res.get('token_file')} (exists={res.get('token_exists')}, sha256:{res.get('token_fingerprint')})")
    print(f"Log File   : {res.get('log_file')}")
    if not res.get("running") and res.get("health", {}).get("http_status") == 401:
        print("[WARN] Port is responding HTTP 401 — another bridge with a different token may be running on this port.")


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="One-Click Windows Lab Bridge Deployer & Lifecycle Manager for bes-hil-loop",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python scripts/win_bridge_deploy.py\n"
            "  python scripts/win_bridge_deploy.py --ssh-host bsp01 --port 18766 --yes\n"
            "  python scripts/win_bridge_deploy.py --ssh-host bsp01 --sync-linux-skill --yes\n"
            "  python scripts/win_bridge_deploy.py --samba-root X:\\ --yes\n"
            "  python scripts/win_bridge_deploy.py status\n"
            "  python scripts/win_bridge_deploy.py restart\n"
            "  python scripts/win_bridge_deploy.py stop\n"
        ),
    )
    parser.add_argument(
        "command",
        nargs="?",
        default="deploy",
        choices=SUBCOMMANDS,
        help="Action to perform (default: deploy)",
    )
    parser.add_argument("--port", type=int, default=None, help="Loopback bridge port (default: auto / saved / 18765)")
    parser.add_argument("--ssh-host", default=None, help="SSH Host alias from ~/.ssh/config or user@host")
    parser.add_argument("--samba-root", default=None, help="Optional Samba drive/path mapped to Linux home (e.g. X:\\)")
    parser.add_argument("--token", default=None, help="Explicit Bearer token (never echoed to stdout)")
    parser.add_argument("--token-file", default=None, help="Path to token file (default: ~/.bes_hil_bridge.token)")
    parser.add_argument("--board-profile", default=None, help="Board profile JSON path (default: bes1700_evb template)")
    parser.add_argument("--no-board-profile", action="store_true", help="Do not pass a default board profile")
    parser.add_argument("--workdir", default=None, help="Bridge working directory (default: ~/.bes_hil_bridge_work)")
    parser.add_argument("--skills-dir", default=None, help="Directory containing the 5 hardware skills")
    parser.add_argument("--python", default=None, help="Python executable for running hardware skills")
    parser.add_argument("--foreground", action="store_true", help="Run bridge in foreground instead of background daemon")
    parser.add_argument("--tunnel", action="store_true", help="Enable built-in auto-reconnecting `ssh -N -R` tunnel supervisor (default: ON when SSH host is configured; also selects tunnel log for `logs`)")
    parser.add_argument("--no-tunnel", action="store_true", help="Disable built-in SSH tunnel supervisor and write RemoteForward to ~/.ssh/config instead (for VS Code Remote-SSH)")
    parser.add_argument("--no-ssh", action="store_true", help="Skip all SSH config patching and remote Linux sync")
    parser.add_argument("--no-ssh-config", action="store_true", help="Skip editing ~/.ssh/config")
    parser.add_argument("--no-ssh-sync", action="store_true", help="Skip pushing token/port to remote Linux over SSH")
    parser.add_argument("--sync-linux-skill", action="store_true", help="Also deploy/update bes-hil-loop skill files on the remote Linux host via SSH")
    parser.add_argument("--linux-skill-dir", default="~/.agents/skills/bes-hil-loop", help="Target directory on Linux for --sync-linux-skill")
    parser.add_argument("--no-install-deps", action="store_true", help="Do not auto-install missing pyserial/numpy packages")
    parser.add_argument("--probe-hw", action="store_true", help="Also probe COM ports, CH9114F, and PPK2 via the bridge")
    parser.add_argument("--require-approval", action="store_true", help="Forward --require-approval to win_lab_bridge.py")
    parser.add_argument("--require-lease", action="store_true", help="Forward --require-lease to win_lab_bridge.py")
    parser.add_argument("--no-inprocess", action="store_true", help="Forward --no-inprocess to win_lab_bridge.py")
    parser.add_argument("--no-warmup", action="store_true", help="Forward --no-warmup to win_lab_bridge.py")
    parser.add_argument("--install-startup", action="store_true", help="Register zero-admin Windows Startup auto-launch")
    parser.add_argument("--remove-startup", action="store_true", help="Remove Windows Startup auto-launch")
    parser.add_argument("--health-timeout", type=float, default=15.0, help="Seconds to wait for /health after background start")
    parser.add_argument("--lines", type=int, default=40, help="Number of log lines to show for `logs`")
    parser.add_argument("-y", "--yes", "--non-interactive", dest="yes", action="store_true", help="Non-interactive mode (accept defaults without prompting)")
    parser.add_argument("--json", action="store_true", help="Emit machine-parseable UTF-8 JSON output")
    parser.add_argument("--state-dir", default=None, help="Override directory for .bes_hil_bridge.* state/config/log files")
    parser.add_argument("--ssh-config", default=None, help="Override path to SSH config file")
    return parser


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    parser = build_parser()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    # Allow flags before/without subcommand seamlessly (e.g. `python win_bridge_deploy.py --port 18766`)
    if raw_argv and raw_argv[0].startswith("-") and raw_argv[0] not in ("-h", "--help"):
        if not any(tok in SUBCOMMANDS for tok in raw_argv):
            raw_argv = ["deploy", *raw_argv]
    args = parser.parse_args(raw_argv)

    home_dir = _default_home_dir(args.state_dir)
    paths = _paths_for(home_dir, ssh_config_override=args.ssh_config)

    if args.command == "deploy":
        res = cmd_deploy(args, paths, reuse_saved_only=False)
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        elif not args.foreground:
            _print_deploy_summary(res)
        return 0 if res.get("ok") else 1

    if args.command == "restart":
        res = cmd_deploy(args, paths, reuse_saved_only=True)
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        elif not args.foreground:
            _print_deploy_summary(res)
        return 0 if res.get("ok") else 1

    if args.command == "status":
        res = cmd_status(args, paths)
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            _print_status_summary(res)
        return 0 if res.get("ok") else 1

    if args.command == "stop":
        res = stop_bridge_and_tunnel(paths, target_port=args.port)
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(f"[OK] Bridge stop completed (port={res.get('port')}, safe_shutdown_triggered={res['safe_shutdown'].get('triggered')})")
        return 0 if res.get("ok") else 1

    if args.command == "logs":
        res = cmd_logs(args, paths)
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        elif res.get("ok"):
            print(f"--- {res['log_file']} (last {len(res['lines'])} of {res['total_lines']} lines) ---")
            for line in res["lines"]:
                print(line)
        else:
            print(f"[WARN] {res.get('error')}: {res.get('log_file')}")
        return 0 if res.get("ok") else 1

    if args.command == "tunnel-watch":
        cfg = _read_json(paths["config"])
        ssh_host = args.ssh_host or cfg.get("ssh_host")
        port = int(args.port or cfg.get("port") or DEFAULT_PORT)
        if not ssh_host:
            sys.stderr.write("[tunnel-watch] ERROR: --ssh-host is required\n")
            return 2
        return run_tunnel_supervisor(str(ssh_host), port, paths)

    if args.command == "doctor":
        res = cmd_doctor(args, paths)
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(f"[{'OK' if res['ok'] else 'WARN'}] Bridge Doctor ({res['platform']})")
            print(f"  Dependencies : ok={res['dependencies']['ok']} missing={res['dependencies']['missing_packages']}")
            print(f"  Skills       : {res['skills']['available_count']}/{res['skills']['total_count']} ({res['skills']['skills_dir']})")
            _print_status_summary(res["bridge"])
            if res.get("hardware_probe"):
                print("  Hardware Probe:")
                for k, v in res["hardware_probe"].items():
                    print(f"    - {k}: ok={v.get('ok')}")
        return 0 if res.get("ok") else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
