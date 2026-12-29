#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Hardware-side security policy, authorization validator, and strict CLI allowlist (P0-07, P1-08).

Shared identically by BOTH LocalClient and win_lab_bridge.py so Local mode can
NEVER bypass Bridge safety checks.
"""

from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .board_profile import (
    DEFAULT_BOARD_PROFILE,
    PPK2_SOURCE_MAX_MV,
    PPK2_SOURCE_MIN_MV,
    normalize_pin_name,
    validate_board_profile,
)
from .errors import HILRuntimeError

ALLOWED_SKILLS = frozenset(
    ("bes-download", "ch9114f-gpio", "ppk2-debug", "bes-chip-debug", "i2c-reg")
)

# Read-only subcommands that do NOT cause hardware side effects
READ_ONLY_SUBCOMMANDS: dict[str, frozenset[str]] = {
    "bes-download": frozenset(("doctor", "ports", "programmers", "inspect-bin", "serial-peek")),
    "ch9114f-gpio": frozenset(("list", "info", "get")),
    "ppk2-debug": frozenset(("list", "info", "sessions", "analyze", "window", "edges", "correlate", "compare")),
    "bes-chip-debug": frozenset(("detect", "chips", "reg-lookup", "reg-read", "gpio-inspect", "pmu1811-rails")),
    "i2c-reg": frozenset(("doctor", "read", "read-many", "dump", "poll", "diff", "probe")),
}

# Standard allowlisted subcommands (side-effecting ones require policy/approval checks)
ALLOWED_SUBCOMMANDS: dict[str, frozenset[str]] = {
    "bes-download": frozenset(("doctor", "ports", "programmers", "inspect-bin", "flash", "ramrun", "serial-peek", "efuse-read")),
    "ch9114f-gpio": frozenset(("list", "info", "get", "set", "set-many", "pulse", "powerkey", "reset")),
    "ppk2-debug": frozenset(("list", "info", "power", "capture", "sessions", "analyze", "window", "edges", "correlate", "export", "compare")),
    "bes-chip-debug": frozenset(("detect", "chips", "reg-lookup", "reg-read", "reg-write", "gpio-inspect", "pmu1811-rails")),
    "i2c-reg": frozenset(("doctor", "read", "write", "read-many", "dump", "poll", "diff", "probe")),
}

# High-risk subcommands blocked by default (require explicit per-op high-risk approval)
HIGH_RISK_SUBCOMMANDS: dict[str, frozenset[str]] = {
    "bes-download": frozenset(("erase-chip", "erase-sector", "efuse-write", "mem-write", "cust-cmd", "dld-cfg", "raw")),
    "ch9114f-gpio": frozenset(("probe", "loopback")),
    "ppk2-debug": frozenset(),
    "bes-chip-debug": frozenset(("reg-write",)),
    "i2c-reg": frozenset(("write", "exec")),
}

# Parameter flag allowlist per (skill, subcommand).
# Flags NOT listed here are strictly rejected (prevents arbitrary CLI flag injection).
_COMMON_GLOBAL = frozenset(("--compact", "--verbose", "--verbose-log", "--mock"))

ALLOWED_FLAGS: dict[tuple[str, str], frozenset[str]] = {
    # bes-download
    ("bes-download", "doctor"): _COMMON_GLOBAL,
    ("bes-download", "ports"): _COMMON_GLOBAL,
    ("bes-download", "programmers"): _COMMON_GLOBAL | frozenset(("--filter", "-f")),
    ("bes-download", "inspect-bin"): _COMMON_GLOBAL,
    ("bes-download", "serial-peek"): _COMMON_GLOBAL | frozenset(
        ("--port", "-p", "--baud", "--duration", "--until", "--hex", "--max-lines", "--save-log")
    ),
    ("bes-download", "efuse-read"): _COMMON_GLOBAL | frozenset(
        ("--port", "-p", "--chip", "-c", "--programmer", "--page", "--timeout", "--dry-run")
    ),
    ("bes-download", "flash"): _COMMON_GLOBAL | frozenset(
        (
            "--port", "-p", "--chip", "-c", "--programmer", "--baud", "-b",
            "--pgm-rate", "--pgm-init-rate", "-v", "--reboot", "--no-shutdown",
            "--timeout", "--dry-run", "--save-log", "--max-lines", "--full-output",
            "--trigger", "--trigger-mode", "--ch9114f-port",
            "--reset-pin", "--reset-active", "--reset-ms",
            "--powerkey-pin", "--powerkey-active", "--powerkey-ms",
            "--trigger-delay", "--trigger-interval", "--trigger-retries", "--post-boot",
            "--addr", "--storage", "--retry", "--no-retry",
        )
    ),
    ("bes-download", "ramrun"): _COMMON_GLOBAL | frozenset(
        (
            "--port", "-p", "--chip", "-c", "--programmer", "--baud", "-b",
            "--pgm-rate", "-v", "--timeout", "--dry-run", "--save-log",
            "--trigger", "--trigger-mode", "--ch9114f-port",
            "--reset-pin", "--reset-active", "--reset-ms",
            "--powerkey-pin", "--powerkey-active", "--powerkey-ms",
        )
    ),
    # ch9114f-gpio
    ("ch9114f-gpio", "list"): _COMMON_GLOBAL | frozenset(("--port",)),
    ("ch9114f-gpio", "info"): _COMMON_GLOBAL | frozenset(("--port", "--pins")),
    ("ch9114f-gpio", "get"): _COMMON_GLOBAL | frozenset(("--port", "--all", "--as-input")),
    ("ch9114f-gpio", "set"): _COMMON_GLOBAL | frozenset(("--port",)),
    ("ch9114f-gpio", "set-many"): _COMMON_GLOBAL | frozenset(("--port", "--high", "--low", "--hiz")),
    ("ch9114f-gpio", "pulse"): _COMMON_GLOBAL | frozenset(("--port", "--active", "--ms", "--release", "--drive-idle")),
    ("ch9114f-gpio", "powerkey"): _COMMON_GLOBAL | frozenset(("--port", "--pin", "--active", "--ms", "--release")),
    ("ch9114f-gpio", "reset"): _COMMON_GLOBAL | frozenset(("--port", "--pin", "--active", "--ms", "--release")),
    # ppk2-debug
    ("ppk2-debug", "list"): _COMMON_GLOBAL,
    ("ppk2-debug", "info"): _COMMON_GLOBAL | frozenset(("--port",)),
    ("ppk2-debug", "power"): _COMMON_GLOBAL | frozenset(("--port", "--mode", "--vdd-mv", "--state", "--hold", "--cycle-off-ms", "--no-off-on-exit")),
    ("ppk2-debug", "capture"): _COMMON_GLOBAL | frozenset(
        (
            "--port", "--mode", "--vdd-mv", "--power", "--keep-power", "--power-on-after-ms",
            "--settle-ms", "--capture", "--duration", "--trigger-ch", "--trigger-edge",
            "--threshold-ma", "--debounce-us", "--pre-ms", "--post-ms", "--timeout",
            "--unverified-logic", "--buckets", "--channels", "--burst-threshold-ma", "--no-summary",
        )
    ),
    ("ppk2-debug", "sessions"): _COMMON_GLOBAL | frozenset(("--limit",)),
    ("ppk2-debug", "analyze"): _COMMON_GLOBAL | frozenset(
        ("--latest", "--time-ref", "--start-ms", "--end-ms", "--buckets", "--channels", "--burst-threshold-ma")
    ),
    ("ppk2-debug", "window"): _COMMON_GLOBAL | frozenset(
        ("--latest", "--time-ref", "--start-ms", "--end-ms", "--buckets", "--channels", "--raw-samples", "--max-raw")
    ),
    ("ppk2-debug", "edges"): _COMMON_GLOBAL | frozenset(
        ("--latest", "--time-ref", "--channels", "--start-ms", "--end-ms", "--direction", "--limit",
         "--from-ch", "--from-edge", "--to-ch", "--to-edge")
    ),
    ("ppk2-debug", "correlate"): _COMMON_GLOBAL | frozenset(
        ("--latest", "--time-ref", "--channel", "--level", "--start-ms", "--end-ms", "--limit")
    ),
    ("ppk2-debug", "export"): _COMMON_GLOBAL | frozenset(
        ("--latest", "--time-ref", "--format", "--out", "--start-ms", "--end-ms", "--channels")
    ),
    ("ppk2-debug", "compare"): _COMMON_GLOBAL | frozenset(("--latest", "--channels", "--burst-threshold-ma")),
    # bes-chip-debug
    ("bes-chip-debug", "detect"): _COMMON_GLOBAL | frozenset(("--speed", "--mock-chip", "--mock-state")),
    ("bes-chip-debug", "chips"): _COMMON_GLOBAL,
    ("bes-chip-debug", "reg-lookup"): _COMMON_GLOBAL | frozenset(("--chip", "--block", "--reg", "--query", "--limit")),
    ("bes-chip-debug", "reg-read"): _COMMON_GLOBAL | frozenset(("--speed", "--chip", "--block", "--reg", "--dev", "--width", "--mock-chip")),
    ("bes-chip-debug", "reg-write"): _COMMON_GLOBAL | frozenset(("--speed", "--chip", "--block", "--reg", "--field", "--value", "--dev", "--width", "--dry-run", "--mock-chip")),
    ("bes-chip-debug", "gpio-inspect"): _COMMON_GLOBAL | frozenset(("--speed", "--chip", "--dev", "--pin", "--bank", "--mock-chip")),
    ("bes-chip-debug", "pmu1811-rails"): _COMMON_GLOBAL | frozenset(("--speed", "--rails", "--dev", "--mock-chip")),
    # i2c-reg
    ("i2c-reg", "doctor"): _COMMON_GLOBAL,
    ("i2c-reg", "read"): _COMMON_GLOBAL | frozenset(("--speed", "--dev", "--reg", "--width", "--bits", "--raw-stream")),
    ("i2c-reg", "write"): _COMMON_GLOBAL | frozenset(("--speed", "--dev", "--reg", "--value", "--width", "--bits", "--no-verify", "--dry-run", "--raw-stream")),
    ("i2c-reg", "read-many"): _COMMON_GLOBAL | frozenset(("--speed", "--dev", "--regs", "--width", "--raw-stream")),
    ("i2c-reg", "dump"): _COMMON_GLOBAL | frozenset(("--speed", "--dev", "--start", "--end", "--count", "--step", "--width", "--delay-ms", "--save", "--raw-stream")),
    ("i2c-reg", "poll"): _COMMON_GLOBAL | frozenset(("--speed", "--dev", "--reg", "--width", "--bits", "--interval-ms", "--samples", "--timeout-ms", "--until-eq", "--until-neq", "--until-mask-set", "--until-mask-clr", "--raw-stream")),
    ("i2c-reg", "diff"): _COMMON_GLOBAL | frozenset(("--speed", "--baseline", "--target", "--raw-stream")),
    ("i2c-reg", "probe"): _COMMON_GLOBAL | frozenset(("--speed", "--devs", "--start-dev", "--end-dev", "--reg", "--width", "--raw-stream")),
}

# Flags that are ALWAYS forbidden (executable/DLL injection, uncontrolled paths, OTP bypass)
FORBIDDEN_FLAGS = frozenset(
    (
        "--dll",
        "--tools-dir",
        "--extra-arg",
        "--w4",
        "--u4",
        "--allow-efuse-write",
        "--confirm-otp",
        "--confirm-erase",
        "--out-dir",
        "--results-dir",
        "--script",
    )
)

_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def is_reparse_or_symlink(path: Path) -> bool:
    """Detect symlinks and Windows junctions/reparse points along a path."""
    try:
        if path.is_symlink():
            return True
        st = os.lstat(path)
        # Windows FILE_ATTRIBUTE_REPARSE_POINT = 0x400
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & 0x400:
            return True
    except OSError:
        return False
    return False


def ensure_path_within_roots(
    candidate: str | Path,
    allowed_roots: list[Path],
    *,
    label: str = "path",
    must_exist: bool = False,
) -> Path:
    """Strictly prevent path traversal, symlink escapes, and Windows reparse point escapes."""
    raw = str(candidate).strip()
    if not raw or "\x00" in raw:
        raise HILRuntimeError("E_AUTH_POLICY_DENIED", f"Invalid {label}: empty or null byte")
    p = Path(raw)
    if ".." in p.parts:
        raise HILRuntimeError(
            "E_AUTH_POLICY_DENIED",
            f"Path traversal ('..') rejected for {label}: {raw}",
            details={"label": label, "path": raw},
        )
    # Check existing ancestors for symlinks / reparse points
    check_path = p if p.is_absolute() else (allowed_roots[0] / p)
    for anc in [check_path, *check_path.parents]:
        if anc.exists() and is_reparse_or_symlink(anc):
            # Allow if the root itself is already inside a system symlink, only block links *under* allowed roots
            try:
                resolved_roots = [r.resolve() for r in allowed_roots]
                if any(anc.resolve() == rr or str(anc).startswith(str(rr)) for rr in resolved_roots):
                    raise HILRuntimeError(
                        "E_AUTH_POLICY_DENIED",
                        f"Symlink or reparse point rejected for {label}: {anc}",
                        details={"label": label, "path": str(anc)},
                    )
            except OSError:
                raise HILRuntimeError(
                    "E_AUTH_POLICY_DENIED",
                    f"Unresolvable symlink/reparse point for {label}: {anc}",
                )

    resolved = check_path.resolve()
    ok_root = False
    for root in allowed_roots:
        rr = root.resolve()
        try:
            resolved.relative_to(rr)
            ok_root = True
            break
        except ValueError:
            continue
    if not ok_root:
        raise HILRuntimeError(
            "E_AUTH_POLICY_DENIED",
            f"{label} escapes authorized directories: {resolved}",
            details={"label": label, "resolved": str(resolved), "allowed_roots": [str(r.resolve()) for r in allowed_roots]},
        )
    if must_exist and not resolved.is_file():
        raise HILRuntimeError(
            "E_AUTH_POLICY_DENIED",
            f"{label} does not exist: {resolved}",
            details={"label": label, "resolved": str(resolved)},
        )
    return resolved


def validate_safe_upload_filename(name: str) -> str:
    raw = str(name or "").strip()
    if not raw or "/" in raw or "\\" in raw or ".." in raw or "\x00" in raw:
        raise HILRuntimeError(
            "E_AUTH_POLICY_DENIED",
            f"Illegal upload filename rejected: {name!r}",
            details={"filename": name},
        )
    if not _SAFE_FILENAME_RE.match(raw) or raw in (".", ".."):
        raise HILRuntimeError(
            "E_AUTH_POLICY_DENIED",
            f"Upload filename contains disallowed characters: {name!r}",
            details={"filename": name},
        )
    return raw


@dataclass
class Stage0Approval:
    """Hardware-side bound authorization record (Stage 0 safety gate + TTL)."""

    approval_id: str
    run_id: str
    board_profile_id: str
    granted_at: float
    expires_at: float
    safety_confirmations: dict[str, bool] = field(default_factory=dict)
    allowed_operations: set[str] = field(
        default_factory=lambda: {"doctor", "upload", "flash", "power", "ppk2-capture", "ppk2-window", "serial-peek", "i2c-read"}
    )
    allowed_vdd_min_mv: int = 3000
    allowed_vdd_max_mv: int = 4350
    allowed_gpio_pins: set[str] = field(default_factory=lambda: {"D0", "D1"})
    allowed_com_ports: set[str] = field(default_factory=set)
    allow_custom_flash_addr: bool = False
    allow_i2c_write: bool = False
    allowed_i2c_write_targets: set[str] = field(default_factory=set)  # "0x17:0x0003"
    allow_high_risk_ops: set[str] = field(default_factory=set)
    bound_ppk2_serial: str | None = None
    bound_ch9114f_serial: str | None = None

    def is_expired(self, now: float | None = None) -> bool:
        t = time.time() if now is None else now
        return t > self.expires_at

    def all_three_safety_confirmed(self) -> bool:
        required = ("pwron_reset_wiring", "ppk2_vsys_path", "download_debug_ready")
        return all(bool(self.safety_confirmations.get(k)) for k in required)

    def to_dict(self) -> dict[str, Any]:
        return {
            "approval_id": self.approval_id,
            "run_id": self.run_id,
            "board_profile_id": self.board_profile_id,
            "granted_at": self.granted_at,
            "expires_at": self.expires_at,
            "safety_confirmations": dict(self.safety_confirmations),
            "allowed_operations": sorted(self.allowed_operations),
            "allowed_vdd_min_mv": self.allowed_vdd_min_mv,
            "allowed_vdd_max_mv": self.allowed_vdd_max_mv,
            "allowed_gpio_pins": sorted(self.allowed_gpio_pins),
            "allowed_com_ports": sorted(self.allowed_com_ports),
            "allow_custom_flash_addr": self.allow_custom_flash_addr,
            "allow_i2c_write": self.allow_i2c_write,
            "allowed_i2c_write_targets": sorted(self.allowed_i2c_write_targets),
            "allow_high_risk_ops": sorted(self.allow_high_risk_ops),
            "bound_ppk2_serial": self.bound_ppk2_serial,
            "bound_ch9114f_serial": self.bound_ch9114f_serial,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Stage0Approval":
        return cls(
            approval_id=str(d["approval_id"]),
            run_id=str(d["run_id"]),
            board_profile_id=str(d.get("board_profile_id", "bes_generic_default")),
            granted_at=float(d["granted_at"]),
            expires_at=float(d["expires_at"]),
            safety_confirmations=dict(d.get("safety_confirmations", {})),
            allowed_operations=set(d.get("allowed_operations", ())),
            allowed_vdd_min_mv=int(d.get("allowed_vdd_min_mv", 3000)),
            allowed_vdd_max_mv=int(d.get("allowed_vdd_max_mv", 4350)),
            allowed_gpio_pins={normalize_pin_name(p) for p in d.get("allowed_gpio_pins", ("D0", "D1"))},
            allowed_com_ports={str(p).upper() for p in d.get("allowed_com_ports", ()) if p},
            allow_custom_flash_addr=bool(d.get("allow_custom_flash_addr", False)),
            allow_i2c_write=bool(d.get("allow_i2c_write", False)),
            allowed_i2c_write_targets={str(x).lower() for x in d.get("allowed_i2c_write_targets", ())},
            allow_high_risk_ops=set(d.get("allow_high_risk_ops", ())),
            bound_ppk2_serial=d.get("bound_ppk2_serial"),
            bound_ch9114f_serial=d.get("bound_ch9114f_serial"),
        )


def _extract_flag_value(args: list[str], names: tuple[str, ...]) -> str | None:
    for i, tok in enumerate(args):
        if tok in names and i + 1 < len(args):
            return args[i + 1]
        for n in names:
            if tok.startswith(n + "="):
                return tok.split("=", 1)[1]
    return None


class HardwarePolicyEngine:
    """Deterministic hardware-side security policy engine (enforced on Local AND Bridge)."""

    def __init__(
        self,
        *,
        board_profile: dict[str, Any] | None = None,
        approval: Stage0Approval | None = None,
        require_approval: bool = True,
        allowed_output_roots: list[Path] | None = None,
        allowed_firmware_roots: list[Path] | None = None,
    ) -> None:
        self.profile = validate_board_profile(board_profile or DEFAULT_BOARD_PROFILE)
        self.approval = approval
        self.require_approval = require_approval
        self.allowed_output_roots = allowed_output_roots or []
        self.allowed_firmware_roots = allowed_firmware_roots or []

    def check_approval(self, op_category: str, *, allow_read_only: bool = False) -> None:
        if allow_read_only:
            return
        if not self.require_approval:
            return
        if self.approval is None:
            raise HILRuntimeError(
                "E_AUTH_APPROVAL_REQUIRED",
                f"Side-effecting hardware operation '{op_category}' requires active Stage 0 approval.",
                details={"operation": op_category},
                http_status=403,
            )
        if not self.approval.all_three_safety_confirmed():
            raise HILRuntimeError(
                "E_AUTH_APPROVAL_REQUIRED",
                "Stage 0 requires all 3 hardware safety confirmations (pwron_reset_wiring, ppk2_vsys_path, download_debug_ready).",
                details={"safety_confirmations": self.approval.safety_confirmations},
                http_status=403,
            )
        if self.approval.is_expired():
            raise HILRuntimeError(
                "E_AUTH_APPROVAL_REQUIRED",
                f"Stage 0 approval '{self.approval.approval_id}' has expired.",
                details={"approval_id": self.approval.approval_id, "expires_at": self.approval.expires_at},
                http_status=403,
            )
        if op_category not in self.approval.allowed_operations:
            raise HILRuntimeError(
                "E_AUTH_APPROVAL_REQUIRED",
                f"Operation '{op_category}' is outside approved Stage 0 scope.",
                details={"operation": op_category, "allowed": sorted(self.approval.allowed_operations)},
                http_status=403,
            )

    def validate_voltage(self, vdd_mv: int, mode: str = "source") -> None:
        if isinstance(vdd_mv, bool) or not isinstance(vdd_mv, int):
            raise HILRuntimeError("E_AUTH_POLICY_DENIED", f"vdd_mv must be an integer, got {vdd_mv!r}")
        if mode not in self.profile["power"]["allowed_modes"]:
            raise HILRuntimeError(
                "E_AUTH_POLICY_DENIED",
                f"PPK2 mode '{mode}' not allowed by board profile (allowed: {self.profile['power']['allowed_modes']})",
            )
        lo = max(PPK2_SOURCE_MIN_MV, int(self.profile["power"]["min_vdd_mv"]))
        hi = min(PPK2_SOURCE_MAX_MV, int(self.profile["power"]["max_vdd_mv"]))
        if self.approval is not None:
            lo = max(lo, int(self.approval.allowed_vdd_min_mv))
            hi = min(hi, int(self.approval.allowed_vdd_max_mv))
        if not (lo <= vdd_mv <= hi):
            raise HILRuntimeError(
                "E_AUTH_POLICY_DENIED",
                f"Requested voltage {vdd_mv} mV outside authorized safe range [{lo}, {hi}] mV",
                details={"vdd_mv": vdd_mv, "min_mv": lo, "max_mv": hi},
                http_status=403,
            )

    def validate_gpio_pin(self, pin: str | int, *, for_output: bool = True) -> str:
        norm = normalize_pin_name(pin)
        if not for_output:
            return norm
        allowed = set(self.profile["gpio_control"]["allowed_output_pins"])
        if self.approval is not None and self.approval.allowed_gpio_pins:
            allowed = allowed & set(self.approval.allowed_gpio_pins)
        if norm not in allowed:
            raise HILRuntimeError(
                "E_AUTH_POLICY_DENIED",
                f"GPIO pin '{norm}' is not authorized for output driving (allowed: {sorted(allowed)})",
                details={"pin": norm, "allowed_pins": sorted(allowed)},
                http_status=403,
            )
        return norm

    def validate_pwron_ms(self, pwron_ms: float) -> list[str]:
        gc = self.profile["gpio_control"]["pwron"]
        p_min = int(gc["min_ms"])
        p_safe = int(gc["max_safe_ms"])
        p_hard = int(gc["hard_max_ms"])
        if pwron_ms < p_min or pwron_ms > p_hard:
            raise HILRuntimeError(
                "E_AUTH_POLICY_DENIED",
                f"PWRON pulse {pwron_ms} ms outside board hard limits [{p_min}, {p_hard}] ms",
                details={"pwron_ms": pwron_ms, "min_ms": p_min, "hard_max_ms": p_hard},
                http_status=403,
            )
        warnings: list[str] = []
        if pwron_ms > p_safe:
            warnings.append(
                f"pwron_ms={pwron_ms} ms exceeds board max_safe_ms={p_safe} ms; may trigger post-boot PWRKEY long-press functions (100 ms recommended)."
            )
        return warnings

    def validate_com_port(self, port: str, *, purpose: str = "download") -> str:
        raw = str(port).strip()
        if not raw:
            raise HILRuntimeError("E_UART_PORT_UNCONFIRMED", "COM port cannot be empty")
        norm = raw.upper() if raw.lower() != "usb" else "usb"
        uart = self.profile["uart"]
        if purpose == "log":
            if uart.get("log_mode") == "none" and uart.get("forbid_unconfirmed_com_probe", True):
                raise HILRuntimeError(
                    "E_UART_PORT_UNCONFIRMED",
                    "Stage 0 / board profile configured log_mode='none'; refusing to probe COM ports.",
                    details={"port": port, "log_mode": "none"},
                    http_status=403,
                )
            confirmed_log = uart.get("log_com") or (
                uart.get("download_com") if uart.get("log_mode") == "shared_download" else None
            )
            if confirmed_log and norm != str(confirmed_log).upper():
                raise HILRuntimeError(
                    "E_UART_PORT_UNCONFIRMED",
                    f"Refused to probe unconfirmed log COM '{port}' (confirmed: {confirmed_log}). Never guess COM ports!",
                    details={"requested_port": port, "confirmed_log_com": confirmed_log},
                    http_status=403,
                )
        if self.approval is not None and self.approval.allowed_com_ports:
            if norm not in self.approval.allowed_com_ports:
                raise HILRuntimeError(
                    "E_UART_PORT_UNCONFIRMED",
                    f"COM port '{port}' is not in Stage 0 authorized ports: {sorted(self.approval.allowed_com_ports)}",
                    details={"requested_port": port, "allowed_ports": sorted(self.approval.allowed_com_ports)},
                    http_status=403,
                )
        return raw

    def validate_device_identity(
        self,
        *,
        ppk2_serial: str | None = None,
        ch9114f_serial: str | None = None,
    ) -> None:
        # Check board profile & approval serial bindings
        exp_ppk = (
            (self.approval.bound_ppk2_serial if self.approval else None)
            or (self.profile["devices"]["ppk2"]["serial"] if self.profile["devices"]["ppk2"].get("require_serial_match") else None)
        )
        if exp_ppk and ppk2_serial is not None and str(ppk2_serial).upper() != str(exp_ppk).upper():
            raise HILRuntimeError(
                "E_DEVICE_IDENTITY_MISMATCH",
                f"PPK2 serial mismatch: expected '{exp_ppk}', detected '{ppk2_serial}'",
                details={"device": "ppk2", "expected": exp_ppk, "actual": ppk2_serial},
                http_status=409,
            )
        exp_gpio = (
            (self.approval.bound_ch9114f_serial if self.approval else None)
            or (self.profile["devices"]["gpio"]["serial"] if self.profile["devices"]["gpio"].get("require_serial_match") else None)
        )
        if exp_gpio and ch9114f_serial is not None and str(ch9114f_serial).upper() != str(exp_gpio).upper():
            raise HILRuntimeError(
                "E_DEVICE_IDENTITY_MISMATCH",
                f"CH9114F serial mismatch: expected '{exp_gpio}', detected '{ch9114f_serial}'",
                details={"device": "ch9114f", "expected": exp_gpio, "actual": ch9114f_serial},
                http_status=409,
            )

    def validate_skill_command(self, skill: str, args: list[str]) -> tuple[str, bool]:
        """Validate skill, subcommand, flags, ranges, paths, and authorization.

        Returns `(subcommand, is_read_only)`.
        Raises `HILRuntimeError` on any policy violation.
        """
        if skill not in ALLOWED_SKILLS:
            raise HILRuntimeError(
                "E_AUTH_POLICY_DENIED",
                f"Skill '{skill}' is not in allowlist: {sorted(ALLOWED_SKILLS)}",
                http_status=403,
            )
        if not isinstance(args, list) or not args:
            raise HILRuntimeError("E_AUTH_POLICY_DENIED", f"Skill '{skill}' requires a subcommand")

        # Locate subcommand (skip leading global flags like --compact / --verbose)
        subcmd: str | None = None
        sub_idx = -1
        for i, tok in enumerate(args):
            s = str(tok)
            if not s.startswith("-"):
                subcmd = s
                sub_idx = i
                break
        if not subcmd:
            raise HILRuntimeError("E_AUTH_POLICY_DENIED", f"No subcommand provided for skill '{skill}'")

        # Block forbidden flags anywhere in argv
        for tok in args:
            flag_name = str(tok).split("=", 1)[0]
            if flag_name in FORBIDDEN_FLAGS:
                raise HILRuntimeError(
                    "E_AUTH_POLICY_DENIED",
                    f"Forbidden flag '{flag_name}' rejected for skill '{skill}'",
                    details={"skill": skill, "flag": flag_name},
                    http_status=403,
                )

        # Block high-risk subcommands unless explicitly authorized
        if subcmd in HIGH_RISK_SUBCOMMANDS.get(skill, frozenset()):
            op_key = f"{skill}:{subcmd}"
            is_dry_run = "--dry-run" in args
            if not is_dry_run:
                allowed_hr = self.approval.allow_high_risk_ops if self.approval else set()
                if op_key not in allowed_hr:
                    raise HILRuntimeError(
                        "E_AUTH_POLICY_DENIED",
                        f"High-risk operation '{op_key}' is blocked by default security policy.",
                        details={"skill": skill, "subcommand": subcmd},
                        http_status=403,
                    )

        if subcmd not in ALLOWED_SUBCOMMANDS.get(skill, frozenset()):
            raise HILRuntimeError(
                "E_AUTH_POLICY_DENIED",
                f"Subcommand '{subcmd}' is not allowlisted for skill '{skill}'.",
                details={"skill": skill, "subcommand": subcmd},
                http_status=403,
            )

        # Strict flag allowlist check
        allowed_flags = ALLOWED_FLAGS.get((skill, subcmd), frozenset())
        for tok in args:
            s = str(tok)
            if s.startswith("-"):
                flag_name = s.split("=", 1)[0]
                if flag_name not in allowed_flags:
                    raise HILRuntimeError(
                        "E_AUTH_POLICY_DENIED",
                        f"Flag '{flag_name}' is not allowlisted for '{skill} {subcmd}'",
                        details={"skill": skill, "subcommand": subcmd, "flag": flag_name},
                        http_status=403,
                    )

        is_ro = subcmd in READ_ONLY_SUBCOMMANDS.get(skill, frozenset())
        if subcmd in ("write", "reg-write") and "--dry-run" in args:
            is_ro = True

        # Per-skill semantic & safety validation
        sub_args = args[sub_idx + 1 :]
        if skill == "ppk2-debug":
            if subcmd in ("power", "capture"):
                self.check_approval("power" if subcmd == "power" else "ppk2-capture")
                mode = _extract_flag_value(args, ("--mode",)) or self.profile["power"]["default_mode"]
                vdd_str = _extract_flag_value(args, ("--vdd-mv",))
                vdd_mv = int(vdd_str) if vdd_str is not None else int(self.profile["power"]["default_vdd_mv"])
                state = _extract_flag_value(args, ("--state",))
                # Always allow turning power OFF even if voltage check edge-case; still validate voltage bounds
                if not (subcmd == "power" and state == "off"):
                    self.validate_voltage(vdd_mv, mode)
                else:
                    if not (PPK2_SOURCE_MIN_MV <= vdd_mv <= PPK2_SOURCE_MAX_MV):
                        raise HILRuntimeError("E_AUTH_POLICY_DENIED", f"vdd_mv={vdd_mv} outside PPK2 range")
            elif subcmd == "export":
                out_p = _extract_flag_value(args, ("--out",))
                if out_p and self.allowed_output_roots:
                    ensure_path_within_roots(out_p, self.allowed_output_roots, label="--out")

        elif skill == "ch9114f-gpio":
            if subcmd == "set":
                # ch9114f set <pin> <state>
                pos = [a for a in sub_args if not a.startswith("-")]
                if len(pos) < 2:
                    raise HILRuntimeError("E_AUTH_POLICY_DENIED", "ch9114f-gpio set requires <pin> <state>")
                pin_s, st_s = pos[0], pos[1].lower()
                if st_s != "hiz":
                    self.check_approval("power")
                    self.validate_gpio_pin(pin_s, for_output=True)
                else:
                    normalize_pin_name(pin_s)
            elif subcmd == "set-many":
                hi = _extract_flag_value(args, ("--high",))
                lo = _extract_flag_value(args, ("--low",))
                if hi or lo:
                    self.check_approval("power")
                    for grp in (hi, lo):
                        if grp:
                            for p in grp.split(","):
                                if p.strip():
                                    self.validate_gpio_pin(p.strip(), for_output=True)
            elif subcmd in ("pulse", "powerkey", "reset"):
                self.check_approval("power")
                pin_s = _extract_flag_value(args, ("--pin",))
                if not pin_s and subcmd == "pulse":
                    pos = [a for a in sub_args if not a.startswith("-")]
                    pin_s = pos[0] if pos else None
                if not pin_s:
                    pin_s = "D0" if subcmd == "powerkey" else "D1"
                self.validate_gpio_pin(pin_s, for_output=True)
                ms_s = _extract_flag_value(args, ("--ms",))
                if ms_s is not None:
                    ms_val = float(ms_s)
                    if subcmd in ("pulse", "powerkey"):
                        self.validate_pwron_ms(ms_val)
                    elif ms_val < 1 or ms_val > int(self.profile["gpio_control"]["reset"]["max_safe_ms"]):
                        raise HILRuntimeError(
                            "E_AUTH_POLICY_DENIED",
                            f"RESET pulse {ms_val} ms exceeds safe limit",
                            http_status=403,
                        )
                rel = _extract_flag_value(args, ("--release",))
                if rel == "keep":
                    raise HILRuntimeError(
                        "E_AUTH_POLICY_DENIED",
                        "ch9114f-gpio --release keep is forbidden by safety policy (must release to hiz or idle)",
                        http_status=403,
                    )

        elif skill == "bes-download":
            if subcmd in ("flash", "ramrun"):
                self.check_approval("flash")
                port = _extract_flag_value(args, ("--port", "-p"))
                if port:
                    self.validate_com_port(port, purpose="download")
                addr = _extract_flag_value(args, ("--addr",))
                if addr:
                    allowed_addrs = set(self.profile["flash"].get("allowed_flash_addresses", []))
                    allow_custom = bool(self.profile["flash"].get("allow_custom_address_write")) or (
                        self.approval is not None and self.approval.allow_custom_flash_addr
                    )
                    if not allow_custom and addr not in allowed_addrs:
                        raise HILRuntimeError(
                            "E_AUTH_POLICY_DENIED",
                            f"Arbitrary flash address '--addr {addr}' is not authorized.",
                            http_status=403,
                        )
                save_log = _extract_flag_value(args, ("--save-log",))
                if save_log and self.allowed_output_roots:
                    ensure_path_within_roots(save_log, self.allowed_output_roots, label="--save-log")
            elif subcmd == "serial-peek":
                port = _extract_flag_value(args, ("--port", "-p"))
                if port:
                    self.validate_com_port(port, purpose="log")
                save_log = _extract_flag_value(args, ("--save-log",))
                if save_log and self.allowed_output_roots:
                    ensure_path_within_roots(save_log, self.allowed_output_roots, label="--save-log")

        elif skill in ("i2c-reg", "bes-chip-debug"):
            if subcmd in ("write", "reg-write") and "--dry-run" not in args:
                allow_w = bool(self.profile["devices"]["i2c"].get("allow_write")) or (
                    self.approval is not None and self.approval.allow_i2c_write
                )
                if not allow_w:
                    raise HILRuntimeError(
                        "E_AUTH_POLICY_DENIED",
                        f"I2C/PMU register write '{skill} {subcmd}' is forbidden without explicit authorization.",
                        http_status=403,
                    )
                dev_s = (_extract_flag_value(args, ("--dev",)) or "0x17").lower()
                reg_s = (_extract_flag_value(args, ("--reg",)) or "").lower()
                target_key = f"{dev_s}:{reg_s}"
                if self.approval and self.approval.allowed_i2c_write_targets:
                    if target_key not in self.approval.allowed_i2c_write_targets:
                        raise HILRuntimeError(
                            "E_AUTH_POLICY_DENIED",
                            f"I2C register target '{target_key}' is not in authorized write allowlist.",
                            http_status=403,
                        )
            elif subcmd == "dump":
                save_p = _extract_flag_value(args, ("--save",))
                if save_p and self.allowed_output_roots:
                    ensure_path_within_roots(save_p, self.allowed_output_roots, label="--save")

        return subcmd, is_ro
