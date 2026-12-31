#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Board Profile schema, defaults, and strict validation (P1-01).

Preserves verified BES defaults (3.8 V source, 100 ms PWRON, DEBUG_PORT=1 shared
download COM rule) while allowing explicit, validated board-specific overrides
so single-project conventions are never unconditionally expanded to all BES chips.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

from .errors import HILRuntimeError

_PIN_RE = re.compile(r"^(?:GPIO|D)?(\d+)$", re.IGNORECASE)
_COM_RE = re.compile(r"^(?:COM\d+|usb|MOCK_[A-Za-z0-9_]+)$", re.IGNORECASE)

# Hardware hard limits enforced by Nordic PPK II
PPK2_SOURCE_MIN_MV = 800
PPK2_SOURCE_MAX_MV = 5000

DEFAULT_BOARD_PROFILE: dict[str, Any] = {
    "schema_version": "1.0",
    "profile_id": "bes_generic_default",
    "description": "Default BES Li-ion Vsys 3.8V + 100ms PWRON profile (confirm board specifics in Stage 0)",
    "chip": {
        "model": "best1700",
        "family": "best1700",
        "subsystem": "bth",
        "rc32k_drift_tolerance_pct": 4.0,
    },
    "board": {
        "model": "bes_evb",
        "revision": "unknown",
        "auto_boot_on_vsys": False,
        "notes": "Vsys ON alone leaves BES PMU in PMU-OFF (~1-5 uA) until PWRON 100 ms is pulsed.",
    },
    "sdk": {
        "debug_port_shared_download_value": 1,
        "default_debug_port": 2,
        "uart1_iomux_index": None,
        "build_macros_notes": "CURRENT_TEST=1 typically implies NOSTD=1, SLEEP_TEST=1, DEBUG_PORT=2",
    },
    "flash": {
        "programmer": None,
        "default_pgm_rate": 921600,
        "allowed_modes": ["vsys-pwron", "vsys-pwron-hold", "ch9114f", "direct"],
        "default_mode": "vsys-pwron",
        "allowed_flash_addresses": [],
        "allow_custom_address_write": False,
        "allow_erase_sector": False,
        "allow_erase_chip": False,
        "allow_efuse_write": False,
        "allow_nv_cal_erase": False,
        "partitions": {},
    },
    "power": {
        "topology": "ppk2_source_vsys",
        "default_mode": "source",
        "allowed_modes": ["source", "ammeter"],
        "default_vdd_mv": 3800,
        "min_vdd_mv": 3000,
        "max_vdd_mv": 4350,
        "max_continuous_power_on_s": 600,
        "abnormal_current_ma": 500.0,
        "back_power_risks": [
            "USB-UART TX pull-up may back-power uA leakage during deep sleep",
            "CH341 I2C SDA/SCL pull-ups may back-power I/O rail",
            "PPK2 logic cable VCC/D0-D7 if mismatched with VIO rail",
        ],
    },
    "devices": {
        "ppk2": {
            "serial": None,
            "port": None,
            "require_serial_match": False,
        },
        "gpio": {
            "model": "CH9114F",
            "serial": None,
            "port": "auto",
            "voltage_jumper": "1v8",
            "require_serial_match": False,
        },
        "i2c": {
            "enabled": False,
            "allowed_devs": ["0x11", "0x31", "0x17", "0x27"],
            "allow_write": False,
            "allowed_write_regs": [],
        },
    },
    "gpio_control": {
        "pwron": {
            "pin": "D0",
            "active": "low",
            "default_ms": 100,
            "min_ms": 20,
            "max_safe_ms": 200,
            "hard_max_ms": 500,
            "release": "hiz",
            "delay_after_vsys_ms": 200,
            "capture_delay_after_vsys_ms": 250,
        },
        "reset": {
            "wired": False,
            "pin": "D1",
            "active": "high",
            "default_ms": 100,
            "max_safe_ms": 300,
            "release": "hiz",
        },
        "allowed_output_pins": ["D0", "D1"],
        "safe_release_pins": ["D0", "D1", "D6", "D7"],
    },
    "uart": {
        "download_com": None,
        "log_mode": "none",  # "dedicated" | "shared_download" | "none"
        "log_com": None,
        "log_baud": 921600,
        "log_debug_port": None,
        "forbid_unconfirmed_com_probe": True,
    },
    "boot_evidence": {
        "pmu_off_mean_ma_hint": 0.05,
        "boot_spike_min_ma": 1.0,
        "ultra_low_power_fast_sleep": False,
        "pwron_logic_channel": None,
        "reset_logic_channel": None,
        "boot_marker_logic_channel": None,
        "uart_boot_patterns": ["main_entry", "boot", "BES"],
        "expected_fw_version_pattern": None,
    },
    "measurement_contract": {
        "scenario": "noapp_test",  # "noapp_test" (>= 500 ms post-boot settle) | "ibrt" | "complex" (default >= 1000 ms)
        "post_boot_settle_ms": None,  # None -> auto-default 500 ms for noapp_test, 1000 ms for ibrt/complex
        "ready_log_pattern": None,  # Optional UART log marker for ibrt/complex scenarios
        "warmup_ms": 500.0,
        "duration_s": 5.0,
        "recommended_duration_s": None,
        "cold_boot_overhead_s": 3.5,
        "sample_rate_hz": 100000,
        "steady_state_start_ms": 500.0,
        "auto_skip_cold_boot": True,
        "steady_state_end_ms": None,
        "min_complete_cycles": 2,
        "repeat_count": 1,
        "max_missing_sample_pct": 0.1,
        "max_placeholder_hold_ms": 50.0,
        "saturation_limit_ma": 950.0,
    },
    "acceptance_contract": {
        "target_period_ms": None,
        "period_tolerance_pct": 4.0,
        "max_deep_sleep_ma": None,
        "max_steady_mean_ma": None,
        "min_active_ma": None,
        "max_active_ma": None,
        "max_peak_ma": None,
        "max_charge_per_cycle_mc": None,
        "max_energy_per_cycle_mj": None,
        "require_boot_confirmed": True,
        "require_clean_build": True,
        "require_clean_debug_manifest": True,
        "forbid_mock_data": True,
    },
    "safety_policy": {
        "require_stage0_approval": True,
        "approval_ttl_s": 7200,
        "heartbeat_timeout_s": 300,
        "allow_high_risk_ops": False,
    },
}


# Minimum / default post-boot settle times (ms) before power measurement
MEASUREMENT_SCENARIOS = frozenset(("noapp_test", "ibrt", "complex"))
NOAPP_TEST_MIN_POST_BOOT_SETTLE_MS = 500.0
COMPLEX_DEFAULT_POST_BOOT_SETTLE_MS = 1000.0


def resolve_post_boot_settle_ms(contract: dict[str, Any] | None = None) -> tuple[str, float]:
    """Return `(scenario, effective_post_boot_settle_ms)`.

    Policy:
      - `noapp_test`: minimum 500 ms after boot before running power test / steady-state measurement.
      - `ibrt` / `complex`: default 1000 ms (1 s) after boot (user may confirm custom wait or log marker).
    """
    mc = contract or {}
    scenario = str(mc.get("scenario") or "noapp_test").strip().lower()
    if scenario not in MEASUREMENT_SCENARIOS:
        scenario = "complex"
    raw_settle = mc.get("post_boot_settle_ms")
    if raw_settle is None:
        return scenario, (
            NOAPP_TEST_MIN_POST_BOOT_SETTLE_MS if scenario == "noapp_test" else COMPLEX_DEFAULT_POST_BOOT_SETTLE_MS
        )
    settle_ms = float(raw_settle)
    if scenario == "noapp_test":
        settle_ms = max(NOAPP_TEST_MIN_POST_BOOT_SETTLE_MS, settle_ms)
    return scenario, max(0.0, settle_ms)


def normalize_pin_name(pin: str | int) -> str:
    text = str(pin).strip()
    m = _PIN_RE.match(text)
    if not m:
        raise HILRuntimeError(
            "E_AUTH_POLICY_DENIED",
            f"Invalid GPIO pin identifier: {pin!r}",
            details={"pin": pin},
        )
    num = int(m.group(1))
    if not 0 <= num <= 15:
        raise HILRuntimeError(
            "E_AUTH_POLICY_DENIED",
            f"GPIO pin out of range 0..15: {pin!r}",
            details={"pin": pin},
        )
    return f"D{num}" if num in (0, 1, 6, 7) else f"GPIO{num}"


def pin_number(pin: str | int) -> int:
    norm = normalize_pin_name(pin)
    m = _PIN_RE.match(norm)
    assert m is not None
    return int(m.group(1))


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def validate_board_profile(profile: dict[str, Any]) -> dict[str, Any]:
    """Validate types, ranges, combinations, and safety invariants of a board profile."""
    if not isinstance(profile, dict):
        raise HILRuntimeError("E_AUTH_POLICY_DENIED", "Board profile must be a JSON object")

    merged = deep_merge(DEFAULT_BOARD_PROFILE, profile)

    # Power validation
    pwr = merged["power"]
    min_mv = int(pwr["min_vdd_mv"])
    max_mv = int(pwr["max_vdd_mv"])
    def_mv = int(pwr["default_vdd_mv"])
    if not (PPK2_SOURCE_MIN_MV <= min_mv <= max_mv <= PPK2_SOURCE_MAX_MV):
        raise HILRuntimeError(
            "E_AUTH_POLICY_DENIED",
            f"Board profile voltage range [{min_mv}, {max_mv}] mV outside PPK2 limits [{PPK2_SOURCE_MIN_MV}, {PPK2_SOURCE_MAX_MV}] mV",
            details={"min_vdd_mv": min_mv, "max_vdd_mv": max_mv},
        )
    if not (min_mv <= def_mv <= max_mv):
        raise HILRuntimeError(
            "E_AUTH_POLICY_DENIED",
            f"default_vdd_mv={def_mv} outside board limits [{min_mv}, {max_mv}] mV",
        )
    if pwr["default_mode"] not in ("source", "ammeter"):
        raise HILRuntimeError("E_AUTH_POLICY_DENIED", f"Invalid power.default_mode: {pwr['default_mode']!r}")
    if int(pwr["max_continuous_power_on_s"]) <= 0:
        raise HILRuntimeError("E_AUTH_POLICY_DENIED", "power.max_continuous_power_on_s must be > 0")

    # GPIO PWRON & RESET validation
    gc = merged["gpio_control"]
    pwron = gc["pwron"]
    pwron["pin"] = normalize_pin_name(pwron["pin"])
    if pwron["active"] not in ("high", "low"):
        raise HILRuntimeError("E_AUTH_POLICY_DENIED", f"Invalid pwron.active: {pwron['active']!r}")
    if pwron["release"] not in ("hiz", "idle"):
        raise HILRuntimeError("E_AUTH_POLICY_DENIED", f"Invalid pwron.release: {pwron['release']!r}")
    p_min = int(pwron["min_ms"])
    p_def = int(pwron["default_ms"])
    p_safe = int(pwron["max_safe_ms"])
    p_hard = int(pwron["hard_max_ms"])
    if not (1 <= p_min <= p_def <= p_hard <= 5000) or p_safe > p_hard:
        raise HILRuntimeError(
            "E_AUTH_POLICY_DENIED",
            f"Invalid pwron timing bounds: min={p_min}, default={p_def}, max_safe={p_safe}, hard_max={p_hard}",
        )

    rst = gc["reset"]
    rst["pin"] = normalize_pin_name(rst["pin"])
    if rst["active"] not in ("high", "low"):
        raise HILRuntimeError("E_AUTH_POLICY_DENIED", f"Invalid reset.active: {rst['active']!r}")
    if rst.get("wired") and pin_number(rst["pin"]) == pin_number(pwron["pin"]):
        raise HILRuntimeError("E_AUTH_POLICY_DENIED", "reset.pin cannot be identical to pwron.pin when reset is wired")

    gc["allowed_output_pins"] = [normalize_pin_name(p) for p in gc.get("allowed_output_pins", [])]
    gc["safe_release_pins"] = [normalize_pin_name(p) for p in gc.get("safe_release_pins", [])]
    if pwron["pin"] not in gc["allowed_output_pins"]:
        gc["allowed_output_pins"].append(pwron["pin"])
    if rst.get("wired") and rst["pin"] not in gc["allowed_output_pins"]:
        gc["allowed_output_pins"].append(rst["pin"])

    # UART consistency validation (BES DEBUG_PORT rule)
    uart = merged["uart"]
    log_mode = uart.get("log_mode", "none")
    if log_mode not in ("none", "dedicated", "shared_download"):
        raise HILRuntimeError("E_AUTH_POLICY_DENIED", f"Invalid uart.log_mode: {log_mode!r}")
    dl_com = uart.get("download_com")
    log_com = uart.get("log_com")
    if dl_com and not _COM_RE.match(str(dl_com)):
        raise HILRuntimeError("E_AUTH_POLICY_DENIED", f"Invalid uart.download_com: {dl_com!r}")
    if log_com and not _COM_RE.match(str(log_com)):
        raise HILRuntimeError("E_AUTH_POLICY_DENIED", f"Invalid uart.log_com: {log_com!r}")
    if log_mode == "shared_download":
        if dl_com and log_com and str(dl_com).upper() != str(log_com).upper():
            raise HILRuntimeError(
                "E_AUTH_POLICY_DENIED",
                f"uart.log_mode='shared_download' requires log_com == download_com (got {log_com} vs {dl_com})",
            )
        if uart.get("log_debug_port") is not None and int(uart["log_debug_port"]) != int(
            merged["sdk"]["debug_port_shared_download_value"]
        ):
            raise HILRuntimeError(
                "E_AUTH_POLICY_DENIED",
                f"Shared download log mode requires DEBUG_PORT={merged['sdk']['debug_port_shared_download_value']}",
            )
        if merged["sdk"].get("uart1_iomux_index") is not None:
            raise HILRuntimeError(
                "E_AUTH_POLICY_DENIED",
                "Shared download log mode conflicts with custom UART1_IOMUX_INDEX override",
            )
    elif log_mode == "dedicated":
        if not log_com:
            raise HILRuntimeError("E_AUTH_POLICY_DENIED", "uart.log_mode='dedicated' requires explicit uart.log_com")

    # Measurement contract sanity
    mc = merged["measurement_contract"]
    scenario = str(mc.get("scenario") or "noapp_test").strip().lower()
    if scenario not in MEASUREMENT_SCENARIOS:
        raise HILRuntimeError(
            "E_AUTH_POLICY_DENIED",
            f"measurement_contract.scenario must be one of {sorted(MEASUREMENT_SCENARIOS)}, got {scenario!r}",
        )
    mc["scenario"] = scenario
    if mc.get("post_boot_settle_ms") is not None:
        pb_ms = float(mc["post_boot_settle_ms"])
        if pb_ms < 0:
            raise HILRuntimeError("E_AUTH_POLICY_DENIED", "measurement_contract.post_boot_settle_ms must be >= 0")
        if scenario == "noapp_test" and pb_ms < NOAPP_TEST_MIN_POST_BOOT_SETTLE_MS:
            raise HILRuntimeError(
                "E_AUTH_POLICY_DENIED",
                f"noapp_test requires post_boot_settle_ms >= {NOAPP_TEST_MIN_POST_BOOT_SETTLE_MS:.0f} ms (got {pb_ms} ms)",
            )
    if float(mc["duration_s"]) <= 0:
        raise HILRuntimeError("E_AUTH_POLICY_DENIED", "measurement_contract.duration_s must be > 0")
    if mc.get("recommended_duration_s") is not None and float(mc["recommended_duration_s"]) <= 0:
        raise HILRuntimeError("E_AUTH_POLICY_DENIED", "measurement_contract.recommended_duration_s must be > 0")
    if float(mc.get("cold_boot_overhead_s", 3.5)) < 0:
        raise HILRuntimeError("E_AUTH_POLICY_DENIED", "measurement_contract.cold_boot_overhead_s must be >= 0")
    ss_start = mc.get("steady_state_start_ms")
    if isinstance(ss_start, str):
        if ss_start.strip().lower() != "auto":
            raise HILRuntimeError(
                "E_AUTH_POLICY_DENIED",
                f"measurement_contract.steady_state_start_ms string must be 'auto', got {ss_start!r}",
            )
    elif ss_start is not None and float(ss_start) < 0:
        raise HILRuntimeError("E_AUTH_POLICY_DENIED", "measurement_contract.steady_state_start_ms must be >= 0")
    if not (0.0 <= float(mc["max_missing_sample_pct"]) <= 50.0):
        raise HILRuntimeError("E_AUTH_POLICY_DENIED", "measurement_contract.max_missing_sample_pct must be in [0, 50]")
    if int(mc["min_complete_cycles"]) < 0:
        raise HILRuntimeError("E_AUTH_POLICY_DENIED", "measurement_contract.min_complete_cycles must be >= 0")

    return merged


def load_board_profile(path: str | Path | None = None, overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    """Load and validate a board profile JSON file with optional overrides."""
    base: dict[str, Any] = {}
    if path is not None:
        p = Path(path).expanduser().resolve()
        if not p.is_file():
            raise HILRuntimeError("E_AUTH_POLICY_DENIED", f"Board profile not found: {p}")
        try:
            base = json.loads(p.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise HILRuntimeError("E_AUTH_POLICY_DENIED", f"Invalid board profile JSON ({p}): {exc}") from exc
    if overrides:
        base = deep_merge(base, overrides)
    return validate_board_profile(base)
