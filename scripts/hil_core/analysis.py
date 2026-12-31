#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Multi-evidence Boot Classifier, Physical Timing Validator, Measurement & Acceptance Engine (P0-05, P0-06, P0-09, P1-03).

Pure Python stdlib (no NumPy required on Linux runner side).
"""

from __future__ import annotations

import math
import statistics
from typing import Any


from .board_profile import resolve_post_boot_settle_ms


# ---------------------------------------------------------------------------
# P0-05: Physical Timing Verification (COMMAND_ONLY vs MEASURED vs UNVERIFIED)
# ---------------------------------------------------------------------------

def extract_physical_timing(
    *,
    requested_pwron_ms: float | None,
    pwron_command_result: dict[str, Any] | None = None,
    ppk2_analysis: dict[str, Any] | None = None,
    pwron_logic_channel: str | None = None,
    reset_logic_channel: str | None = None,
    boot_marker_channel: str | None = None,
    power_on_after_ms: float | None = None,
) -> dict[str, Any]:
    """Build honest physical timing report without fabricating measured values.

    NEVER fills `requested_pwron_ms` into `measured_pwron_ms`.
    Explicitly distinguishes:
      - `MEASURED`: derived from real PPK2 digital channel / sampled current trace
      - `COMMAND_ONLY`: derived only from host CLI call / host sleep timer
      - `UNVERIFIED`: no observation available
    """
    host_timer_ms: float | None = None
    if isinstance(pwron_command_result, dict):
        parsed = pwron_command_result.get("parsed") if isinstance(pwron_command_result.get("parsed"), dict) else pwron_command_result
        if isinstance(parsed, dict) and isinstance(parsed.get("width_ms_measured"), (int, float)):
            host_timer_ms = round(float(parsed["width_ms_measured"]), 3)

    timing: dict[str, Any] = {
        "pwron_requested_ms": float(requested_pwron_ms) if requested_pwron_ms is not None else None,
        "pwron_host_sleep_ms": host_timer_ms,
        "pwron_physical_width_ms": None,
        "pwron_timing_source": "COMMAND_ONLY" if host_timer_ms is not None else "UNVERIFIED",
        "vsys_to_pwron_delay_ms": None,
        "vsys_to_pwron_source": "UNVERIFIED",
        "pwron_to_boot_activity_ms": None,
        "pwron_to_boot_activity_source": "UNVERIFIED",
        "reset_physical_width_ms": None,
        "reset_timing_source": "UNVERIFIED",
        "boot_marker_verified": None,
        "boot_marker_source": "UNVERIFIED",
        "notes": [],
    }

    if not isinstance(ppk2_analysis, dict):
        timing["notes"].append(
            "No PPK2 analysis data provided; physical signal timing is not electrically verified."
        )
        return timing

    session = ppk2_analysis.get("session") or {}
    logic_verified = bool(session.get("logic_verified", False))
    digital = ppk2_analysis.get("digital") or []
    dig_map = {str(d.get("channel")).upper(): d for d in digital if isinstance(d, dict) and d.get("channel")}

    # 1. Measure real PWRON pulse width if wired to a verified PPK2 digital channel
    if pwron_logic_channel:
        ch_key = str(pwron_logic_channel).upper()
        if not ch_key.startswith("D"):
            ch_key = f"D{ch_key}"
        d_info = dig_map.get(ch_key)
        if logic_verified and d_info and d_info.get("active"):
            # Pick narrowest/primary pulse width list (active-high -> high_width_ms, active-low -> low_width_ms)
            hw = d_info.get("high_width_ms") or {}
            lw = d_info.get("low_width_ms") or {}
            measured_w = hw.get("median") if hw.get("median") is not None else lw.get("median")
            if measured_w is not None:
                timing["pwron_physical_width_ms"] = round(float(measured_w), 4)
                timing["pwron_timing_source"] = "MEASURED"
        else:
            timing["notes"].append(
                f"PWRON logic channel {ch_key} had no verified edges (logic_verified={logic_verified})."
            )
    else:
        timing["notes"].append(
            "PWRON is not mapped to a PPK2 D0-D7 channel; pulse width is host COMMAND_ONLY (affected by Windows/USB scheduling jitter)."
        )

    # 2. RESET timing if mapped
    if reset_logic_channel:
        ch_key = str(reset_logic_channel).upper()
        if not ch_key.startswith("D"):
            ch_key = f"D{ch_key}"
        d_info = dig_map.get(ch_key)
        if logic_verified and d_info and d_info.get("active"):
            hw = d_info.get("high_width_ms") or {}
            lw = d_info.get("low_width_ms") or {}
            mw = hw.get("median") if hw.get("median") is not None else lw.get("median")
            if mw is not None:
                timing["reset_physical_width_ms"] = round(float(mw), 4)
                timing["reset_timing_source"] = "MEASURED"

    # 3. Boot marker GPIO verification if mapped
    if boot_marker_channel:
        ch_key = str(boot_marker_channel).upper()
        if not ch_key.startswith("D"):
            ch_key = f"D{ch_key}"
        d_info = dig_map.get(ch_key)
        if logic_verified and d_info is not None:
            timing["boot_marker_verified"] = bool(d_info.get("active"))
            timing["boot_marker_source"] = "MEASURED"
        else:
            timing["boot_marker_verified"] = False
            timing["boot_marker_source"] = "UNVERIFIED"

    # 4. Estimate Vsys -> first boot activity from current profile buckets if present
    profile = ppk2_analysis.get("profile") or []
    if profile and power_on_after_ms is not None:
        first_active_ms: float | None = None
        for b in profile:
            if not isinstance(b, dict):
                continue
            t0 = b.get("t_start_ms")
            peak = b.get("max_ma")
            if t0 is not None and peak is not None and float(t0) >= float(power_on_after_ms) and float(peak) >= 1.0:
                first_active_ms = float(t0)
                break
        if first_active_ms is not None:
            timing["pwron_to_boot_activity_ms"] = round(max(0.0, first_active_ms - float(power_on_after_ms)), 3)
            timing["pwron_to_boot_activity_source"] = "MEASURED"

    return timing


# ---------------------------------------------------------------------------
# P0-06: Multi-Evidence Boot Status Classifier
# ---------------------------------------------------------------------------

BOOT_STATUSES = frozenset(
    (
        "BOOT_CONFIRMED",
        "BOOT_SUSPECTED",
        "BOOT_NOT_CONFIRMED",
        "PMU_OFF_SUSPECTED",
        "BOOT_LOOP",
        "POWER_ABNORMAL",
        "UNKNOWN",
    )
)


def classify_boot_status(
    *,
    power_mode: str = "source",
    vsys_energized: bool = True,
    pwron_attempted: bool = False,
    pwron_ok: bool | None = None,
    pwron_timing: dict[str, Any] | None = None,
    ppk2_analysis: dict[str, Any] | None = None,
    uart_peek: dict[str, Any] | None = None,
    i2c_detect: dict[str, Any] | None = None,
    build_variant: str = "release",  # "debug" | "release"
    board_profile: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Fuse multi-modal boot evidence instead of relying solely on mean current < 0.05 mA."""
    prof = board_profile or {}
    boot_cfg = prof.get("boot_evidence") or {}
    pwr_cfg = prof.get("power") or {}
    pmu_off_hint_ma = float(boot_cfg.get("pmu_off_mean_ma_hint", 0.05))
    boot_spike_min_ma = float(boot_cfg.get("boot_spike_min_ma", 1.0))
    abnormal_ma = float(pwr_cfg.get("abnormal_current_ma", 500.0))
    ultra_lp = bool(boot_cfg.get("ultra_low_power_fast_sleep", False))
    expected_fw_pat = boot_cfg.get("expected_fw_version_pattern")

    evidence: dict[str, Any] = {
        "power_mode": power_mode,
        "vsys_energized": vsys_energized,
        "build_variant": build_variant,
        "pwron_attempted": pwron_attempted,
        "pwron_ok": pwron_ok,
        "pwron_physical_measured": bool(
            pwron_timing and pwron_timing.get("pwron_timing_source") == "MEASURED"
        ),
        "boot_spike_detected": False,
        "periodic_activity_detected": False,
        "uart_boot_log_detected": False,
        "fw_version_matched": None,
        "gpio_boot_marker_detected": False,
        "i2c_main_die_alive": False,
        "mean_ma": None,
        "max_ma": None,
        "burst_count": 0,
    }
    reasons: list[str] = []
    warnings: list[str] = []

    if not vsys_energized:
        return {
            "status": "PMU_OFF_SUSPECTED",
            "confidence": "HIGH",
            "evidence": evidence,
            "reasons": ["Vsys is not energized."],
            "warnings": [],
            "allow_firmware_edit": False,
        }

    # Inspect PPK2 current & bursts
    if isinstance(ppk2_analysis, dict):
        curr = ppk2_analysis.get("current") or {}
        bursts = ppk2_analysis.get("bursts") or {}
        mean_ma = curr.get("mean_ma")
        max_ma = curr.get("max_ma")
        evidence["mean_ma"] = float(mean_ma) if isinstance(mean_ma, (int, float)) else None
        evidence["max_ma"] = float(max_ma) if isinstance(max_ma, (int, float)) else None
        b_cnt = bursts.get("count")
        evidence["burst_count"] = int(b_cnt) if isinstance(b_cnt, int) else 0

        if evidence["max_ma"] is not None and evidence["max_ma"] >= abnormal_ma:
            return {
                "status": "POWER_ABNORMAL",
                "confidence": "HIGH",
                "evidence": evidence,
                "reasons": [f"Peak current {evidence['max_ma']:.2f} mA >= abnormal threshold {abnormal_ma:.1f} mA."],
                "warnings": ["Immediately inspect hardware for short-circuit or abnormal load!"],
                "allow_firmware_edit": False,
            }

        if evidence["max_ma"] is not None and evidence["max_ma"] >= boot_spike_min_ma:
            evidence["boot_spike_detected"] = True
            reasons.append(f"Observed boot/active current spike ({evidence['max_ma']:.3f} mA >= {boot_spike_min_ma} mA).")

        if evidence["burst_count"] >= 2:
            evidence["periodic_activity_detected"] = True
            reasons.append(f"Observed {evidence['burst_count']} periodic active bursts.")

        # Detect repeated crash/reset boot loops: many rapid high-current resets with UART boot repeats
        if evidence["burst_count"] >= 10 and isinstance(uart_peek, dict):
            lines = uart_peek.get("lines") or []
            boot_hits = sum(1 for ln in lines if "boot" in str(ln).lower() or "rom" in str(ln).lower())
            if boot_hits >= 3:
                return {
                    "status": "BOOT_LOOP",
                    "confidence": "HIGH",
                    "evidence": evidence,
                    "reasons": [f"Detected {boot_hits} repeated ROM/boot banners with {evidence['burst_count']} bursts."],
                    "warnings": ["Chip appears stuck in a boot loop (watchdog/crash/brownout)."],
                    "allow_firmware_edit": True,
                }

    # Inspect UART boot log
    if isinstance(uart_peek, dict) and uart_peek.get("ok", True):
        lines = [str(x) for x in (uart_peek.get("lines") or [])]
        text = "\n".join(lines)
        if lines:
            evidence["uart_boot_log_detected"] = True
            reasons.append(f"Captured {len(lines)} UART boot log line(s).")
            if expected_fw_pat:
                evidence["fw_version_matched"] = str(expected_fw_pat) in text
                if evidence["fw_version_matched"]:
                    reasons.append(f"Firmware version marker '{expected_fw_pat}' matched in UART log.")
                else:
                    warnings.append(f"Expected firmware version marker '{expected_fw_pat}' NOT found in UART log.")

    # Inspect GPIO Boot Marker
    if pwron_timing and pwron_timing.get("boot_marker_verified") is True:
        evidence["gpio_boot_marker_detected"] = True
        reasons.append("Verified GPIO Boot Marker activity on PPK2 digital channel.")

    # Inspect non-intrusive I2C Main-die state
    if isinstance(i2c_detect, dict):
        if i2c_detect.get("main_die"):
            evidence["i2c_main_die_alive"] = True
            reasons.append(f"I2C Main-die alive: {i2c_detect.get('main_die')}.")
        elif i2c_detect.get("diagnosis") == "pmu_only_main_die_unreachable":
            reasons.append("I2C reports PMU reachable but Main-die unreachable (PMU-OFF or deep sleep).")

    # Fuse strong & moderate evidence
    strong_signals = sum(
        1
        for flag in (
            evidence["uart_boot_log_detected"],
            evidence["gpio_boot_marker_detected"],
            evidence["i2c_main_die_alive"],
            evidence["periodic_activity_detected"],
        )
        if flag
    )

    # Strong confirmation
    if strong_signals >= 1 and (evidence["boot_spike_detected"] or evidence["uart_boot_log_detected"] or evidence["gpio_boot_marker_detected"] or evidence["i2c_main_die_alive"]):
        return {
            "status": "BOOT_CONFIRMED",
            "confidence": "HIGH",
            "evidence": evidence,
            "reasons": reasons,
            "warnings": warnings,
            "allow_firmware_edit": True,
        }

    # Low-amplitude periodic activity (e.g. 32K clock busy-wait / controlled <100 uA sleep):
    # periodic bursts prove app is running even when peak current stays < boot_spike_min_ma!
    if evidence["periodic_activity_detected"]:
        reasons.append(
            "Periodic low-amplitude bursts detected (e.g. 32K clock / controlled low-power sleep); "
            "app is running — do NOT conclude app is dead solely from low current amplitude."
        )
        return {
            "status": "BOOT_CONFIRMED",
            "confidence": "MEDIUM",
            "evidence": evidence,
            "reasons": reasons,
            "warnings": warnings,
            "allow_firmware_edit": True,
        }

    # Ultra-low-power fast deep-sleep chip: low mean current + genuine boot spike + PWRON ok!
    if evidence["boot_spike_detected"] and (pwron_ok is True or not pwron_attempted):
        if ultra_lp or (evidence["mean_ma"] is not None and evidence["mean_ma"] >= pmu_off_hint_ma):
            status = "BOOT_CONFIRMED" if (build_variant == "release" and evidence["boot_spike_detected"] and pwron_ok is True) else "BOOT_SUSPECTED"
            if ultra_lp and evidence["mean_ma"] is not None and evidence["mean_ma"] < pmu_off_hint_ma:
                reasons.append(
                    "Low mean current is consistent with ultra-low-power fast deep-sleep after observed boot spike."
                )
            return {
                "status": status,
                "confidence": "MEDIUM",
                "evidence": evidence,
                "reasons": reasons,
                "warnings": warnings,
                "allow_firmware_edit": status == "BOOT_CONFIRMED",
            }

    # Classic PMU-OFF signature: source mode, flat uA mean, NO boot spike, NO UART/GPIO/I2C/bursts
    if (
        evidence["mean_ma"] is not None
        and evidence["mean_ma"] < pmu_off_hint_ma
        and not evidence["boot_spike_detected"]
        and strong_signals == 0
    ):
        warn_msg = (
            f"Flat low current (mean={evidence['mean_ma']:.4f} mA, max={evidence['max_ma']} mA) with zero boot evidence! "
            "Chip is likely in PMU-OFF standby (NOT booted). Do NOT edit firmware before confirming Vsys + 100 ms PWRON pulse."
        )
        warnings.append(warn_msg)
        return {
            "status": "PMU_OFF_SUSPECTED",
            "confidence": "HIGH" if (power_mode == "source" and not pwron_attempted) else "MEDIUM",
            "evidence": evidence,
            "reasons": reasons + ["No boot spike, no UART/GPIO/I2C/periodic activity, flat uA current."],
            "warnings": warnings,
            "allow_firmware_edit": False,
        }

    # PWRON explicitly failed
    if pwron_attempted and pwron_ok is False:
        return {
            "status": "BOOT_NOT_CONFIRMED",
            "confidence": "HIGH",
            "evidence": evidence,
            "reasons": reasons + ["PWRON pulse command failed."],
            "warnings": warnings + ["Fix CH9114F PWRON pulse before drawing firmware conclusions."],
            "allow_firmware_edit": False,
        }

    if ppk2_analysis is None and uart_peek is None and i2c_detect is None:
        return {
            "status": "UNKNOWN",
            "confidence": "LOW",
            "evidence": evidence,
            "reasons": ["No PPK2, UART, or I2C evidence supplied."],
            "warnings": warnings,
            "allow_firmware_edit": False,
        }

    return {
        "status": "BOOT_NOT_CONFIRMED",
        "confidence": "LOW",
        "evidence": evidence,
        "reasons": reasons + ["Insufficient evidence to confirm boot; collect UART/GPIO/waveform evidence."],
        "warnings": warnings,
        "allow_firmware_edit": False,
    }


# ---------------------------------------------------------------------------
# P0-09: Measurement Quality & Acceptance Contract Engine
# ---------------------------------------------------------------------------

ACCEPTANCE_VERDICTS = frozenset(
    ("PASS", "FAIL", "INCONCLUSIVE", "INVALID_MEASUREMENT", "ENVIRONMENT_ERROR")
)


def recommend_capture_duration_s(
    target_period_ms: float | None,
    *,
    desired_steady_cycles: int = 5,
    cold_boot_overhead_s: float = 3.5,
    margin_cycles: float = 0.5,
    min_duration_s: float = 5.0,
) -> float:
    """Compute a one-shot capture duration (s) that covers cold boot + N steady cycles."""
    cycles = max(1, int(desired_steady_cycles))
    overhead = max(0.0, float(cold_boot_overhead_s))
    margin = max(0.0, float(margin_cycles))
    if target_period_ms is None or float(target_period_ms) <= 0:
        raw = max(float(min_duration_s), overhead + float(cycles))
    else:
        period_s = float(target_period_ms) / 1000.0
        raw = max(float(min_duration_s), overhead + (cycles + margin) * period_s)
    # Round up to nearest 0.5 s for clean CLI values
    return round(math.ceil(raw * 2.0) / 2.0, 1)


def detect_steady_state_start_ms(
    ppk2_analysis: dict[str, Any],
    *,
    contract: dict[str, Any] | None = None,
) -> tuple[float, dict[str, Any]]:
    """Determine steady-state start time, automatically skipping cold-boot plateaus.

    Supports:
      - `steady_state_start_ms: "auto"` (or numeric floor + `auto_skip_cold_boot: true`)
      - Explicit numeric override when `auto_skip_cold_boot: false`

    Uses two conservative, false-positive-safe detectors:
      1. Burst-based: skips leading bursts in the first 65% of the trace that are
         either much wider than steady-state bursts (>= max(2.5x, +50 ms)) or
         strongly aperiodic relative to a consistent trailing periodic train
         (> 25% period mismatch while trailing bursts stay within 15%), always
         preserving >= 2 trailing bursts.
      2. Profile-based fallback (for pure deep-sleep or >2M-sample chunked traces):
         skips leading profile buckets in the first 65% whose `avg_ma` strictly
         exceeds the trailing steady-state baseline (> max(3x median, +0.5 mA, 1.5x max)).
    """
    mc = contract or {}
    scenario, post_boot_settle_ms = resolve_post_boot_settle_ms(mc)
    ready_log_pattern = mc.get("ready_log_pattern")
    raw_start = mc.get("steady_state_start_ms", mc.get("warmup_ms", 0.0))
    if isinstance(raw_start, str) and raw_start.strip().lower() == "auto":
        auto_mode = True
        floor_ms = max(float(mc.get("warmup_ms", 500.0) or 0.0), post_boot_settle_ms)
    else:
        floor_ms = float(raw_start or 0.0)
        auto_mode = bool(mc.get("auto_skip_cold_boot", True))
        if auto_mode:
            floor_ms = max(floor_ms, post_boot_settle_ms)

    info: dict[str, Any] = {
        "mode": "auto" if auto_mode else "fixed",
        "scenario": scenario,
        "post_boot_settle_ms": post_boot_settle_ms,
        "ready_log_pattern": ready_log_pattern,
        "configured_start_ms": raw_start,
        "floor_ms": floor_ms,
        "effective_start_ms": floor_ms,
        "cold_boot_plateau_detected": False,
        "skipped_bursts": 0,
        "reason": "fixed_steady_state_start_ms" if not auto_mode else "no_cold_boot_plateau",
    }
    if not auto_mode:
        return floor_ms, info

    session = ppk2_analysis.get("session") or {}
    profile = ppk2_analysis.get("profile") or []
    bursts = ppk2_analysis.get("bursts") or {}
    burst_items = bursts.get("items") or bursts.get("bursts") or []

    total_dur_ms = float(session.get("total_duration_ms") or session.get("window_duration_ms") or 0.0)
    if total_dur_ms <= 0 and profile:
        ends = [float(b["t_end_ms"]) for b in profile if isinstance(b, dict) and isinstance(b.get("t_end_ms"), (int, float))]
        if ends:
            total_dur_ms = max(ends)

    effective_ms = floor_ms

    # Signal 1: Burst-based cold-boot plateau / startup transient detection
    parsed_bursts: list[dict[str, float]] = []
    for b in burst_items:
        if not isinstance(b, dict):
            continue
        st = b.get("start_ms", b.get("t_start_ms"))
        en = b.get("end_ms", b.get("t_end_ms"))
        dur = b.get("duration_ms")
        if st is None:
            continue
        st_f = float(st)
        if en is not None:
            en_f = float(en)
            dur_f = float(dur) if dur is not None else max(0.0, en_f - st_f)
        elif dur is not None:
            dur_f = float(dur)
            en_f = st_f + dur_f
        else:
            continue
        parsed_bursts.append({"st": st_f, "en": en_f, "dur": dur_f})
    parsed_bursts.sort(key=lambda item: item["st"])

    if len(parsed_bursts) >= 3 and total_dur_ms > 0:
        tail = parsed_bursts[len(parsed_bursts) // 2 :]
        ref_dur = statistics.median([x["dur"] for x in tail])
        tail_periods = [
            tail[k]["st"] - tail[k - 1]["st"]
            for k in range(1, len(tail))
            if tail[k]["st"] > tail[k - 1]["st"]
        ]
        ref_period = statistics.median(tail_periods) if tail_periods else None
        tail_consistent = bool(
            ref_period
            and ref_period > 0
            and tail_periods
            and all(abs(p - ref_period) / ref_period <= 0.15 for p in tail_periods)
        )

        skipped = 0
        reason = info["reason"]
        for i in range(len(parsed_bursts) - 2):
            b = parsed_bursts[i]
            nxt = parsed_bursts[i + 1]
            if b["en"] > 0.65 * total_dur_ms:
                break
            is_wide_plateau = ref_dur > 0 and b["dur"] >= max(2.5 * ref_dur, ref_dur + 50.0)
            gap_start = nxt["st"] - b["st"]
            is_aperiodic_boot = bool(
                len(parsed_bursts) >= 4
                and tail_consistent
                and ref_period
                and ref_period > 0
                and abs(gap_start - ref_period) / ref_period > 0.25
                and (b["dur"] >= 1.5 * ref_dur or b["st"] < 0.55 * total_dur_ms)
            )
            if is_wide_plateau or is_aperiodic_boot:
                gap_after = max(0.0, nxt["st"] - b["en"])
                margin = min(50.0, 0.25 * gap_after)
                cand_ms = round(b["en"] + margin, 4)
                if cand_ms > effective_ms:
                    effective_ms = cand_ms
                skipped += 1
                reason = "burst_cold_boot_plateau_skipped" if is_wide_plateau else "aperiodic_startup_burst_skipped"
            else:
                break

        if skipped > 0:
            info["effective_start_ms"] = effective_ms
            info["cold_boot_plateau_detected"] = True
            info["skipped_bursts"] = skipped
            info["reason"] = reason
            return effective_ms, info

    # Signal 2: Profile-based cold-boot plateau detection (pure deep sleep or chunked traces)
    valid_prof = [
        b
        for b in profile
        if isinstance(b, dict)
        and isinstance(b.get("avg_ma"), (int, float))
        and isinstance(b.get("t_end_ms"), (int, float))
    ]
    if len(valid_prof) >= 6 and total_dur_ms >= 1000.0:
        split_idx = max(1, int(len(valid_prof) * 0.6))
        tail_avgs = [float(b["avg_ma"]) for b in valid_prof[split_idx:]]
        if len(tail_avgs) >= 2:
            tail_med = statistics.median(tail_avgs)
            tail_max = max(tail_avgs)
            plateau_thr = max(tail_med * 3.0, tail_med + 0.5, tail_max * 1.5)
            last_elevated_end: float | None = None
            for b in valid_prof[:split_idx]:
                if float(b["t_end_ms"]) <= 0.65 * total_dur_ms and float(b["avg_ma"]) > plateau_thr:
                    last_elevated_end = float(b["t_end_ms"])
            if last_elevated_end is not None and last_elevated_end > effective_ms:
                effective_ms = round(last_elevated_end, 4)
                info["effective_start_ms"] = effective_ms
                info["cold_boot_plateau_detected"] = True
                info["reason"] = "profile_cold_boot_plateau_skipped"
                return effective_ms, info

    info["effective_start_ms"] = effective_ms
    return effective_ms, info


def extract_measurement_metrics(
    ppk2_analysis: dict[str, Any],
    *,
    contract: dict[str, Any] | None = None,
    functional_checks: dict[str, bool] | None = None,
) -> dict[str, Any]:
    """Compute standardized P0-09 metrics & quality flags from PPK2 analysis output."""
    mc = contract or {}
    session = ppk2_analysis.get("session") or {}
    quality = ppk2_analysis.get("quality") or {}
    curr = ppk2_analysis.get("current") or {}
    bursts = ppk2_analysis.get("bursts") or {}
    profile = ppk2_analysis.get("profile") or []

    vdd_mv = session.get("vdd_mv")
    vdd_v = float(vdd_mv) / 1000.0 if isinstance(vdd_mv, (int, float)) else None
    total_dur_ms = float(session.get("total_duration_ms") or session.get("window_duration_ms") or 0.0)
    expected_dur_ms = float(mc.get("duration_s", 0.0)) * 1000.0

    # Sample coverage vs window completeness vs cycle completeness vs functional coverage
    sample_cov = float(quality.get("valid_i_coverage_pct") or curr.get("coverage_pct") or 0.0)
    window_completeness_pct = (
        round(min(100.0, (total_dur_ms / expected_dur_ms) * 100.0), 2)
        if expected_dur_ms > 0
        else 100.0
    )

    # Profile-based steady-state filtering (auto-skips cold-boot plateau when enabled)
    warmup_ms, steady_detect = detect_steady_state_start_ms(ppk2_analysis, contract=mc)
    steady_end_ms = mc.get("steady_state_end_ms")
    steady_buckets = [
        b
        for b in profile
        if isinstance(b, dict)
        and isinstance(b.get("avg_ma"), (int, float))
        and float(b.get("t_start_ms", 0.0)) >= warmup_ms
        and (steady_end_ms is None or float(b.get("t_end_ms", 0.0)) <= float(steady_end_ms))
    ]
    steady_avgs = [float(b["avg_ma"]) for b in steady_buckets]
    std_ma = round(statistics.pstdev(steady_avgs), 4) if len(steady_avgs) >= 2 else None

    # Burst / cycle extraction
    burst_items = bursts.get("items") or bursts.get("bursts") or []
    steady_bursts = [
        b
        for b in burst_items
        if isinstance(b, dict) and float(b.get("start_ms", b.get("t_start_ms", 0.0))) >= warmup_ms
    ]
    periods_ms: list[float] = []
    active_durs_ms: list[float] = []
    active_means_ma: list[float] = []
    for i, b in enumerate(steady_bursts):
        st = b.get("start_ms", b.get("t_start_ms"))
        en = b.get("end_ms", b.get("t_end_ms"))
        dur = b.get("duration_ms")
        if dur is None and st is not None and en is not None:
            dur = float(en) - float(st)
        if dur is not None:
            active_durs_ms.append(float(dur))
        am = b.get("mean_ma", b.get("avg_ma"))
        if isinstance(am, (int, float)):
            active_means_ma.append(float(am))
        if i > 0:
            prev_st = steady_bursts[i - 1].get("start_ms", steady_bursts[i - 1].get("t_start_ms"))
            if st is not None and prev_st is not None and float(st) > float(prev_st):
                periods_ms.append(float(st) - float(prev_st))

    complete_cycles = len(periods_ms)
    cycle_period_ms = round(statistics.median(periods_ms), 4) if periods_ms else (
        round(float(bursts["median_period_ms"]), 4) if isinstance(bursts.get("median_period_ms"), (int, float)) else None
    )
    mean_active_dur_ms = round(statistics.mean(active_durs_ms), 4) if active_durs_ms else None
    duty_cycle = (
        round(mean_active_dur_ms / cycle_period_ms, 6)
        if (mean_active_dur_ms is not None and cycle_period_ms and cycle_period_ms > 0)
        else None
    )

    mean_ma = float(curr["mean_ma"]) if isinstance(curr.get("mean_ma"), (int, float)) else None
    steady_mean_ma = round(statistics.mean(steady_avgs), 4) if steady_avgs else mean_ma
    full_trace_p5_ma = (
        round(float(curr["p5_ma"]), 4)
        if isinstance(curr.get("p5_ma"), (int, float))
        else (round(float(curr["min_ma"]), 4) if isinstance(curr.get("min_ma"), (int, float)) else None)
    )
    if steady_detect.get("cold_boot_plateau_detected") and len(steady_avgs) >= 5:
        # Avoid pre-PWRON PMU-OFF (~3 uA) biasing full-trace p5 when cold-boot was skipped
        sorted_avgs = sorted(steady_avgs)
        p10_idx = max(0, int(len(sorted_avgs) * 0.1))
        deep_sleep_ma = round(sorted_avgs[p10_idx], 4)
    else:
        deep_sleep_ma = full_trace_p5_ma
    active_ma = (
        round(statistics.mean(active_means_ma), 4)
        if active_means_ma
        else (round(float(curr["p95_ma"]), 4) if isinstance(curr.get("p95_ma"), (int, float)) else None)
    )

    # Single-cycle charge (mC) & energy (mJ)
    charge_per_cycle_mc: float | None = None
    energy_per_cycle_mj: float | None = None
    if steady_mean_ma is not None and cycle_period_ms is not None and cycle_period_ms > 0:
        # I(mA) * T(s) = mC
        charge_per_cycle_mc = round(steady_mean_ma * (cycle_period_ms / 1000.0), 6)
        if vdd_v is not None:
            energy_per_cycle_mj = round(charge_per_cycle_mc * vdd_v, 6)

    func_cov_pct: float | None = None
    if functional_checks is not None:
        if len(functional_checks) > 0:
            func_cov_pct = round(
                sum(1 for v in functional_checks.values() if v) / len(functional_checks) * 100.0, 2
            )
        else:
            func_cov_pct = 0.0

    # Waveform resolution & anti-aliasing diagnostics (Pitfalls #5 & #6)
    bucket_widths_ms: list[float] = []
    for b in profile:
        if isinstance(b, dict) and isinstance(b.get("t_start_ms"), (int, float)) and isinstance(b.get("t_end_ms"), (int, float)):
            w = float(b["t_end_ms"]) - float(b["t_start_ms"])
            if w > 0:
                bucket_widths_ms.append(w)
    profile_bucket_ms = round(statistics.median(bucket_widths_ms), 4) if bucket_widths_ms else None

    measurement_warnings: list[str] = []
    if profile_bucket_ms is not None:
        if mean_active_dur_ms is not None and profile_bucket_ms > mean_active_dur_ms:
            measurement_warnings.append(
                f"Coarse bucket width ({profile_bucket_ms} ms) exceeds active pulse width ({mean_active_dur_ms} ms) — "
                "aliasing/peak flattening risk; use `ppk2-window` on steady-state slices for accurate timing."
            )
        elif profile_bucket_ms >= 50.0:
            measurement_warnings.append(
                f"Coarse profile bucket width ({profile_bucket_ms} ms >= 50 ms) can alias narrow pulses; "
                "inspect steady-state windows via `ppk2-window` instead of relying on overview buckets."
            )
    if 0 < len(steady_bursts) < 3:
        measurement_warnings.append(
            f"Only {len(steady_bursts)} steady-state pulse(s) ({complete_cycles} interval(s)) observed; "
            "measure >= 3 steady-state pulses before calculating period or clock ratios."
        )
    max_ma_val = float(curr["max_ma"]) if isinstance(curr.get("max_ma"), (int, float)) else None
    if (
        max_ma_val is not None
        and max_ma_val >= 1.0
        and steady_mean_ma is not None
        and max_ma_val >= 5.0 * max(steady_mean_ma, 0.01)
    ):
        measurement_warnings.append(
            f"Peak current ({max_ma_val:.2f} mA) is >= 5x steady mean ({steady_mean_ma:.3f} mA) — "
            "full-trace sparkline can visually flatten narrow periodic pulses; always verify via `ppk2-window`."
        )

    return {
        "mean_ma": mean_ma,
        "steady_mean_ma": steady_mean_ma,
        "median_ma": curr.get("median_ma"),
        "min_ma": curr.get("min_ma"),
        "max_ma": curr.get("max_ma"),
        "p95_ma": curr.get("p95_ma"),
        "p99_ma": curr.get("p99_ma"),
        "std_ma": std_ma,
        "deep_sleep_ma": deep_sleep_ma,
        "full_trace_p5_ma": full_trace_p5_ma,
        "active_ma": active_ma,
        "active_duration_ms": mean_active_dur_ms,
        "duty_cycle": duty_cycle,
        "cycle_period_ms": cycle_period_ms,
        "charge_per_cycle_mc": charge_per_cycle_mc,
        "energy_per_cycle_mj": energy_per_cycle_mj,
        "total_charge_mc": curr.get("charge_mc"),
        "total_energy_mj": curr.get("estimated_energy_mj"),
        "vdd_mv": vdd_mv,
        "sample_rate_hz": session.get("sample_rate_hz"),
        "window_duration_ms": total_dur_ms,
        "warmup_excluded_ms": warmup_ms,
        "steady_state_detection": steady_detect,
        "profile_bucket_ms": profile_bucket_ms,
        "measurement_warnings": measurement_warnings,
        "coverage": {
            "sample_coverage_pct": round(sample_cov, 3),
            "window_completeness_pct": window_completeness_pct,
            "complete_cycles": complete_cycles,
            "functional_coverage_pct": func_cov_pct,
        },
        "quality_raw": {
            "clean": bool(quality.get("clean", False)),
            "event_counts": dict(quality.get("event_counts") or {}),
            "placeholder_hold_ms": float(quality.get("placeholder_hold_ms") or 0.0),
            "startup_trimmed_samples": int(quality.get("startup_trimmed_samples") or 0),
        },
    }


def evaluate_acceptance(
    *,
    ppk2_analysis: dict[str, Any] | None,
    boot_result: dict[str, Any],
    measurement_contract: dict[str, Any],
    acceptance_contract: dict[str, Any],
    is_simulation: bool = False,
    clean_build_verified: bool = True,
    debug_manifest_clean: bool = True,
    firmware_identity_verified: bool = True,
    functional_checks: dict[str, bool] | None = None,
) -> dict[str, Any]:
    """Evaluate Measurement Quality + Acceptance Contract strictly (P0-09).

    Rules:
      - Mock/simulation data can NEVER produce real acceptance PASS (`INVALID_MEASUREMENT`).
      - Missing samples, gaps, saturation, or insufficient complete cycles produce
        `INVALID_MEASUREMENT` (not firmware FAIL).
      - Unconfirmed boot produces `INCONCLUSIVE` / `ENVIRONMENT_ERROR` (never PASS).
      - Dirty debug manifest or non-clean build blocks Stage 6 PASS.
    """
    checks: list[dict[str, Any]] = []
    invalid_reasons: list[str] = []
    fail_reasons: list[str] = []
    inconclusive_reasons: list[str] = []

    if is_simulation and acceptance_contract.get("forbid_mock_data", True):
        return {
            "verdict": "INVALID_MEASUREMENT",
            "ok": False,
            "simulation_rejected": True,
            "metrics": {},
            "checks": [
                {
                    "name": "real_hardware_authenticity",
                    "passed": False,
                    "reason": "Mock/simulation data is strictly forbidden for real hardware acceptance PASS.",
                }
            ],
            "invalid_reasons": ["Simulation/Mock data cannot be used as real acceptance evidence."],
            "fail_reasons": [],
            "inconclusive_reasons": [],
        }

    if ppk2_analysis is None:
        return {
            "verdict": "INVALID_MEASUREMENT",
            "ok": False,
            "metrics": {},
            "checks": [],
            "invalid_reasons": ["No PPK2 measurement data available."],
            "fail_reasons": [],
            "inconclusive_reasons": [],
        }

    if not firmware_identity_verified:
        invalid_reasons.append("Measured session is not linked to the expected flashed firmware artifact SHA-256.")

    if acceptance_contract.get("require_clean_debug_manifest", True) and not debug_manifest_clean:
        fail_reasons.append("Temporary debug instrumentation has not been cleanly removed (Stage 5 gate unmet).")

    if acceptance_contract.get("require_clean_build", True) and not clean_build_verified:
        fail_reasons.append("Firmware was not built via verified clean build (Stage 6 gate unmet).")

    # Boot status gate
    boot_st = boot_result.get("status", "UNKNOWN")
    if boot_st == "POWER_ABNORMAL":
        return {
            "verdict": "ENVIRONMENT_ERROR",
            "ok": False,
            "metrics": extract_measurement_metrics(ppk2_analysis, contract=measurement_contract, functional_checks=functional_checks),
            "checks": [{"name": "boot_status", "passed": False, "actual": boot_st}],
            "invalid_reasons": [],
            "fail_reasons": [],
            "inconclusive_reasons": ["Abnormal power condition detected."],
        }
    if acceptance_contract.get("require_boot_confirmed", True) and boot_st != "BOOT_CONFIRMED":
        inconclusive_reasons.append(f"Boot status is '{boot_st}' (requires BOOT_CONFIRMED before judging PASS).")

    metrics = extract_measurement_metrics(
        ppk2_analysis, contract=measurement_contract, functional_checks=functional_checks
    )
    q = metrics["quality_raw"]
    cov = metrics["coverage"]

    # 1. Measurement Quality Gate (INVALID_MEASUREMENT if failed)
    max_missing_pct = float(measurement_contract.get("max_missing_sample_pct", 0.1))
    min_cov_pct = 100.0 - max_missing_pct
    if not q["clean"]:
        invalid_reasons.append(f"PPK2 quality.clean is False (events={q['event_counts']}).")
    if cov["sample_coverage_pct"] < min_cov_pct:
        invalid_reasons.append(
            f"Sample coverage {cov['sample_coverage_pct']:.3f}% < required {min_cov_pct:.3f}%."
        )
    max_ph_ms = float(measurement_contract.get("max_placeholder_hold_ms", 50.0))
    if q["placeholder_hold_ms"] > max_ph_ms:
        invalid_reasons.append(
            f"Placeholder self-cal hold {q['placeholder_hold_ms']:.2f} ms > limit {max_ph_ms:.2f} ms."
        )
    sat_ma = float(measurement_contract.get("saturation_limit_ma", 950.0))
    if metrics["max_ma"] is not None and float(metrics["max_ma"]) >= sat_ma:
        invalid_reasons.append(
            f"Current saturation suspected: max={metrics['max_ma']:.2f} mA >= {sat_ma:.1f} mA."
        )
    min_cycles = int(measurement_contract.get("min_complete_cycles", 0))
    if min_cycles > 0 and cov["complete_cycles"] < min_cycles:
        rec_s = recommend_capture_duration_s(
            acceptance_contract.get("target_period_ms") or metrics.get("cycle_period_ms"),
            desired_steady_cycles=max(min_cycles + 1, 5),
            cold_boot_overhead_s=float(measurement_contract.get("cold_boot_overhead_s", 3.5)),
        )
        invalid_reasons.append(
            f"Incomplete cycles: observed {cov['complete_cycles']} < required {min_cycles} complete cycles "
            f"(retry in one shot with --duration {rec_s})."
        )
    if cov["window_completeness_pct"] < 95.0:
        invalid_reasons.append(
            f"Time window incomplete: {cov['window_completeness_pct']:.1f}% of required duration."
        )

    if invalid_reasons:
        return {
            "verdict": "INVALID_MEASUREMENT",
            "ok": False,
            "metrics": metrics,
            "checks": checks,
            "invalid_reasons": invalid_reasons,
            "fail_reasons": fail_reasons,
            "inconclusive_reasons": inconclusive_reasons,
        }

    # 2. Quantitative Acceptance Contract checks
    def _check_max(name: str, actual: float | None, limit: float | None, unit: str) -> None:
        if limit is None:
            return
        if actual is None:
            inconclusive_reasons.append(f"Metric '{name}' not measured (target <= {limit} {unit}).")
            checks.append({"name": name, "target": f"<= {limit} {unit}", "actual": None, "passed": False, "status": "NOT_MEASURED"})
            return
        passed = float(actual) <= float(limit)
        checks.append({"name": name, "target": f"<= {limit} {unit}", "actual": actual, "passed": passed, "status": "PASS" if passed else "FAIL"})
        if not passed:
            fail_reasons.append(f"{name}={actual} {unit} exceeds limit {limit} {unit}.")

    def _check_min(name: str, actual: float | None, limit: float | None, unit: str) -> None:
        if limit is None:
            return
        if actual is None:
            inconclusive_reasons.append(f"Metric '{name}' not measured (target >= {limit} {unit}).")
            checks.append({"name": name, "target": f">= {limit} {unit}", "actual": None, "passed": False, "status": "NOT_MEASURED"})
            return
        passed = float(actual) >= float(limit)
        checks.append({"name": name, "target": f">= {limit} {unit}", "actual": actual, "passed": passed, "status": "PASS" if passed else "FAIL"})
        if not passed:
            fail_reasons.append(f"{name}={actual} {unit} below minimum {limit} {unit}.")

    acc_warnings: list[str] = list(metrics.get("measurement_warnings") or [])

    target_period = acceptance_contract.get("target_period_ms")
    if target_period is not None:
        tol_pct = float(acceptance_contract.get("period_tolerance_pct", 4.0))
        lo = float(target_period) * (1.0 - tol_pct / 100.0)
        hi = float(target_period) * (1.0 + tol_pct / 100.0)
        actual_p = metrics["cycle_period_ms"]
        if actual_p is None:
            inconclusive_reasons.append(f"Cycle period not measured (target {target_period} ms +/- {tol_pct}%).")
            checks.append({"name": "cycle_period_ms", "target": f"{target_period} ms +/-{tol_pct}%", "actual": None, "passed": False, "status": "NOT_MEASURED"})
        else:
            passed = lo <= float(actual_p) <= hi
            checks.append({"name": "cycle_period_ms", "target": f"[{lo:.2f}, {hi:.2f}] ms", "actual": actual_p, "passed": passed, "status": "PASS" if passed else "FAIL"})
            if not passed:
                fail_reasons.append(f"cycle_period_ms={actual_p} ms outside [{lo:.2f}, {hi:.2f}] ms.")
                ratio = float(actual_p) / float(target_period) if float(target_period) > 0 else 0.0
                if ratio > 0 and (ratio < 0.5 or ratio > 2.0):
                    acc_warnings.append(
                        f"Order-of-magnitude clock anomaly (measured/target={ratio:.2f}x, far beyond 2-4% RC32K drift). "
                        "Do NOT hack around this with software delay multipliers; inspect hardware clock source, "
                        "CMU divider, calibration, and hwtimer configuration."
                    )

    _check_max("deep_sleep_ma", metrics["deep_sleep_ma"], acceptance_contract.get("max_deep_sleep_ma"), "mA")
    _check_max("steady_mean_ma", metrics["steady_mean_ma"], acceptance_contract.get("max_steady_mean_ma"), "mA")
    _check_min("active_ma_min", metrics["active_ma"], acceptance_contract.get("min_active_ma"), "mA")
    _check_max("active_ma_max", metrics["active_ma"], acceptance_contract.get("max_active_ma"), "mA")
    _check_max("max_peak_ma", metrics["max_ma"], acceptance_contract.get("max_peak_ma"), "mA")
    _check_max("charge_per_cycle_mc", metrics["charge_per_cycle_mc"], acceptance_contract.get("max_charge_per_cycle_mc"), "mC")
    _check_max("energy_per_cycle_mj", metrics["energy_per_cycle_mj"], acceptance_contract.get("max_energy_per_cycle_mj"), "mJ")

    if functional_checks:
        for fname, fpass in functional_checks.items():
            checks.append({"name": f"func:{fname}", "target": True, "actual": bool(fpass), "passed": bool(fpass), "status": "PASS" if fpass else "FAIL"})
            if not fpass:
                fail_reasons.append(f"Functional check '{fname}' failed.")

    if fail_reasons:
        verdict = "FAIL"
    elif inconclusive_reasons:
        verdict = "INCONCLUSIVE"
    else:
        verdict = "PASS"

    return {
        "verdict": verdict,
        "ok": verdict == "PASS",
        "metrics": metrics,
        "checks": checks,
        "warnings": acc_warnings,
        "invalid_reasons": [],
        "fail_reasons": fail_reasons,
        "inconclusive_reasons": inconclusive_reasons,
    }


# ---------------------------------------------------------------------------
# P1-03: Baseline & A/B Comparison with Comparability Checks
# ---------------------------------------------------------------------------

def compare_baseline_and_candidate(
    baseline: dict[str, Any],
    candidate: dict[str, Any],
) -> dict[str, Any]:
    """Compare baseline and candidate measurement summaries while enforcing comparability."""
    incompatibilities: list[str] = []

    b_meta = baseline.get("meta") or {}
    c_meta = candidate.get("meta") or {}
    if b_meta.get("ppk2_serial") and c_meta.get("ppk2_serial") and b_meta["ppk2_serial"] != c_meta["ppk2_serial"]:
        incompatibilities.append(
            f"PPK2 hardware identity differs ({b_meta['ppk2_serial']} vs {c_meta['ppk2_serial']})."
        )
    if b_meta.get("vdd_mv") and c_meta.get("vdd_mv") and int(b_meta["vdd_mv"]) != int(c_meta["vdd_mv"]):
        incompatibilities.append(f"Vsys voltage differs ({b_meta['vdd_mv']} mV vs {c_meta['vdd_mv']} mV).")
    if b_meta.get("power_mode") and c_meta.get("power_mode") and b_meta["power_mode"] != c_meta["power_mode"]:
        incompatibilities.append(f"PPK2 mode differs ({b_meta['power_mode']} vs {c_meta['power_mode']}).")

    bm = baseline.get("metrics") or {}
    cm = candidate.get("metrics") or {}
    if bm.get("sample_rate_hz") and cm.get("sample_rate_hz") and bm["sample_rate_hz"] != cm["sample_rate_hz"]:
        incompatibilities.append(
            f"Sample rate differs ({bm['sample_rate_hz']} Hz vs {cm['sample_rate_hz']} Hz)."
        )
    if bm.get("warmup_excluded_ms") != cm.get("warmup_excluded_ms"):
        incompatibilities.append(
            f"Warmup exclusion window differs ({bm.get('warmup_excluded_ms')} ms vs {cm.get('warmup_excluded_ms')} ms)."
        )

    fields = (
        "steady_mean_ma",
        "deep_sleep_ma",
        "active_ma",
        "active_duration_ms",
        "cycle_period_ms",
        "duty_cycle",
        "charge_per_cycle_mc",
        "energy_per_cycle_mj",
    )
    deltas: dict[str, Any] = {}
    for f in fields:
        bv = bm.get(f)
        cv = cm.get(f)
        if isinstance(bv, (int, float)) and isinstance(cv, (int, float)):
            diff = round(float(cv) - float(bv), 6)
            pct = round((diff / float(bv)) * 100.0, 2) if abs(float(bv)) > 1e-12 else None
            deltas[f] = {"baseline": bv, "candidate": cv, "delta": diff, "delta_pct": pct}
        else:
            deltas[f] = {"baseline": bv, "candidate": cv, "delta": None, "delta_pct": None}

    return {
        "comparable": len(incompatibilities) == 0,
        "incompatibilities": incompatibilities,
        "deltas": deltas,
    }
