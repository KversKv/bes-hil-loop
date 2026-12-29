#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""P0-05, P0-06, P0-09 & P1-03 Physical Timing, Multi-Evidence Boot & Acceptance Tests."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

SKILL_SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
if str(SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SKILL_SCRIPTS))

from hil_core.analysis import (
    classify_boot_status,
    compare_baseline_and_candidate,
    evaluate_acceptance,
    extract_physical_timing,
)
from hil_core.board_profile import DEFAULT_BOARD_PROFILE, deep_merge


def _sample_ppk2_analysis(
    *,
    clean: bool = True,
    cov_pct: float = 100.0,
    mean_ma: float = 0.42,
    p5_ma: float = 0.015,
    max_ma: float = 12.0,
    bursts: list[dict] | None = None,
    duration_ms: float = 5000.0,
    logic_verified: bool = False,
    digital: list[dict] | None = None,
) -> dict:
    b_list = (
        bursts
        if bursts is not None
        else [
            {"start_ms": 1000.0, "end_ms": 1030.0, "duration_ms": 30.0, "mean_ma": 6.0},
            {"start_ms": 2030.0, "end_ms": 2060.0, "duration_ms": 30.0, "mean_ma": 6.1},
            {"start_ms": 3060.0, "end_ms": 3090.0, "duration_ms": 30.0, "mean_ma": 6.0},
        ]
    )
    return {
        "session": {
            "mode": "source",
            "vdd_mv": 3800,
            "sample_rate_hz": 100000,
            "total_duration_ms": duration_ms,
            "logic_verified": logic_verified,
        },
        "quality": {
            "clean": clean,
            "valid_i_coverage_pct": cov_pct,
            "event_counts": {} if clean else {"gap": 5},
            "placeholder_hold_ms": 0.0,
            "startup_trimmed_samples": 1024,
        },
        "current": {
            "mean_ma": mean_ma,
            "median_ma": p5_ma,
            "min_ma": p5_ma,
            "p5_ma": p5_ma,
            "p95_ma": 5.0,
            "p99_ma": 10.0,
            "max_ma": max_ma,
            "coverage_pct": cov_pct,
            "charge_mc": round(mean_ma * duration_ms / 1000.0, 4),
            "estimated_energy_mj": round(mean_ma * duration_ms / 1000.0 * 3.8, 4),
        },
        "bursts": {"count": len(b_list), "items": b_list},
        "digital": digital or [],
        "profile": [
            {"t_start_ms": i * 500.0, "t_end_ms": (i + 1) * 500.0, "avg_ma": mean_ma, "max_ma": max_ma}
            for i in range(10)
        ],
    }


class TestPhysicalTimingAndBootClassifier(unittest.TestCase):
    def test_physical_timing_never_fabricates_requested_as_measured(self) -> None:
        timing = extract_physical_timing(
            requested_pwron_ms=100,
            pwron_command_result={"width_ms_measured": 103.2},
            ppk2_analysis=_sample_ppk2_analysis(logic_verified=False),
            pwron_logic_channel=None,
        )
        self.assertEqual(timing["pwron_requested_ms"], 100.0)
        self.assertEqual(timing["pwron_host_sleep_ms"], 103.2)
        self.assertIsNone(timing["pwron_physical_width_ms"])
        self.assertEqual(timing["pwron_timing_source"], "COMMAND_ONLY")

    def test_physical_timing_measured_when_digital_channel_verified(self) -> None:
        ana = _sample_ppk2_analysis(
            logic_verified=True,
            digital=[{"channel": "D0", "active": True, "high_width_ms": {"median": 104.7}}],
        )
        timing = extract_physical_timing(
            requested_pwron_ms=100,
            pwron_command_result={"width_ms_measured": 102.0},
            ppk2_analysis=ana,
            pwron_logic_channel="D0",
        )
        self.assertEqual(timing["pwron_timing_source"], "MEASURED")
        self.assertEqual(timing["pwron_physical_width_ms"], 104.7)

    def test_ultra_low_power_fast_deep_sleep_not_misclassified_as_pmu_off(self) -> None:
        # Chip boots (15 mA boot spike + UART boot log) then sleeps at 3 uA -> mean_ma = 0.012 mA (< 0.05 mA)
        profile = deep_merge(DEFAULT_BOARD_PROFILE, {"boot_evidence": {"ultra_low_power_fast_sleep": True}})
        ana = _sample_ppk2_analysis(mean_ma=0.012, p5_ma=0.003, max_ma=15.0, bursts=[])
        res = classify_boot_status(
            power_mode="source",
            vsys_energized=True,
            pwron_attempted=True,
            pwron_ok=True,
            ppk2_analysis=ana,
            uart_peek={"ok": True, "lines": ["[BOOT] BES1700", "[APP] main_entry -> deep sleep"]},
            board_profile=profile,
        )
        self.assertEqual(res["status"], "BOOT_CONFIRMED")

        # Even without UART (release build), ultra_low_power_fast_sleep + boot spike + PWRON ok != PMU_OFF!
        res_rel = classify_boot_status(
            power_mode="source",
            vsys_energized=True,
            pwron_attempted=True,
            pwron_ok=True,
            ppk2_analysis=ana,
            build_variant="release",
            board_profile=profile,
        )
        self.assertEqual(res_rel["status"], "BOOT_CONFIRMED")

    def test_flat_ua_with_no_boot_evidence_classified_pmu_off_suspected(self) -> None:
        ana = _sample_ppk2_analysis(mean_ma=0.003, p5_ma=0.002, max_ma=0.005, bursts=[])
        res = classify_boot_status(
            power_mode="source",
            vsys_energized=True,
            pwron_attempted=False,
            ppk2_analysis=ana,
            board_profile=DEFAULT_BOARD_PROFILE,
        )
        self.assertEqual(res["status"], "PMU_OFF_SUSPECTED")
        self.assertFalse(res["allow_firmware_edit"])


class TestAcceptanceAndBaselineComparison(unittest.TestCase):
    def test_unconfirmed_boot_cannot_pass_acceptance(self) -> None:
        ana = _sample_ppk2_analysis()
        res = evaluate_acceptance(
            ppk2_analysis=ana,
            boot_result={"status": "BOOT_NOT_CONFIRMED"},
            measurement_contract=DEFAULT_BOARD_PROFILE["measurement_contract"],
            acceptance_contract=DEFAULT_BOARD_PROFILE["acceptance_contract"],
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["verdict"], "INCONCLUSIVE")

    def test_invalid_samples_cannot_pass_acceptance(self) -> None:
        ana = _sample_ppk2_analysis(clean=False, cov_pct=88.0)
        res = evaluate_acceptance(
            ppk2_analysis=ana,
            boot_result={"status": "BOOT_CONFIRMED"},
            measurement_contract=DEFAULT_BOARD_PROFILE["measurement_contract"],
            acceptance_contract=DEFAULT_BOARD_PROFILE["acceptance_contract"],
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["verdict"], "INVALID_MEASUREMENT")

    def test_mock_data_strictly_rejected_for_real_acceptance(self) -> None:
        ana = _sample_ppk2_analysis()
        res = evaluate_acceptance(
            ppk2_analysis=ana,
            boot_result={"status": "BOOT_CONFIRMED"},
            measurement_contract=DEFAULT_BOARD_PROFILE["measurement_contract"],
            acceptance_contract=DEFAULT_BOARD_PROFILE["acceptance_contract"],
            is_simulation=True,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["verdict"], "INVALID_MEASUREMENT")
        self.assertTrue(res.get("simulation_rejected"))

    def test_valid_real_measurement_passes_acceptance(self) -> None:
        ana = _sample_ppk2_analysis(clean=True, cov_pct=100.0, mean_ma=0.45, p5_ma=0.015, max_ma=12.0)
        acc_cfg = {
            **DEFAULT_BOARD_PROFILE["acceptance_contract"],
            "target_period_ms": 1000.0,
            "period_tolerance_pct": 4.0,
            "max_deep_sleep_ma": 0.1,
            "max_steady_mean_ma": 1.0,
        }
        res = evaluate_acceptance(
            ppk2_analysis=ana,
            boot_result={"status": "BOOT_CONFIRMED"},
            measurement_contract=DEFAULT_BOARD_PROFILE["measurement_contract"],
            acceptance_contract=acc_cfg,
            is_simulation=False,
            clean_build_verified=True,
            debug_manifest_clean=True,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["verdict"], "PASS")
        self.assertEqual(res["metrics"]["coverage"]["complete_cycles"], 2)

    def test_ab_baseline_comparability_check(self) -> None:
        b = {"meta": {"ppk2_serial": "SN01", "vdd_mv": 3800, "power_mode": "source"}, "metrics": {"steady_mean_ma": 1.0, "sample_rate_hz": 100000, "warmup_excluded_ms": 500.0}}
        c = {"meta": {"ppk2_serial": "SN01", "vdd_mv": 3300, "power_mode": "source"}, "metrics": {"steady_mean_ma": 0.8, "sample_rate_hz": 100000, "warmup_excluded_ms": 500.0}}
        cmp_res = compare_baseline_and_candidate(b, c)
        self.assertFalse(cmp_res["comparable"])
        self.assertTrue(any("Vsys voltage differs" in x for x in cmp_res["incompatibilities"]))


if __name__ == "__main__":
    unittest.main()
