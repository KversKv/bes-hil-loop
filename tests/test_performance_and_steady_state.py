#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests for In-Process Skill Execution, Batch PPK2 Windows, One-Shot Duration Sizing,
and Auto Cold-Boot Plateau Skip in `bes-hil-loop`.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

SKILL_ROOT = Path(__file__).resolve().parents[1]
SKILL_SCRIPTS = SKILL_ROOT / "scripts"
SKILLS_PARENT = SKILL_ROOT.parent
if str(SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SKILL_SCRIPTS))

import bes_hil_runner as runner
import win_lab_bridge as bridge
from hil_core.analysis import (
    detect_steady_state_start_ms,
    evaluate_acceptance,
    extract_measurement_metrics,
    recommend_capture_duration_s,
)
from hil_core.board_profile import DEFAULT_BOARD_PROFILE, load_board_profile, validate_board_profile
from hil_core.errors import HILRuntimeError
from hil_core.hardware_runtime import HardwareRuntime
from hil_core.inprocess_executor import is_inprocess_eligible


def _has_real_sibling_skills() -> bool:
    return (
        (SKILLS_PARENT / "ppk2-debug" / "scripts" / "ppk2_cli.py").is_file()
        and (SKILLS_PARENT / "ch9114f-gpio" / "scripts" / "ch9114f_cli.py").is_file()
        and (SKILLS_PARENT / "bes-download" / "scripts" / "bes_download_cli.py").is_file()
    )


def _has_numpy() -> bool:
    try:
        import numpy  # noqa: F401

        return True
    except ImportError:
        return False


class TestAutoColdBootSkipAndDurationSizing(unittest.TestCase):
    def test_recommend_capture_duration_matches_five_cycles_with_cold_boot(self) -> None:
        self.assertEqual(
            recommend_capture_duration_s(1000.0, desired_steady_cycles=5, cold_boot_overhead_s=3.5),
            9.0,
        )
        self.assertEqual(
            recommend_capture_duration_s(1000.0, desired_steady_cycles=5, cold_boot_overhead_s=1.5),
            7.0,
        )
        self.assertEqual(
            recommend_capture_duration_s(200.0, desired_steady_cycles=5, cold_boot_overhead_s=1.0, min_duration_s=5.0),
            5.0,
        )

    def test_cold_boot_plateau_auto_skipped_and_bes1700_profile_passes_oneshot(self) -> None:
        # Reproduce real field trace:
        #   0..2800 ms: PMU-OFF (~0.003 mA)
        #   2800..3400 ms: cold-boot plateau (600 ms @ 12.0 mA)
        #   3400..9000 ms: 5 steady-state 1030 ms cycles (31 ms @ 6.0 mA, sleep @ 0.018 mA)
        profile_buckets: list[dict[str, Any]] = []
        bucket_ms = 50.0
        for i in range(180):  # 0..9000 ms
            t0 = i * bucket_ms
            t1 = (i + 1) * bucket_ms
            if t1 <= 2800.0:
                avg = 0.003
                mx = 0.005
            elif t0 < 3400.0:
                avg = 12.0
                mx = 18.5
            else:
                # Active pulse windows at 4430, 5460, 6490, 7520, 8550 ms
                in_burst = any(abs(t0 - bs) < 50.0 for bs in (4430.0, 5460.0, 6490.0, 7520.0, 8550.0))
                avg = 3.8 if in_burst else 0.018
                mx = 6.2 if in_burst else 0.025
            profile_buckets.append({"t_start_ms": t0, "t_end_ms": t1, "avg_ma": avg, "max_ma": mx})

        bursts = [
            {"start_ms": 2800.0, "end_ms": 3400.0, "duration_ms": 600.0, "avg_ma": 12.0, "peak_ma": 18.5},
            {"start_ms": 4430.0, "end_ms": 4461.0, "duration_ms": 31.0, "avg_ma": 6.0, "peak_ma": 6.2},
            {"start_ms": 5460.0, "end_ms": 5491.0, "duration_ms": 31.0, "avg_ma": 6.1, "peak_ma": 6.3},
            {"start_ms": 6490.0, "end_ms": 6521.0, "duration_ms": 31.0, "avg_ma": 6.0, "peak_ma": 6.2},
            {"start_ms": 7520.0, "end_ms": 7551.0, "duration_ms": 31.0, "avg_ma": 6.1, "peak_ma": 6.2},
            {"start_ms": 8550.0, "end_ms": 8581.0, "duration_ms": 31.0, "avg_ma": 6.0, "peak_ma": 6.2},
        ]
        analysis = {
            "session": {
                "mode": "source",
                "vdd_mv": 3800,
                "sample_rate_hz": 100000,
                "total_duration_ms": 9000.0,
                "logic_verified": False,
            },
            "quality": {
                "clean": True,
                "valid_i_coverage_pct": 100.0,
                "event_counts": {},
                "placeholder_hold_ms": 0.0,
                "startup_trimmed_samples": 1024,
            },
            "current": {
                "mean_ma": 1.45,
                "median_ma": 0.018,
                "min_ma": 0.002,
                "p5_ma": 0.003,  # biased by pre-PWRON PMU-OFF!
                "p95_ma": 11.5,
                "p99_ma": 15.0,
                "max_ma": 18.5,
                "coverage_pct": 100.0,
                "charge_mc": 13.05,
                "estimated_energy_mj": 49.59,
            },
            "bursts": {"count": len(bursts), "items": bursts},
            "digital": [],
            "profile": profile_buckets,
        }

        prof = load_board_profile(SKILL_ROOT / "templates" / "board_profile.bes1700_evb.json")
        self.assertEqual(prof["measurement_contract"]["steady_state_start_ms"], "auto")
        self.assertEqual(prof["measurement_contract"]["recommended_duration_s"], 9.0)

        acc = evaluate_acceptance(
            ppk2_analysis=analysis,
            boot_result={"status": "BOOT_CONFIRMED", "confidence": "HIGH"},
            measurement_contract=prof["measurement_contract"],
            acceptance_contract=prof["acceptance_contract"],
            is_simulation=False,
            clean_build_verified=True,
            debug_manifest_clean=True,
        )
        self.assertEqual(acc["verdict"], "PASS", acc)
        self.assertTrue(acc["ok"])
        m = acc["metrics"]
        det = m["steady_state_detection"]
        self.assertTrue(det["cold_boot_plateau_detected"])
        self.assertEqual(det["skipped_bursts"], 1)
        self.assertGreaterEqual(det["effective_start_ms"], 3400.0)
        self.assertLess(det["effective_start_ms"], 4430.0)
        self.assertEqual(m["coverage"]["complete_cycles"], 4)
        self.assertAlmostEqual(m["cycle_period_ms"], 1030.0, places=2)
        self.assertLess(m["steady_mean_ma"], 0.6)
        # Deep sleep should reflect steady-state sleep (0.018 mA), NOT pre-PWRON PMU-OFF (0.003 mA)
        self.assertAlmostEqual(m["deep_sleep_ma"], 0.018, places=3)
        self.assertAlmostEqual(m["full_trace_p5_ma"], 0.003, places=3)

    def test_profile_only_cold_boot_plateau_skip_for_pure_deep_sleep(self) -> None:
        # Pure deep-sleep firmware: 0 periodic bursts, cold boot 1000..2200 ms @ 10 mA, then flat 0.02 mA
        profile = []
        for i in range(60):  # 6000 ms (100 ms buckets)
            t0, t1 = i * 100.0, (i + 1) * 100.0
            avg = 10.0 if (1000.0 <= t0 < 2200.0) else 0.02
            profile.append({"t_start_ms": t0, "t_end_ms": t1, "avg_ma": avg, "max_ma": avg})
        ana = {
            "session": {"total_duration_ms": 6000.0},
            "bursts": {"count": 1, "items": [{"start_ms": 1000.0, "end_ms": 2200.0, "duration_ms": 1200.0}]},
            "profile": profile,
        }
        start_ms, info = detect_steady_state_start_ms(ana, contract={"steady_state_start_ms": "auto"})
        self.assertTrue(info["cold_boot_plateau_detected"])
        self.assertEqual(info["reason"], "profile_cold_boot_plateau_skipped")
        self.assertEqual(start_ms, 2200.0)

    def test_fixed_mode_disables_auto_skip(self) -> None:
        ana = {
            "session": {"total_duration_ms": 9000.0},
            "bursts": {
                "count": 4,
                "items": [
                    {"start_ms": 2000.0, "end_ms": 2600.0, "duration_ms": 600.0},
                    {"start_ms": 4000.0, "end_ms": 4030.0, "duration_ms": 30.0},
                    {"start_ms": 5000.0, "end_ms": 5030.0, "duration_ms": 30.0},
                    {"start_ms": 6000.0, "end_ms": 6030.0, "duration_ms": 30.0},
                ],
            },
            "profile": [],
        }
        start_ms, info = detect_steady_state_start_ms(
            ana, contract={"steady_state_start_ms": 500.0, "auto_skip_cold_boot": False}
        )
        self.assertEqual(start_ms, 500.0)
        self.assertFalse(info["cold_boot_plateau_detected"])
        self.assertEqual(info["mode"], "fixed")

    def test_board_profile_validation_rejects_invalid_steady_state_string(self) -> None:
        bad = {
            **DEFAULT_BOARD_PROFILE,
            "measurement_contract": {
                **DEFAULT_BOARD_PROFILE["measurement_contract"],
                "steady_state_start_ms": "invalid_mode",
            },
        }
        with self.assertRaises(HILRuntimeError):
            validate_board_profile(bad)

    def test_mock_cli_auto_duration_and_batch_windows(self) -> None:
        proc_cap = subprocess.run(
            [
                sys.executable,
                str(SKILL_SCRIPTS / "bes_hil_runner.py"),
                "--transport",
                "mock",
                "ppk2-capture",
                "--steady-cycles",
                "5",
                "--target-period-ms",
                "1000",
                "--pwron-pin",
                "D0",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15.0,
        )
        self.assertEqual(proc_cap.returncode, 0, proc_cap.stdout + proc_cap.stderr)
        cap_data = json.loads(proc_cap.stdout)
        self.assertTrue(cap_data["ok"])
        self.assertEqual(cap_data["requested_duration_s"], 9.0)
        self.assertEqual(cap_data["duration_source"], "auto_steady_cycles")

        proc_wins = subprocess.run(
            [
                sys.executable,
                str(SKILL_SCRIPTS / "bes_hil_runner.py"),
                "--transport",
                "mock",
                "ppk2-windows",
                "--windows",
                "step24=1000:1010,step48=1010:1020,sleep=1100:1900",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15.0,
        )
        self.assertEqual(proc_wins.returncode, 0, proc_wins.stdout + proc_wins.stderr)
        win_data = json.loads(proc_wins.stdout)
        self.assertTrue(win_data["ok"])
        self.assertEqual(win_data["count"], 3)
        self.assertEqual([w["label"] for w in win_data["windows"]], ["step24", "step48", "sleep"])


class TestInProcessExecutionAndBatchWindows(unittest.TestCase):
    def test_eligibility_rules_keep_long_blocking_ops_as_subprocess(self) -> None:
        self.assertTrue(is_inprocess_eligible("ppk2-debug", "window", ["window", "--latest", "--start-ms", "0", "--end-ms", "10"]))
        self.assertTrue(is_inprocess_eligible("ppk2-debug", "power", ["power", "--state", "off"]))
        self.assertFalse(is_inprocess_eligible("ppk2-debug", "power", ["power", "--state", "on", "--hold"]))
        self.assertFalse(is_inprocess_eligible("ppk2-debug", "capture", ["capture", "--duration", "5"]))
        self.assertTrue(is_inprocess_eligible("ch9114f-gpio", "pulse", ["pulse", "D0", "--ms", "100"]))
        self.assertTrue(is_inprocess_eligible("bes-download", "inspect-bin", ["inspect-bin", "fw.bin"]))
        self.assertFalse(is_inprocess_eligible("bes-download", "flash", ["flash", "--port", "COM4", "fw.bin"]))

    @unittest.skipUnless(_has_real_sibling_skills(), "Sibling skills not installed next to bes-hil-loop")
    def test_inprocess_ch9114f_and_bes_download_mock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rt = HardwareRuntime(
                token="tok-inproc",
                skills_dir=SKILLS_PARENT,
                python_exe=sys.executable,
                workdir=Path(td),
                staging_dir=Path(td) / "staging",
                require_approval=False,
                in_process=True,
            )
            r_list = rt.run_skill("ch9114f-gpio", ["list", "--mock"])
            self.assertTrue(r_list["ok"], r_list)
            self.assertEqual(r_list.get("execution_mode"), "in_process")

            r_pulse = rt.run_skill("ch9114f-gpio", ["pulse", "D0", "--active", "high", "--ms", "20", "--release", "hiz", "--mock"])
            self.assertTrue(r_pulse["ok"], r_pulse)
            self.assertEqual(r_pulse.get("execution_mode"), "in_process")

            r_doc = rt.run_skill("bes-download", ["doctor", "--mock"])
            self.assertTrue(r_doc["ok"], r_doc)
            self.assertEqual(r_doc.get("execution_mode"), "in_process")

            r_ports = rt.run_skill("bes-download", ["ports", "--mock"])
            self.assertTrue(r_ports["ok"], r_ports)
            self.assertEqual(r_ports.get("execution_mode"), "in_process")

    @unittest.skipUnless(_has_real_sibling_skills() and _has_numpy(), "Requires sibling ppk2-debug skill and numpy")
    def test_inprocess_ppk2_window_and_bridge_batch_10_windows_subsecond(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            workdir = Path(td)
            # Create a real synthetic PPK2 session inside workdir/Results using MockPPK2
            ppk2_scripts = str(SKILLS_PARENT / "ppk2-debug" / "scripts")
            if ppk2_scripts not in sys.path:
                sys.path.insert(0, ppk2_scripts)
            import ppk2_runner  # type: ignore[import-not-found]

            cfg = ppk2_runner.SkillCaptureConfig(
                mock=True,
                mode="source",
                vdd_mv=3800,
                power="on",
                duration_s=0.5,
                settle_ms=0.0,
                results_root=str(workdir / "Results"),
            )
            cap = ppk2_runner.run_capture(cfg)
            self.assertGreater(cap["sample_count"], 10000)

            rt = HardwareRuntime(
                token="tok-batch-123",
                skills_dir=SKILLS_PARENT,
                python_exe=sys.executable,
                workdir=workdir,
                staging_dir=workdir / "staging",
                require_approval=False,
                in_process=True,
            )
            rt.warmup_inprocess()

            # 1. Single in-process ppk2-window
            t_single = time.monotonic()
            r_one = rt.run_skill(
                "ppk2-debug",
                ["window", "--latest", "--start-ms", "50", "--end-ms", "100"],
            )
            dt_single = time.monotonic() - t_single
            self.assertTrue(r_one["ok"], r_one)
            self.assertEqual(r_one.get("execution_mode"), "in_process")
            self.assertLess(dt_single, 0.5)

            # 2. 10-window batch over real Bridge HTTP `/ppk2-windows`
            server = ThreadingHTTPServer(("127.0.0.1", 0), bridge.make_handler(rt))
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                cli = runner.BridgeClient(f"http://127.0.0.1:{port}", "tok-batch-123")
                windows_10 = [
                    {"label": f"w{i}", "start_ms": float(i * 40 + 10), "end_ms": float(i * 40 + 35)}
                    for i in range(10)
                ]
                t0 = time.monotonic()
                batch_res = cli.query_ppk2_windows({"windows": windows_10, "buckets": 20})
                dt_batch = time.monotonic() - t0
                self.assertTrue(batch_res["ok"], batch_res)
                self.assertEqual(batch_res.get("execution_mode"), "in_process")
                self.assertEqual(batch_res["count"], 10)
                self.assertEqual([w["label"] for w in batch_res["windows"]], [f"w{i}" for i in range(10)])
                self.assertTrue(all(w["ok"] and w["current"]["mean_ma"] is not None for w in batch_res["windows"]))
                # 10 windows over Bridge HTTP must finish well under 0.5 s (was ~26 s!)
                self.assertLess(dt_batch, 0.5, f"10-window batch took {dt_batch:.3f}s")

                # Security: reject path traversal in session
                bad_res = cli.query_ppk2_windows({"session": "../escape", "windows": [{"start_ms": 0, "end_ms": 10}]})
                self.assertFalse(bad_res["ok"])
                self.assertEqual(bad_res["error"]["code"], "E_AUTH_POLICY_DENIED")
            finally:
                server.shutdown()
                server.server_close()

    def test_capture_with_pwron_reuses_inline_analysis_without_redundant_analyze_call(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            class _InlineCapRuntime(HardwareRuntime):
                def __init__(self, root: Path) -> None:
                    super().__init__(
                        token="tok",
                        skills_dir=root / "skills",
                        python_exe=sys.executable,
                        workdir=root,
                        staging_dir=root / "staging",
                        require_approval=False,
                    )
                    self.calls: list[tuple[str, list[str]]] = []

                def _raw_exec_skill(self, skill: str, args: list[str], *, timeout: float = 120.0, hold_lock: bool = True) -> dict[str, Any]:
                    _ = timeout, hold_lock
                    self.calls.append((skill, list(args)))
                    if skill == "ppk2-debug" and args[0] == "capture":
                        return {
                            "ok": True,
                            "skill": skill,
                            "args": args,
                            "returncode": 0,
                            "parsed": {
                                "ok": True,
                                "analysis": {
                                    "session": {"mode": "source", "vdd_mv": 3800, "total_duration_ms": 9000.0},
                                    "quality": {"clean": True, "valid_i_coverage_pct": 100.0, "event_counts": {}},
                                    "current": {"mean_ma": 0.4, "p5_ma": 0.02, "max_ma": 8.0, "coverage_pct": 100.0},
                                    "bursts": {"count": 5, "items": []},
                                    "profile": [{"t_start_ms": 0.0, "t_end_ms": 45.0, "avg_ma": 0.4, "max_ma": 8.0}],
                                },
                            },
                        }
                    return {"ok": True, "skill": skill, "args": args, "returncode": 0, "parsed": {"ok": True}}

            rt = _InlineCapRuntime(Path(td))
            res = rt.capture_with_pwron(
                {"mode": "source", "vdd_mv": 3800, "duration": 9.0, "analyze_buckets": 200}
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["analyze"]["execution_mode"], "inline_capture")
            # Capture received --buckets 200 and NO second `ppk2-debug analyze` call was executed!
            self.assertEqual(len(rt.calls), 1)
            self.assertIn("--buckets", rt.calls[0][1])
            self.assertIn("200", rt.calls[0][1])


if __name__ == "__main__":
    unittest.main()
