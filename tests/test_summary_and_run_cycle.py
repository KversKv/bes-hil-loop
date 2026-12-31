#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests for LLM --summary output mode, steady_dc evaluation, and composite run-cycle."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SKILL_ROOT = Path(__file__).resolve().parents[1]
RUNNER = SKILL_ROOT / "scripts" / "bes_hil_runner.py"


def _run_cli(args: list[str], *, env_extra: dict[str, str] | None = None) -> tuple[int, str, dict]:
    env = dict(os.environ)
    env.pop("BES_HIL_SUMMARY", None)
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(
        [sys.executable, str(RUNNER), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30.0,
        env=env,
    )
    return proc.returncode, proc.stdout, json.loads(proc.stdout)


class TestSummaryAndRunCycle(unittest.TestCase):
    def test_summary_mode_dramatically_shrinks_output_and_keeps_disk_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runs_dir = str(root / "runs")
            bin_file = root / "wfi_24m.bin"
            bin_file.write_bytes(b"BES1700_WFI_24M_FW")

            # Compare doctor full vs summary
            rc_f, raw_doc_full, _ = _run_cli(["--transport", "mock", "doctor"])
            rc_s, raw_doc_sum, doc_sum = _run_cli(["--transport", "mock", "doctor", "--summary"])
            self.assertEqual(rc_f, 0)
            self.assertEqual(rc_s, 0)
            self.assertTrue(doc_sum["ok"])
            self.assertNotIn("data", doc_sum)
            self.assertLess(len(raw_doc_sum), len(raw_doc_full) * 0.35)
            self.assertEqual(len(raw_doc_sum.strip().splitlines()), 1)

            # Init + capture full vs summary
            rc, _, init_sum = _run_cli(
                [
                    "--transport", "mock", "init",
                    "--run-id", "run_sum_1",
                    "--runs-dir", runs_dir,
                    "--goal", "summary test",
                    "--confirm-all-safety",
                    "--summary",
                ]
            )
            self.assertEqual(rc, 0, init_sum)
            self.assertEqual(init_sum["run_id"], "run_sum_1")

            rc_cf, raw_cap_full, _ = _run_cli(
                [
                    "--transport", "mock", "ppk2-capture",
                    "--run-id", "run_sum_1", "--runs-dir", runs_dir,
                    "--pwron-pin", "D0", "--duration", "4.0", "--analyze-buckets", "200",
                ]
            )
            rc_cs, raw_cap_sum, cap_sum = _run_cli(
                [
                    "--transport", "mock", "ppk2-capture",
                    "--run-id", "run_sum_1", "--runs-dir", runs_dir,
                    "--pwron-pin", "D0", "--duration", "4.0", "--analyze-buckets", "200",
                    "--summary",
                ]
            )
            self.assertEqual(rc_cf, 0)
            self.assertEqual(rc_cs, 0)
            self.assertTrue(cap_sum["ok"])
            self.assertIn("current", cap_sum)
            self.assertIn("boot_status", cap_sum)
            self.assertTrue(Path(cap_sum["saved_capture_json"]).is_file())
            self.assertNotIn("data", cap_sum)
            self.assertNotIn("profile", raw_cap_sum)
            self.assertLess(len(raw_cap_sum), len(raw_cap_full) * 0.25)

            # ppk2-windows full vs summary
            rc_wf, raw_win_full, _ = _run_cli(
                ["--transport", "mock", "ppk2-windows", "--windows", "wfi=1500:3500,active=500:1000"]
            )
            rc_ws, raw_win_sum, win_sum = _run_cli(
                ["--transport", "mock", "ppk2-windows", "--windows", "wfi=1500:3500,active=500:1000", "--summary"]
            )
            self.assertEqual(rc_wf, 0)
            self.assertEqual(rc_ws, 0)
            self.assertEqual(win_sum["count"], 2)
            self.assertEqual([w["label"] for w in win_sum["windows"]], ["wfi", "active"])
            self.assertLess(len(raw_win_sum), len(raw_win_full) * 0.4)

            # Env var BES_HIL_SUMMARY=1 and --full override
            rc_env, raw_env, env_out = _run_cli(
                ["--transport", "mock", "doctor"],
                env_extra={"BES_HIL_SUMMARY": "1"},
            )
            self.assertEqual(rc_env, 0)
            self.assertNotIn("data", env_out)
            self.assertEqual(len(raw_env.strip().splitlines()), 1)

            rc_ovr, _, ovr_out = _run_cli(
                ["--transport", "mock", "doctor", "--full"],
                env_extra={"BES_HIL_SUMMARY": "1"},
            )
            self.assertEqual(rc_ovr, 0)
            self.assertIn("data", ovr_out)

    def test_evaluate_steady_dc_mode_handles_constant_wfi_and_maxpower(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cap = {
                "ok": True,
                "simulation": False,
                "boot_status": {"status": "BOOT_CONFIRMED", "confidence": "HIGH"},
                "analysis": {
                    "session": {"mode": "source", "vdd_mv": 3800, "sample_rate_hz": 100000, "total_duration_ms": 4000.0},
                    "quality": {"clean": True, "valid_i_coverage_pct": 100.0, "event_counts": {}, "placeholder_hold_ms": 0.0},
                    "current": {
                        "mean_ma": 12.4, "median_ma": 12.3, "min_ma": 11.8,
                        "p5_ma": 12.0, "p95_ma": 12.8, "p99_ma": 13.0, "max_ma": 15.2,
                        "coverage_pct": 100.0, "charge_mc": 49.6, "estimated_energy_mj": 188.5,
                    },
                    "bursts": {"count": 0, "items": []},
                    "profile": [
                        {"t_start_ms": i * 100.0, "t_end_ms": (i + 1) * 100.0, "avg_ma": 12.4, "max_ma": 12.9}
                        for i in range(40)
                    ],
                },
            }
            cap_path = root / "maxpwr_96m.json"
            cap_path.write_text(json.dumps(cap), encoding="utf-8")

            # Default periodic mode rejects 0-burst DC capture as INVALID_MEASUREMENT
            rc_p, _, ev_p = _run_cli(["--transport", "mock", "evaluate", str(cap_path), "--summary"])
            self.assertEqual(rc_p, 1)
            self.assertEqual(ev_p["verdict"], "INVALID_MEASUREMENT")

            # steady_dc mode passes cleanly
            rc_dc, _, ev_dc = _run_cli(
                ["--transport", "mock", "evaluate", str(cap_path), "--eval-mode", "steady_dc", "--summary"]
            )
            self.assertEqual(rc_dc, 0, ev_dc)
            self.assertEqual(ev_dc["verdict"], "PASS")
            self.assertEqual(ev_dc["eval_mode"], "steady_dc")
            self.assertAlmostEqual(ev_dc["metrics"]["steady_mean_ma"], 12.4, places=1)

            # steady_dc still rejects simulation=True and --dirty-manifest
            sim_cap = dict(cap, simulation=True)
            sim_path = root / "sim_dc.json"
            sim_path.write_text(json.dumps(sim_cap), encoding="utf-8")
            rc_sim, _, ev_sim = _run_cli(
                ["--transport", "mock", "evaluate", str(sim_path), "--eval-mode", "steady_dc", "--summary"]
            )
            self.assertEqual(rc_sim, 1)
            self.assertTrue(ev_sim.get("simulation_rejected"))

            rc_dm, _, ev_dm = _run_cli(
                ["--transport", "mock", "evaluate", str(cap_path), "--eval-mode", "steady_dc", "--dirty-manifest", "--summary"]
            )
            self.assertEqual(rc_dm, 1)
            self.assertEqual(ev_dm["verdict"], "FAIL")

    def test_run_cycle_executes_full_variant_in_one_call_and_short_circuits_on_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runs_dir = str(root / "runs")
            bin_file = root / "wfi_48m.bin"
            bin_file.write_bytes(b"BES1700_WFI_48M_FW")

            rc, _, _ = _run_cli(
                [
                    "--transport", "mock", "init",
                    "--run-id", "run_cyc_1",
                    "--runs-dir", runs_dir,
                    "--goal", "6-variant sweep",
                    "--download-com", "COM4",
                    "--log-mode", "shared_download",
                    "--confirm-all-safety",
                    "--summary",
                ]
            )
            self.assertEqual(rc, 0)

            rc, raw_cyc, cyc = _run_cli(
                [
                    "--transport", "mock",
                    "run-cycle", str(bin_file),
                    "--run-id", "run_cyc_1",
                    "--runs-dir", runs_dir,
                    "--label", "wfi_48m",
                    "--build-cmd", "make -j T=noapp_test",
                    "--port", "COM4",
                    "--vdd-mv", "3800",
                    "--pwron-pin", "D0",
                    "--pwron-active", "high",
                    "--pwron-ms", "100",
                    "--boot-log",
                    "--duration", "4.0",
                    "--windows", "steady=1500:3500",
                    "--idempotency-key", "cyc-wfi48",
                    "--summary",
                ]
            )
            self.assertEqual(rc, 0, cyc)
            self.assertTrue(cyc["ok"])
            self.assertEqual(cyc["label"], "wfi_48m")
            self.assertEqual(
                cyc["steps_completed"],
                ["record-build", "flash", "boot-log", "ppk2-capture", "ppk2-windows"],
            )
            self.assertIsNotNone(cyc.get("bin_sha256"))
            self.assertEqual(len(cyc["windows"]), 1)
            self.assertEqual(cyc["windows"][0]["label"], "steady")
            self.assertTrue(Path(cyc["saved_files"]["flash"]).is_file())
            self.assertTrue(Path(cyc["saved_files"]["boot_log"]).is_file())
            self.assertTrue(Path(cyc["saved_files"]["capture"]).is_file())
            self.assertLess(len(raw_cyc), 1500)

            # Verify RunContext recorded exactly 1 flash and 1 capture (no double counting)
            rc_st, _, st = _run_cli(["--transport", "mock", "status", "--run-id", "run_cyc_1", "--runs-dir", runs_dir, "--summary"])
            self.assertEqual(rc_st, 0)
            self.assertEqual(st["budget_usage"]["flash_attempts"], 1)
            self.assertEqual(st["budget_usage"]["capture_attempts"], 1)

            # Short-circuit cleanly on flash failure and preserve full error object
            rc_err, _, err_cyc = _run_cli(
                [
                    "--transport", "mock",
                    "--mock-scenario", "flash_sync_failed",
                    "run-cycle", str(bin_file),
                    "--run-id", "run_cyc_1",
                    "--runs-dir", runs_dir,
                    "--label", "bad_flash",
                    "--port", "COM4",
                    "--pwron-pin", "D0",
                    "--summary",
                ]
            )
            self.assertEqual(rc_err, 1)
            self.assertFalse(err_cyc["ok"])
            self.assertEqual(err_cyc["failed_step"], "flash")
            self.assertEqual(err_cyc["steps_completed"], [])
            self.assertIn("error", err_cyc)
            self.assertIn("code", err_cyc["error"])

    def test_prepare_run_matrix_6_variants_and_finalize_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runs_dir = str(root / "runs")
            repo_dir = root / "sdk_repo"
            repo_dir.mkdir()
            (repo_dir / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")

            # 1. Stage 0-1 in ONE call: prepare
            rc_p, raw_p, prep = _run_cli(
                [
                    "--transport", "mock",
                    "prepare",
                    "--run-id", "run_mat_6",
                    "--runs-dir", runs_dir,
                    "--goal", "24M/48M/96M WFI & Maxpower matrix",
                    "--download-com", "COM4",
                    "--log-mode", "shared_download",
                    "--repo-dir", str(repo_dir),
                    "--confirm-all-safety",
                    "--summary",
                ]
            )
            self.assertEqual(rc_p, 0, prep)
            self.assertTrue(prep["ok"])
            self.assertEqual(prep["run_id"], "run_mat_6")
            self.assertEqual(prep["stage"], "STAGE_1_PREPARE_AND_EDIT")
            self.assertEqual(prep["steps_completed"], ["doctor", "init", "lease-acquire", "baseline", "stage-1"])
            self.assertIsNotNone(prep.get("lease_id"))
            self.assertIsNotNone(prep.get("fencing_token"))
            self.assertLess(len(raw_p), 1000)

            # 2. All 6 variants in ONE call: run-matrix
            labels = ["wfi_24m", "wfi_48m", "wfi_96m", "max_24m", "max_48m", "max_96m"]
            specs: list[str] = []
            for idx, lbl in enumerate(labels):
                bf = root / f"{lbl}.bin"
                bf.write_bytes(f"BES1700_FW_{lbl}_{idx}".encode("utf-8"))
                specs.append(f"{lbl}={bf}")

            rc_m, raw_m, mat = _run_cli(
                [
                    "--transport", "mock",
                    "run-matrix",
                    "--run-id", "run_mat_6",
                    "--runs-dir", runs_dir,
                    "--port", "COM4",
                    "--vdd-mv", "3800",
                    "--pwron-pin", "D0",
                    "--pwron-active", "high",
                    "--pwron-ms", "100",
                    "--boot-log-first-only",
                    "--duration", "4.0",
                    "--windows", "steady=1500:3500",
                    "--idempotency-key", "mat6",
                    "--variants", ",".join(specs),
                    "--summary",
                ]
            )
            self.assertEqual(rc_m, 0, mat)
            self.assertTrue(mat["ok"])
            self.assertEqual(mat["total_count"], 6)
            self.assertEqual(mat["passed_count"], 6)
            self.assertEqual(mat["failed_count"], 0)
            self.assertEqual([r["label"] for r in mat["rows"]], labels)
            self.assertIn("boot_log_lines", mat["rows"][0])
            self.assertNotIn("boot_log_lines", mat["rows"][1])
            self.assertTrue(Path(mat["saved_matrix_json"]).is_file())
            self.assertLess(len(raw_m), 3000)

            # 3. Stage 5-6 closeout in ONE call: finalize
            rc_f, raw_f, fin = _run_cli(
                [
                    "--transport", "mock",
                    "finalize",
                    "--run-id", "run_mat_6",
                    "--runs-dir", runs_dir,
                    "--hiz-pins", "D0",
                    "--vdd-mv", "3800",
                    "--summary",
                ]
            )
            self.assertEqual(rc_f, 0, fin)
            self.assertTrue(fin["ok"])
            self.assertTrue(fin["manifest_clean"])
            self.assertEqual(fin["vsys_state"], "OFF_COMMAND_ONLY")
            self.assertTrue(fin["lease_released"])
            self.assertIn("power-off", fin["steps_completed"])
            self.assertIn("gpio-hiz:D0", fin["steps_completed"])
            self.assertIn("lease-release", fin["steps_completed"])
            self.assertIn("report", fin["steps_completed"])
            self.assertTrue(Path(fin["report_json"]).is_file())
            self.assertTrue(Path(fin["report_md"]).is_file())
            self.assertLess(len(raw_f), 1200)

    def test_finalize_still_cuts_power_and_releases_lease_when_manifest_dirty(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runs_dir = str(root / "runs")
            repo_dir = root / "sdk_repo"
            repo_dir.mkdir()
            src = repo_dir / "noapp_main.cpp"
            src.write_text("void app(void) {}\n", encoding="utf-8")

            rc, _, _ = _run_cli(
                [
                    "--transport", "mock",
                    "prepare",
                    "--run-id", "run_dirty_1",
                    "--runs-dir", runs_dir,
                    "--goal", "dirty manifest safety test",
                    "--repo-dir", str(repo_dir),
                    "--confirm-all-safety",
                    "--summary",
                ]
            )
            self.assertEqual(rc, 0)

            # Register a temporary debug entry and leave it uncleaned
            rc_add, _, _ = _run_cli(
                [
                    "--transport", "mock",
                    "manifest", "add",
                    "--run-id", "run_dirty_1",
                    "--runs-dir", runs_dir,
                    "--file-path", "noapp_main.cpp",
                    "--kind", "uart_log",
                    "--purpose", "temp trace",
                    "--summary",
                ]
            )
            self.assertEqual(rc_add, 0)

            rc_fin, _, fin = _run_cli(
                [
                    "--transport", "mock",
                    "finalize",
                    "--run-id", "run_dirty_1",
                    "--runs-dir", runs_dir,
                    "--summary",
                ]
            )
            self.assertEqual(rc_fin, 1)
            self.assertFalse(fin["ok"])
            self.assertEqual(fin["failed_step"], "manifest-audit")
            self.assertFalse(fin["manifest_clean"])
            # Safety invariant: Vsys MUST still be powered off and lease released!
            self.assertIn("power-off", fin["steps_completed"])
            self.assertIn("lease-release", fin["steps_completed"])
            self.assertEqual(fin["vsys_state"], "OFF_COMMAND_ONLY")
            self.assertTrue(fin["lease_released"])


if __name__ == "__main__":
    unittest.main()
