#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""P0-02, P2-1 & CLI End-to-End Safety Supervisor, Emergency Stop & Mock Transport Tests."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

SKILL_SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
if str(SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SKILL_SCRIPTS))

import bes_hil_runner as runner
from hil_core.mock_backend import MOCK_SCENARIOS, MockHardwareClient
from hil_core.supervisor import SafetySupervisor


class TestSafetySupervisor(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.audit_log = Path(self.tmp.name) / "audit.jsonl"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_failed_safe_shutdown_reports_unsafe_unknown_never_safe(self) -> None:
        sup = SafetySupervisor(
            audit_log_path=self.audit_log,
            power_off_fn=lambda: {"ok": False, "error": "PPK2 USB disconnected"},
            gpio_hiz_fn=lambda: {"ok": True, "verification": "REGISTER_READBACK"},
            quarantine_fn=lambda reason: {"state": "QUARANTINED", "reason": reason},
        )
        rec = sup.emergency_stop(reason="test_fault", source="unit_test")
        self.assertEqual(rec["safe_state"], "UNSAFE_UNKNOWN")
        self.assertEqual(rec["vsys_off_verification"], "UNSAFE_UNKNOWN")
        self.assertTrue(rec["manual_inspection_required"])

    def test_emergency_stop_preempts_long_running_subprocess(self) -> None:
        sup = SafetySupervisor(
            audit_log_path=self.audit_log,
            power_off_fn=lambda: {"ok": True, "verification": "COMMAND_ONLY"},
            gpio_hiz_fn=lambda: {"ok": True, "verification": "REGISTER_READBACK"},
            quarantine_fn=lambda reason: {"state": "QUARANTINED", "reason": reason},
        )
        # Spawn a harmless Python sleep subprocess and verify emergency_stop kills it immediately
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        sup.subprocesses.register(proc, "mock_long_flash")
        t0 = time.monotonic()
        rec = sup.emergency_stop(reason="preempt_test", source="unit_test")
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 5.0)
        self.assertIsNotNone(proc.poll())
        self.assertEqual(rec["safe_state"], "SAFE_COMMAND_ONLY")
        self.assertFalse(rec["manual_inspection_required"])
        self.assertEqual(len(rec["terminated_subprocesses"]), 1)

    def test_watchdog_triggers_on_max_power_on_exceeded(self) -> None:
        sup = SafetySupervisor(
            audit_log_path=self.audit_log,
            max_continuous_power_on_s=0.05,
            heartbeat_timeout_s=60.0,
            power_off_fn=lambda: {"ok": True},
            gpio_hiz_fn=lambda: {"ok": True},
            quarantine_fn=lambda reason: {"state": "QUARANTINED"},
        )
        sup.note_power_state(energized=True, vdd_mv=3800)
        time.sleep(0.08)
        rec = sup.check_timers()
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertIn("max_continuous_power_on_s", rec["reason"])
        self.assertTrue(sup.is_emergency_active())


class TestMockTransportAndRunnerCLI(unittest.TestCase):
    def test_all_16_mock_scenarios_emit_simulation_marker(self) -> None:
        self.assertGreaterEqual(len(MOCK_SCENARIOS), 16)
        for scen in sorted(MOCK_SCENARIOS):
            with self.subTest(scenario=scen):
                client = MockHardwareClient(scenario=scen)
                h = client.health()
                self.assertTrue(h.get("simulation"))
                self.assertEqual(h.get("data_authenticity"), "MOCK_SIMULATION_NOT_REAL_HARDWARE")

    def test_cli_mock_doctor_capture_and_easter_egg_isolation(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = runner.main(["--transport", "mock", "--mock-scenario", "normal", "doctor"])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertEqual(out["schema_version"], "2.0")
        self.assertTrue(out["ok"])
        self.assertTrue(out["simulation"])
        self.assertEqual(out["transport"], "mock")

        # PMU-OFF mock capture triggers warning & PMU_OFF_SUSPECTED
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = runner.main(["--transport", "mock", "--mock-scenario", "pmu_off", "ppk2-capture", "--duration", "5.0"])
        self.assertEqual(rc2, 0)
        out2 = json.loads(buf2.getvalue())
        self.assertTrue(out2["simulation"])
        self.assertEqual(out2["boot_status"]["status"], "PMU_OFF_SUSPECTED")
        self.assertIn("pwron_boot_warning", out2)

        # Hidden Easter egg remains isolated and never touches hardware
        buf3 = io.StringIO()
        with redirect_stdout(buf3):
            rc3 = runner.main(["last-dance"])
        self.assertEqual(rc3, 0)
        egg = json.loads(buf3.getvalue())
        self.assertEqual(egg["easter_egg"], "the_last_dance")

    def test_cli_init_status_evaluate_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            runs_dir = str(Path(td) / "runs")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = runner.main(
                    [
                        "--transport", "mock",
                        "--runs-dir", runs_dir,
                        "--run-id", "run_cli_1",
                        "init",
                        "--goal", "CLI lifecycle test",
                        "--confirm-all-safety",
                    ]
                )
            self.assertEqual(rc, 0)
            init_out = json.loads(buf.getvalue())
            self.assertTrue(init_out["ok"])
            self.assertTrue(init_out["state"]["gates"]["stage0_approved"])

            # Save a mock capture and verify `evaluate` strictly rejects Mock data!
            cap_buf = io.StringIO()
            with redirect_stdout(cap_buf):
                runner.main(["--transport", "mock", "--mock-scenario", "normal", "ppk2-capture", "--pwron-pin", "D0"])
            cap_file = Path(td) / "mock_cap.json"
            cap_file.write_text(cap_buf.getvalue(), encoding="utf-8")

            eval_buf = io.StringIO()
            with redirect_stdout(eval_buf):
                rc_eval = runner.main(["--transport", "mock", "evaluate", str(cap_file)])
            self.assertEqual(rc_eval, 1)
            eval_out = json.loads(eval_buf.getvalue())
            self.assertFalse(eval_out["ok"])
            self.assertEqual(eval_out["acceptance"]["verdict"], "INVALID_MEASUREMENT")
            self.assertTrue(eval_out["acceptance"]["simulation_rejected"])


if __name__ == "__main__":
    unittest.main()
