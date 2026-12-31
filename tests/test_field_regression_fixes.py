#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Regression tests for field-discovered P0/P1/P2 fixes in `bes-hil-loop`.

Covers:
  - Watchdog heartbeat auto-refresh on Bridge/Runtime activity & energize transitions
  - Honest E_SAFETY_EMERGENCY_STOP attribution when watchdog preempts a flash
  - `subprocess_batch` PPK2 multi-window syntax fix + exact window percentiles (p5..p99)
  - In-process `ch9114f-gpio` default Namespace attributes (`port`/`mock`/`verbose`)
  - CLI common options accepted both before and after subcommands + `allow_abbrev=False`
  - CH9114F port forwarding through `emergency-stop` / `safe-shutdown` + last-port memory
  - End-to-end CLI -> `RunContext` evidence chain, gates, `record-build`, `manifest`
    auto-inherited `repo_dir` + git HEAD/diff fallback, and full 33-field `report`
"""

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
from hil_core.board_profile import DEFAULT_BOARD_PROFILE, deep_merge
from hil_core.hardware_runtime import HardwareRuntime
from hil_core.inprocess_executor import InProcessSkillExecutor
from hil_core.state_machine import RunContext
from hil_core.supervisor import SafetySupervisor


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


def _run_cli(argv: list[str]) -> tuple[int, dict[str, Any]]:
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = runner.main(argv)
    return rc, json.loads(buf.getvalue())


class TestHeartbeatAndWatchdogFixes(unittest.TestCase):
    def test_idle_period_before_energize_does_not_false_trigger_heartbeat_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sup = SafetySupervisor(
                audit_log_path=Path(td) / "audit.jsonl",
                max_continuous_power_on_s=60.0,
                heartbeat_timeout_s=0.1,
                power_off_fn=lambda: {"ok": True},
                gpio_hiz_fn=lambda: {"ok": True},
                quarantine_fn=lambda reason: {"state": "QUARANTINED", "reason": reason},
            )
            # Simulate bridge sitting idle (un-energized) far longer than heartbeat_timeout_s
            sup._last_heartbeat = time.time() - 1000.0
            self.assertIsNone(sup.check_timers())

            # Starting a new operation energizes the DUT -> must refresh heartbeat!
            sup.note_power_state(energized=True, vdd_mv=3800)
            self.assertIsNone(sup.check_timers())
            self.assertFalse(sup.is_emergency_active())

            # Genuine silence while energized MUST still trigger watchdog
            time.sleep(0.15)
            rec = sup.check_timers()
            self.assertIsNotNone(rec)
            assert rec is not None
            self.assertIn("heartbeat_timeout_s", rec["reason"])
            self.assertTrue(sup.is_emergency_active())

    def test_bridge_http_activity_refreshes_heartbeat_and_forwards_estop_ch9114f_port(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            seen_hiz_ports: list[str | None] = []

            class _TrackedRuntime(HardwareRuntime):
                def _emergency_gpio_hiz(self, cfg_port: str | None = None) -> dict[str, Any]:
                    port = self._resolve_ch9114f_port(cfg_port)
                    seen_hiz_ports.append(port)
                    return {"ok": True, "pins": ["D0"], "port": port, "verification": "REGISTER_READBACK"}

                def _emergency_power_off(self) -> dict[str, Any]:
                    return {"ok": True, "verification": "COMMAND_ONLY"}

            rt = _TrackedRuntime(
                token="tok-hb-test",
                skills_dir=SKILLS_PARENT,
                python_exe=sys.executable,
                workdir=td_path,
                staging_dir=td_path / "staging",
                require_approval=False,
                in_process=False,
            )
            rt.supervisor._last_heartbeat = time.time() - 999.0

            srv = ThreadingHTTPServer(("127.0.0.1", 0), bridge.make_handler(rt))
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                cli = runner.BridgeClient(f"http://127.0.0.1:{port}", "tok-hb-test")
                h = cli.health()
                self.assertTrue(h["ok"])
                # Authenticated GET /health refreshed heartbeat!
                self.assertLess(rt.supervisor.snapshot()["heartbeat_age_s"], 5.0)

                # Explicit --ch9114f-port propagates through HTTP POST /emergency-stop
                estop = cli.emergency_stop(reason="port_check", source="test", ch9114f_port="COM42")
                self.assertTrue(estop["ok"])
                self.assertEqual(seen_hiz_ports[-1], "COM42")
            finally:
                srv.shutdown()
                srv.server_close()

    def test_flash_preempted_by_emergency_stop_reports_safety_error_not_sync_hint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            prof = deep_merge(DEFAULT_BOARD_PROFILE, {"uart": {"download_com": "COM4"}})

            class _PreemptedFlashRuntime(HardwareRuntime):
                def _raw_exec_skill(
                    self,
                    skill: str,
                    args: list[str],
                    *,
                    timeout: float = 120.0,
                    hold_lock: bool = True,
                ) -> dict[str, Any]:
                    if skill == "bes-download" and args and args[0] == "flash":
                        # Simulate watchdog preempting flash mid-run
                        self.supervisor.emergency_stop(
                            reason="heartbeat_timeout_s exceeded while DUT energized",
                            source="watchdog",
                        )
                        return {
                            "ok": False,
                            "skill": skill,
                            "args": args,
                            "returncode": 1,
                            "error": "bes-download interrupted by emergency-stop (watchdog)",
                            "interrupted_by_emergency_stop": True,
                        }
                    return {"ok": True, "skill": skill, "args": args, "returncode": 0, "parsed": {"ok": True}}

            rt = _PreemptedFlashRuntime(
                token="tok-preempt",
                skills_dir=SKILLS_PARENT,
                python_exe=sys.executable,
                workdir=td_path,
                staging_dir=td_path / "staging",
                board_profile=prof,
                require_approval=False,
                in_process=False,
            )
            fw = td_path / "fw.bin"
            fw.write_bytes(b"BES_TEST_IMAGE")
            up = rt.stage_local_firmware(fw)
            res = rt.flash_power_cycle(
                {
                    "port": "COM4",
                    "artifact_id": up["artifact_id"],
                    "mode": "vsys-pwron",
                    "pwron_pin": "D0",
                    "pwron_active": "high",
                    "pwron_ms": 20,
                    "discharge_ms": 0,
                    "sync_wait_ms": 0,
                    "pwron_delay_ms": 0,
                }
            )
            self.assertFalse(res["ok"])
            self.assertTrue(res.get("interrupted_by_emergency_stop"))
            self.assertEqual(res["error"]["code"], "E_SAFETY_EMERGENCY_STOP")
            # Must NOT mislead user into thinking BootROM sync failed!
            self.assertFalse(any("vsys-pwron-hold" in w for w in res.get("warnings", [])))


class TestCLIParserPositioningAndAmbiguity(unittest.TestCase):
    def test_common_options_accepted_before_and_after_subcommands(self) -> None:
        p = runner.build_parser()

        # Before subcommand
        a1 = p.parse_args(
            [
                "--run-id", "run_1",
                "--idempotency-key", "k1",
                "--ch9114f-port", "COM42",
                "--board-profile", "bp.json",
                "flash", "fw.bin", "--port", "COM4",
            ]
        )
        # After subcommand
        a2 = p.parse_args(
            [
                "flash", "fw.bin", "--port", "COM4",
                "--run-id", "run_1",
                "--idempotency-key", "k1",
                "--ch9114f-port", "COM42",
                "--board-profile", "bp.json",
            ]
        )
        for field in ("run_id", "idempotency_key", "ch9114f_port", "board_profile", "port", "bin_path"):
            self.assertEqual(getattr(a1, field), getattr(a2, field))

        # `stage --to` has zero ambiguity with `--token` / `--token-file`
        s1 = p.parse_args(["stage", "--to", "STAGE_1_PREPARE_AND_EDIT", "--run-id", "run_1"])
        s2 = p.parse_args(["--run-id", "run_1", "stage", "--to", "STAGE_1_PREPARE_AND_EDIT"])
        self.assertEqual(s1.to, "STAGE_1_PREPARE_AND_EDIT")
        self.assertEqual(s2.to, "STAGE_1_PREPARE_AND_EDIT")
        self.assertEqual(s1.run_id, "run_1")
        self.assertEqual(s2.run_id, "run_1")

        # `emergency-stop` accepts `--ch9114f-port` after subcommand too
        e1 = p.parse_args(["emergency-stop", "--reason", "test", "--ch9114f-port", "COM42", "--run-id", "run_1"])
        self.assertEqual(e1.ch9114f_port, "COM42")
        self.assertEqual(e1.run_id, "run_1")


class TestBatchWindowsSubprocessAndInProcessGPIO(unittest.TestCase):
    @unittest.skipUnless(_has_real_sibling_skills(), "Sibling skills required")
    def test_inprocess_ch9114f_without_explicit_port_applies_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rt = HardwareRuntime(
                token="tok-gpio",
                skills_dir=SKILLS_PARENT,
                python_exe=sys.executable,
                workdir=Path(td),
                staging_dir=Path(td) / "staging",
                require_approval=False,
                in_process=True,
            )
            res = rt.run_skill("ch9114f-gpio", ["set-many", "--hiz", "D0,D1,D6,D7", "--mock"])
            self.assertTrue(res["ok"], res)
            self.assertEqual(res.get("execution_mode"), "in_process")

    @unittest.skipUnless(_has_real_sibling_skills() and _has_numpy(), "Requires sibling ppk2-debug and numpy")
    def test_subprocess_batch_and_inprocess_windows_both_succeed_with_percentiles(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            # Generate a short mock PPK2 capture session under td_path/Results
            ppk2_cli = SKILLS_PARENT / "ppk2-debug" / "scripts" / "ppk2_cli.py"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ppk2_cli),
                    "capture",
                    "--mock",
                    "--mode",
                    "source",
                    "--vdd-mv",
                    "3800",
                    "--duration",
                    "0.25",
                    "--settle-ms",
                    "10",
                    "--results-dir",
                    str(td_path / "Results"),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=True,
            )
            cap = json.loads(proc.stdout)
            sdir = cap["session_dir"]
            specs = [
                {"label": "w1", "start_ms": 10.0, "end_ms": 60.0},
                {"label": "w2", "start_ms": 60.0, "end_ms": 120.0},
            ]

            # 1. Subprocess batch fallback (previously crashed with SyntaxError!)
            ex_sub = InProcessSkillExecutor(python_exe=sys.executable, workdir=td_path, enabled=False)
            res_sub = ex_sub.query_ppk2_windows(ppk2_cli, windows=specs, session=sdir, time_ref="session")
            self.assertTrue(res_sub["ok"], res_sub)
            self.assertEqual(res_sub["execution_mode"], "subprocess_batch")
            self.assertEqual(res_sub["count"], 2)
            for item in res_sub["windows"]:
                self.assertTrue(item["ok"], item)
                for pk in ("p5_ma", "p25_ma", "median_ma", "p75_ma", "p95_ma", "p99_ma"):
                    self.assertIsNotNone(item["current"].get(pk), f"Missing {pk} in subprocess_batch")

            # 2. In-process fast path also returns matching percentiles
            ex_in = InProcessSkillExecutor(python_exe=sys.executable, workdir=td_path, enabled=True)
            res_in = ex_in.query_ppk2_windows(ppk2_cli, windows=specs, session=sdir, time_ref="session")
            self.assertTrue(res_in["ok"], res_in)
            self.assertEqual(res_in["execution_mode"], "in_process")
            self.assertAlmostEqual(
                res_sub["windows"][0]["current"]["median_ma"],
                res_in["windows"][0]["current"]["median_ma"],
                places=3,
            )


class TestEndToEndCLIEvidenceChainAndManifest(unittest.TestCase):
    def test_cli_full_lifecycle_populates_evidence_chain_gates_and_33_field_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runs_dir = str(root / "runs")
            repo = root / "sdk_repo"
            repo.mkdir()

            # Prepare mini git repo
            subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "Dev"], cwd=repo, check=True, capture_output=True)
            (repo / "app.c").write_text("int freq = 24;\n", encoding="utf-8")
            (repo / "pre_edit.c").write_text("int x = 1;\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

            # 1. Init (board-profile & run-id placed AFTER subcommand!)
            rc, out = _run_cli(
                [
                    "--transport", "mock",
                    "init",
                    "--goal", "Full CLI evidence chain test",
                    "--run-id", "run_e2e_1",
                    "--runs-dir", runs_dir,
                    "--board-profile", str(SKILL_ROOT / "templates" / "board_profile.bes1700_evb.json"),
                    "--confirm-all-safety",
                ]
            )
            self.assertEqual(rc, 0, out)

            # 2. Doctor + Lease + Baseline
            rc, _ = _run_cli(["--transport", "mock", "doctor", "--run-id", "run_e2e_1", "--runs-dir", runs_dir])
            self.assertEqual(rc, 0)
            rc, l_out = _run_cli(["--transport", "mock", "lease", "acquire", "--run-id", "run_e2e_1", "--runs-dir", runs_dir])
            self.assertEqual(rc, 0, l_out)
            lease_id = l_out["lease"]["lease_id"]
            fence = str(l_out["lease"]["fencing_token"])

            rc, _ = _run_cli(["--transport", "mock", "baseline", "--run-id", "run_e2e_1", "--runs-dir", runs_dir, "--repo-dir", str(repo)])
            self.assertEqual(rc, 0)

            # 3. Stage transitions 0 -> 1
            rc, _ = _run_cli(["--transport", "mock", "stage", "--to", "STAGE_1_PREPARE_AND_EDIT", "--run-id", "run_e2e_1", "--runs-dir", runs_dir])
            self.assertEqual(rc, 0)

            # 4a. Manifest add BEFORE editing (omitting --repo-dir -> auto-inherited from baseline!)
            rc, m1 = _run_cli(
                [
                    "--transport", "mock",
                    "manifest", "add",
                    "--run-id", "run_e2e_1",
                    "--runs-dir", runs_dir,
                    "--file-path", "pre_edit.c",
                    "--kind", "gpio",
                    "--purpose", "temp toggle",
                ]
            )
            self.assertEqual(rc, 0, m1)
            self.assertIsNotNone(m1["entry"]["before_hash"])
            self.assertEqual(m1["entry"]["before_hash_source"], "working_tree_pre_edit")
            (repo / "pre_edit.c").write_text("int x = 2; // temp\n", encoding="utf-8")

            # 4b. Manifest add AFTER editing -> auto-recovers git HEAD before_hash + git diff patch!
            (repo / "app.c").write_text("int freq = 48; // debug\n", encoding="utf-8")
            rc, m2 = _run_cli(
                [
                    "--transport", "mock",
                    "manifest", "add",
                    "--run-id", "run_e2e_1",
                    "--runs-dir", runs_dir,
                    "--file-path", "app.c",
                    "--kind", "uart_log",
                    "--purpose", "late registered debug edit",
                ]
            )
            self.assertEqual(rc, 0, m2)
            self.assertEqual(m2["entry"]["before_hash_source"], "git_head_fallback")
            self.assertIn("freq = 48", m2["entry"]["patch"])

            # Restore both files & clean/audit WITHOUT passing --repo-dir
            (repo / "pre_edit.c").write_text("int x = 1;\n", encoding="utf-8")
            (repo / "app.c").write_text("int freq = 24;\n", encoding="utf-8")
            for eid in (m1["entry"]["id"], m2["entry"]["id"]):
                rc, cl = _run_cli(
                    [
                        "--transport", "mock",
                        "manifest", "clean",
                        "--run-id", "run_e2e_1",
                        "--runs-dir", runs_dir,
                        "--entry-id", eid,
                        "--verify-hash",
                    ]
                )
                self.assertEqual(rc, 0, cl)
                self.assertTrue(cl["entry"]["clean_verification"]["restored_exact_before_hash"])

            rc, aud = _run_cli(["--transport", "mock", "manifest", "audit", "--run-id", "run_e2e_1", "--runs-dir", runs_dir])
            self.assertEqual(rc, 0, aud)
            self.assertTrue(aud["audit"]["clean"])

            # 5. Record clean build, flash, boot-log, ppk2-capture
            bin_file = root / "noapp_test.bin"
            bin_file.write_bytes(b"BES1700_CLEAN_FW")
            rc, bld = _run_cli(
                [
                    "--transport", "mock",
                    "record-build",
                    "--run-id", "run_e2e_1",
                    "--runs-dir", runs_dir,
                    "--build-cmd", "make -j T=noapp_test",
                    "--bin-path", str(bin_file),
                    "--clean-build",
                ]
            )
            self.assertEqual(rc, 0, bld)
            self.assertTrue(bld["build"]["ok"])

            rc, fl = _run_cli(
                [
                    "--transport", "mock",
                    "flash", str(bin_file),
                    "--port", "COM4",
                    "--run-id", "run_e2e_1",
                    "--runs-dir", runs_dir,
                    "--idempotency-key", "fl-clean-1",
                ]
            )
            self.assertEqual(rc, 0, fl)
            self.assertTrue(Path(fl["saved_flash_json"]).is_file())

            rc, cap = _run_cli(
                [
                    "--transport", "mock",
                    "ppk2-capture",
                    "--pwron-pin", "D0",
                    "--run-id", "run_e2e_1",
                    "--runs-dir", runs_dir,
                ]
            )
            self.assertEqual(rc, 0, cap)
            self.assertTrue(Path(cap["saved_capture_json"]).is_file())

            # 6. Evaluate a real-format non-mock capture JSON with --run-id -> sets final_acceptance_passed!
            real_cap = {
                "ok": True,
                "simulation": False,
                "boot_status": {"status": "BOOT_CONFIRMED", "confidence": "HIGH"},
                "analysis": {
                    "session": {"mode": "source", "vdd_mv": 3800, "sample_rate_hz": 100000, "total_duration_ms": 6000.0},
                    "quality": {"clean": True, "valid_i_coverage_pct": 100.0, "event_counts": {}, "placeholder_hold_ms": 0.0},
                    "current": {
                        "mean_ma": 0.35, "median_ma": 0.02, "min_ma": 0.015,
                        "p5_ma": 0.018, "p95_ma": 5.5, "p99_ma": 6.0, "max_ma": 6.5,
                        "coverage_pct": 100.0, "charge_mc": 2.1, "estimated_energy_mj": 7.98,
                    },
                    "bursts": {
                        "count": 4,
                        "items": [
                            {"start_ms": 1500.0, "end_ms": 1530.0, "duration_ms": 30.0, "avg_ma": 5.8, "peak_ma": 6.2},
                            {"start_ms": 2520.0, "end_ms": 2550.0, "duration_ms": 30.0, "avg_ma": 5.8, "peak_ma": 6.2},
                            {"start_ms": 3540.0, "end_ms": 3570.0, "duration_ms": 30.0, "avg_ma": 5.8, "peak_ma": 6.2},
                            {"start_ms": 4560.0, "end_ms": 4590.0, "duration_ms": 30.0, "avg_ma": 5.8, "peak_ma": 6.2},
                        ],
                    },
                    "profile": [
                        {"t_start_ms": i * 100.0, "t_end_ms": (i + 1) * 100.0, "avg_ma": 0.35, "max_ma": 6.2}
                        for i in range(60)
                    ],
                },
            }
            real_cap_path = root / "real_cap.json"
            real_cap_path.write_text(json.dumps(real_cap), encoding="utf-8")
            rc, ev = _run_cli(["--transport", "mock", "evaluate", str(real_cap_path), "--run-id", "run_e2e_1", "--runs-dir", runs_dir])
            self.assertEqual(rc, 0, ev)
            self.assertEqual(ev["acceptance"]["verdict"], "PASS")

            # 7. Safe power off + lease release + stage transitions to COMPLETED + final report
            rc, _ = _run_cli(["--transport", "mock", "power", "--state", "off", "--run-id", "run_e2e_1", "--runs-dir", runs_dir])
            self.assertEqual(rc, 0)
            rc, _ = _run_cli(
                [
                    "--transport", "mock",
                    "lease", "release",
                    "--run-id", "run_e2e_1",
                    "--runs-dir", runs_dir,
                    "--lease-id", lease_id,
                    "--fencing-token", fence,
                ]
            )
            self.assertEqual(rc, 0)

            for stg in ("STAGE_5_CLEANUP", "STAGE_6_FINAL_ACCEPTANCE", "COMPLETED"):
                rc, st_out = _run_cli(["--transport", "mock", "stage", "--to", stg, "--run-id", "run_e2e_1", "--runs-dir", runs_dir])
                self.assertEqual(rc, 0, st_out)

            rc, rep = _run_cli(
                [
                    "--transport", "mock",
                    "report",
                    "--run-id", "run_e2e_1",
                    "--runs-dir", runs_dir,
                    "--functional-change", "Configured WFI frequency sweep",
                ]
            )
            self.assertEqual(rc, 0, rep)
            r = rep["report"]
            self.assertEqual(r["8_functional_changes"], ["Configured WFI frequency sweep"])
            self.assertEqual(r["13_final_firmware_sha256"], bld["build"]["bin_sha256"])
            self.assertNotEqual(r["14_flash_and_version_verification"], "NOT_MEASURED")
            self.assertNotEqual(r["15_power_and_boot_evidence"], "UNVERIFIED")
            self.assertEqual(r["28_final_vsys_state"], "OFF_COMMAND_ONLY")
            self.assertTrue(r["31_hardware_lease_release"])
            self.assertEqual(r["33_final_verdict"]["acceptance_verdict"], "PASS")
            self.assertTrue(r["33_final_verdict"]["full_success"])


class TestPostBootPowerSettlePolicy(unittest.TestCase):
    def test_board_profile_enforces_noapp_500ms_and_ibrt_1000ms_defaults(self) -> None:
        from hil_core.analysis import detect_steady_state_start_ms
        from hil_core.board_profile import resolve_post_boot_settle_ms, validate_board_profile
        from hil_core.errors import HILRuntimeError

        # noapp_test defaults to 500 ms and rejects < 500 ms in board profile
        self.assertEqual(resolve_post_boot_settle_ms({"scenario": "noapp_test"}), ("noapp_test", 500.0))
        bad_noapp = deep_merge(
            DEFAULT_BOARD_PROFILE,
            {"measurement_contract": {"scenario": "noapp_test", "post_boot_settle_ms": 200.0}},
        )
        with self.assertRaises(HILRuntimeError):
            validate_board_profile(bad_noapp)

        # ibrt / complex defaults to 1000 ms (1 s)
        self.assertEqual(resolve_post_boot_settle_ms({"scenario": "ibrt"}), ("ibrt", 1000.0))
        self.assertEqual(resolve_post_boot_settle_ms({"scenario": "complex"}), ("complex", 1000.0))
        self.assertEqual(resolve_post_boot_settle_ms({"scenario": "ibrt", "post_boot_settle_ms": 2500.0}), ("ibrt", 2500.0))

        # detect_steady_state_start_ms respects >= 1000 ms floor for ibrt
        st_ms, info = detect_steady_state_start_ms(
            {"session": {"total_duration_ms": 5000.0}, "bursts": {"items": []}, "profile": []},
            contract={"scenario": "ibrt", "warmup_ms": 500.0, "steady_state_start_ms": "auto", "ready_log_pattern": "ibrt_ready"},
        )
        self.assertEqual(st_ms, 1000.0)
        self.assertEqual(info["scenario"], "ibrt")
        self.assertEqual(info["post_boot_settle_ms"], 1000.0)
        self.assertEqual(info["ready_log_pattern"], "ibrt_ready")

    def test_capture_duration_sizing_and_runtime_post_boot_settle_metadata(self) -> None:
        # Auto-duration for ibrt adds extra 0.5 s over default noapp_test (9.0 s -> 9.5 s)
        rc, out_ibrt = _run_cli(
            [
                "--transport", "mock",
                "ppk2-capture",
                "--steady-cycles", "5",
                "--target-period-ms", "1000",
                "--pwron-pin", "D0",
                "--scenario", "ibrt",
            ]
        )
        self.assertEqual(rc, 0, out_ibrt)
        self.assertEqual(out_ibrt["requested_duration_s"], 9.5)

        # Real HardwareRuntime stub: noapp_test clamps <500ms settle and emits warning; ibrt flags user confirmation
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)

            class _StubCapRuntime(HardwareRuntime):
                def _raw_exec_skill(self, skill: str, args: list[str], *, timeout: float = 120.0, hold_lock: bool = True) -> dict[str, Any]:
                    return {"ok": True, "skill": skill, "args": args, "returncode": 0, "parsed": {"ok": True}}

            rt = _StubCapRuntime(
                token="tok-settle",
                skills_dir=SKILLS_PARENT,
                python_exe=sys.executable,
                workdir=td_path,
                staging_dir=td_path / "staging",
                require_approval=False,
                in_process=False,
            )
            res_noapp = rt.capture_with_pwron(
                {"duration": 0.4, "scenario": "noapp_test", "post_boot_wait_ms": 100.0, "power": "on"}
            )
            self.assertEqual(res_noapp["post_boot_settle"]["min_post_boot_settle_ms"], 500.0)
            self.assertTrue(any("clamped" in w for w in res_noapp["warnings"]))
            self.assertTrue(any("does not exceed" in w for w in res_noapp["warnings"]))

            res_ibrt = rt.capture_with_pwron(
                {"duration": 5.0, "scenario": "ibrt", "ready_log_pattern": "IBRT_READY", "power": "on"}
            )
            self.assertEqual(res_ibrt["post_boot_settle"]["min_post_boot_settle_ms"], 1000.0)
            self.assertEqual(res_ibrt["post_boot_settle"]["ready_log_pattern"], "IBRT_READY")
            self.assertTrue(res_ibrt["post_boot_settle"]["ask_user_wait_or_log_marker"])


class TestProcessTreeCleanupAndComBusyClassification(unittest.TestCase):
    def test_emergency_stop_kills_grandchild_process_tree(self) -> None:
        """Simulates python (bes_download_cli.py) -> grandchild (dldtool.exe) so COM ports never stay locked."""
        import os

        with tempfile.TemporaryDirectory() as td:
            sup = SafetySupervisor(
                audit_log_path=Path(td) / "audit.jsonl",
                power_off_fn=lambda: {"ok": True},
                gpio_hiz_fn=lambda: {"ok": True},
                quarantine_fn=lambda reason: {"state": "QUARANTINED", "reason": reason},
            )
            parent_script = (
                "import subprocess, sys, time; "
                "c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
                "print(c.pid, flush=True); "
                "time.sleep(60)"
            )
            popen_kwargs: dict[str, Any] = {
                "stdout": subprocess.PIPE,
                "stderr": subprocess.PIPE,
                "text": True,
            }
            if os.name != "nt":
                popen_kwargs["start_new_session"] = True
            parent = subprocess.Popen([sys.executable, "-c", parent_script], **popen_kwargs)
            grandchild_pid: int | None = None
            try:
                assert parent.stdout is not None
                line = parent.stdout.readline().strip()
                grandchild_pid = int(line)
                sup.subprocesses.register(parent, "bes-download:flash")

                rec = sup.emergency_stop(reason="test_tree_kill", source="unit_test")
                self.assertEqual(len(rec["terminated_subprocesses"]), 1)
                self.assertIsNotNone(parent.poll())

                # Verify grandchild process is ALSO gone (give OS brief moment to reap)
                deadline = time.monotonic() + 3.0
                still_alive = True
                while time.monotonic() < deadline:
                    if os.name == "nt":
                        chk = subprocess.run(
                            ["tasklist", "/FI", f"PID eq {grandchild_pid}", "/NH"],
                            capture_output=True,
                            text=True,
                            timeout=5.0,
                        )
                        still_alive = str(grandchild_pid) in chk.stdout
                    else:
                        try:
                            os.kill(grandchild_pid, 0)
                            still_alive = True
                        except OSError:
                            still_alive = False
                    if not still_alive:
                        break
                    time.sleep(0.1)
                self.assertFalse(still_alive, f"Grandchild PID {grandchild_pid} survived emergency_stop!")
            finally:
                if grandchild_pid is not None and os.name == "nt":
                    subprocess.run(["taskkill", "/F", "/T", "/PID", str(grandchild_pid)], capture_output=True)

    def test_dldtool_access_denied_classified_as_device_busy_not_flash_failed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            fake_skills = td_path / "skills"
            cli_path = fake_skills / "bes-download" / "scripts" / "bes_download_cli.py"
            cli_path.parent.mkdir(parents=True, exist_ok=True)
            cli_path.write_text(
                "import json, sys\n"
                "payload = {\n"
                "  'ok': False,\n"
                "  'error': 'dldtool exited with code 1',\n"
                "  'diagnosis': {'error_lines': ['[16:05:10:995] Serial port \\\\\\\\.\\\\COM4 CreateFile failed with error 5: Access is denied.']},\n"
                "}\n"
                "print(json.dumps(payload))\n"
                "sys.exit(1)\n",
                encoding="utf-8",
            )
            rt = HardwareRuntime(
                token="tok-busy",
                skills_dir=fake_skills,
                python_exe=sys.executable,
                workdir=td_path,
                staging_dir=td_path / "staging",
                require_approval=False,
                in_process=False,
            )
            res = rt._raw_exec_skill("bes-download", ["flash", "--port", "COM4", "dummy.bin"], timeout=15.0)
            self.assertFalse(res["ok"])
            self.assertIn("Access is denied", res["error"])
            self.assertEqual(res["error_detail"]["code"], "E_DEVICE_BUSY")
            self.assertEqual(res["error_detail"]["category"], "DEVICE")


class TestBridgeBindBudgetRunGuardAndReportProvenance(unittest.TestCase):
    def test_init_overrides_and_bind_approval_sync_to_live_bridge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            runs_dir = str(td_path / "runs")
            rt = HardwareRuntime(
                token="tok-bind",
                skills_dir=SKILLS_PARENT,
                python_exe=sys.executable,
                workdir=td_path,
                staging_dir=td_path / "staging",
                require_approval=True,
                in_process=False,
            )
            # Bridge starts with default log_mode='none'
            self.assertEqual(rt.board_profile["uart"]["log_mode"], "none")

            srv = ThreadingHTTPServer(("127.0.0.1", 0), bridge.make_handler(rt))
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                rc, out = _run_cli(
                    [
                        "--transport", "bridge",
                        "--bridge-url", f"http://127.0.0.1:{port}",
                        "--token", "tok-bind",
                        "init",
                        "--goal", "Sync shared COM4 profile to bridge",
                        "--run-id", "run_bind_1",
                        "--runs-dir", runs_dir,
                        "--board-profile", str(SKILL_ROOT / "templates" / "board_profile.bes1700_evb.json"),
                        "--download-com", "COM4",
                        "--log-mode", "shared_download",
                        "--confirm-all-safety",
                        "--sync-bridge",
                    ]
                )
                self.assertEqual(rc, 0, out)
                self.assertTrue(out.get("bridge_synced"))
                self.assertEqual(rt.board_profile["uart"]["log_mode"], "shared_download")
                self.assertEqual(rt.board_profile["uart"]["log_com"], "COM4")
                self.assertEqual(rt.board_profile["uart"]["log_debug_port"], 1)

                # Explicit `bind-approval` can also push a dedicated log_com update later
                rc2, out2 = _run_cli(
                    [
                        "--transport", "bridge",
                        "--bridge-url", f"http://127.0.0.1:{port}",
                        "--token", "tok-bind",
                        "bind-approval",
                        "--run-id", "run_bind_1",
                        "--runs-dir", runs_dir,
                        "--log-mode", "dedicated",
                        "--log-com", "COM5",
                    ]
                )
                self.assertEqual(rc2, 0, out2)
                self.assertEqual(rt.board_profile["uart"]["log_mode"], "dedicated")
                self.assertEqual(rt.board_profile["uart"]["log_com"], "COM5")
            finally:
                srv.shutdown()
                srv.server_close()

    def test_run_subcommand_rejects_misplaced_runner_flags(self) -> None:
        rc, out = _run_cli(["--transport", "mock", "run", "ch9114f-gpio", "--", "set", "D0", "hiz", "--compact"])
        self.assertEqual(rc, 1)
        self.assertEqual(out["error"]["code"], "E_AUTH_POLICY_DENIED")
        self.assertIn("--compact", out["error"]["message"])
        self.assertIn("BEFORE `run ch9114f-gpio`", out["error"]["message"])

    def test_vsys_pwron_hold_slow_release_emits_longpress_warning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)

            class _SlowReleaseRuntime(HardwareRuntime):
                def _raw_exec_skill(self, skill: str, args: list[str], *, timeout: float = 120.0, hold_lock: bool = True) -> dict[str, Any]:
                    if skill == "ch9114f-gpio" and args[:3] == ["set", "D0", "hiz"]:
                        time.sleep(0.55)  # Simulate slow subprocess cold-start (>500 ms)
                    return {"ok": True, "skill": skill, "args": args, "returncode": 0, "parsed": {"ok": True}}

            rt = _SlowReleaseRuntime(
                token="tok-slow",
                skills_dir=SKILLS_PARENT,
                python_exe=sys.executable,
                workdir=td_path,
                staging_dir=td_path / "staging",
                require_approval=False,
                in_process=False,
            )
            res = rt.power_with_pwron(
                {"state": "on", "boot_mode": "vsys-pwron-hold", "pwron_pin": "D0", "pwron_active": "high", "pwron_ms": 50}
            )
            self.assertTrue(res["ok"])
            self.assertTrue(any("Switch to I2C" in w for w in res.get("warnings", [])), res)
            self.assertGreaterEqual(res["physical_timing"]["pwron_host_sleep_ms"], 500.0)

    def test_budget_counters_gpio_hiz_sync_and_built_vs_flashed_report_clarity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runs_dir = str(root / "runs")
            bin_f = root / "fw.bin"
            bin_f.write_bytes(b"BUILT_ONLY_FW")

            rc, _ = _run_cli(
                [
                    "--transport", "mock",
                    "init",
                    "--goal", "Verify budget & flash provenance clarity",
                    "--run-id", "run_prov_1",
                    "--runs-dir", runs_dir,
                    "--confirm-all-safety",
                ]
            )
            self.assertEqual(rc, 0)

            rc, _ = _run_cli(
                [
                    "--transport", "mock",
                    "record-build",
                    "--run-id", "run_prov_1",
                    "--runs-dir", runs_dir,
                    "--build-cmd", "make -j",
                    "--bin-path", str(bin_f),
                    "--clean-build",
                ]
            )
            self.assertEqual(rc, 0)

            # Simulate failed flash -> flash_attempts=1, but last_flashed_sha256 is None!
            rc_fl, _ = _run_cli(
                [
                    "--transport", "mock",
                    "--mock-scenario", "flash_sync_failed",
                    "flash", str(bin_f),
                    "--port", "COM4",
                    "--run-id", "run_prov_1",
                    "--runs-dir", runs_dir,
                ]
            )
            self.assertEqual(rc_fl, 1)

            # Simulate `run ch9114f-gpio set D0 hiz` verified readback -> updates final_safety.gpio_state
            ctx = RunContext.load(Path(runs_dir), "run_prov_1")
            runner._persist_run_evidence(
                "run",
                runner.build_parser().parse_args(["--run-id", "run_prov_1", "--runs-dir", runs_dir, "run", "ch9114f-gpio", "--", "set", "D0", "hiz"]),
                {"ok": True, "parsed": {"ok": True, "command": "set", "action": "hiz", "after": {"mode": "hiz"}}},
            )

            rc, rep = _run_cli(
                [
                    "--transport", "mock",
                    "report",
                    "--run-id", "run_prov_1",
                    "--runs-dir", runs_dir,
                    "--note", "Historical PPK2 sessions referenced separately",
                ]
            )
            self.assertEqual(rc, 0, rep)
            r = rep["report"]
            usage = r["27_execution_counts_and_budget"]["usage"]
            self.assertEqual(usage["build_attempts"], 1)
            self.assertEqual(usage["flash_attempts"], 1)
            self.assertEqual(r["29_final_pwron_reset_state"], "HIZ_REGISTER_READBACK")
            self.assertFalse(r["13_firmware_flash_provenance"]["latest_build_flashed_ok"])
            self.assertIsNone(r["13_firmware_flash_provenance"]["last_flashed_sha256"])
            self.assertEqual(r["notes"], ["Historical PPK2 sessions referenced separately"])
            md_text = Path(rep["report_md"]).read_text(encoding="utf-8")
            self.assertIn("BUILT ONLY — NOT FLASHED", md_text)
            _ = ctx


if __name__ == "__main__":
    unittest.main()
