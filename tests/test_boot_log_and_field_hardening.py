#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Field-Hardening Tests: Atomic boot-log, vsys-pwron-hold, Anti-Aliasing & Clock Anomaly Diagnostics."""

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

SKILL_SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
if str(SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SKILL_SCRIPTS))

import bes_hil_runner as runner
import win_lab_bridge as bridge
from hil_core.analysis import (
    classify_boot_status,
    evaluate_acceptance,
    extract_measurement_metrics,
)
from hil_core.board_profile import DEFAULT_BOARD_PROFILE, deep_merge
from hil_core.errors import HILRuntimeError
from hil_core.hardware_runtime import HardwareRuntime


class FakeHardwareRuntime(HardwareRuntime):
    """Records exact skill call sequence without touching physical USB hardware."""

    def __init__(self, tmpdir: Path, *, board_profile: dict[str, Any] | None = None, peek_lines: list[str] | None = None, flash_sync_fail: bool = False) -> None:
        super().__init__(
            token="test-token-123",
            skills_dir=tmpdir / "skills",
            python_exe=sys.executable,
            workdir=tmpdir,
            staging_dir=tmpdir / "staging",
            board_profile=board_profile,
            require_approval=False,
            require_lease=False,
            start_watchdog=False,
        )
        self.calls: list[tuple[str, list[str]]] = []
        self.peek_lines = peek_lines if peek_lines is not None else ["0/ [BOOT] BES1700", "12/ [APP] main_entry"]
        self.flash_sync_fail = flash_sync_fail

    def _raw_exec_skill(
        self,
        skill: str,
        args: list[str],
        *,
        timeout: float = 120.0,
        hold_lock: bool = True,
    ) -> dict[str, Any]:
        _ = timeout, hold_lock
        self.calls.append((skill, list(args)))
        subcmd = args[0] if args else ""
        if skill == "bes-download" and subcmd == "serial-peek":
            time.sleep(0.08)
            return {
                "ok": True,
                "skill": skill,
                "args": args,
                "returncode": 0,
                "parsed": {
                    "ok": True,
                    "lines": list(self.peek_lines),
                    "bytes_read": sum(len(x) for x in self.peek_lines),
                },
            }
        if skill == "bes-download" and subcmd == "flash":
            if self.flash_sync_fail:
                return {
                    "ok": False,
                    "skill": skill,
                    "args": args,
                    "returncode": 1,
                    "error": "BootROM waiting_sync timeout",
                }
            return {"ok": True, "skill": skill, "args": args, "returncode": 0, "parsed": {"ok": True}}
        if skill == "ppk2-debug" and subcmd == "capture":
            sdir = self.workdir / "Results" / f"PPK2_FAKE_{int(time.time() * 1000)}"
            sdir.mkdir(parents=True, exist_ok=True)
            time.sleep(0.15)
            return {
                "ok": True,
                "skill": skill,
                "args": args,
                "returncode": 0,
                "parsed": {
                    "ok": True,
                    "analysis": {
                        "session": {"mode": "source", "vdd_mv": 3800, "sample_rate_hz": 100000, "total_duration_ms": 5000.0},
                        "quality": {"clean": True, "valid_i_coverage_pct": 100.0, "event_counts": {}},
                        "current": {"mean_ma": 0.5, "p5_ma": 0.02, "max_ma": 10.0, "coverage_pct": 100.0},
                        "bursts": {"count": 4, "items": []},
                        "profile": [],
                    },
                },
            }
        return {"ok": True, "skill": skill, "args": args, "returncode": 0, "parsed": {"ok": True}}


class TestAtomicBootLogAndHoldModes(unittest.TestCase):
    def test_boot_and_peek_vsys_pwron_hold_sequence_and_hiz(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prof = deep_merge(
                DEFAULT_BOARD_PROFILE,
                {"uart": {"download_com": "COM4", "log_mode": "shared_download", "log_com": "COM4"}},
            )
            rt = FakeHardwareRuntime(Path(td), board_profile=prof)
            res = rt.boot_and_peek(
                {
                    "port": "COM4",
                    "baud": 921600,
                    "duration": 0.2,
                    "vdd_mv": 3800,
                    "boot_mode": "vsys-pwron-hold",
                    "pwron_pin": "D0",
                    "pwron_active": "high",
                    "pwron_ms": 20,
                    "discharge_ms": 10,
                    "peek_ready_ms": 20,
                }
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["boot_mode"], "vsys-pwron-hold")
            self.assertEqual(res["lines_captured"], 2)
            # Verify sequence: power off -> serial-peek -> set D0 high -> power on -> set D0 hiz
            skills_seq = [(s, a[0]) for s, a in rt.calls]
            self.assertIn(("ppk2-debug", "power"), skills_seq)
            self.assertIn(("bes-download", "serial-peek"), skills_seq)
            hold_idx = rt.calls.index(("ch9114f-gpio", ["set", "D0", "high"]))
            on_idx = next(i for i, (s, a) in enumerate(rt.calls) if s == "ppk2-debug" and "on" in a)
            hiz_idx = next(i for i, (s, a) in enumerate(rt.calls) if s == "ch9114f-gpio" and a == ["set", "D0", "hiz"])
            self.assertLess(hold_idx, on_idx)
            self.assertLess(on_idx, hiz_idx)

    def test_boot_and_peek_zero_bytes_emits_no_baud_sweep_hint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prof = deep_merge(
                DEFAULT_BOARD_PROFILE,
                {"uart": {"download_com": "COM4", "log_mode": "shared_download", "log_com": "COM4"}},
            )
            rt = FakeHardwareRuntime(Path(td), board_profile=prof, peek_lines=[])
            res = rt.boot_and_peek(
                {
                    "port": "COM4",
                    "baud": 921600,
                    "duration": 0.2,
                    "boot_mode": "vsys-pwron",
                    "pwron_pin": "D0",
                    "pwron_active": "high",
                    "pwron_ms": 20,
                    "discharge_ms": 0,
                    "peek_ready_ms": 10,
                    "pwron_delay_ms": 10,
                }
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["lines_captured"], 0)
            self.assertIn("zero_bytes_triage_hint", res)
            self.assertIn("Do NOT blindly poll", res["zero_bytes_triage_hint"])

    def test_boot_and_peek_rejects_unconfirmed_com_port(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prof = deep_merge(
                DEFAULT_BOARD_PROFILE,
                {"uart": {"download_com": "COM4", "log_mode": "shared_download", "log_com": "COM4"}},
            )
            rt = FakeHardwareRuntime(Path(td), board_profile=prof)
            with self.assertRaises(HILRuntimeError) as ctx:
                rt.boot_and_peek({"port": "COM5", "baud": 921600, "duration": 0.2})
            self.assertEqual(ctx.exception.error_dict["code"], "E_UART_PORT_UNCONFIRMED")

    def test_capture_and_power_support_vsys_pwron_hold(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rt = FakeHardwareRuntime(Path(td))
            res_pow = rt.power_with_pwron(
                {
                    "state": "on",
                    "mode": "source",
                    "vdd_mv": 3800,
                    "boot_mode": "vsys-pwron-hold",
                    "pwron_pin": "D0",
                    "pwron_active": "high",
                    "pwron_ms": 20,
                }
            )
            self.assertTrue(res_pow["ok"])
            self.assertEqual(res_pow["boot_mode"], "vsys-pwron-hold")
            hold_idx = rt.calls.index(("ch9114f-gpio", ["set", "D0", "high"]))
            on_idx = next(i for i, (s, a) in enumerate(rt.calls) if s == "ppk2-debug" and "on" in a)
            self.assertLess(hold_idx, on_idx)

            rt.calls.clear()
            res_cap = rt.capture_with_pwron(
                {
                    "mode": "source",
                    "vdd_mv": 3800,
                    "duration": 0.2,
                    "settle_ms": 0,
                    "boot_mode": "vsys-pwron-hold",
                    "pwron_pin": "D0",
                    "pwron_active": "high",
                    "pwron_ms": 20,
                    "power_on_after_ms": 30,
                }
            )
            self.assertTrue(res_cap["ok"])
            self.assertEqual(res_cap["boot_mode"], "vsys-pwron-hold")
            self.assertEqual(res_cap["pwron_trigger_source"], "session_dir_detected")
            self.assertIn(("ch9114f-gpio", ["set", "D0", "high"]), rt.calls)
            self.assertIn(("ch9114f-gpio", ["set", "D0", "hiz"]), rt.calls)

    def test_flash_sync_timeout_suggests_vsys_pwron_hold(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            bin_file = p / "fw.bin"
            bin_file.write_bytes(b"BES_DUMMY_BIN_123456")
            prof = deep_merge(
                DEFAULT_BOARD_PROFILE,
                {"uart": {"download_com": "COM4", "log_mode": "none"}},
            )
            rt = FakeHardwareRuntime(p, board_profile=prof, flash_sync_fail=True)
            art = rt.stage_local_firmware(bin_file)
            res = rt.flash_power_cycle(
                {
                    "mode": "vsys-pwron",
                    "port": "COM4",
                    "artifact_id": art["artifact_id"],
                    "bin_path": art["path"],
                    "expected_sha256": art["sha256"],
                    "vdd_mv": 3800,
                    "pwron_pin": "D0",
                    "pwron_active": "high",
                    "pwron_ms": 20,
                    "discharge_ms": 0,
                    "sync_wait_ms": 10,
                    "pwron_delay_ms": 10,
                }
            )
            self.assertFalse(res["ok"])
            self.assertTrue(any("vsys-pwron-hold" in w for w in res.get("warnings", [])))

    def test_bridge_http_boot_log_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prof = deep_merge(
                DEFAULT_BOARD_PROFILE,
                {"uart": {"download_com": "COM4", "log_mode": "shared_download", "log_com": "COM4"}},
            )
            rt = FakeHardwareRuntime(Path(td), board_profile=prof)
            server = ThreadingHTTPServer(("127.0.0.1", 0), bridge.make_handler(rt))
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                cli = runner.BridgeClient(f"http://127.0.0.1:{port}", "test-token-123")
                ok_res = cli.boot_and_peek(
                    {
                        "port": "COM4",
                        "baud": 921600,
                        "duration": 0.2,
                        "boot_mode": "vsys-pwron",
                        "pwron_pin": "D0",
                        "pwron_active": "high",
                        "pwron_ms": 20,
                        "discharge_ms": 0,
                        "peek_ready_ms": 10,
                        "pwron_delay_ms": 10,
                    }
                )
                self.assertTrue(ok_res["ok"])
                self.assertEqual(ok_res["lines_captured"], 2)

                bad_res = cli.boot_and_peek({"port": "COM5", "baud": 921600, "duration": 0.2})
                self.assertFalse(bad_res["ok"])
                self.assertEqual(bad_res["http_status"], 403)
            finally:
                server.shutdown()
                server.server_close()

    def test_mock_cli_boot_log(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prof = deep_merge(
                DEFAULT_BOARD_PROFILE,
                {"uart": {"download_com": "COM4", "log_mode": "shared_download", "log_com": "COM4"}},
            )
            prof_path = Path(td) / "prof.json"
            prof_path.write_text(json.dumps(prof), encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SKILL_SCRIPTS / "bes_hil_runner.py"),
                    "--transport",
                    "mock",
                    "--mock-scenario",
                    "pmu_off",
                    "--board-profile",
                    str(prof_path),
                    "boot-log",
                    "--port",
                    "COM4",
                    "--boot-mode",
                    "vsys-pwron-hold",
                    "--pwron-pin",
                    "D0",
                    "--pwron-active",
                    "high",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=15.0,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            data = json.loads(proc.stdout)
            self.assertTrue(data["ok"])
            self.assertTrue(data["simulation"])
            self.assertEqual(data["lines_captured"], 0)
            self.assertIn("zero_bytes_triage_hint", data)


class TestWaveformAntiAliasingAndAttribution(unittest.TestCase):
    def test_coarse_bucket_two_pulses_and_sparkline_warnings(self) -> None:
        analysis = {
            "session": {"mode": "source", "vdd_mv": 3800, "sample_rate_hz": 100000, "total_duration_ms": 5000.0},
            "quality": {"clean": True, "valid_i_coverage_pct": 100.0, "event_counts": {}, "placeholder_hold_ms": 0.0},
            "current": {"mean_ma": 0.35, "p5_ma": 0.02, "max_ma": 18.0, "coverage_pct": 100.0},
            "bursts": {
                "count": 2,
                "items": [
                    {"start_ms": 1000.0, "end_ms": 1012.0, "duration_ms": 12.0, "mean_ma": 5.0},
                    {"start_ms": 1825.0, "end_ms": 1837.0, "duration_ms": 12.0, "mean_ma": 5.0},
                ],
            },
            # Coarse 100 ms buckets (> 12 ms active pulse width)
            "profile": [{"t_start_ms": i * 100.0, "t_end_ms": (i + 1) * 100.0, "avg_ma": 0.35, "max_ma": 2.0} for i in range(50)],
        }
        m = extract_measurement_metrics(analysis, contract={"steady_state_start_ms": 500.0, "duration_s": 5.0})
        self.assertEqual(m["profile_bucket_ms"], 100.0)
        joined = " ".join(m["measurement_warnings"])
        self.assertIn("Coarse bucket width", joined)
        self.assertIn(">= 3 steady-state pulses", joined)
        self.assertIn("sparkline", joined)

    def test_low_amplitude_32k_periodic_bursts_confirmed_running(self) -> None:
        analysis = {
            "session": {"mode": "source", "vdd_mv": 3800, "sample_rate_hz": 100000, "total_duration_ms": 5000.0},
            "quality": {"clean": True, "valid_i_coverage_pct": 100.0, "event_counts": {}},
            # Low peak (< 1.0 mA boot spike threshold) because running on 32K clock, yet periodic bursts exist
            "current": {"mean_ma": 0.08, "p5_ma": 0.02, "max_ma": 0.45, "coverage_pct": 100.0},
            "bursts": {"count": 4, "items": []},
            "profile": [],
        }
        boot = classify_boot_status(
            power_mode="source",
            vsys_energized=True,
            pwron_attempted=True,
            pwron_ok=True,
            ppk2_analysis=analysis,
            board_profile=DEFAULT_BOARD_PROFILE,
        )
        self.assertEqual(boot["status"], "BOOT_CONFIRMED")
        self.assertTrue(boot["allow_firmware_edit"])

    def test_order_of_magnitude_clock_error_emits_no_sw_hack_warning(self) -> None:
        analysis = {
            "session": {"mode": "source", "vdd_mv": 3800, "sample_rate_hz": 100000, "total_duration_ms": 5000.0},
            "quality": {"clean": True, "valid_i_coverage_pct": 100.0, "event_counts": {}, "placeholder_hold_ms": 0.0},
            "current": {"mean_ma": 0.4, "p5_ma": 0.02, "max_ma": 10.0, "coverage_pct": 100.0},
            "bursts": {
                "count": 5,
                "items": [
                    {"start_ms": 1000.0, "end_ms": 1010.0, "duration_ms": 10.0, "mean_ma": 5.0},
                    {"start_ms": 1050.0, "end_ms": 1060.0, "duration_ms": 10.0, "mean_ma": 5.0},
                    {"start_ms": 1100.0, "end_ms": 1110.0, "duration_ms": 10.0, "mean_ma": 5.0},
                    {"start_ms": 1150.0, "end_ms": 1160.0, "duration_ms": 10.0, "mean_ma": 5.0},
                ],
            },
            "profile": [{"t_start_ms": i * 20.0, "t_end_ms": (i + 1) * 20.0, "avg_ma": 0.4, "max_ma": 5.0} for i in range(250)],
        }
        boot = {"status": "BOOT_CONFIRMED", "confidence": "HIGH", "evidence": {}, "reasons": [], "warnings": []}
        acc = evaluate_acceptance(
            ppk2_analysis=analysis,
            boot_result=boot,
            measurement_contract={"duration_s": 5.0, "steady_state_start_ms": 500.0, "min_complete_cycles": 2},
            acceptance_contract={"target_period_ms": 1000.0, "period_tolerance_pct": 4.0},
        )
        self.assertEqual(acc["verdict"], "FAIL")
        self.assertTrue(any("Do NOT hack around this with software delay multipliers" in w for w in acc.get("warnings", [])))


class TestVDISerialPassthroughCH9114FPort(unittest.TestCase):
    def test_explicit_ch9114f_port_propagates_to_all_gpio_ops(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prof = deep_merge(
                DEFAULT_BOARD_PROFILE,
                {
                    "devices": {"gpio": {"port": "COM9"}},
                    "uart": {"download_com": "COM4", "log_mode": "shared_download", "log_com": "COM4"},
                },
            )
            rt = FakeHardwareRuntime(Path(td), board_profile=prof)
            rt.power_with_pwron({"state": "on", "vdd_mv": 3800, "pwron_pin": "D0", "pwron_active": "high", "pwron_ms": 20, "pwron_delay_ms": 0})
            self.assertTrue(any(s == "ch9114f-gpio" and "--port" in a and "COM9" in a for s, a in rt.calls))

            rt.calls.clear()
            rt.boot_and_peek({"port": "COM4", "duration": 0.1, "pwron_pin": "D0", "pwron_active": "high", "pwron_ms": 20, "discharge_ms": 0, "peek_ready_ms": 10, "pwron_delay_ms": 0, "ch9114f_port": "COM11"})
            self.assertTrue(any(s == "ch9114f-gpio" and "--port" in a and "COM11" in a for s, a in rt.calls))

            rt.calls.clear()
            rt._emergency_gpio_hiz()
            self.assertTrue(any(s == "ch9114f-gpio" and "--port" in a and "COM9" in a for s, a in rt.calls))

    def test_doctor_prompts_user_when_ch9114f_auto_detect_empty(self) -> None:
        class _StubDoctorClient:
            def __init__(self) -> None:
                self.ran: list[tuple[str, list[str]]] = []

            def health(self) -> dict[str, Any]:
                return {"ok": True, "transport": "bridge"}

            def capabilities(self) -> dict[str, Any]:
                return {"ok": True}

            def run(self, skill: str, args: list[str], timeout: float = 20.0) -> dict[str, Any]:
                _ = timeout
                self.ran.append((skill, list(args)))
                if skill == "ch9114f-gpio" and args[0] == "list":
                    return {
                        "ok": True,
                        "parsed": {
                            "ok": True,
                            "count": 0,
                            "devices": [],
                            "available_com_ports": [{"port": "COM4"}, {"port": "COM6"}],
                        },
                    }
                if skill == "ch9114f-gpio" and args[0] == "info":
                    return {"ok": True, "parsed": {"ok": True, "port": "COM6"}}
                return {"ok": True, "parsed": {"ok": True, "ports": [{"port": "COM4"}, {"port": "COM6"}]}}

        import argparse

        c1 = _StubDoctorClient()
        res_need = runner.cmd_doctor(c1, argparse.Namespace(include_i2c=False, ch9114f_port=None))
        self.assertTrue(res_need["ch9114f_port_required"])
        self.assertFalse(res_need["ch9114f_auto_detected"])
        self.assertIn("action_required", res_need)
        self.assertIn("--ch9114f-port", res_need["action_required"])

        c2 = _StubDoctorClient()
        res_ok = runner.cmd_doctor(c2, argparse.Namespace(include_i2c=False, ch9114f_port="COM6"))
        self.assertFalse(res_ok["ch9114f_port_required"])
        self.assertIn(("ch9114f-gpio", ["info", "--port", "COM6"]), c2.ran)


class TestPersistentPPK2HoldAndDldtoolParsing(unittest.TestCase):
    def test_dldtool_ret_255_is_never_marked_succeeded(self) -> None:
        dl_scripts = Path(__file__).resolve().parents[2] / "bes-download" / "scripts"
        if str(dl_scripts) not in sys.path:
            sys.path.insert(0, str(dl_scripts))
        import bes_download_runner as dlr

        self.assertEqual(
            dlr.parse_dldtool_state(r"[20:24:16:264] \r\n\r\n====== Total processing time: 12.544000 seconds. ret = 255 ======\r\n"),
            dlr.DownloadState.FAILED,
        )
        self.assertEqual(
            dlr.parse_dldtool_state(r"[20:20:40:728] \r\n\r\n====== Total processing time: 20.313000 seconds. ret = 0 ======\r\n"),
            dlr.DownloadState.SUCCEEDED,
        )
        self.assertEqual(dlr.parse_dldtool_state("PROGRAMMING FAILED"), dlr.DownloadState.FAILED)
        self.assertEqual(dlr.parse_dldtool_state("PROGRAMMING SUCCEEDED"), dlr.DownloadState.SUCCEEDED)
        self.assertIsNone(dlr.parse_dldtool_state("Total processing time: 1.25 s"))

    def test_persistent_ppk2_hold_flash_vsys_pwron_sequence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            bin_file = p / "fw.bin"
            bin_file.write_bytes(b"BES_DUMMY_BIN_123456")
            prof = deep_merge(
                DEFAULT_BOARD_PROFILE,
                {
                    "uart": {"download_com": "COM4", "log_mode": "none"},
                    "gpio_control": {"pwron": {"pin": "D0", "active": "high", "default_ms": 100}},
                },
            )
            rt = FakeHardwareRuntime(p, board_profile=prof)
            events: list[str] = []

            rt._uses_persistent_ppk2_hold = lambda: True  # type: ignore[method-assign]

            def _fake_hold(**kwargs: Any):
                events.append(f"hold_start:{kwargs['cycle_off_ms']}")

                def _close(power_off: bool = True):
                    events.append(f"hold_close:{power_off}")
                    return {"ok": True, "power_off": power_off}

                return ({"ok": True, "holding_port": True, "parsed": {"ok": True, "ready": True}}, _close)

            rt._start_ppk2_power_hold = _fake_hold  # type: ignore[method-assign]

            orig_exec = rt._raw_exec_skill

            def _trace_exec(skill: str, args: list[str], **kw: Any):
                events.append(f"{skill}:{args[0]}")
                return orig_exec(skill, args, **kw)

            rt._raw_exec_skill = _trace_exec  # type: ignore[method-assign]
            art = rt.stage_local_firmware(bin_file)
            res = rt.flash_power_cycle(
                {
                    "mode": "vsys-pwron",
                    "port": "COM4",
                    "artifact_id": art["artifact_id"],
                    "bin_path": art["path"],
                    "expected_sha256": art["sha256"],
                    "discharge_ms": 50,
                    "pwron_delay_ms": 10,
                }
            )
            self.assertTrue(res["ok"])
            self.assertEqual(
                events,
                ["ch9114f-gpio:set", "hold_start:50", "bes-download:flash", "hold_close:True"],
            )
            flash_call = next(a for s, a in rt.calls if s == "bes-download" and a[0] == "flash")
            self.assertIn("--trigger", flash_call)
            self.assertIn("ch9114f", flash_call)
            self.assertIn("--trigger-mode", flash_call)
            self.assertIn("powerkey", flash_call)
            self.assertIn("--powerkey-active", flash_call)
            self.assertIn("high", flash_call)
            self.assertIn("--trigger-retries", flash_call)
            self.assertIn("0", flash_call)

    def test_ch9114f_flash_on_resetless_profile_defaults_to_powerkey(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            bin_file = p / "fw.bin"
            bin_file.write_bytes(b"BES_DUMMY_BIN_123456")
            prof = deep_merge(
                DEFAULT_BOARD_PROFILE,
                {
                    "uart": {"download_com": "COM4", "log_mode": "none"},
                    "gpio_control": {
                        "pwron": {"pin": "D0", "active": "high", "default_ms": 100},
                        "reset": {"wired": False, "pin": "D1"},
                        "allowed_output_pins": ["D0"],
                    },
                },
            )
            rt = FakeHardwareRuntime(p, board_profile=prof)
            art = rt.stage_local_firmware(bin_file)
            res = rt.flash_power_cycle(
                {
                    "mode": "ch9114f",
                    "port": "COM4",
                    "artifact_id": art["artifact_id"],
                    "bin_path": art["path"],
                    "expected_sha256": art["sha256"],
                }
            )
            self.assertTrue(res["ok"])
            flash_call = next(a for s, a in rt.calls if s == "bes-download" and a[0] == "flash")
            self.assertIn("--trigger-mode", flash_call)
            self.assertIn("powerkey", flash_call)
            self.assertNotIn("--reset-pin", flash_call)


if __name__ == "__main__":
    unittest.main()
