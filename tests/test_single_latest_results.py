#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Verify full-replacement / single-latest Results storage behavior."""

from __future__ import annotations

import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

SKILL_SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
if str(SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SKILL_SCRIPTS))

from hil_core.errors import HILRuntimeError
from hil_core.hardware_runtime import (
    HardwareRuntime,
    PPK2_LATEST_DIRNAME,
    STAGED_LATEST_FILENAME,
)
from hil_core.idempotency import OperationLedger
from hil_core.policy import Stage0Approval
from hil_core.state_machine import LATEST_RUN_DIRNAME, RunContext
from hil_core.supervisor import SafetySupervisor


def _make_approval(run_id: str = "r_latest") -> Stage0Approval:
    now = time.time()
    return Stage0Approval(
        approval_id="appr_single_latest",
        run_id=run_id,
        board_profile_id="bes_generic_default",
        granted_at=now - 5,
        expires_at=now + 3600,
        safety_confirmations={
            "pwron_reset_wiring": True,
            "ppk2_vsys_path": True,
            "download_debug_ready": True,
        },
        allowed_gpio_pins={"D0", "D1"},
        allowed_com_ports={"COM4"},
    )


class TestSingleLatestResultsStorage(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.skills = self.root / "skills"
        for rel in (
            "bes-download/scripts/bes_download_cli.py",
            "ch9114f-gpio/scripts/ch9114f_cli.py",
            "ppk2-debug/scripts/ppk2_cli.py",
            "bes-chip-debug/scripts/bes_debug_cli.py",
            "i2c-reg/scripts/i2c_reg_cli.py",
        ):
            p = self.skills / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("# stub\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _make_runtime(self) -> HardwareRuntime:
        return HardwareRuntime(
            skills_dir=self.skills,
            python_exe=sys.executable,
            workdir=self.root,
            staging_dir=self.root / "Results" / "hil_bins",
            state_dir=self.root / "Results" / "hil_runtime",
            approval=_make_approval(),
            require_approval=True,
            in_process=False,
            start_watchdog=False,
        )

    def test_firmware_staging_replaces_fixed_latest_file_and_index(self) -> None:
        rt = self._make_runtime()
        # Seed a legacy staged file to verify automatic cleanup
        legacy = rt.staging_dir / "art_20250101_000000_deadbeef00_1234__old.bin"
        legacy.write_bytes(b"LEGACY")

        up1 = rt.stage_firmware_bytes(b"FW_V1", filename="v1.bin")
        up2 = rt.stage_firmware_bytes(b"FW_V2", filename="v2.bin")
        up3 = rt.stage_firmware_bytes(b"FW_V3_FINAL", filename="v3.bin")

        # Only ONE fixed staged file remains in hil_bins/
        files = sorted(p.name for p in rt.staging_dir.iterdir())
        self.assertEqual(files, [STAGED_LATEST_FILENAME])
        self.assertEqual(Path(up3["path"]).name, STAGED_LATEST_FILENAME)
        self.assertEqual((rt.staging_dir / STAGED_LATEST_FILENAME).read_bytes(), b"FW_V3_FINAL")

        # artifacts.json contains ONLY the latest artifact entry
        idx = json.loads(rt.artifacts_db_path.read_text(encoding="utf-8"))
        self.assertEqual(list(idx.keys()), [up3["artifact_id"]])

        # Latest artifact verifies cleanly; replaced older artifact_id is rejected
        verified = rt.resolve_and_verify_artifact(artifact_id=up3["artifact_id"])
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["sha256"], up3["sha256"])

        with self.assertRaises(HILRuntimeError) as ctx:
            rt.resolve_and_verify_artifact(artifact_id=up1["artifact_id"])
        self.assertEqual(ctx.exception.error_dict["code"], "E_FLASH_INTEGRITY_MISMATCH")
        self.assertNotEqual(up2["artifact_id"], up3["artifact_id"])

    def test_ppk2_capture_replaces_into_single_fixed_ppk2_latest_dir(self) -> None:
        rt = self._make_runtime()
        results_dir = self.root / "Results"
        results_dir.mkdir(parents=True, exist_ok=True)
        # Seed legacy PPK2 session dirs
        (results_dir / "PPK2_OLD1_20261230_100000").mkdir()
        (results_dir / "PPK2_OLD2_20261230_110000").mkdir()

        seen_out_dirs: list[str] = []

        def fake_exec(skill: str, args: list[str], **_kw):
            if skill == "ppk2-debug" and args and args[0] == "capture":
                out_dir = None
                if "--out-dir" in args:
                    out_dir = args[args.index("--out-dir") + 1]
                    seen_out_dirs.append(out_dir)
                sdir = Path(out_dir) if out_dir else (results_dir / f"PPK2_FALLBACK_{int(time.time() * 1000)}")
                sdir.mkdir(parents=True, exist_ok=True)
                (sdir / "manifest.json").write_text(json.dumps({"capture_seq": len(seen_out_dirs)}), encoding="utf-8")
                return {
                    "ok": True,
                    "skill": skill,
                    "args": args,
                    "returncode": 0,
                    "parsed": {
                        "ok": True,
                        "session_dir": str(sdir),
                        "analysis": {
                            "session": {"mode": "source", "vdd_mv": 3800, "sample_rate_hz": 100000, "total_duration_ms": 5000.0},
                            "quality": {"clean": True, "valid_i_coverage_pct": 100.0, "event_counts": {}},
                            "current": {"mean_ma": 0.5, "p5_ma": 0.02, "max_ma": 5.0, "coverage_pct": 100.0},
                            "bursts": {"count": 3, "items": []},
                            "profile": [{"start_ms": 0.0, "end_ms": 100.0, "mean_ma": 0.5}],
                        },
                    },
                }
            return {"ok": True, "skill": skill, "args": args, "returncode": 0, "parsed": {"ok": True}}

        with mock.patch.object(rt, "_raw_exec_skill", side_effect=fake_exec):
            r1 = rt.capture_with_pwron({"mode": "source", "vdd_mv": 3800, "duration": 2.0, "analyze_buckets": 20})
            r2 = rt.capture_with_pwron({"mode": "source", "vdd_mv": 3800, "duration": 2.0, "analyze_buckets": 20})

        self.assertTrue(r1["ok"])
        self.assertTrue(r2["ok"])
        self.assertEqual(len(seen_out_dirs), 2)
        self.assertTrue(all(Path(d).name == PPK2_LATEST_DIRNAME for d in seen_out_dirs))

        ppk_dirs = [p.name for p in results_dir.glob("PPK2_*") if p.is_dir()]
        self.assertEqual(ppk_dirs, [PPK2_LATEST_DIRNAME])
        man = json.loads((results_dir / PPK2_LATEST_DIRNAME / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(man["capture_seq"], 2)

    def test_run_context_uses_single_fixed_latest_dir(self) -> None:
        runs_root = self.root / "Results" / "hil_runs"
        (runs_root / "run_20250101_000000_legacy").mkdir(parents=True)

        ctx1 = RunContext.create(runs_root, goal="First run", run_id="run_one")
        self.assertEqual(ctx1.run_dir.name, LATEST_RUN_DIRNAME)
        self.assertEqual(ctx1.run_id, "run_one")
        loaded1 = RunContext.load(runs_root, "run_one")
        self.assertEqual(loaded1.run_id, "run_one")

        ctx2 = RunContext.create(runs_root, goal="Second run", run_id="run_two")
        self.assertEqual(ctx2.run_dir.name, LATEST_RUN_DIRNAME)
        self.assertEqual(ctx2.run_id, "run_two")

        # Only ONE directory ("latest") exists under hil_runs/
        subdirs = [p.name for p in runs_root.iterdir() if p.is_dir()]
        self.assertEqual(subdirs, [LATEST_RUN_DIRNAME])
        self.assertEqual(RunContext.load(runs_root, "run_two").run_id, "run_two")
        with self.assertRaises(HILRuntimeError):
            RunContext.load(runs_root, "run_one")

    def test_audit_log_compacts_when_exceeding_size_cap(self) -> None:
        audit_path = self.root / "audit.jsonl"
        sup = SafetySupervisor(audit_log_path=audit_path)
        payload = {"blob": "X" * 1000}
        for i in range(360):
            sup.audit("evt", {"seq": i, **payload})
        lines = audit_path.read_text(encoding="utf-8").splitlines()
        self.assertLessEqual(len(lines), 360)
        self.assertLess(audit_path.stat().st_size, 360_000)
        last = json.loads(lines[-1])
        self.assertEqual(last["data"]["seq"], 359)

    def test_operation_ledger_prunes_old_terminal_rows(self) -> None:
        ledger = OperationLedger(self.root / "operations.sqlite3")
        # Insert 1 UNKNOWN row + 65 SUCCEEDED rows
        u_rec, _ = ledger.begin(operation="flash", params={"n": -1}, idempotency_key="k_unknown")
        ledger.mark_inflight_unknown_on_startup()
        for i in range(65):
            rec, _ = ledger.begin(operation="flash", params={"n": i}, idempotency_key=f"k_{i}")
            ledger.finish(rec["operation_id"], state="SUCCEEDED", result={"ok": True, "n": i})

        # UNKNOWN row is preserved; completed rows are pruned to 50
        self.assertIsNotNone(ledger.get(operation_id=u_rec["operation_id"]))
        self.assertIsNotNone(ledger.get(idempotency_key="k_64"))
        self.assertIsNone(ledger.get(idempotency_key="k_0"))


if __name__ == "__main__":
    unittest.main()
