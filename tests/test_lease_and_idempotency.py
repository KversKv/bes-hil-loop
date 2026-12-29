#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""P0-03 & P0-08 Automated Hardware Lease, Fencing Token & Idempotency Tests."""

from __future__ import annotations

import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

SKILL_SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
if str(SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SKILL_SCRIPTS))

import bes_hil_runner as runner
import win_lab_bridge as wlb
from hil_core.errors import HILRuntimeError
from hil_core.hardware_runtime import HardwareRuntime
from hil_core.idempotency import OperationLedger
from hil_core.lease import HardwareLeaseManager
from hil_core.policy import Stage0Approval


class TestHardwareLease(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.mgr = HardwareLeaseManager(Path(self.tmp.name) / "leases.sqlite3")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_two_tasks_cannot_hold_same_hardware(self) -> None:
        l1 = self.mgr.acquire(resource_group="bench_a", run_id="run_1", ttl_s=60.0)
        self.assertEqual(l1["run_id"], "run_1")
        with self.assertRaises(HILRuntimeError) as ctx:
            self.mgr.acquire(resource_group="bench_a", run_id="run_2", ttl_s=60.0)
        self.assertEqual(ctx.exception.error_dict["code"], "E_DEVICE_BUSY")

    def test_expired_lease_cannot_continue_and_requires_convergence(self) -> None:
        l1 = self.mgr.acquire(resource_group="bench_a", run_id="run_1", ttl_s=0.05)
        time.sleep(0.08)

        # Stale lease validation fails
        with self.assertRaises(HILRuntimeError) as ctx:
            self.mgr.validate(
                resource_group="bench_a",
                lease_id=l1["lease_id"],
                fencing_token=l1["fencing_token"],
            )
        self.assertEqual(ctx.exception.error_dict["code"], "E_DEVICE_LEASE_INVALID")

        # Without convergence callback, reassignment is refused
        with self.assertRaises(HILRuntimeError):
            self.mgr.acquire(resource_group="bench_a", run_id="run_2", ttl_s=60.0)

        # With convergence callback returning True, reassignment succeeds with HIGHER fencing token
        converged = []
        l2 = self.mgr.acquire(
            resource_group="bench_a",
            run_id="run_2",
            ttl_s=60.0,
            converged_callback=lambda prev: (converged.append(prev["lease_id"]) or True),
        )
        self.assertEqual(converged, [l1["lease_id"]])
        self.assertGreater(l2["fencing_token"], l1["fencing_token"])

        # Old fencing token rejected permanently
        with self.assertRaises(HILRuntimeError):
            self.mgr.validate(
                resource_group="bench_a",
                lease_id=l1["lease_id"],
                fencing_token=l1["fencing_token"],
            )


class TestOperationIdempotency(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.ledger = OperationLedger(self.root / "ops.sqlite3")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_duplicate_request_replays_without_re_execution(self) -> None:
        rec1, replay1 = self.ledger.begin(
            operation="flash",
            params={"port": "COM4", "sha256": "abc"},
            run_id="run_1",
            idempotency_key="idem_flash_1",
        )
        self.assertFalse(replay1)
        self.ledger.finish(rec1["operation_id"], state="SUCCEEDED", result={"ok": True, "flash_count": 1})

        # Exact same key + params -> replay!
        rec2, replay2 = self.ledger.begin(
            operation="flash",
            params={"port": "COM4", "sha256": "abc"},
            run_id="run_1",
            idempotency_key="idem_flash_1",
        )
        self.assertTrue(replay2)
        self.assertEqual(rec2["operation_id"], rec1["operation_id"])
        self.assertEqual(rec2["result"]["flash_count"], 1)

    def test_same_idempotency_key_different_params_rejected(self) -> None:
        self.ledger.begin(operation="flash", params={"sha256": "aaa"}, idempotency_key="idem_k")
        with self.assertRaises(HILRuntimeError) as ctx:
            self.ledger.begin(operation="flash", params={"sha256": "bbb"}, idempotency_key="idem_k")
        self.assertEqual(ctx.exception.error_dict["code"], "E_WORKSPACE_STATE_INVALID")

    def test_restart_marks_inflight_unknown(self) -> None:
        rec, _ = self.ledger.begin(operation="flash", params={"sha256": "abc"}, idempotency_key="idem_inflight")
        self.assertEqual(rec["state"], "RUNNING")
        changed = self.ledger.mark_inflight_unknown_on_startup()
        self.assertEqual(changed, 1)
        after = self.ledger.get(operation_id=rec["operation_id"])
        self.assertIsNotNone(after)
        self.assertEqual(after["state"], "UNKNOWN")

    def test_runtime_flash_deduplicates_real_exec_call(self) -> None:
        skills = self.root / "skills"
        for rel in wlb.SKILL_CLI_MAP.values():
            p = skills / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("# stub\n", encoding="utf-8")

        now = time.time()
        appr = Stage0Approval(
            approval_id="a1",
            run_id="r1",
            board_profile_id="bes_generic_default",
            granted_at=now - 10,
            expires_at=now + 3600,
            safety_confirmations={"pwron_reset_wiring": True, "ppk2_vsys_path": True, "download_debug_ready": True},
            allowed_gpio_pins={"D0"},
            allowed_com_ports={"COM4"},
        )
        rt = HardwareRuntime(
            skills_dir=skills,
            python_exe=sys.executable,
            workdir=self.root,
            staging_dir=self.root / "staging",
            state_dir=self.root / "state",
            approval=appr,
            require_approval=True,
        )
        up = rt.stage_firmware_bytes(b"FW_DATA", filename="app.bin")
        call_count = 0

        def fake_exec(skill: str, args: list[str], **_kw):
            nonlocal call_count
            call_count += 1
            return {"ok": True, "skill": skill, "args": args, "returncode": 0, "parsed": {"ok": True}}

        with mock.patch.object(rt, "_raw_exec_skill", side_effect=fake_exec):
            r1 = rt.flash_power_cycle(
                {"mode": "direct", "port": "COM4", "artifact_id": up["artifact_id"], "vdd_mv": 3800, "pwron_pin": "D0"},
                run_id="r1",
                idempotency_key="flash_once_key",
            )
            r2 = rt.flash_power_cycle(
                {"mode": "direct", "port": "COM4", "artifact_id": up["artifact_id"], "vdd_mv": 3800, "pwron_pin": "D0"},
                run_id="r1",
                idempotency_key="flash_once_key",
            )
        self.assertTrue(r1["ok"])
        self.assertTrue(r2["ok"])
        self.assertTrue(r2.get("replayed"))
        self.assertEqual(call_count, 1)  # Flashed ONLY ONCE!

    def test_http_timeout_returns_unknown_without_blind_retry(self) -> None:
        client = runner.BridgeClient("http://127.0.0.1:19999", "tok")
        with mock.patch("urllib.request.urlopen", side_effect=TimeoutError("timed out")) as m_open:
            res = client.flash_power_cycle({"mode": "direct", "port": "COM4", "bin_path": "a.bin"})
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "UNKNOWN")
        self.assertEqual(res["error"]["code"], "E_TRANSPORT_TIMEOUT")
        self.assertFalse(res["error"]["safe_to_retry"])
        self.assertEqual(m_open.call_count, 1)  # Strictly zero blind retries!


if __name__ == "__main__":
    unittest.main()
