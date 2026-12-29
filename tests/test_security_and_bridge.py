#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""P0-07 & P1-08 Automated Security, Bridge Hardening & Local/Bridge Parity Tests.

Zero real hardware access — uses isolated temp directories, mock subprocesses,
and ephemeral loopback HTTP server.
"""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

SKILL_SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
if str(SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SKILL_SCRIPTS))

import bes_hil_runner as runner
import win_lab_bridge as wlb
from hil_core.board_profile import DEFAULT_BOARD_PROFILE, validate_board_profile
from hil_core.errors import HILRuntimeError
from hil_core.hardware_runtime import HardwareRuntime
from hil_core.policy import HardwarePolicyEngine, Stage0Approval, validate_safe_upload_filename


def _make_approval(run_id: str = "run_test", *, expired: bool = False, all_confirmed: bool = True) -> Stage0Approval:
    now = time.time()
    return Stage0Approval(
        approval_id="appr_test",
        run_id=run_id,
        board_profile_id="bes_generic_default",
        granted_at=now - 100,
        expires_at=(now - 10) if expired else (now + 3600),
        safety_confirmations={
            "pwron_reset_wiring": all_confirmed,
            "ppk2_vsys_path": all_confirmed,
            "download_debug_ready": all_confirmed,
        },
        allowed_vdd_min_mv=3300,
        allowed_vdd_max_mv=4200,
        allowed_gpio_pins={"D0"},
        allowed_com_ports={"COM4"},
        bound_ppk2_serial="PPK12345",
        bound_ch9114f_serial="CH999999",
    )


class TestPolicyAndSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.approval = _make_approval()
        self.policy = HardwarePolicyEngine(
            board_profile=DEFAULT_BOARD_PROFILE,
            approval=self.approval,
            require_approval=True,
            allowed_output_roots=[self.root / "Results"],
            allowed_firmware_roots=[self.root / "staging"],
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_unauthorized_operation_denied(self) -> None:
        pol_no_appr = HardwarePolicyEngine(board_profile=DEFAULT_BOARD_PROFILE, approval=None, require_approval=True)
        with self.assertRaises(HILRuntimeError) as ctx:
            pol_no_appr.validate_skill_command("ppk2-debug", ["power", "--mode", "source", "--vdd-mv", "3800", "--state", "on"])
        self.assertEqual(ctx.exception.error_dict["code"], "E_AUTH_APPROVAL_REQUIRED")

    def test_expired_approval_denied(self) -> None:
        pol_exp = HardwarePolicyEngine(
            board_profile=DEFAULT_BOARD_PROFILE,
            approval=_make_approval(expired=True),
            require_approval=True,
        )
        with self.assertRaises(HILRuntimeError) as ctx:
            pol_exp.check_approval("flash")
        self.assertEqual(ctx.exception.error_dict["code"], "E_AUTH_APPROVAL_REQUIRED")

    def test_voltage_out_of_range_denied(self) -> None:
        with self.assertRaises(HILRuntimeError) as ctx:
            self.policy.validate_skill_command("ppk2-debug", ["power", "--mode", "source", "--vdd-mv", "4900", "--state", "on"])
        self.assertEqual(ctx.exception.error_dict["code"], "E_AUTH_POLICY_DENIED")

        with self.assertRaises(HILRuntimeError):
            self.policy.validate_voltage(2500, "source")

    def test_unauthorized_gpio_pin_denied(self) -> None:
        # Only D0 is in approval.allowed_gpio_pins; D7 must be denied
        with self.assertRaises(HILRuntimeError) as ctx:
            self.policy.validate_skill_command("ch9114f-gpio", ["set", "D7", "high"])
        self.assertEqual(ctx.exception.error_dict["code"], "E_AUTH_POLICY_DENIED")

        # Release keep is also forbidden
        with self.assertRaises(HILRuntimeError):
            self.policy.validate_skill_command("ch9114f-gpio", ["pulse", "D0", "--active", "low", "--ms", "100", "--release", "keep"])

    def test_high_risk_and_arbitrary_cli_args_denied(self) -> None:
        # High-risk subcommands blocked by default
        for skill, argv in [
            ("bes-download", ["efuse-write", "--port", "COM4", "--page", "0", "--value", "0x1", "--confirm-otp"]),
            ("bes-download", ["erase-chip", "--port", "COM4", "--confirm-erase"]),
            ("bes-download", ["raw", "--", "4", "programmer1700.bin"]),
            ("bes-download", ["flash", "--port", "COM4", "fw.bin", "--addr", "0x28000000"]),
            ("bes-download", ["flash", "--port", "COM4", "fw.bin", "--w4", "0x40080000/1"]),
            ("i2c-reg", ["write", "--dev", "0x17", "--reg", "0x03", "--value", "0x1", "--width", "10"]),
            ("i2c-reg", ["exec", "--dev", "0x17", "--width", "10", "--script", "evil.txt"]),
            ("i2c-reg", ["read", "--dev", "0x17", "--reg", "0x00", "--width", "10", "--dll", "C:\\evil.dll"]),
            ("bes-chip-debug", ["reg-write", "--chip", "best1811", "--reg", "0x0003", "--field", "x", "--value", "1"]),
            ("ppk2-debug", ["capture", "--mode", "source", "--vdd-mv", "3800", "--out-dir", "C:\\Windows\\Temp"]),
            ("ppk2-debug", ["list", "--unknown-injected-flag", "123"]),
        ]:
            with self.subTest(skill=skill, argv=argv):
                with self.assertRaises(HILRuntimeError) as ctx:
                    self.policy.validate_skill_command(skill, argv)
                self.assertEqual(ctx.exception.error_dict["code"], "E_AUTH_POLICY_DENIED")

    def test_unconfirmed_com_port_denied(self) -> None:
        with self.assertRaises(HILRuntimeError) as ctx:
            self.policy.validate_com_port("COM5", purpose="log")
        self.assertEqual(ctx.exception.error_dict["code"], "E_UART_PORT_UNCONFIRMED")

    def test_device_identity_mismatch_denied(self) -> None:
        with self.assertRaises(HILRuntimeError) as ctx:
            self.policy.validate_device_identity(ppk2_serial="WRONG999")
        self.assertEqual(ctx.exception.error_dict["code"], "E_DEVICE_IDENTITY_MISMATCH")

        with self.assertRaises(HILRuntimeError) as ctx:
            self.policy.validate_device_identity(ch9114f_serial="OTHER_CH")
        self.assertEqual(ctx.exception.error_dict["code"], "E_DEVICE_IDENTITY_MISMATCH")

    def test_illegal_upload_filename_rejected(self) -> None:
        for bad in ("../evil.bin", "sub/evil.bin", "sub\\evil.bin", "..", "", "bad;name.bin"):
            with self.subTest(bad=bad):
                with self.assertRaises(HILRuntimeError):
                    validate_safe_upload_filename(bad)


class TestArtifactTamperAndBridgeParity(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.staging = self.root / "staging"
        self.skills = self.root / "skills"
        # Create dummy skill script stubs (never executed for real hardware)
        for rel in wlb.SKILL_CLI_MAP.values():
            p = self.skills / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("# stub\n", encoding="utf-8")

        self.token = "test_secret_token_987654321"
        self.runtime = HardwareRuntime(
            token=self.token,
            skills_dir=self.skills,
            python_exe=sys.executable,
            workdir=self.root,
            staging_dir=self.staging,
            state_dir=self.root / "state",
            approval=_make_approval(),
            require_approval=True,
        )
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), wlb.make_handler(self.runtime))
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.bridge_client = runner.BridgeClient(f"http://127.0.0.1:{self.port}", self.token)

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def test_bridge_auth_rejects_wrong_token(self) -> None:
        bad_client = runner.BridgeClient(f"http://127.0.0.1:{self.port}", "wrong_token")
        res = bad_client.health()
        self.assertFalse(res.get("ok"))
        self.assertEqual(res.get("http_status"), 401)
        self.assertEqual(res["error"]["code"], "E_AUTH_UNAUTHORIZED")

    def test_upload_then_tamper_rejected_before_flash(self) -> None:
        fw = self.root / "firmware.bin"
        fw.write_bytes(b"BES_FIRMWARE_V1_DATA")
        up = self.bridge_client.upload(fw)
        self.assertTrue(up["ok"])
        art_id = up["artifact_id"]
        staged_path = Path(up["path"])

        # Simulate post-upload tampering on disk!
        staged_path.write_bytes(b"TAMPERED_MALICIOUS_BYTES")

        res = self.bridge_client.flash_power_cycle(
            {"mode": "direct", "port": "COM4", "artifact_id": art_id, "vdd_mv": 3800, "pwron_pin": "D0"}
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"]["code"], "E_FLASH_INTEGRITY_MISMATCH")

    def test_local_and_bridge_enforce_identical_policy(self) -> None:
        # Both Bridge HTTP `/run` and direct HardwareRuntime (used by LocalClient) reject the same dangerous command
        dangerous = ["efuse-write", "--port", "COM4", "--page", "0", "--value", "0x1"]
        bridge_res = self.bridge_client.run("bes-download", dangerous)
        self.assertFalse(bridge_res["ok"])
        self.assertEqual(bridge_res["error"]["code"], "E_AUTH_POLICY_DENIED")

        with self.assertRaises(HILRuntimeError) as local_ctx:
            self.runtime.run_skill("bes-download", dangerous)
        self.assertEqual(local_ctx.exception.error_dict["code"], "E_AUTH_POLICY_DENIED")

        # Both also reject voltage > 4200 mV
        bridge_v = self.bridge_client.power_with_pwron({"mode": "source", "vdd_mv": 4800, "state": "on"})
        self.assertFalse(bridge_v["ok"])
        self.assertEqual(bridge_v["error"]["code"], "E_AUTH_POLICY_DENIED")
        with self.assertRaises(HILRuntimeError) as local_v:
            self.runtime.power_with_pwron({"mode": "source", "vdd_mv": 4800, "state": "on"})
        self.assertEqual(local_v.exception.error_dict["code"], "E_AUTH_POLICY_DENIED")

    def test_bridge_upload_path_traversal_rejected(self) -> None:
        fw = self.root / "fw.bin"
        fw.write_bytes(b"DATA")
        res = self.bridge_client.upload(fw, remote_name="../escape.bin")
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"]["code"], "E_AUTH_POLICY_DENIED")

    def test_bridge_lease_fencing_and_emergency_stop_over_http(self) -> None:
        self.runtime.require_lease = True
        acq = self.bridge_client.lease_acquire({"resource_group": "default_bench", "run_id": "run_http_1", "ttl_s": 60.0})
        self.assertTrue(acq["ok"])
        lease = acq["lease"]

        # Wrong fencing token over HTTP must be rejected
        bad = self.bridge_client.power_with_pwron(
            {"mode": "source", "vdd_mv": 3800, "state": "on"},
            run_id="run_http_1",
            lease_ctx={"resource_group": "default_bench", "lease_id": lease["lease_id"], "fencing_token": 99999},
        )
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["error"]["code"], "E_DEVICE_LEASE_INVALID")

        # Emergency stop over HTTP quarantines hardware and reports UNSAFE_UNKNOWN when stub CLI fails
        estop = self.bridge_client.emergency_stop(reason="http_estop_test", source="test")
        self.assertIn("safety", estop)
        self.assertEqual(estop["safety"]["safe_state"], "UNSAFE_UNKNOWN")
        self.assertTrue(estop["safety"]["manual_inspection_required"])

    def test_linux_refuses_local_transport_and_token_redacted(self) -> None:
        with mock.patch("platform.system", return_value="Linux"):
            with self.assertRaises(HILRuntimeError) as ctx:
                runner.LocalClient()
            self.assertEqual(ctx.exception.error_dict["code"], "E_TRANSPORT_PROTOCOL")

        from hil_core.envelope import redact_secrets
        leaked = {"token": "super_secret_tok", "msg": "Authorization: Bearer abcdef123456"}
        redacted = redact_secrets(leaked, ("super_secret_tok",))
        self.assertEqual(redacted["token"], "<REDACTED>")
        self.assertNotIn("abcdef123456", redacted["msg"])

    def test_standalone_env_decoupled_and_power_hold_allowed(self) -> None:
        # Even if workdir happens to contain a core/ppk2 directory, HardwareRuntime stays decoupled from external repos.
        (self.root / "core" / "ppk2").mkdir(parents=True, exist_ok=True)
        with mock.patch.dict("os.environ", {}, clear=True):
            env = self.runtime._build_env()
        self.assertNotIn("KK_LAB_ROOT", env)
        self.assertNotIn("PYTHONPATH", env)
        self.assertEqual(env["PYTHONIOENCODING"], "utf-8")
        self.assertEqual(env["PYTHONUTF8"], "1")

        # Bridge/Local shared policy allows persistent PPK2 power hold flags.
        self.runtime.policy.validate_skill_command(
            "ppk2-debug",
            ["power", "--mode", "source", "--vdd-mv", "3800", "--state", "on", "--hold", "--cycle-off-ms", "800"],
        )


if __name__ == "__main__":
    unittest.main()
