#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""P0-01, P0-04, P0-10 & P1-04 State Machine, Budget, Workspace Baseline & Manifest Tests."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

SKILL_SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
if str(SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SKILL_SCRIPTS))

from hil_core.errors import HILRuntimeError
from hil_core.policy import Stage0Approval
from hil_core.state_machine import BudgetTracker, RunContext
from hil_core.workspace import (
    DebugManifestManager,
    capture_workspace_baseline,
    generate_final_report,
    record_build_provenance,
)


def _valid_approval(run_id: str) -> Stage0Approval:
    now = time.time()
    return Stage0Approval(
        approval_id="appr_1",
        run_id=run_id,
        board_profile_id="bes_generic_default",
        granted_at=now - 5,
        expires_at=now + 3600,
        safety_confirmations={"pwron_reset_wiring": True, "ppk2_vsys_path": True, "download_debug_ready": True},
    )


class TestStateMachineAndBudgets(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.runs_root = Path(self.tmp.name) / "runs"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_illegal_transitions_and_gates_enforced(self) -> None:
        ctx = RunContext.create(self.runs_root, goal="Test low power sleep", run_id="run_sm_1")

        # Cannot jump from STAGE_0 directly to STAGE_6
        with self.assertRaises(HILRuntimeError):
            ctx.transition("STAGE_6_FINAL_ACCEPTANCE")

        # Cannot leave STAGE_0 without approval
        with self.assertRaises(HILRuntimeError) as e_appr:
            ctx.transition("STAGE_1_PREPARE_AND_EDIT")
        self.assertEqual(e_appr.exception.error_dict["code"], "E_AUTH_APPROVAL_REQUIRED")

        # Grant Stage 0 approval -> can proceed through stages
        ctx.save_approval(_valid_approval("run_sm_1"))
        ctx.transition("STAGE_1_PREPARE_AND_EDIT")
        ctx.transition("STAGE_2_BUILD")
        ctx.transition("STAGE_3_FLASH")
        ctx.transition("STAGE_4_VERIFY_AND_ITERATE")
        ctx.transition("STAGE_5_CLEANUP")

        # Add uncleaned debug instrumentation -> blocks STAGE_6!
        mgr = DebugManifestManager(ctx)
        entry = mgr.add_entry(file_path="noapp_main.cpp", kind="gpio", purpose="D0 wakeup marker")
        with self.assertRaises(HILRuntimeError) as e_dbg:
            ctx.transition("STAGE_6_FINAL_ACCEPTANCE")
        self.assertEqual(e_dbg.exception.error_dict["code"], "E_WORKSPACE_DIRTY_DEBUG")

        # Clean instrumentation -> STAGE_6 allowed
        mgr.mark_cleaned(entry["id"])
        ctx.transition("STAGE_6_FINAL_ACCEPTANCE")

        # Cannot COMPLETED without clean_build, final_acceptance, and safe_shutdown
        with self.assertRaises(HILRuntimeError):
            ctx.transition("COMPLETED")

        ctx.update_gate("clean_build_verified", True)
        ctx.update_gate("final_acceptance_passed", True)
        ctx.update_gate("safe_shutdown_confirmed", True)
        final_st = ctx.transition("COMPLETED")
        self.assertEqual(final_st["status"], "COMPLETED")
        self.assertEqual(final_st["task_outcome"], "PASS")

    def test_resume_verifies_real_state_never_trusts_stale(self) -> None:
        ctx = RunContext.create(self.runs_root, goal="Resume test", run_id="run_res_1")
        ctx.save_approval(_valid_approval("run_res_1"))
        ctx.set_lease({"lease_id": "lease_old", "fencing_token": 1})

        # Interrupted with an UNKNOWN op and missing lease -> cannot auto-resume!
        rec = ctx.prepare_resume(
            doctor_result={"ok": True},
            lease_status=[],
            pending_ops=[{"operation_id": "op_1", "state": "UNKNOWN"}],
        )
        self.assertFalse(rec["can_resume_automatically"])
        self.assertGreaterEqual(len(rec["issues"]), 2)
        self.assertEqual(ctx.read_state()["hardware_safety_outcome"], "UNVERIFIED_AFTER_INTERRUPT")

    def test_budget_exhaustion_and_convergence_halt(self) -> None:
        bt = BudgetTracker(
            limits={
                "max_flash_attempts": 2,
                "max_same_failure_count": 2,
                "max_no_improvement_iterations": 2,
                "max_modified_files": 2,
            }
        )
        bt.consume("flash_attempts")
        bt.consume("flash_attempts")
        with self.assertRaises(HILRuntimeError) as e_fl:
            bt.consume("flash_attempts")
        self.assertEqual(e_fl.exception.error_dict["code"], "E_BUDGET_EXHAUSTED")

        # Repeated identical failure
        bt.record_failure("FLASH", "E_FLASH_SYNC_TIMEOUT", "timeout")
        with self.assertRaises(HILRuntimeError):
            bt.record_failure("FLASH", "E_FLASH_SYNC_TIMEOUT", "timeout")

        # No improvement streak
        bt.record_iteration_metric(1.0, lower_is_better=True)
        bt.record_iteration_metric(1.0, lower_is_better=True)
        with self.assertRaises(HILRuntimeError):
            bt.record_iteration_metric(1.0, lower_is_better=True)

        # Duplicate diff hash
        bt2 = BudgetTracker()
        bt2.record_iteration_metric(2.0, diff_hash="deadbeef")
        with self.assertRaises(HILRuntimeError):
            bt2.record_iteration_metric(1.5, diff_hash="deadbeef")


class TestWorkspaceBaselineAndManifest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = self.root / "sdk_repo"
        self.repo.mkdir()
        self.runs_root = self.root / "runs"

        # Initialize tiny temporary git repo with a pre-existing user edit
        subprocess.run(["git", "init"], cwd=self.repo, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=self.repo, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "Dev"], cwd=self.repo, check=True, capture_output=True)
        (self.repo / "user_feature.c").write_text("int user_code = 1;\n", encoding="utf-8")
        (self.repo / "target.c").write_text("void main_loop(void) {}\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=self.repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=self.repo, check=True, capture_output=True)

        # User has pre-existing uncommitted edit BEFORE AI starts
        (self.repo / "user_feature.c").write_text("int user_code = 42; // USER_EXISTING\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_baseline_preserves_user_edits_and_verifies_debug_cleanup(self) -> None:
        ctx = RunContext.create(self.runs_root, goal="Preserve user code", run_id="run_ws_1")
        base = capture_workspace_baseline(self.repo, ctx)
        self.assertTrue(base["is_git_repo"])
        self.assertIn("user_feature.c", base["user_existing_hashes"])

        mgr = DebugManifestManager(ctx)
        # Add temporary debug code to target.c
        entry = mgr.add_entry(
            file_path="target.c",
            kind="gpio",
            purpose="Temp P1_0 debug marker",
            repo_dir=self.repo,
        )
        (self.repo / "target.c").write_text("void main_loop(void) { gpio_toggle(); }\n", encoding="utf-8")

        # Audit while dirty -> clean == False
        audit_dirty = mgr.audit_against_baseline(self.repo)
        self.assertFalse(audit_dirty["clean"])

        # Restore target.c (Stage 5 cleanup) WITHOUT touching user_feature.c!
        (self.repo / "target.c").write_text("void main_loop(void) {}\n", encoding="utf-8")
        mgr.mark_cleaned(entry["id"], repo_dir=self.repo, verify_hash_restored=True)

        audit_clean = mgr.audit_against_baseline(self.repo)
        self.assertTrue(audit_clean["clean"])
        self.assertEqual(len(audit_clean["user_existing_missing"]), 0)
        self.assertIn("USER_EXISTING", (self.repo / "user_feature.c").read_text(encoding="utf-8"))

        # Record build provenance & generate 33-field final report
        bin_f = self.root / "out.bin"
        bin_f.write_bytes(b"CLEAN_BINARY")
        bld = record_build_provenance(
            ctx,
            build_cmd="make -j T=noapp_test",
            returncode=0,
            bin_path=bin_f,
            repo_dir=self.repo,
            clean_build=True,
        )
        self.assertTrue(bld["ok"])
        rep = generate_final_report(ctx)
        self.assertTrue(Path(rep["report_json"]).is_file())
        self.assertTrue(Path(rep["report_md"]).is_file())
        self.assertEqual(rep["report"]["13_final_firmware_sha256"], bld["bin_sha256"])


if __name__ == "__main__":
    unittest.main()
