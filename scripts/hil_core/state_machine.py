#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Persistent Stage 0-6 Run Context, State Machine, Execution Budgets & Evidence Store (P0-01, P0-04, P1-05).

Stores run metadata atomically in `<runs_root>/<run_id>/`:
  - run.json, state.json, approval.json, board_profile.json, workspace_baseline.json,
    capabilities.json, events.jsonl, debug_manifest.json, experiments.jsonl,
    builds/, firmware/, flash/, captures/, logs/, diagnostics/, patches/,
    report.json, report.md
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .board_profile import DEFAULT_BOARD_PROFILE, validate_board_profile
from .envelope import redact_secrets
from .errors import HILRuntimeError
from .policy import Stage0Approval

STAGES: tuple[str, ...] = (
    "STAGE_0_INTAKE",
    "STAGE_1_PREPARE_AND_EDIT",
    "STAGE_2_BUILD",
    "STAGE_3_FLASH",
    "STAGE_4_VERIFY_AND_ITERATE",
    "STAGE_5_CLEANUP",
    "STAGE_6_FINAL_ACCEPTANCE",
    "COMPLETED",
    "ABORTED",
    "FAILED",
)

# Explicit legal stage transition table (P0-01)
ALLOWED_STAGE_TRANSITIONS: dict[str, frozenset[str]] = {
    "STAGE_0_INTAKE": frozenset(("STAGE_1_PREPARE_AND_EDIT", "ABORTED", "FAILED")),
    "STAGE_1_PREPARE_AND_EDIT": frozenset(("STAGE_2_BUILD", "STAGE_5_CLEANUP", "ABORTED", "FAILED")),
    "STAGE_2_BUILD": frozenset(("STAGE_3_FLASH", "STAGE_1_PREPARE_AND_EDIT", "ABORTED", "FAILED")),
    "STAGE_3_FLASH": frozenset(("STAGE_4_VERIFY_AND_ITERATE", "STAGE_1_PREPARE_AND_EDIT", "STAGE_2_BUILD", "ABORTED", "FAILED")),
    "STAGE_4_VERIFY_AND_ITERATE": frozenset(("STAGE_1_PREPARE_AND_EDIT", "STAGE_2_BUILD", "STAGE_3_FLASH", "STAGE_5_CLEANUP", "ABORTED", "FAILED")),
    "STAGE_5_CLEANUP": frozenset(("STAGE_6_FINAL_ACCEPTANCE", "STAGE_1_PREPARE_AND_EDIT", "ABORTED", "FAILED")),
    "STAGE_6_FINAL_ACCEPTANCE": frozenset(("COMPLETED", "STAGE_5_CLEANUP", "STAGE_1_PREPARE_AND_EDIT", "ABORTED", "FAILED")),
    "COMPLETED": frozenset(),
    "ABORTED": frozenset(),
    "FAILED": frozenset(),
}

DEFAULT_BUDGET: dict[str, Any] = {
    "max_total_runtime_s": 3600,
    "max_iterations": 6,
    "max_build_attempts": 10,
    "max_flash_attempts": 8,
    "max_capture_attempts": 15,
    "max_same_failure_count": 3,
    "max_no_improvement_iterations": 3,
    "max_power_on_s": 600,
    "max_modified_files": 12,
}

EVIDENCE_SUBDIRS: tuple[str, ...] = (
    "builds",
    "firmware",
    "flash",
    "captures",
    "logs",
    "diagnostics",
    "patches",
)

LATEST_RUN_DIRNAME = "latest"


def _rmtree_best_effort(path: Path) -> None:
    for attempt in range(4):
        try:
            if not path.exists():
                return
            shutil.rmtree(path)
            return
        except FileNotFoundError:
            return
        except OSError:
            if attempt >= 3:
                return
            time.sleep(0.05)


def atomic_write_json(path: Path, payload: Any) -> None:
    """Atomically write UTF-8 JSON via temp file + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{os.getpid()}.tmp"
    text = json.dumps(redact_secrets(payload), indent=2, ensure_ascii=False) + "\n"
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def append_jsonl(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(redact_secrets(record), ensure_ascii=False)
    with open(path, "a", encoding="utf-8") as f:
        f.write(line + "\n")


class BudgetTracker:
    """Deterministic budget & failure-convergence enforcer (P0-04)."""

    def __init__(self, limits: dict[str, Any] | None = None, state: dict[str, Any] | None = None) -> None:
        self.limits = dict(DEFAULT_BUDGET)
        if limits:
            for k, v in limits.items():
                if k in self.limits and v is not None:
                    self.limits[k] = v
        self.state: dict[str, Any] = state or {
            "started_at": time.time(),
            "iterations": 0,
            "build_attempts": 0,
            "flash_attempts": 0,
            "capture_attempts": 0,
            "power_on_s": 0.0,
            "modified_files": [],
            "consecutive_failures": {"signature": None, "count": 0},
            "no_improvement_streak": 0,
            "best_metric_value": None,
            "seen_diff_hashes": [],
            "retry_counts_by_category": {},
        }

    def check_runtime(self) -> None:
        elapsed = time.time() - float(self.state["started_at"])
        if elapsed > float(self.limits["max_total_runtime_s"]):
            raise HILRuntimeError(
                "E_BUDGET_EXHAUSTED",
                f"max_total_runtime_s exceeded ({elapsed:.1f}s > {self.limits['max_total_runtime_s']}s)",
                details={"elapsed_s": round(elapsed, 2), "limit_s": self.limits["max_total_runtime_s"]},
            )

    def consume(self, counter: str, amount: float = 1) -> None:
        self.check_runtime()
        mapping = {
            "iterations": "max_iterations",
            "build_attempts": "max_build_attempts",
            "flash_attempts": "max_flash_attempts",
            "capture_attempts": "max_capture_attempts",
            "power_on_s": "max_power_on_s",
        }
        if counter not in mapping:
            raise ValueError(f"Unknown budget counter: {counter}")
        limit_key = mapping[counter]
        new_val = self.state[counter] + amount
        if new_val > self.limits[limit_key]:
            raise HILRuntimeError(
                "E_BUDGET_EXHAUSTED",
                f"Budget '{limit_key}' exhausted ({new_val} > {self.limits[limit_key]}).",
                details={"counter": counter, "attempted": new_val, "limit": self.limits[limit_key]},
            )
        self.state[counter] = round(new_val, 3) if isinstance(new_val, float) else new_val

    def record_modified_files(self, files: list[str]) -> None:
        merged = sorted(set(self.state.get("modified_files", [])) | {str(f) for f in files})
        if len(merged) > int(self.limits["max_modified_files"]):
            raise HILRuntimeError(
                "E_BUDGET_EXHAUSTED",
                f"max_modified_files exceeded ({len(merged)} > {self.limits['max_modified_files']}).",
                details={"modified_files": merged, "limit": self.limits["max_modified_files"]},
            )
        self.state["modified_files"] = merged

    def record_failure(self, category: str, error_code: str, detail_sig: str = "") -> dict[str, Any]:
        sig = f"{category}:{error_code}:{hashlib.sha256(detail_sig.encode('utf-8')).hexdigest()[:8]}"
        cf = self.state["consecutive_failures"]
        if cf.get("signature") == sig:
            cf["count"] = int(cf.get("count", 0)) + 1
        else:
            cf["signature"] = sig
            cf["count"] = 1
        rc = self.state.setdefault("retry_counts_by_category", {})
        rc[category] = int(rc.get(category, 0)) + 1
        if cf["count"] >= int(self.limits["max_same_failure_count"]):
            raise HILRuntimeError(
                "E_BUDGET_EXHAUSTED",
                f"Identical failure repeated {cf['count']} times ({error_code}); halting autonomous loop.",
                details={"failure_signature": sig, "count": cf["count"], "limit": self.limits["max_same_failure_count"]},
            )
        return {"signature": sig, "consecutive_count": cf["count"]}

    def record_success(self) -> None:
        self.state["consecutive_failures"] = {"signature": None, "count": 0}

    def record_iteration_metric(
        self,
        metric_value: float,
        *,
        lower_is_better: bool = True,
        min_improvement_pct: float = 1.0,
        diff_hash: str | None = None,
    ) -> dict[str, Any]:
        """Detect repeated edits or lack of significant improvement across iterations."""
        if diff_hash:
            seen = self.state.setdefault("seen_diff_hashes", [])
            if diff_hash in seen:
                raise HILRuntimeError(
                    "E_BUDGET_EXHAUSTED",
                    f"Duplicate code modification detected (diff_hash={diff_hash[:12]}); halting cyclic edits.",
                    details={"diff_hash": diff_hash},
                )
            seen.append(diff_hash)

        best = self.state.get("best_metric_value")
        improved = False
        if best is None:
            improved = True
        else:
            if lower_is_better:
                improved = metric_value < best * (1.0 - min_improvement_pct / 100.0)
            else:
                improved = metric_value > best * (1.0 + min_improvement_pct / 100.0)

        if improved:
            self.state["best_metric_value"] = metric_value
            self.state["no_improvement_streak"] = 0
        else:
            self.state["no_improvement_streak"] = int(self.state.get("no_improvement_streak", 0)) + 1
            if self.state["no_improvement_streak"] >= int(self.limits["max_no_improvement_iterations"]):
                raise HILRuntimeError(
                    "E_BUDGET_EXHAUSTED",
                    f"No significant improvement for {self.state['no_improvement_streak']} consecutive iterations; halting.",
                    details={
                        "best_metric": best,
                        "latest_metric": metric_value,
                        "streak": self.state["no_improvement_streak"],
                        "limit": self.limits["max_no_improvement_iterations"],
                    },
                )
        return {
            "improved": improved,
            "best_metric_value": self.state["best_metric_value"],
            "no_improvement_streak": self.state["no_improvement_streak"],
        }

    def snapshot(self) -> dict[str, Any]:
        elapsed = round(time.time() - float(self.state["started_at"]), 2)
        return {
            "limits": dict(self.limits),
            "usage": {
                **self.state,
                "elapsed_runtime_s": elapsed,
            },
        }


class RunContext:
    """Persistent Stage 0-6 state machine & run-level evidence manager."""

    def __init__(self, run_dir: Path, *, run_id: str | None = None) -> None:
        self.run_dir = Path(run_dir).resolve()
        self.run_file = self.run_dir / "run.json"
        self.state_file = self.run_dir / "state.json"
        self.approval_file = self.run_dir / "approval.json"
        self.profile_file = self.run_dir / "board_profile.json"
        self.baseline_file = self.run_dir / "workspace_baseline.json"
        self.capabilities_file = self.run_dir / "capabilities.json"
        self.events_file = self.run_dir / "events.jsonl"
        self.manifest_file = self.run_dir / "debug_manifest.json"
        self.experiments_file = self.run_dir / "experiments.jsonl"
        self.report_json_file = self.run_dir / "report.json"
        self.report_md_file = self.run_dir / "report.md"
        resolved_id = run_id
        if not resolved_id:
            for meta_file in (self.state_file, self.run_file):
                if meta_file.is_file():
                    try:
                        data = json.loads(meta_file.read_text(encoding="utf-8"))
                        if isinstance(data, dict) and data.get("run_id"):
                            resolved_id = str(data["run_id"])
                            break
                    except (OSError, json.JSONDecodeError):
                        pass
        self.run_id = resolved_id or self.run_dir.name

    @classmethod
    def create(
        cls,
        runs_root: Path,
        *,
        goal: str,
        topology: str = "auto",
        board_profile: dict[str, Any] | None = None,
        budget_limits: dict[str, Any] | None = None,
        baseline_mode: str = "skip",
        run_id: str | None = None,
        approval: Stage0Approval | None = None,
    ) -> "RunContext":
        rid = run_id or f"run_{time.strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
        root = Path(runs_root).resolve()
        root.mkdir(parents=True, exist_ok=True)
        run_dir = root / LATEST_RUN_DIRNAME
        if (run_dir / "state.json").is_file():
            try:
                prev = json.loads((run_dir / "state.json").read_text(encoding="utf-8"))
                if isinstance(prev, dict) and prev.get("run_id") == rid:
                    raise HILRuntimeError("E_WORKSPACE_STATE_INVALID", f"Run directory already exists: {run_dir}")
            except (OSError, json.JSONDecodeError):
                pass
        # Full-replacement run store: clear previous latest/ and any legacy run_* dirs
        for stale in list(root.iterdir()):
            if stale.is_dir():
                _rmtree_best_effort(stale)
        run_dir.mkdir(parents=True, exist_ok=True)
        for sub in EVIDENCE_SUBDIRS:
            (run_dir / sub).mkdir(parents=True, exist_ok=True)

        ctx = cls(run_dir, run_id=rid)
        profile = validate_board_profile(board_profile or DEFAULT_BOARD_PROFILE)
        budget = BudgetTracker(limits=budget_limits)

        now = time.time()
        run_meta = {
            "run_id": rid,
            "goal": goal,
            "topology": topology,
            "baseline_mode": baseline_mode,
            "created_at": now,
            "board_profile_id": profile["profile_id"],
        }
        state = {
            "run_id": rid,
            "stage": "STAGE_0_INTAKE",
            "step": "initialized",
            "status": "ACTIVE",
            "updated_at": now,
            "current_iteration_id": None,
            "lease": None,
            "gates": {
                "stage0_approved": False,
                "doctor_passed": False,
                "workspace_baseline_captured": False,
                "debug_manifest_clean": True,
                "clean_build_verified": False,
                "final_acceptance_passed": False,
                "safe_shutdown_confirmed": False,
            },
            "evidence_chain": {
                "iterations": [],
                "builds": [],
                "artifacts": [],
                "flashes": [],
                "captures": [],
                "acceptances": [],
            },
            "budget": budget.snapshot(),
            "last_fault": None,
            "recovery_history": [],
            "final_safety": {},
            "task_outcome": "IN_PROGRESS",
            "hardware_safety_outcome": "NOT_ENERGIZED",
        }
        atomic_write_json(ctx.run_file, run_meta)
        atomic_write_json(ctx.profile_file, profile)
        atomic_write_json(ctx.manifest_file, {"run_id": rid, "entries": [], "verified_clean": True})
        if approval is not None:
            atomic_write_json(ctx.approval_file, approval.to_dict())
            state["gates"]["stage0_approved"] = approval.all_three_safety_confirmed() and not approval.is_expired()
        atomic_write_json(ctx.state_file, state)
        ctx.log_event("run_created", {"goal": goal, "topology": topology, "baseline_mode": baseline_mode})
        return ctx

    @classmethod
    def load(cls, runs_root: Path, run_id: str) -> "RunContext":
        root = Path(runs_root).resolve()
        latest_dir = root / LATEST_RUN_DIRNAME
        latest_state = latest_dir / "state.json"
        if latest_state.is_file():
            try:
                data = json.loads(latest_state.read_text(encoding="utf-8"))
                if isinstance(data, dict) and data.get("run_id") == run_id:
                    return cls(latest_dir, run_id=run_id)
            except (OSError, json.JSONDecodeError):
                pass
        legacy_dir = root / run_id
        if (legacy_dir / "state.json").is_file():
            return cls(legacy_dir, run_id=run_id)
        raise HILRuntimeError("E_WORKSPACE_STATE_INVALID", f"Run not found: {run_id}")

    def read_state(self) -> dict[str, Any]:
        return json.loads(self.state_file.read_text(encoding="utf-8"))

    def write_state(self, state: dict[str, Any]) -> None:
        state["updated_at"] = time.time()
        atomic_write_json(self.state_file, state)

    def read_run_meta(self) -> dict[str, Any]:
        return json.loads(self.run_file.read_text(encoding="utf-8"))

    def read_board_profile(self) -> dict[str, Any]:
        return json.loads(self.profile_file.read_text(encoding="utf-8"))

    def read_approval(self) -> Stage0Approval | None:
        if not self.approval_file.is_file():
            return None
        return Stage0Approval.from_dict(json.loads(self.approval_file.read_text(encoding="utf-8")))

    def save_approval(self, approval: Stage0Approval) -> dict[str, Any]:
        if approval.run_id != self.run_id:
            raise HILRuntimeError("E_AUTH_APPROVAL_REQUIRED", "Approval run_id does not match current run")
        atomic_write_json(self.approval_file, approval.to_dict())
        st = self.read_state()
        st["gates"]["stage0_approved"] = approval.all_three_safety_confirmed() and not approval.is_expired()
        self.write_state(st)
        self.log_event("approval_saved", {"approval_id": approval.approval_id, "approved": st["gates"]["stage0_approved"]})
        return st

    def budget(self) -> BudgetTracker:
        st = self.read_state()
        b = st["budget"]
        return BudgetTracker(limits=b["limits"], state=b["usage"])

    def save_budget(self, tracker: BudgetTracker) -> None:
        st = self.read_state()
        st["budget"] = tracker.snapshot()
        self.write_state(st)

    def record_budget_usage(self, counter: str, amount: float = 1) -> dict[str, Any]:
        """Increment a persistent budget counter without retroactively failing completed hardware ops."""
        st = self.read_state()
        usage = st["budget"]["usage"]
        limits = st["budget"]["limits"]
        mapping = {
            "iterations": "max_iterations",
            "build_attempts": "max_build_attempts",
            "flash_attempts": "max_flash_attempts",
            "capture_attempts": "max_capture_attempts",
            "power_on_s": "max_power_on_s",
        }
        if counter not in mapping:
            raise ValueError(f"Unknown budget counter: {counter}")
        new_val = usage.get(counter, 0) + amount
        usage[counter] = round(new_val, 3) if isinstance(new_val, float) else new_val
        usage["elapsed_runtime_s"] = round(time.time() - float(usage.get("started_at", time.time())), 2)
        self.write_state(st)
        lim = limits.get(mapping[counter])
        return {"counter": counter, "value": usage[counter], "limit": lim, "exceeded": bool(lim is not None and usage[counter] > lim)}

    def log_event(self, event_type: str, payload: dict[str, Any]) -> None:
        append_jsonl(
            self.events_file,
            {"ts": time.time(), "run_id": self.run_id, "event": event_type, "payload": payload},
        )

    def log_experiment(self, entry: dict[str, Any]) -> None:
        append_jsonl(
            self.experiments_file,
            {"ts": time.time(), "run_id": self.run_id, **entry},
        )

    def record_evidence(self, bucket: str, item: dict[str, Any]) -> None:
        st = self.read_state()
        chain = st["evidence_chain"]
        if bucket not in chain:
            raise ValueError(f"Unknown evidence bucket: {bucket}")
        chain[bucket].append({"ts": time.time(), **item})
        self.write_state(st)

    def update_gate(self, gate: str, value: bool) -> dict[str, Any]:
        st = self.read_state()
        st["gates"][gate] = bool(value)
        self.write_state(st)
        self.log_event("gate_updated", {"gate": gate, "value": bool(value)})
        return st

    def set_lease(self, lease_info: dict[str, Any] | None) -> None:
        st = self.read_state()
        st["lease"] = lease_info
        self.write_state(st)

    def update_safety_state(
        self,
        *,
        vsys_state: str | None = None,
        gpio_state: str | None = None,
        lease_released: bool | None = None,
        hardware_safety_outcome: str | None = None,
        safe_shutdown_confirmed: bool | None = None,
    ) -> dict[str, Any]:
        st = self.read_state()
        fs = dict(st.get("final_safety") or {})
        if vsys_state is not None:
            fs["vsys_state"] = vsys_state
        if gpio_state is not None:
            fs["gpio_state"] = gpio_state
        if lease_released is not None:
            fs["lease_released"] = lease_released
        st["final_safety"] = fs
        if hardware_safety_outcome is not None:
            st["hardware_safety_outcome"] = hardware_safety_outcome
        if safe_shutdown_confirmed is not None:
            st["gates"]["safe_shutdown_confirmed"] = bool(safe_shutdown_confirmed)
        self.write_state(st)
        self.log_event(
            "safety_state_updated",
            {
                "final_safety": fs,
                "hardware_safety_outcome": st.get("hardware_safety_outcome"),
                "safe_shutdown_confirmed": st["gates"].get("safe_shutdown_confirmed"),
            },
        )
        return st

    def transition(self, target_stage: str, *, step: str = "", force_terminal: bool = False) -> dict[str, Any]:
        """Enforce legal stage transitions and mandatory stage gates (P0-01)."""
        if target_stage not in STAGES:
            raise HILRuntimeError("E_WORKSPACE_STATE_INVALID", f"Unknown stage: {target_stage}")
        st = self.read_state()
        cur = st["stage"]

        if not force_terminal and target_stage not in ALLOWED_STAGE_TRANSITIONS.get(cur, frozenset()):
            raise HILRuntimeError(
                "E_WORKSPACE_STATE_INVALID",
                f"Illegal stage transition: {cur} -> {target_stage}",
                details={"current_stage": cur, "target_stage": target_stage, "allowed": sorted(ALLOWED_STAGE_TRANSITIONS.get(cur, ()))},
            )

        gates = st["gates"]
        # Mandatory Gate 1: Leaving Stage 0 requires Stage 0 approval
        if cur == "STAGE_0_INTAKE" and target_stage == "STAGE_1_PREPARE_AND_EDIT":
            appr = self.read_approval()
            if appr is None or not appr.all_three_safety_confirmed() or appr.is_expired():
                raise HILRuntimeError(
                    "E_AUTH_APPROVAL_REQUIRED",
                    "Cannot leave STAGE_0_INTAKE without valid, unexpired Stage 0 approval & all 3 safety confirmations.",
                    details={"gates": gates},
                )
            gates["stage0_approved"] = True

        # Mandatory Gate 2: Entering Stage 6 requires clean debug manifest (Stage 5 cleanup verified!)
        if target_stage == "STAGE_6_FINAL_ACCEPTANCE":
            manifest = json.loads(self.manifest_file.read_text(encoding="utf-8"))
            uncleaned = [e for e in manifest.get("entries", []) if not e.get("cleaned")]
            if uncleaned or not manifest.get("verified_clean", False):
                raise HILRuntimeError(
                    "E_WORKSPACE_DIRTY_DEBUG",
                    f"Cannot enter STAGE_6_FINAL_ACCEPTANCE: {len(uncleaned)} debug instrumentation entries remain uncleaned.",
                    details={"uncleaned_ids": [e.get("id") for e in uncleaned]},
                )
            gates["debug_manifest_clean"] = True

        # Mandatory Gate 3: Entering COMPLETED requires clean build, final acceptance PASS, and safe shutdown!
        if target_stage == "COMPLETED":
            missing = [
                g
                for g in ("debug_manifest_clean", "clean_build_verified", "final_acceptance_passed", "safe_shutdown_confirmed")
                if not gates.get(g)
            ]
            if missing:
                raise HILRuntimeError(
                    "E_WORKSPACE_STATE_INVALID",
                    f"Cannot mark run COMPLETED; unmet mandatory gates: {missing}",
                    details={"missing_gates": missing, "gates": gates},
                )
            st["status"] = "COMPLETED"
            st["task_outcome"] = "PASS"

        if target_stage == "ABORTED":
            st["status"] = "ABORTED"
            st["task_outcome"] = "ABORTED"
        elif target_stage == "FAILED":
            st["status"] = "FAILED"
            st["task_outcome"] = "FAIL"

        st["stage"] = target_stage
        st["step"] = step or target_stage.lower()
        self.write_state(st)
        self.log_event("stage_transition", {"from": cur, "to": target_stage, "step": st["step"]})
        return st

    def prepare_resume(
        self,
        *,
        doctor_result: dict[str, Any],
        lease_status: list[dict[str, Any]],
        pending_ops: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Re-verify real device identity, approval TTL, lease state, and pending operations on resume (P0-01).

        Never blindly trusts stale hardware status persisted before interruption.
        """
        st = self.read_state()
        appr = self.read_approval()
        issues: list[str] = []

        if appr is None:
            issues.append("Stage 0 approval missing")
        elif appr.is_expired():
            issues.append(f"Stage 0 approval '{appr.approval_id}' expired at {appr.expires_at}")

        if not doctor_result.get("ok"):
            issues.append("Live hardware doctor check failed on resume")

        unknown_ops = [op for op in pending_ops if op.get("state") in ("RUNNING", "PENDING", "UNKNOWN")]
        if unknown_ops:
            issues.append(
                f"{len(unknown_ops)} unfinished/UNKNOWN operation(s) found; verify physical hardware state before retrying."
            )

        # Check whether prior lease is still valid or expired/quarantined
        cur_lease = st.get("lease")
        lease_valid = False
        if cur_lease:
            for item in lease_status:
                if (
                    item.get("lease_id") == cur_lease.get("lease_id")
                    and item.get("state") == "ACTIVE"
                    and not item.get("expired")
                ):
                    lease_valid = True
                    break
        if not lease_valid:
            issues.append("Previous hardware lease is not active; re-acquire lease after safe convergence check.")

        rec = {
            "ts": time.time(),
            "stage": st["stage"],
            "doctor_ok": bool(doctor_result.get("ok")),
            "lease_valid": lease_valid,
            "unknown_ops_count": len(unknown_ops),
            "issues": issues,
            "can_resume_automatically": len(issues) == 0,
        }
        st["recovery_history"].append(rec)
        # Never trust stale power/safe state from before interruption
        st["hardware_safety_outcome"] = "UNVERIFIED_AFTER_INTERRUPT"
        self.write_state(st)
        self.log_event("resume_checked", rec)
        return rec

    def abort(self, reason: str, *, safety_outcome: str = "UNVERIFIED") -> dict[str, Any]:
        st = self.read_state()
        st["last_fault"] = {"code": "USER_ABORT", "reason": reason, "ts": time.time()}
        st["hardware_safety_outcome"] = safety_outcome
        self.write_state(st)
        return self.transition("ABORTED", step=f"aborted:{reason}", force_terminal=True)

    @staticmethod
    def check_disk_space_mb(path: Path) -> float:
        usage = shutil.disk_usage(str(path))
        return round(usage.free / (1024 * 1024), 2)
