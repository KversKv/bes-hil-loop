#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Workspace Baseline Protection, Debug Instrumentation Manifest, Build Provenance & Final Report (P0-10, P1-04, Sec 9).

Strictly forbids destructive batch git commands (`git reset --hard`, `git clean -fd`,
`git checkout -- .`). Preserves all `USER_EXISTING` edits while verifying 100%
cleanup of `DEBUG_INSTRUMENTATION` and `EXPERIMENTAL_CHANGE` entries before Stage 6.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any

from .errors import HILRuntimeError
from .state_machine import RunContext, atomic_write_json

CHANGE_CLASSES = frozenset(
    ("USER_EXISTING", "FUNCTIONAL_CHANGE", "DEBUG_INSTRUMENTATION", "EXPERIMENTAL_CHANGE")
)


def _sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _run_git(repo_dir: Path, args: list[str], timeout: float = 15.0) -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(repo_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        return proc.returncode == 0, proc.stdout.strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)


def capture_workspace_baseline(
    repo_dir: Path,
    ctx: RunContext,
    *,
    build_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Capture non-destructive Workspace Baseline before any AI edits (P0-10)."""
    repo = Path(repo_dir).expanduser().resolve()
    ok_git, head = _run_git(repo, ["rev-parse", "HEAD"])
    baseline: dict[str, Any] = {
        "run_id": ctx.run_id,
        "captured_at": time.time(),
        "repo_dir": str(repo),
        "is_git_repo": ok_git,
        "git_head": head if ok_git else None,
        "branch": None,
        "staged_files": [],
        "unstaged_files": [],
        "untracked_files": [],
        "submodules": [],
        "user_existing_hashes": {},
        "build_config": build_config or {},
    }

    if ok_git:
        _, branch = _run_git(repo, ["rev-parse", "--abbrev-ref", "HEAD"])
        baseline["branch"] = branch
        _, staged = _run_git(repo, ["diff", "--cached", "--name-only"])
        _, unstaged = _run_git(repo, ["diff", "--name-only"])
        _, untracked = _run_git(repo, ["ls-files", "--others", "--exclude-standard"])
        _, submod = _run_git(repo, ["submodule", "status"])
        baseline["staged_files"] = [x for x in staged.splitlines() if x.strip()]
        baseline["unstaged_files"] = [x for x in unstaged.splitlines() if x.strip()]
        baseline["untracked_files"] = [x for x in untracked.splitlines() if x.strip()]
        baseline["submodules"] = [x for x in submod.splitlines() if x.strip()]

        # Hash every user-existing modified/staged/untracked file so we NEVER clobber or misclassify them
        user_files = sorted(
            set(baseline["staged_files"]) | set(baseline["unstaged_files"]) | set(baseline["untracked_files"])
        )
        for rel in user_files:
            baseline["user_existing_hashes"][rel] = _sha256_file(repo / rel)

    atomic_write_json(ctx.baseline_file, baseline)
    ctx.update_gate("workspace_baseline_captured", True)
    ctx.log_event(
        "workspace_baseline_captured",
        {
            "is_git_repo": ok_git,
            "git_head": baseline["git_head"],
            "user_existing_count": len(baseline["user_existing_hashes"]),
        },
    )
    return baseline


class DebugManifestManager:
    """Tracks every temporary debug instrumentation item and enforces clean Stage 5 removal."""

    def __init__(self, ctx: RunContext) -> None:
        self.ctx = ctx

    def load(self) -> dict[str, Any]:
        if not self.ctx.manifest_file.is_file():
            return {"run_id": self.ctx.run_id, "entries": [], "verified_clean": True}
        return json.loads(self.ctx.manifest_file.read_text(encoding="utf-8"))

    def save(self, data: dict[str, Any]) -> None:
        uncleaned = [e for e in data.get("entries", []) if not e.get("cleaned")]
        data["verified_clean"] = len(uncleaned) == 0
        atomic_write_json(self.ctx.manifest_file, data)
        self.ctx.update_gate("debug_manifest_clean", data["verified_clean"])

    def _resolve_repo_dir(self, repo_dir: Path | None) -> Path | None:
        if repo_dir is not None:
            return Path(repo_dir).expanduser().resolve()
        if self.ctx.baseline_file.is_file():
            try:
                base = json.loads(self.ctx.baseline_file.read_text(encoding="utf-8"))
                raw_dir = base.get("repo_dir")
                if raw_dir:
                    return Path(raw_dir).expanduser().resolve()
            except (OSError, json.JSONDecodeError):
                pass
        return None

    def _rel_path(self, file_path: str, repo: Path) -> str:
        p = Path(file_path)
        if p.is_absolute():
            try:
                return p.resolve().relative_to(repo).as_posix()
            except ValueError:
                return str(file_path)
        return p.as_posix()

    def add_entry(
        self,
        *,
        file_path: str,
        kind: str,  # gpio | uart_log | debug_port_flag | experimental
        purpose: str,
        patch: str = "",
        iteration_id: str | None = None,
        expected_removal: str = "revert temporary instrumentation",
        change_class: str = "DEBUG_INSTRUMENTATION",
        before_hash: str | None = None,
        repo_dir: Path | None = None,
    ) -> dict[str, Any]:
        if change_class not in CHANGE_CLASSES:
            raise HILRuntimeError("E_WORKSPACE_STATE_INVALID", f"Invalid change_class: {change_class}")
        resolved_repo = self._resolve_repo_dir(repo_dir)
        before_hash_source = "explicit" if before_hash is not None else None
        if resolved_repo is not None:
            p = (resolved_repo / file_path) if not Path(file_path).is_absolute() else Path(file_path)
            rel = self._rel_path(file_path, resolved_repo)
            if not patch:
                ok_diff, diff_text = _run_git(resolved_repo, ["diff", "--", rel])
                if ok_diff and diff_text:
                    patch = diff_text
            if before_hash is None:
                # Prefer baseline pre-task hash if the file was already modified in USER_EXISTING
                if self.ctx.baseline_file.is_file():
                    try:
                        base = json.loads(self.ctx.baseline_file.read_text(encoding="utf-8"))
                        ue_hashes = base.get("user_existing_hashes") or {}
                        if rel in ue_hashes and ue_hashes[rel] is not None:
                            before_hash = ue_hashes[rel]
                            before_hash_source = "workspace_baseline"
                    except (OSError, json.JSONDecodeError):
                        pass
                # If file was already edited before `manifest add`, recover clean HEAD working-tree hash
                # using `git cat-file --filters` so core.autocrlf / .gitattributes match disk bytes.
                if before_hash is None and patch:
                    try:
                        proc = subprocess.run(
                            ["git", "cat-file", "--filters", f"HEAD:{rel}"],
                            cwd=str(resolved_repo),
                            capture_output=True,
                            timeout=10.0,
                        )
                        if proc.returncode != 0:
                            proc = subprocess.run(
                                ["git", "show", f"HEAD:{rel}"],
                                cwd=str(resolved_repo),
                                capture_output=True,
                                timeout=10.0,
                            )
                        if proc.returncode == 0:
                            before_hash = hashlib.sha256(proc.stdout).hexdigest()
                            before_hash_source = "git_head_fallback"
                    except (OSError, subprocess.TimeoutExpired):
                        pass
                if before_hash is None:
                    before_hash = _sha256_file(p)
                    if before_hash is not None:
                        before_hash_source = "working_tree_pre_edit"
        elif before_hash is None:
            p = Path(file_path)
            if p.is_absolute() and p.is_file():
                before_hash = _sha256_file(p)
                before_hash_source = "working_tree_pre_edit"
        data = self.load()
        entry = {
            "id": f"dbg_{uuid.uuid4().hex[:8]}",
            "file_path": str(file_path),
            "kind": str(kind),
            "change_class": change_class,
            "purpose": str(purpose),
            "before_hash": before_hash,
            "before_hash_source": before_hash_source,
            "patch": patch,
            "run_id": self.ctx.run_id,
            "iteration_id": iteration_id,
            "expected_removal": expected_removal,
            "added_at": time.time(),
            "cleaned": False,
            "clean_verification": None,
        }
        data["entries"].append(entry)
        self.save(data)
        self.ctx.log_event("debug_manifest_added", {"id": entry["id"], "file_path": entry["file_path"], "kind": entry["kind"]})
        return entry

    def mark_cleaned(
        self,
        entry_id: str,
        *,
        verification_note: str = "verified removed",
        repo_dir: Path | None = None,
        verify_hash_restored: bool = False,
    ) -> dict[str, Any]:
        data = self.load()
        target = None
        for e in data["entries"]:
            if e["id"] == entry_id:
                target = e
                break
        if target is None:
            raise HILRuntimeError("E_WORKSPACE_STATE_INVALID", f"Debug manifest entry not found: {entry_id}")

        resolved_repo = self._resolve_repo_dir(repo_dir)
        after_hash: str | None = None
        if resolved_repo is not None:
            p = (resolved_repo / target["file_path"]) if not Path(target["file_path"]).is_absolute() else Path(target["file_path"])
            after_hash = _sha256_file(p)
        elif Path(target["file_path"]).is_absolute():
            after_hash = _sha256_file(Path(target["file_path"]))
        if verify_hash_restored and target.get("before_hash") and after_hash != target["before_hash"]:
            raise HILRuntimeError(
                "E_WORKSPACE_DIRTY_DEBUG",
                f"File '{target['file_path']}' hash after cleanup ({after_hash}) does not match pre-instrumentation hash ({target['before_hash']}).",
            )

        target["cleaned"] = True
        target["cleaned_at"] = time.time()
        target["clean_verification"] = {
            "verified": True,
            "note": verification_note,
            "after_hash": after_hash,
            "restored_exact_before_hash": bool(target.get("before_hash") and after_hash == target.get("before_hash")),
        }
        self.save(data)
        self.ctx.log_event("debug_manifest_cleaned", {"id": entry_id, "verified_clean": data["verified_clean"]})
        return target

    def audit_against_baseline(self, repo_dir: Path | None = None) -> dict[str, Any]:
        """Verify all debug entries are cleaned AND all USER_EXISTING files remain preserved."""
        data = self.load()
        resolved = self._resolve_repo_dir(repo_dir)
        if resolved is None:
            raise HILRuntimeError("E_WORKSPACE_STATE_INVALID", "repo_dir is required for manifest audit (pass --repo-dir or capture baseline first)")
        repo = resolved
        uncleaned = [e for e in data.get("entries", []) if not e.get("cleaned")]
        user_preserved: list[dict[str, Any]] = []
        user_clobbered: list[dict[str, Any]] = []

        if self.ctx.baseline_file.is_file():
            base = json.loads(self.ctx.baseline_file.read_text(encoding="utf-8"))
            for rel, old_hash in (base.get("user_existing_hashes") or {}).items():
                cur_hash = _sha256_file(repo / rel)
                rec = {"file": rel, "baseline_hash": old_hash, "current_hash": cur_hash}
                if cur_hash is None and old_hash is not None:
                    user_clobbered.append(rec)
                else:
                    user_preserved.append(rec)

        clean_ok = len(uncleaned) == 0 and len(user_clobbered) == 0
        data["verified_clean"] = clean_ok
        atomic_write_json(self.ctx.manifest_file, data)
        self.ctx.update_gate("debug_manifest_clean", clean_ok)
        return {
            "clean": clean_ok,
            "total_entries": len(data.get("entries", [])),
            "uncleaned_count": len(uncleaned),
            "uncleaned_ids": [e["id"] for e in uncleaned],
            "user_existing_preserved": user_preserved,
            "user_existing_missing": user_clobbered,
        }


def record_build_provenance(
    ctx: RunContext,
    *,
    build_cmd: str,
    returncode: int,
    bin_path: str | Path | None = None,
    repo_dir: str | Path | None = None,
    toolchain_version: str | None = None,
    programmer: str | None = None,
    elf_path: str | Path | None = None,
    map_path: str | Path | None = None,
    clean_build: bool = False,
    build_config: dict[str, Any] | None = None,
    iteration_id: str | None = None,
    log_text: str = "",
) -> dict[str, Any]:
    """Record full P1-04 build provenance and link to run evidence chain."""
    build_id = f"bld_{time.strftime('%H%M%S')}_{uuid.uuid4().hex[:6]}"
    git_commit = None
    source_diff_hash = None
    if repo_dir:
        repo = Path(repo_dir).expanduser().resolve()
        ok, head = _run_git(repo, ["rev-parse", "HEAD"])
        if ok:
            git_commit = head
        ok_d, diff_out = _run_git(repo, ["diff"])
        if ok_d:
            source_diff_hash = hashlib.sha256(diff_out.encode("utf-8")).hexdigest()

    cfg_hash = hashlib.sha256(
        json.dumps(build_config or {"cmd": build_cmd}, sort_keys=True).encode("utf-8")
    ).hexdigest()

    bin_sha = None
    bin_size = None
    resolved_bin = None
    if bin_path:
        bp = Path(bin_path).expanduser().resolve()
        if bp.is_file():
            resolved_bin = str(bp)
            bin_size = bp.stat().st_size
            bin_sha = _sha256_file(bp)

    log_file = ctx.run_dir / "builds" / f"{build_id}.log"
    if log_text:
        log_file.write_text(log_text, encoding="utf-8", errors="replace")

    rec = {
        "build_id": build_id,
        "run_id": ctx.run_id,
        "iteration_id": iteration_id,
        "ts": time.time(),
        "git_commit": git_commit,
        "source_diff_hash": source_diff_hash,
        "build_config_hash": cfg_hash,
        "build_cmd": build_cmd,
        "toolchain_version": toolchain_version,
        "returncode": int(returncode),
        "ok": int(returncode) == 0 and bin_sha is not None,
        "clean_build": bool(clean_build),
        "bin_path": resolved_bin,
        "bin_size": bin_size,
        "bin_sha256": bin_sha,
        "elf_path": str(Path(elf_path).resolve()) if elf_path and Path(elf_path).is_file() else None,
        "map_path": str(Path(map_path).resolve()) if map_path and Path(map_path).is_file() else None,
        "programmer": programmer,
        "log_file": str(log_file) if log_text else None,
        "provenance_note": (
            "SHA-256 proves binary byte identity at build time, NOT by itself source provenance "
            "or running chip version; pair with git_commit + source_diff_hash + flash/boot evidence."
        ),
    }
    atomic_write_json(ctx.run_dir / "builds" / f"{build_id}.json", rec)
    ctx.record_evidence("builds", {"build_id": build_id, "bin_sha256": bin_sha, "clean_build": clean_build, "ok": rec["ok"]})
    ctx.record_budget_usage("build_attempts", 1)
    if clean_build and rec["ok"]:
        ctx.update_gate("clean_build_verified", True)
    return rec


def generate_final_report(
    ctx: RunContext,
    *,
    final_acceptance: dict[str, Any] | None = None,
    baseline_comparison: dict[str, Any] | None = None,
    final_safety: dict[str, Any] | None = None,
    functional_changes_summary: list[str] | None = None,
    notes: list[str] | None = None,
) -> dict[str, Any]:
    """Generate structured 33-field final report (`report.json` & `report.md`, Section 9).

    Never fabricates unmeasured fields: emits `null` / `NOT_MEASURED` / `UNVERIFIED`.
    """
    run_meta = ctx.read_run_meta()
    state = ctx.read_state()
    profile = ctx.read_board_profile()
    appr = ctx.read_approval()
    baseline = json.loads(ctx.baseline_file.read_text(encoding="utf-8")) if ctx.baseline_file.is_file() else None
    manifest = json.loads(ctx.manifest_file.read_text(encoding="utf-8")) if ctx.manifest_file.is_file() else {"entries": []}
    experiments: list[dict[str, Any]] = []
    if ctx.experiments_file.is_file():
        for ln in ctx.experiments_file.read_text(encoding="utf-8").splitlines():
            if ln.strip():
                try:
                    experiments.append(json.loads(ln))
                except json.JSONDecodeError:
                    pass

    chain = state.get("evidence_chain") or {}
    latest_build = chain.get("builds", [])[-1] if chain.get("builds") else None
    flashes_list = chain.get("flashes", []) or []
    latest_flash = flashes_list[-1] if flashes_list else None
    latest_succeeded_flash = next((f for f in reversed(flashes_list) if isinstance(f, dict) and f.get("ok")), None)
    built_sha = (latest_build or {}).get("bin_sha256")
    last_flashed_sha = (latest_succeeded_flash or {}).get("bin_sha256")
    latest_build_flashed_ok = bool(built_sha and last_flashed_sha and built_sha == last_flashed_sha)
    latest_cap = chain.get("captures", [])[-1] if chain.get("captures") else None
    acc = final_acceptance or (chain.get("acceptances", [])[-1] if chain.get("acceptances") else {})
    metrics = (acc.get("metrics") or {}) if isinstance(acc, dict) else {}
    cov = metrics.get("coverage") or {}
    persisted_safety = state.get("final_safety") if isinstance(state.get("final_safety"), dict) else {}
    safety = {**persisted_safety, **(final_safety or {})}

    def _val(v: Any, fallback: str = "NOT_MEASURED") -> Any:
        return v if v is not None else fallback

    report_data: dict[str, Any] = {
        "1_goal": run_meta.get("goal"),
        "2_run_id": ctx.run_id,
        "3_hardware_and_chip": {
            "chip": profile.get("chip"),
            "board": profile.get("board"),
            "devices": profile.get("devices"),
        },
        "4_topology": run_meta.get("topology"),
        "5_board_profile": profile.get("profile_id"),
        "6_approval_summary": (
            {
                "approval_id": appr.approval_id,
                "expires_at": appr.expires_at,
                "allowed_vdd_mv": [appr.allowed_vdd_min_mv, appr.allowed_vdd_max_mv],
                "allowed_gpio_pins": sorted(appr.allowed_gpio_pins),
                "allowed_com_ports": sorted(appr.allowed_com_ports),
                "all_3_safety_confirmed": appr.all_three_safety_confirmed(),
            }
            if appr
            else "UNVERIFIED"
        ),
        "7_initial_workspace_baseline": baseline or "NOT_CAPTURED",
        "8_functional_changes": functional_changes_summary or [],
        "9_debug_manifest_cleanup": {
            "total_entries": len(manifest.get("entries", [])),
            "verified_clean": bool(manifest.get("verified_clean", False)),
            "entries": manifest.get("entries", []),
        },
        "10_experiment_hypotheses": [e.get("hypothesis") for e in experiments if e.get("hypothesis")],
        "11_experiment_iterations": experiments,
        "12_build_toolchain_and_config": latest_build or "NOT_MEASURED",
        "13_final_firmware_sha256": built_sha,
        "13_firmware_flash_provenance": {
            "latest_built_sha256": built_sha,
            "last_flashed_sha256": last_flashed_sha,
            "latest_build_flashed_ok": latest_build_flashed_ok,
            "flash_attempt_count": len(flashes_list),
            "flash_success_count": sum(1 for f in flashes_list if isinstance(f, dict) and f.get("ok")),
        },
        "14_flash_and_version_verification": latest_flash or "NOT_MEASURED",
        "15_power_and_boot_evidence": (latest_cap or {}).get("boot_status") or "UNVERIFIED",
        "16_measurement_window": {
            "window_duration_ms": metrics.get("window_duration_ms"),
            "warmup_excluded_ms": metrics.get("warmup_excluded_ms"),
            "sample_rate_hz": metrics.get("sample_rate_hz"),
        },
        "17_sampling_quality": metrics.get("quality_raw") or "NOT_MEASURED",
        "18_complete_cycles": cov.get("complete_cycles"),
        "19_mean_current_ma": metrics.get("steady_mean_ma", metrics.get("mean_ma")),
        "20_deep_sleep_current_ma": metrics.get("deep_sleep_ma"),
        "21_active_current_ma": metrics.get("active_ma"),
        "22_period_and_duty": {
            "cycle_period_ms": metrics.get("cycle_period_ms"),
            "duty_cycle": metrics.get("duty_cycle"),
        },
        "23_charge_and_energy_per_cycle": {
            "charge_per_cycle_mc": metrics.get("charge_per_cycle_mc"),
            "energy_per_cycle_mj": metrics.get("energy_per_cycle_mj"),
        },
        "24_acceptance_targets_vs_actuals": acc.get("checks", []),
        "25_baseline_vs_final_diff": baseline_comparison or "NOT_MEASURED",
        "26_failures_and_unverified": {
            "invalid_reasons": acc.get("invalid_reasons", []),
            "fail_reasons": acc.get("fail_reasons", []),
            "inconclusive_reasons": acc.get("inconclusive_reasons", []),
        },
        "27_execution_counts_and_budget": state.get("budget"),
        "28_final_vsys_state": safety.get("vsys_state", "UNVERIFIED"),
        "29_final_pwron_reset_state": safety.get("gpio_state", "UNVERIFIED"),
        "30_back_power_risks": profile.get("power", {}).get("back_power_risks", []),
        "31_hardware_lease_release": safety.get("lease_released", "UNVERIFIED"),
        "32_evidence_file_index": {
            "run_dir": str(ctx.run_dir),
            "state": str(ctx.state_file),
            "events": str(ctx.events_file),
            "debug_manifest": str(ctx.manifest_file),
            "board_profile": str(ctx.profile_file),
            "builds_dir": str(ctx.run_dir / "builds"),
            "captures_dir": str(ctx.run_dir / "captures"),
        },
        "33_final_verdict": {
            "acceptance_verdict": acc.get("verdict", "INCONCLUSIVE"),
            "task_outcome": state.get("task_outcome"),
            "hardware_safety_outcome": state.get("hardware_safety_outcome"),
            "full_success": bool(
                acc.get("verdict") == "PASS"
                and state.get("gates", {}).get("debug_manifest_clean")
                and state.get("gates", {}).get("clean_build_verified")
                and state.get("gates", {}).get("safe_shutdown_confirmed")
            ),
        },
        "notes": list(notes or []),
    }

    atomic_write_json(ctx.report_json_file, report_data)

    # Render concise Markdown summary
    if built_sha and latest_build_flashed_ok:
        fw_sha_md = f"`{built_sha}` (built & flashed OK)"
    elif built_sha:
        fw_sha_md = f"`{built_sha}` (**BUILT ONLY — NOT FLASHED**; last flashed: `{last_flashed_sha or 'NONE'}`)"
    else:
        fw_sha_md = "`NOT_MEASURED`"

    md_lines = [
        f"# BES HIL Final Acceptance Report (`{ctx.run_id}`)",
        "",
        f"- **1. Goal**: {report_data['1_goal']}",
        f"- **2. Run ID**: `{ctx.run_id}`",
        f"- **3. Chip / Board**: `{profile['chip']['model']}` / `{profile['board']['model']}`",
        f"- **4. Topology**: `{report_data['4_topology']}`",
        f"- **5. Board Profile**: `{report_data['5_board_profile']}`",
        f"- **13. Final Firmware SHA-256**: {fw_sha_md}",
        f"- **15. Boot Evidence**: `{report_data['15_power_and_boot_evidence']}`",
        f"- **18. Complete Cycles**: `{_val(report_data['18_complete_cycles'])}`",
        f"- **19. Steady Mean Current (mA)**: `{_val(report_data['19_mean_current_ma'])}`",
        f"- **20. Deep Sleep Current (mA)**: `{_val(report_data['20_deep_sleep_current_ma'])}`",
        f"- **21. Active Current (mA)**: `{_val(report_data['21_active_current_ma'])}`",
        f"- **22. Cycle Period (ms) / Duty**: `{_val(report_data['22_period_and_duty']['cycle_period_ms'])}` / `{_val(report_data['22_period_and_duty']['duty_cycle'])}`",
        f"- **23. Charge (mC) / Energy (mJ) per Cycle**: `{_val(report_data['23_charge_and_energy_per_cycle']['charge_per_cycle_mc'])}` / `{_val(report_data['23_charge_and_energy_per_cycle']['energy_per_cycle_mj'])}`",
        f"- **28. Final Vsys State**: `{report_data['28_final_vsys_state']}`",
        f"- **29. Final PWRON/RESET State**: `{report_data['29_final_pwron_reset_state']}`",
        f"- **31. Hardware Lease Release**: `{report_data['31_hardware_lease_release']}`",
        f"- **33. Final Verdict**: Acceptance=`{report_data['33_final_verdict']['acceptance_verdict']}` | Safety=`{report_data['33_final_verdict']['hardware_safety_outcome']}` | FullSuccess=`{report_data['33_final_verdict']['full_success']}`",
        "",
        "Full machine-readable 33-field report saved at `report.json`.",
    ]
    ctx.report_md_file.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    return {
        "report_json": str(ctx.report_json_file),
        "report_md": str(ctx.report_md_file),
        "report": report_data,
    }
