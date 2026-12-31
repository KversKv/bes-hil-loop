# Protocol, Contracts & Runtime Architecture (`bes-hil-loop` v2.0)

Reference specification for the deterministic Python runtime (`scripts/hil_core/`).

---

## 1. Unified JSON Output Contract (P1-06, `schema_version: "2.0"`)

Every `bes_hil_runner.py` command emits ONLY machine-parseable UTF-8 JSON to `stdout` (diagnostics go to `stderr` or audit logs; tokens are redacted; raw Python tracebacks never pollute `stdout`).

```json
{
  "schema_version": "2.0",
  "ok": true,
  "run_id": "run_20261229_173000_ab12cd",
  "operation_id": "op_1a2b3c4d5e6f",
  "operation": "ppk2-capture",
  "status": "SUCCEEDED",
  "transport": "bridge",
  "duration_ms": 5421.3,
  "data": {},
  "quality": {},
  "safety": {},
  "warnings": [],
  "error": null,
  "artifacts": {}
}
```

Legacy top-level keys (`bridge`, `checks`, `upload`, `inspect_bin`, `flash`, `capture`, `analyze`, `pwron_boot`, `pwron_boot_warning`) remain preserved for backward compatibility.

### LLM Summary Output Mode (`--summary` / `BES_HIL_SUMMARY=1`)

Passing `--summary` (or setting `BES_HIL_SUMMARY=1`; override with `--full`) switches stdout to a flat, single-line compact summary JSON with zero `data`/`compat_fields` duplication and without large raw arrays (e.g., 200-bucket waveform profiles or 80-bucket window profiles). All full evidence files (`builds/`, `flash/`, `logs/`, `captures/`, `report.json`, `report.md`) are still persisted untouched to `<run_dir>`, and error payloads (`ok == false`) remain lossless.

### Stage-Level Composite Commands (`prepare`, `run-matrix`, `run-cycle`, `finalize`) & Steady-DC Evaluation (`--eval-mode steady_dc`)

- `prepare` runs `doctor -> init (+ optional sync-bridge) -> lease acquire -> [baseline] -> stage 1` in one call, halting early if `doctor` fails or `ch9114f_port_required: true`.
- `run-cycle` executes `[record-build] -> flash -> [boot-log] -> ppk2-capture -> [ppk2-windows] -> [evaluate]` in one invocation, stopping at the first failed step (`failed_step`) and persisting every sub-step artifact to `<run_dir>`.
- `run-matrix` executes N variants sequentially in one call (reusing `run-cycle` and auto-inheriting the run's active lease), saves the full matrix to `<run_dir>/matrix_*.json`, and returns a compact N-row comparison table (`rows`) under `--summary`.
- `finalize` runs `[manifest clean] -> manifest audit -> power off -> [GPIO Hi-Z] -> lease release (auto-inherited) -> stage progression -> 33-field report` in one call, always executing safe power-off and lease release even if manifest audit fails.
- `evaluate --eval-mode steady_dc` (also supported on `run-cycle` and `run-matrix`) validates constant-load/DC power workloads (WFI, Maxpower) by relaxing periodic cycle thresholds (`min_complete_cycles=0`, `target_period_ms=None`, `duration_s<=3.0`) while still enforcing boot confirmation, sampling quality, post-boot settle, anti-mock, clean build, and debug manifest gates.

When `ok == false`, `error` always contains:
- `code`, `category` (one of 14 categories), `message`, `retryable`, `safe_to_retry`, `max_retries`, `auto_recover_allowed`, `recommended_action`, `allow_firmware_change`, `possible_causes`, `required_evidence`, `stop_condition`, `details`.

---

## 2. Diagnostic Priority Chain & 14 Error Categories (P1-02)

Always diagnose strictly in this order before touching application code:

```text
TRANSPORT -> AUTH -> DEVICE -> POWER -> FLASH -> BOOT -> UART -> I2C -> CAPTURE -> MEASUREMENT -> FIRMWARE -> WORKSPACE -> SAFETY -> BUDGET
```

- Categories `TRANSPORT`, `AUTH`, `DEVICE`, `POWER`, `FLASH`, `BOOT`, `UART`, `I2C`, `CAPTURE`, `MEASUREMENT`, `SAFETY`, `BUDGET` have `allow_firmware_change: false` (except `BOOT_LOOP` with clear crash evidence).
- Only confirmed `FIRMWARE` build/acceptance failures permit autonomous firmware iteration within budget.

---

## 3. Persistent State Machine & Mandatory Gates (P0-01)

Per-run evidence directory (`<runs_dir>/<run_id>/`):
`run.json`, `state.json`, `approval.json`, `board_profile.json`, `workspace_baseline.json`, `capabilities.json`, `events.jsonl`, `debug_manifest.json`, `experiments.jsonl`, `builds/`, `firmware/`, `flash/`, `captures/`, `logs/`, `diagnostics/`, `patches/`, `report.json`, `report.md`.

Legal stage transitions:
- `STAGE_0_INTAKE` → `STAGE_1_PREPARE_AND_EDIT` (**Gate**: valid, unexpired Stage 0 approval with all 3 safety checks confirmed).
- `STAGE_1_PREPARE_AND_EDIT` → `STAGE_2_BUILD` → `STAGE_3_FLASH` → `STAGE_4_VERIFY_AND_ITERATE` (may loop back to Stage 1/2/3 within budget) → `STAGE_5_CLEANUP`.
- `STAGE_5_CLEANUP` → `STAGE_6_FINAL_ACCEPTANCE` (**Gate**: `debug_manifest.json` has 0 uncleaned entries and `verified_clean == true`).
- `STAGE_6_FINAL_ACCEPTANCE` → `COMPLETED` (**Gate**: `debug_manifest_clean`, `clean_build_verified`, `final_acceptance_passed`, `safe_shutdown_confirmed` all `true`).
- Any active stage may transition to `ABORTED` or `FAILED`.

On `resume`, the runtime NEVER trusts stale pre-interrupt hardware state: it runs live `doctor`, checks approval TTL, checks lease validity, inspects `UNKNOWN` operations, and marks `hardware_safety_outcome: "UNVERIFIED_AFTER_INTERRUPT"`.

---

## 4. Hardware Lease, Fencing Tokens & Idempotency (P0-03, P0-08)

- **Cross-Process Lease (`leases.sqlite3`)**: WAL + `BEGIN IMMEDIATE` transactions shared across LocalClient and Bridge. Each acquisition increments a monotonic `fencing_token`. Stale tasks with old tokens are rejected (`E_DEVICE_LEASE_INVALID`). Expired leases MUST complete safe hardware convergence before reassignment.
- **Operation Ledger (`operations.sqlite3`)**: Tracks `operation_id`, `idempotency_key`, `params_fingerprint` (SHA-256), and state (`PENDING | RUNNING | SUCCEEDED | FAILED | CANCELLED | UNKNOWN`).
  - Identical `idempotency_key` + identical parameters → returns existing result (zero duplicate flashes/pulses).
  - Identical `idempotency_key` + different parameters → rejected (`409 Conflict`).
  - Bridge/runtime restart transitions any in-flight `RUNNING`/`PENDING` entries to `UNKNOWN`.
  - HTTP timeouts on side-effecting calls return `status: "UNKNOWN"`, `safe_to_retry: false` — never auto-retried.

---

## 5. Security Policy & Hardened Bridge (P0-07, P1-08)

Both `LocalClient` and `win_lab_bridge.py` execute through `hil_core.HardwareRuntime`:
- Bridge binds strictly to `127.0.0.1`, uses constant-time `hmac.compare_digest` Bearer auth, never prints raw token to stdout/logs, enforces concurrency cap (`16`) and payload caps (`64 MB` upload / `2 MB` JSON).
- Strict allowlist on skill, subcommand, and CLI flags. Permanently blocked flags: `--dll`, `--tools-dir`, `--extra-arg`, `--w4`, `--u4`, `--allow-efuse-write`, `--confirm-otp`, `--confirm-erase`, `--out-dir`, `--results-dir`, `--script`.
- High-risk subcommands (`efuse-write`, `erase-chip`, `erase-sector`, `mem-write`, `cust-cmd`, `dld-cfg`, `raw`, `i2c-reg write/exec`, `bes-chip-debug reg-write`) are blocked unless explicitly dry-run or authorized.
- Firmware uploads receive an immutable `artifact_id` inside `staging_dir` (traversal/symlink/reparse-point blocked) and SHA-256 is re-computed immediately before flashing.

---

## 6. Physical Timing, Boot Status & Acceptance Contracts (P0-05, P0-06, P0-09)

- **Physical Timing Honesty**: Never fills requested `100 ms` into `pwron_physical_width_ms`. Labels every metric `MEASURED` (PPK2 verified digital channel), `COMMAND_ONLY` (host sleep timer), or `UNVERIFIED`.
- **Multi-Evidence Boot Statuses**: `BOOT_CONFIRMED`, `BOOT_SUSPECTED`, `BOOT_NOT_CONFIRMED`, `PMU_OFF_SUSPECTED`, `BOOT_LOOP`, `POWER_ABNORMAL`, `UNKNOWN`.
- **Acceptance Verdicts**: `PASS`, `FAIL`, `INCONCLUSIVE`, `INVALID_MEASUREMENT`, `ENVIRONMENT_ERROR`.
  - Mock/simulation data (`simulation: true`) always evaluates to `INVALID_MEASUREMENT` (`simulation_rejected: true`).
  - Sample gaps, placeholder hold overshoot, saturation, incomplete time window, or insufficient complete cycles produce `INVALID_MEASUREMENT` (not firmware `FAIL`).

---

## 7. Honest Hardware Capability Boundaries

| Capability | Current Status | Notes / Mitigation |
|---|---|---|
| CH9114F GPIO Hi-Z config readback | `SUPPORTED` | Reads CH9114F direction register (`input`); true PCB electrical impedance is `UNVERIFIED`. |
| CH9114F hardware-timed pulse | `UNSUPPORTED` | Uses Windows host `time.sleep()` (jitter sensitive); wire PWRON to PPK2 `D0-D7` for `MEASURED` pulse width. |
| PPK2 live current-limit hardware trip | `UNSUPPORTED` | `ppk2_cli.py` lacks continuous OCP trip; supervisor enforces max power-on duration & post-capture `POWER_ABNORMAL` detection. |
| PPK2 electrical VOUT OFF readback | `UNSUPPORTED` | `power --state off` is `COMMAND_ONLY`; failure reports `UNSAFE_UNKNOWN` + manual inspection required. |
| `dldtool.exe` independent flash readback verify | `UNSUPPORTED` | Relies on programmer-side burn status (`PROGRAMMING SUCCEEDED`) + runtime UART/version boot evidence. |
| Software watchdog on OS crash / USB unplug | Physical limit | PPK2 latches output state after serial close; software supervision cannot guarantee physical fail-safe on host power loss. |
