---
name: bes-hil-loop
description: >-
  End-to-end BES (Bestechnic) chip Hardware-in-the-Loop (HIL) development,
  flashing, and power/logic verification orchestrator. Integrates firmware code
  changes & SDK builds with `ch9114f-gpio` (PWRON/RESET control), `bes-download`
  (UART/USB flashing & serial-peek), `ppk2-debug` (100 kS/s current waveform &
  D0-D7 logic verification + Vsys power control), and `bes-chip-debug`/`i2c-reg`
  (I2C register/PMU/GPIO triage). Enforces one-shot pre-flight intake (zero
  mid-run interruptions within approved boundaries), supports Local Windows +
  Samba, Remote Linux + Hardened Bridge Tunnel, and Mock simulation transports,
  enforces hardware leases, idempotency, budgets, debug manifest cleanup, and
  clean-build PPK II acceptance verification.
  Triggers: BES HIL, BES全链路, 联合调试, 烧录测流, 功耗闭环, 改码烧录验证,
  bes-hil-loop, PPK2验收, 休眠唤醒测试, 频率台阶电流.
metadata:
  author: KversK
  version: "2.0.0"
---

# BES Hardware-in-the-Loop Autonomous Engineering System (`bes-hil-loop` v2.0)

Reliable, deterministic, safe, recoverable, and auditable AI HIL closed-loop system for BES SoCs.

## Core Responsibility Split

| Layer | Owns |
|---|---|
| **AI Agent** | Understand requirements, read SDK, analyze code, implement features, form hypotheses, interpret waveforms/logs, choose next debug step |
| **Deterministic Python Runtime (`scripts/bes_hil_runner.py` + `scripts/hil_core/`)** | Parameter validation, Stage 0 approval & TTL, cross-process Hardware Lease + fencing tokens, Stage 0–6 state machine gates, execution budgets & stuck-loop convergence, operation idempotency, SHA-256 artifact integrity, subprocess timeout & preemptive `emergency-stop`, measurement quality & acceptance contracts, workspace baseline & debug manifest verification, unified UTF-8 JSON output |

**Zero Mid-Run Interrupts Within Approved Boundaries**: Once Stage 0 parameters, Board Profile, budgets, and all 3 hardware safety confirmations are bound, Stages 1–6 execute autonomously within those boundaries. Operations exceeding approved bounds, exhausting budgets, or encountering `UNSAFE_UNKNOWN` halt safely and report immediately.

## Hardware Stack & Transports

All 5 sibling hardware skills live on Windows (`.agents/skills/` or `.claude/skills/`): `ch9114f-gpio`, `bes-download`, `ppk2-debug`, `bes-chip-debug`, `i2c-reg` (all self-contained with zero external repo dependency). **Never run Windows `.exe`/`.dll` on Linux.**

`scripts/bes_hil_runner.py` is the single unified entry (`--transport auto|local|bridge|mock`):
1. **Local Windows + Samba (`--transport local`, auto on Windows)**: Direct in-process execution via `hil_core.HardwareRuntime` (same policy, lease, SHA-256, and idempotency logic as Bridge — zero tunnel).
2. **Remote Linux + Hardened Windows Lab Bridge (`--transport bridge`, auto on Linux/macOS)**: Includes **Windows VDI + Samba + VS Code Remote-SSH + Claude Code**. Talks over SSH `RemoteForward` (`127.0.0.1:<PORT>`) with constant-time Bearer token auth, strict CLI allowlist, and SHA-256 `/upload`.
3. **Controlled Simulation (`--transport mock --mock-scenario <name>`)**: 16 fault-injection scenarios. Every Mock response carries `"simulation": true` and is **strictly rejected** for real acceptance `PASS`.

## Non-Negotiable Hardware & Safety Invariants

1. **Vsys ON ≠ Chip Booted, Ramp-Hold Support & Default `100 ms` `PWRON`**:
   - On standard BES EVBs (e.g., 3.8 V `source` default), energizing `Vsys` puts the chip in PMU-OFF (`~1–5 µA`). `ppk2-capture --mode source` power-cycles `Vsys`, so pass `--pwron-pin <PIN> --pwron-active <high|low> --pwron-ms 100` (and `--boot-mode vsys-pwron-hold` for boards requiring `PWRON` asserted *during* the `Vsys` ramp; if `vsys-pwron` fails BootROM sync, switch to `vsys-pwron-hold`).
   - Keep `PWRON` at the board-confirmed boot width (default `100 ms`, released to `hiz`); longer pulses can trigger post-boot PWRKEY callbacks or forced shutdown.
   - **VDI Serial-Port Passthrough (`串口穿透`) CH9114F Fallback**: When VDI forwards COM ports via serial redirection (stripping USB VID/PID), `doctor` / `ch9114f-gpio list` returns `ch9114f_port_required: true` (`count == 0`). **Immediately ask the user to specify the CH9114F COM port** (listing visible COM ports from `doctor`) and pass `--ch9114f-port <COMx>` (or set `BES_HIL_CH9114F_PORT` / Board Profile `devices.gpio.port`).
2. **Boot-Log First (`boot-log`) & Multi-Evidence Boot Verification**:
   - Before debugging waveforms or timing, establish **DUT running + cold-boot log visible** using atomic `bes_hil_runner.py boot-log` (runs `serial-peek` + `Vsys` + `PWRON` inside `_hw_lock`, solving Bridge lock deadlock).
   - Never judge "app not running" solely from low current amplitude (e.g., `<100 µA` controlled sleep or 32K clock busy-wait still proves app is running); conversely, flat `~1–5 µA` with zero boot evidence triggers `PMU_OFF_SUSPECTED` (check `PWRON` first).
3. **Never Guess COM Ports, Never Sweep Baud Rates, Enforce `DEBUG_PORT` Consistency**:
   - Only access Stage 0 confirmed `DL_COM` / `LOG_COM`. Across BES chips, `DEBUG_PORT=1` (with no conflicting `UART1_IOMUX_INDEX`) routes logs through `DL_COM`.
   - If confirmed `LOG_COM` + atomic `boot-log` captures 0 bytes, **do NOT blindly sweep COM ports or baud rates (921600/1M/2M)** — pivot immediately to `DEBUG_PORT`, `--boot-mode vsys-pwron-hold`, clock source/UART init, or `bes-chip-debug detect`.
4. **Hardware-Side Policy & High-Risk Operation Lock**:
   - Both Local and Bridge enforce the exact same allowlist: eFuse/OTP write, `erase-chip`, `raw`, custom flash addresses, arbitrary I2C/PMU writes, unauthorized GPIO pins, out-of-range voltages, `--dll`, and path traversal are blocked by default.
   - Firmware is staged with an `artifact_id` and re-hashed (SHA-256) immediately before flashing.
5. **No Blind Timeout Retries & Honest Safety Reporting**:
   - Side-effecting remote operations (`flash`, `power`, `ppk2-capture`) never auto-retry on HTTP timeout; query `op-status` and verify hardware state first.
   - Software watchdog / `emergency-stop` is **not** a physical fail-safe. PPK2 CLI cannot electrically read back `VOUT` (`COMMAND_ONLY`); if power-off or Hi-Z release fails, the runtime reports `UNSAFE_UNKNOWN` and demands physical inspection.
6. **Protect User Workspace (`USER_EXISTING` ≠ Verified!) & Clean Stage 6 Acceptance**:
   - Capture `baseline` before editing; never run `git reset --hard`, `git clean -fd`, or `git checkout -- .`. **Note**: `USER_EXISTING` edits in the workspace are protected from deletion, **NOT proven hardware-verified** — include them in root-cause checks!
   - Stage 6 is gated on 100% cleaned `debug_manifest.json`, verified clean build, real (non-mock) clean measurement, and final safe shutdown (`Vsys OFF` + GPIO `hiz` + lease release).

## Field Debugging & Attribution Discipline (Avoid 20-Round Loops)

1. **Waveform Anti-Aliasing & Batch Slicing**: Never conclude "no periodic pulses" from a full-trace sparkline (startup inrush flattens narrow bursts). Always zoom steady-state windows in **one batch call** via `ppk2-windows --windows "step24=...,step48=...,sleep=..."` (runs in-process inside Bridge/Local in `< 0.1 s` instead of 10+ separate `ppk2-window` calls), avoid trusting coarse `50–100 ms` buckets for narrow (`~10 ms`) steps, and measure period across **`>= 3` steady-state pulses**.
2. **One-Shot Steady-State Capture Sizing**: Never waste 2–3 trial captures (`5 s` → `6 s` → `9 s`). Size `--duration` in one shot to cover cold-boot overhead + desired steady-state cycles (e.g., `--duration 9.0` or `--steady-cycles 5 --target-period-ms 1000` for 5 cycles @ 1 s; `evaluate` and `analysis.py` automatically skip the cold-boot plateau when `steady_state_start_ms: "auto"` / `auto_skip_cold_boot: true`).
3. **Evidence-Based Attribution**: Once SHA-256 changes and `dldtool` succeeds (`returncode == 0`, no `PROGRAMMING FAILED`), do **not** assume "flash didn't take" — find which variable changes behavior (or check boot-log marker).
4. **No Software Multipliers for Hardware Clock Faults**: Normal uncalibrated RC32K drift is `~2–4%`. If measured timing deviates by `> 10%` or orders of magnitude (`2x–40x`), **never** apply software delay multiplier hacks — inspect clock source, calibration, CMU dividers, and `hwtimer` init directly.
5. **Decisive Experiments Over Guess-and-Flash**: Each compile-flash-capture iteration costs ~1 min+; design every edit to **cleanly split two competing hypotheses** rather than testing vague tweaks.

## Stage 0–6 Closed-Loop Workflow & Mandatory Gates

```text
Stage 0: One-Shot Intake + Board Profile + Budgets + 3 Safety Confirmations (`init --confirm-all-safety`)
   ↓ [Gate: stage0_approved & unexpired TTL]
Stage 1: Non-invasive `doctor`/`capabilities` + `lease acquire` + `baseline` + Optional A/B Baseline + Code Edit + `manifest add`
   ↓
Stage 2: Compile on Linux (local or SSH) + Record Build Provenance (commit, diff hash, config hash, BIN SHA-256)
   ↓
Stage 3: Staged Upload (`artifact_id`) + Pre-Flash SHA-256 Verify + Controlled Flash (`flash --idempotency-key ...`) + Boot Evidence
   ↓
Stage 4: Atomic `ppk2-capture` (with `--pwron-pin` in `source` mode) + Multi-Evidence Boot Check + Measurement Quality + Fault Triage
   ↺ [Autonomous iteration within Budget & Convergence limits; stop if environment/measurement invalid]
Stage 5: Remove ONLY task-introduced `DEBUG_INSTRUMENTATION`/`EXPERIMENTAL_CHANGE` + `manifest clean` + `manifest audit` (preserve `USER_EXISTING`)
   ↓ [Gate: debug_manifest_clean == true]
Stage 6: Clean Rebuild + Re-Flash + Multi-Cycle Acceptance (`evaluate`) + `power --state off` / Hi-Z + `lease release` + `report` (33 fields)
```

## Unified Runner CLI Quick Reference

```bash
RUNNER=~/.claude/skills/bes-hil-loop/scripts/bes_hil_runner.py

# Lifecycle, Safety & Environment
python3 $RUNNER init --goal "<goal>" --board-profile templates/board_profile.bes1700_evb.json --confirm-all-safety
python3 $RUNNER doctor --include-i2c
python3 $RUNNER capabilities
python3 $RUNNER lease acquire --run-id <RUN_ID> --ttl-s 600
python3 $RUNNER baseline --run-id <RUN_ID> --repo-dir <SDK_DIR>
python3 $RUNNER status --run-id <RUN_ID>
python3 $RUNNER resume --run-id <RUN_ID>
python3 $RUNNER emergency-stop --reason "abnormal current"

# Hardware Loop (same commands for Local Windows/Samba, Remote Bridge, and Mock!)
python3 $RUNNER flash out/<T>/<T>.bin --port COM4 --vdd-mv 3800 --mode vsys-pwron \
  --pwron-pin D0 --pwron-active high --pwron-ms 100 --idempotency-key flash-iter1
python3 $RUNNER boot-log --port COM4 --baud 921600 --duration 4.0 --vdd-mv 3800 \
  --boot-mode vsys-pwron --pwron-pin D0 --pwron-active high --pwron-ms 100
python3 $RUNNER ppk2-capture --mode source --vdd-mv 3800 --power-on-after-ms 50 \
  --duration 9.0 --keep-power --unverified-logic --analyze-buckets 200 \
  --boot-mode vsys-pwron --pwron-pin D0 --pwron-active high --pwron-ms 100
# Or auto-size duration for N steady-state cycles: --steady-cycles 5 --target-period-ms 1000
python3 $RUNNER ppk2-windows --windows "step24=3962:3972,step48=3972:3982,step96=3982:3992,sleep=4100:4900"
python3 $RUNNER ppk2-window --start-ms 1000 --end-ms 1040
python3 $RUNNER serial-peek --port COM4 --baud 921600 --duration 3.5
python3 $RUNNER op-status --idempotency-key flash-iter1
python3 $RUNNER power --mode source --vdd-mv 3800 --state off

# Cleanup, Acceptance & Final Report
python3 $RUNNER manifest audit --run-id <RUN_ID> --repo-dir <SDK_DIR>
python3 $RUNNER evaluate capture_result.json --board-profile templates/board_profile.bes1700_evb.json
python3 $RUNNER report --run-id <RUN_ID>
python3 $RUNNER lease release --lease-id <LEASE_ID> --fencing-token <TOKEN>
```

## Stop & Escalation Conditions

Halt autonomous execution, execute safe shutdown, and report immediately when:
- Any budget or convergence limit triggers (`E_BUDGET_EXHAUSTED`: runtime, iterations, build/flash/capture attempts, repeated identical failure, no-improvement streak, duplicate diff, max power-on, max modified files).
- Required hardware action exceeds Stage 0 authorization or Board Profile limits (`E_AUTH_APPROVAL_REQUIRED`, `E_AUTH_POLICY_DENIED`).
- `POWER_ABNORMAL` or `UNSAFE_UNKNOWN` occurs (trigger `emergency-stop` and request manual physical inspection).
- Side-effecting operation state is `UNKNOWN` after transport timeout/restart and cannot be verified on hardware.
- Repeated `INVALID_MEASUREMENT` / `ENVIRONMENT_ERROR` (never blame or edit firmware on bad measurement data).

## Progressive-Disclosure References (Load On Demand)

- **Cross-host setup (Windows VDI + Samba + VS Code Remote-SSH + Claude Code 6-point checklist) & hardware recipes**: [references/cross_host_and_recipes.md](./references/cross_host_and_recipes.md)
- **Stage 0 one-shot intake, Debug Manifest & 33-field Final Acceptance Report templates**: [references/intake_and_report_templates.md](./references/intake_and_report_templates.md)
- **JSON v2.0 contract, 14 error categories, state machine gates, leases, idempotency, measurement/acceptance contracts & capability boundaries**: [references/protocol_and_contracts.md](./references/protocol_and_contracts.md)
- **BES field troubleshooting knowledge base (symptoms, root causes, evidence, exceptions)**: [references/troubleshooting/bes_knowledge_base.md](./references/troubleshooting/bes_knowledge_base.md)
- **Reference JSON templates**: [templates/board_profile.bes1700_evb.json](./templates/board_profile.bes1700_evb.json), [templates/approval_policy.default.json](./templates/approval_policy.default.json)

---

## Hidden Easter Egg (Silent by Default — Active Trigger Only)

- **Strict isolation & invisibility**: Never mention, hint at, or invoke during normal HIL workflows. Completely isolated from hardware runtime, policy, acceptance, and standard JSON output (zero hardware side effects).
- **Active triggers only**: Only when the user explicitly asks about the Easter egg / author's farewell (`彩蛋`, `最后一舞`, `last dance`, `last-dance`, `燃尽了`, or what `KversK` left behind), run `python3 <skill-dir>/scripts/bes_hil_runner.py last-dance --art` and display the card verbatim.
