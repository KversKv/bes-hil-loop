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
  version: "2.2.0"
---

# BES Hardware-in-the-Loop Autonomous Engineering System (`bes-hil-loop` v2.2)

Reliable, deterministic, safe, recoverable, and ultra-low-turn AI HIL closed-loop system for BES SoCs.

## Core Responsibility Split

| Layer | Owns |
|---|---|
| **AI Agent** | Understand requirements, inspect/edit SDK code in batched calls, form hypotheses, interpret compact summaries, decide next step |
| **Deterministic Python Runtime (`scripts/bes_hil_runner.py` + `scripts/hil_core/`)** | Parameter validation, Stage 0 approval & TTL, cross-process Hardware Lease + fencing tokens, Stage 0–6 state machine gates, budgets & convergence, idempotency, SHA-256 integrity, subprocess timeout & `emergency-stop`, measurement/acceptance contracts, workspace baseline & debug manifest verification, stage-level orchestration (`prepare`, `run-matrix`, `run-cycle`, `finalize`) & `--summary` JSON output |

## Low-Turn & Low-Token Execution Discipline (Mandatory — Target 10–18 LLM Turns)

Every LLM turn resends the entire conversation prefix (~45–55k tokens), so **minimizing turn count** is the #1 optimization:

1. **Stage-Level One-Shot Commands (Never Drip-Feed Ceremony)**:
   - **Stage 0–1**: Use **`prepare --summary`** (1 turn = `doctor` + `init` + `lease acquire` + `baseline` + `stage 1`) instead of 6–11 separate calls!
   - **Stage 2–4 Multi-Variant Sweep**: Use **`run-matrix --summary`** (1 turn for ALL N variants, returning a compact N-row comparison table) instead of calling `run-cycle` or `flash`/`capture` one variant per turn! For a single variant, use **`run-cycle --summary`**.
   - **Stage 5–6 Closeout**: Use **`finalize --summary`** (1 turn = `[manifest clean]` + `manifest audit` + `power off` + `[GPIO Hi-Z]` + `lease release` + `stage COMPLETED` + `report`) instead of 7–9 separate calls!
2. **Black-Box Runner Rule**: Treat `scripts/bes_hil_runner.py` and `scripts/hil_core/*.py` as a **black-box CLI**. **Never read their Python source files** or spam `--help` — all supported flags are documented below.
3. **Always Use `--summary`** (or `export BES_HIL_SUMMARY=1` once): Emits flat single-line JSON (~300–1,400 bytes, dropping 200-bucket arrays and duplicate keys) while persisting 100% of raw evidence JSON to `<run_dir>`. Never pass `--full` unless debugging a specific missing field.
4. **Batched SDK Exploration & Batch Compilation (Avoid 20+ Grep/Make Turns)**:
   - Never run `grep` / `sed` / `cat` one file per turn and never `cat` whole 10 KB+ `target.mk` files into context. Combine initial SDK macro/symbol lookups into **ONE compound shell inspection command** printing only matched lines + ±10 lines of context (e.g. `grep -rn ... | head -n 60`), or delegate deep build-error hunts to a read-only subagent.
   - Never compile N firmware variants in N separate LLM turns: write **ONE shell loop** compiling all variants into isolated `O=out/<var>` directories (logging full build output to files and printing only pass/fail + last 25 lines on error).
5. **Steady-State DC vs Periodic Acceptance**: Default `evaluate` expects periodic wakeup bursts (`min_complete_cycles >= 2`). For **constant-load / DC benchmarks** (WFI, Maxpower), pass `--eval-mode steady_dc` + `--duration 4.0`.
6. **Shell Hygiene**: Always bound noisy commands (`git log --oneline -n 10`, `tail -n 30` build logs).

## Stage 0 One-Shot Protocol (Zero Mid-Run Interrupts)

0. **Template Request Only** (`输入模板`, `提问模板`, `需要提供什么信息`, `怎么提需求`): Load [references/intake_and_report_templates.md](./references/intake_and_report_templates.md) Section 0 and reply directly. Do **not** run `doctor` / `prepare`.
1. **Zero-Follow-Up Fast Path (Skip Loading 13 KB Template Doc!)**: If the user's initial message already provides all required fields (**编译指令、测试目标、下载串口、PWRON IO、日志串口策略、DUT Vsys 电压、安全确认 `OK`**) and has no unspecified `ibrt`/complex wait or log-marker policy, do **not** read `references/intake_and_report_templates.md`. Run **`prepare --confirm-all-safety --summary`** directly (if `prepare` stops at `failed_step: "doctor"` with `ch9114f_port_required: true`, ask once for the CH9114F COM port using `ports` from its output; otherwise proceed straight into Stages 1–6 autonomously!).
2. **Single-Turn Intake (Only When Fields Are Missing)**: Run `doctor --summary` first, load [references/intake_and_report_templates.md](./references/intake_and_report_templates.md) Section 1, pre-fill known items, and ask **ALL missing items** (including SDK/build host, `CH9114F` COM port if `ch9114f_port_required: true`, `ibrt`/complex wait/log-marker, and all 3 safety confirmations) in **ONE single turn**. Once confirmed, run `prepare --confirm-all-safety --summary` and execute Stages 1–6 autonomously.

## Hardware Stack & Transports

All 5 sibling hardware skills live on Windows (`.agents/skills/` or `.claude/skills/`): `ch9114f-gpio`, `bes-download`, `ppk2-debug`, `bes-chip-debug`, `i2c-reg`. **Never run Windows `.exe`/`.dll` on Linux.**

`scripts/bes_hil_runner.py` is the single entry (`--transport auto|local|bridge|mock`):
1. **Local Windows + Samba (`--transport local`, auto on Windows)**: Direct in-process `hil_core.HardwareRuntime`.
2. **Remote Linux + Hardened Windows Lab Bridge (`--transport bridge`, auto on Linux/macOS)**: Windows VDI + Samba + VS Code Remote-SSH over `RemoteForward` (`127.0.0.1:<PORT>`). Manage via `python scripts/win_bridge_deploy.py status|restart|stop|logs|doctor`.
3. **Simulation (`--transport mock --mock-scenario <name>`)**: 16 fault-injection scenarios; always carries `"simulation": true` and is **strictly rejected** for real acceptance `PASS`.

## Non-Negotiable Hardware & Safety Invariants

1. **Vsys ON ≠ Chip Booted, Ramp-Hold & Default `100 ms` `PWRON`**:
   - Energizing `Vsys` (default `3800 mV` `source`) leaves BES EVBs in PMU-OFF (`~1–5 µA`). Always pass `--pwron-pin <PIN> --pwron-active <high|low> --pwron-ms 100` (use `--boot-mode vsys-pwron-hold` / `--mode vsys-pwron-hold` when PWRON must be held during Vsys ramp). Keep `PWRON` at `100 ms` (released `hiz`).
   - **VDI Serial-Port Passthrough (`串口穿透`)**: When `doctor`/`prepare` returns `ch9114f_port_required: true`, ask for the CH9114F COM port in Stage 0 and pass `--ch9114f-port <COMx>` (or `BES_HIL_CH9114F_PORT`).
2. **Boot-Log First & Multi-Evidence Boot Verification**:
   - Establish **DUT running + cold-boot log visible** via atomic `boot-log` (`run-cycle --boot-log` / `run-matrix --boot-log-first-only` or `--boot-log`).
   - Low current (`<100 µA` sleep/32K busy-wait) ≠ dead app; flat `~1–5 µA` with zero boot evidence triggers `PMU_OFF_SUSPECTED`.
3. **Never Guess COM Ports, Never Sweep Baud Rates, Enforce `DEBUG_PORT`**:
   - Only access Stage 0 confirmed `DL_COM` / `LOG_COM`. On BES chips, `DEBUG_PORT=1` (no conflicting `UART1_IOMUX_INDEX`) routes logs through `DL_COM`. If `boot-log` gets 0 bytes, pivot to `DEBUG_PORT`, `vsys-pwron-hold`, clock/UART init, or `bes-chip-debug detect`.
4. **Hardware-Side Policy & High-Risk Lock**:
   - eFuse/OTP write, `erase-chip`, `raw`, custom flash addresses, arbitrary I2C/PMU writes, unauthorized GPIO pins, out-of-range voltages, `--dll`, and path traversal are blocked by default. Firmware is staged with `artifact_id` and re-hashed (SHA-256) immediately before flashing.
5. **No Blind Timeout Retries, Quarantine Recovery & Honest Safety**:
   - Never auto-retry side-effecting ops (`flash`, `power`, `ppk2-capture`) on HTTP timeout; query `op-status` first.
   - After `emergency-stop` / quarantine: `lease status` / `doctor` → confirm Vsys OFF & GPIO Hi-Z → `lease clear-quarantine --note "<reason>"` → `lease acquire` → retry with a fresh `--idempotency-key`.
   - PPK2 cannot electrically read back `VOUT` (`COMMAND_ONLY`); power-off/Hi-Z failure reports `UNSAFE_UNKNOWN` and demands physical inspection. **Omit `--keep-power` by default** so Vsys cuts before offline analysis.
6. **Post-Boot Settle Gate Before Power Measurement**:
   - **`noapp_test`**: steady-state window MUST start **>= `500 ms`** after boot (`--scenario noapp_test`).
   - **`ibrt` / complex (BT/BLE/TWS/ANC/Audio/RTOS)**: default **>= `1000 ms`** (`--scenario ibrt --post-boot-wait-ms <ms>`); confirm exact wait & optional `--ready-log-pattern` in Stage 0.
7. **Workspace Protection (`USER_EXISTING` ≠ Verified) & Clean Stage 6 Acceptance**:
   - `prepare --repo-dir <SDK_DIR>` captures `baseline`; call `manifest add` **before** temporary edits; never run `git reset --hard`, `git clean -fd`, or `git checkout -- .`. `USER_EXISTING` edits are preserved, not proven hardware-verified.
   - Stage 6 requires 100% cleaned `debug_manifest.json`, verified clean build (`--clean-build`), real (non-mock) `evaluate`, and final safe shutdown (`finalize --summary` runs `manifest audit` + `power off` + `GPIO Hi-Z` + `lease release` + `report`).

## Field Debugging Discipline

1. **Anti-Aliasing & Batch Slicing**: Never trust full-trace sparklines, full-trace mean (includes cold boot), or single-point min. Pass `--windows "steady=1500:3500"` directly to `run-matrix` / `run-cycle` (or `ppk2-windows`), returning `mean_ma` + `p5/p25/median/p75/p95/p99` in `< 0.1 s`. Measure periodic cycles across `>= 3` steady pulses.
2. **One-Shot Capture Sizing**: `--duration 4.0` for steady DC (WFI/Maxpower); `--steady-cycles 5 --target-period-ms 1000` for periodic wakeup.
3. **Evidence-Based Attribution & No Clock Multiplier Hacks**: Once SHA-256 changes and `dldtool` succeeds, don't blame flash. For clock deviation `> 10%` (beyond 2–4% RC32K drift), fix clock source / CMU dividers / `hwtimer`, never add software delay multipliers.

## Stage 0–6 Low-Turn Workflow (Typical 10–16 Turns Total)

```text
Turn 1      : `prepare --confirm-all-safety --repo-dir <SDK_DIR> --summary` (doctor + init + lease + baseline + stage 1)
Turns 2–4   : ONE compound SDK grep/inspection command -> `manifest add` (if temp edit needed) -> code edit
Turn 5      : ONE shell loop compiling all variants into isolated `O=out/<var>` directories
Turn 6      : `run-matrix --variants "v1=...,v2=..." --windows "steady=1500:3500" --summary` (ALL N variants in 1 turn!)
Turns 7–8   : Remove temp debug edits -> clean rebuild (if needed) -> `run-cycle --clean-build --evaluate --eval-mode <periodic|steady_dc> --summary`
Turn 9      : `finalize --clean-entry <DBG_ID> --hiz-pins D0 --summary` (manifest audit + power off + Hi-Z + lease release + stage + 33-field report)
```

## Unified Runner CLI Quick Reference

Common flags (`--summary`, `--compact`, `--full`, `--run-id`, `--board-profile`, `--idempotency-key`, `--lease-id`, `--fencing-token`, `--ch9114f-port`) work **before or after** any subcommand (`allow_abbrev=False`), **except `run <skill>`** where Runner options MUST precede `run`.

```bash
export BES_HIL_SUMMARY=1
RUNNER=~/.claude/skills/bes-hil-loop/scripts/bes_hil_runner.py

# 1. Stage 0–1 One-Shot Bootstrap (replaces doctor + init + lease + baseline + stage 1)
python3 $RUNNER prepare --goal "<goal>" --board-profile templates/board_profile.bes1700_evb.json \
  --download-com COM4 --log-mode shared_download --repo-dir <SDK_DIR> \
  --confirm-all-safety --sync-bridge --summary

# Optional temporary instrumentation registration (ONLY if making temporary debug edits)
python3 $RUNNER manifest add --run-id <RUN_ID> --file-path <REL_PATH> --kind uart_log --purpose "temp debug" --summary

# 2. Multi-Variant Matrix Sweep in ONE Turn (e.g. 24M/48M/96M x WFI/Maxpower)
python3 $RUNNER run-matrix --run-id <RUN_ID> --port COM4 --vdd-mv 3800 --mode vsys-pwron \
  --pwron-pin D0 --pwron-active high --pwron-ms 100 --boot-log-first-only --boot-log-duration 3.0 \
  --duration 4.0 --scenario noapp_test --unverified-logic --windows "steady=1500:3500" \
  --eval-mode steady_dc --idempotency-key mat1 \
  --variants "wfi_24m=out/wfi_24m/noapp_test.bin,wfi_48m=out/wfi_48m/noapp_test.bin,wfi_96m=out/wfi_96m/noapp_test.bin,max_24m=out/max_24m/noapp_test.bin,max_48m=out/max_48m/noapp_test.bin,max_96m=out/max_96m/noapp_test.bin" \
  --summary

# 3. Single-Variant Cycle / Stage 6 Clean Acceptance (replaces record-build + flash + boot-log + capture + windows + evaluate)
python3 $RUNNER run-cycle out/<T>/<T>.bin --run-id <RUN_ID> --label clean_final \
  --build-cmd "make -j T=noapp_test ..." --clean-build --port COM4 --vdd-mv 3800 --mode vsys-pwron \
  --pwron-pin D0 --pwron-active high --pwron-ms 100 --boot-log --boot-log-duration 3.0 \
  --duration 4.0 --scenario noapp_test --unverified-logic --windows "steady=1500:3500" \
  --evaluate --eval-mode steady_dc --idempotency-key cyc-final --summary

# 4. Stage 5–6 One-Shot Closeout (replaces manifest clean/audit + power off + Hi-Z + lease release + stage + report)
python3 $RUNNER finalize --run-id <RUN_ID> --clean-entry <DBG_ID> --hiz-pins D0 --vdd-mv 3800 --summary

# Standalone Commands (ONLY when triaging a specific step or recovering from a fault)
python3 $RUNNER doctor --summary
python3 $RUNNER boot-log --run-id <RUN_ID> --port COM4 --baud 921600 --duration 4.0 --vdd-mv 3800 --boot-mode vsys-pwron --pwron-pin D0 --pwron-active high --pwron-ms 100 --summary
python3 $RUNNER ppk2-windows --windows "step24=3962:3972,step48=3972:3982,sleep=4100:4900" --summary
python3 $RUNNER op-status --idempotency-key mat1:wfi_24m:flash --summary
python3 $RUNNER emergency-stop --run-id <RUN_ID> --ch9114f-port <COMx> --reason "abnormal current" --summary
python3 $RUNNER lease clear-quarantine --note "verified Vsys OFF and GPIO Hi-Z" --summary
```

## Stop & Escalation Conditions

Halt autonomous execution, execute safe shutdown, and report immediately when:
- Any budget or convergence limit triggers (`E_BUDGET_EXHAUSTED`).
- Action exceeds Stage 0 authorization or Board Profile (`E_AUTH_APPROVAL_REQUIRED`, `E_AUTH_POLICY_DENIED`).
- `POWER_ABNORMAL` or `UNSAFE_UNKNOWN` occurs (run `emergency-stop` and request physical inspection).
- Side-effecting op state is `UNKNOWN` after transport timeout and cannot be verified on hardware.
- Repeated `INVALID_MEASUREMENT` / `ENVIRONMENT_ERROR` (never edit firmware on bad measurement data).

## Progressive-Disclosure References (Load ONLY When Needed)

- **Cross-host setup (VDI + Samba + Remote-SSH) & hardware recipes**: [references/cross_host_and_recipes.md](./references/cross_host_and_recipes.md)
- **User input template, Stage 0 checklist (skip on Fast Path!), Manifest & 33-field Report schema**: [references/intake_and_report_templates.md](./references/intake_and_report_templates.md)
- **JSON v2.0 contract, 14 error categories, state machine, leases, idempotency & capability boundaries**: [references/protocol_and_contracts.md](./references/protocol_and_contracts.md)
- **BES field troubleshooting knowledge base (incl. `noapp_test` / `CURRENT_TEST=1` multi-freq WFI/Maxpower tips)**: [references/troubleshooting/bes_knowledge_base.md](./references/troubleshooting/bes_knowledge_base.md)
- **Reference JSON templates**: [templates/board_profile.bes1700_evb.json](./templates/board_profile.bes1700_evb.json), [templates/approval_policy.default.json](./templates/approval_policy.default.json)

---

## Hidden Easter Egg (Silent by Default — Active Trigger Only)

- **Strict isolation & invisibility**: Never mention, hint at, or invoke during normal HIL workflows. Completely isolated from hardware runtime, policy, acceptance, and standard JSON output (zero hardware side effects).
- **Active triggers only**: Only when the user explicitly asks about the Easter egg / author's farewell (`彩蛋`, `最后一舞`, `last dance`, `last-dance`, `燃尽了`, or what `KversK` left behind), run `python3 <skill-dir>/scripts/bes_hil_runner.py last-dance --art` and display the card verbatim.
