# BES HIL Troubleshooting Knowledge Base (`references/troubleshooting/`)

Structured field engineering experience for BES SoCs and PPK II / CH9114F / dldtool / I2C setups.
**Rule**: Unverified single-run hypotheses must remain `PROVISIONAL` and must never be promoted to global hard rules without cross-board verification.

---

## KB-001: Flat `~1–5 µA` Current in PPK II `source` Mode After Successful Flash

- **Symptom**: Stage 3 `flash --reboot` succeeds, but Stage 4 `ppk2-capture --mode source` measures flat `~1–5 µA` (`< 0.05 mA`), zero bursts, and emits `PMU_OFF_SUSPECTED` / `pwron_boot_warning`.
- **Applicable Chips / Boards**: BES1700 / BES2800 / BES150x / BES1307 EVBs where `Vsys` powers PMU standby only (`auto_boot_on_vsys: false`).
- **Applicable SDK**: All BES SDKs (hardware PMU behavior).
- **Possible Root Causes**:
  1. `ppk2_cli.py capture --mode source` calls `set_mode("source")`, which momentarily cuts `VOUT` (`Vsys` → 0 V) and drops BES back into PMU-OFF.
  2. `--pwron-pin` was omitted during `ppk2-capture`, or `PWRON` polarity (`high` vs `low`) / CH9114F voltage jumper (`1v8` vs `3v3`) does not match the EVB.
- **Diagnostic Evidence**: `boot_status.status == "PMU_OFF_SUSPECTED"`, `pwron_boot`, `pwron_trigger_source`, `ch9114f-gpio get <pin>`.
- **Troubleshooting Steps**:
  1. **STOP — do NOT edit firmware.**
  2. Check `ch9114f-gpio get <PWRON_PIN>` idle level in Hi-Z (idle `0` suggests active-high; idle `1` suggests active-low).
  3. Re-run `ppk2-capture` with `--power-on-after-ms 50 --pwron-pin <PIN> --pwron-active <high|low> --pwron-ms 100`.
- **Fix**: Always pass `--pwron-pin` with confirmed polarity and `100 ms` pulse when capturing in `source` mode.
- **Exceptions / Non-Applicable Conditions**: Boards with hardware auto-boot on `Vsys` rise (`auto_boot_on_vsys: true`), or ultra-low-power fast-deep-sleep firmware that shows a real `> 1 mA` boot spike before sleeping at µA level (`ultra_low_power_fast_sleep: true`).
- **Verification Status**: `FIELD_VERIFIED` (BES1700 EVB).

---

## KB-002: Long `PWRON` Pulse (`>= 500 ms`) Causes Unexpected Mode Switch or Shutdown

- **Symptom**: Chip boots momentarily then powers off, enters pairing mode, or UART0 switches to Analog I2C.
- **Applicable Chips / Boards**: BES EVBs with PMU PWRKEY long-press / UART0↔I2C multiplexing.
- **Applicable SDK**: Standard BES PMU / PWRKEY drivers.
- **Possible Root Causes**: `pwron_ms` set too long (`500 ms`–`2000 ms+`) or pin left driven instead of released to `hiz`.
- **Diagnostic Evidence**: `physical_timing.pwron_requested_ms`, `pwron_warning`, `ch9114f-gpio` `after.mode`.
- **Troubleshooting Steps**: Check `pwron_ms` and confirm `--release hiz`.
- **Fix**: Use board-confirmed short boot pulse (`100 ms` default) and release immediately to `hiz`.
- **Exceptions / Non-Applicable Conditions**: Boards whose PMU datasheet explicitly requires a longer debounce time (override `gpio_control.pwron.default_ms` and `max_safe_ms` in Board Profile).
- **Verification Status**: `FIELD_VERIFIED` (BES1700 EVB).

---

## KB-003: Zero Bytes on `serial-peek` or COM Port Access Denied

- **Symptom**: `serial-peek` returns 0 lines, or fails with `Access is denied` / `PermissionError`, or AI tries probing `COM5` and collides with PPK2.
- **Applicable Chips / Boards**: All BES chips.
- **Applicable SDK**: All BES SDKs using `DEBUG_PORT` & `UART1_IOMUX_INDEX`.
- **Possible Root Causes**:
  1. Single-cable download setup left default `DEBUG_PORT=2` instead of `DEBUG_PORT=1`.
  2. Chip is in PMU-OFF after a prior `ppk2` `source` command.
  3. Another serial monitor holds the COM port, or an unconfirmed COM port (PPK2 CDC / unwired CH9114F channel) was probed.
- **Diagnostic Evidence**: `bes-download ports`, `uart.log_mode` in Board Profile, build command `DEBUG_PORT`, `boot_status`.
- **Troubleshooting Steps**:
  1. Confirm `LOG_COM` and `DEBUG_PORT` from Stage 0 (never probe unconfirmed COMs).
  2. For shared download port, verify `DEBUG_PORT=1` (and no conflicting `UART1_IOMUX_INDEX`), wait for `flash` to exit, and confirm chip is booted.
- **Fix**: Match `DEBUG_PORT` to physical wiring; strip temporary `DEBUG_PORT=1` in Stage 5.
- **Exceptions / Non-Applicable Conditions**: Projects that override `UART1_IOMUX_INDEX` to non-download pins.
- **Verification Status**: `FIELD_VERIFIED`.

---

## KB-004: `dldtool` Confirms `[SYNC]` Then Fails Mid-Transfer (`Break detected` / `PROGRAMMING FAILED`)

- **Symptom**: BootROM handshake succeeds (`[SYNC]: Confirmed`), then fails during `Send CODE msg` or programming.
- **Applicable Chips / Boards**: All BES chips.
- **Applicable SDK**: N/A (BootROM + `programmer*.bin`).
- **Possible Root Causes**: Wrong `programmer*.bin` variant for chip/revision, UART baud rate (`--pgm-rate`) too high for jumper wire length, or unstable Vsys.
- **Diagnostic Evidence**: `bes-download inspect-bin`, `dldtool` tail output, `--pgm-rate`.
- **Troubleshooting Steps**:
  1. Verify exact `programmer*.bin` via `bes-download programmers --filter <chip>` or user-provided custom `--programmer`.
  2. Lower `--pgm-rate` from `921600` to `460800`.
- **Fix**: Bind verified `--programmer` in Board Profile and/or lower `--pgm-rate`.
- **Exceptions / Non-Applicable Conditions**: USB download mode (`--port usb`).
- **Verification Status**: `FIELD_VERIFIED`.

---

## KB-005: Elevated Deep-Sleep Current Floor (Tens to Hundreds of µA Above Spec)

- **Symptom**: Firmware enters deep sleep, but PPK2 sleep floor stays at `50–500 µA` instead of `< 20 µA`.
- **Applicable Chips / Boards**: All BES EVBs connected to debug fixtures.
- **Applicable SDK**: All BES low-power firmware.
- **Possible Root Causes**:
  1. Back-powering via USB-UART TX pull-up, CH341 I2C SDA/SCL pull-ups, or mismatched PPK2 logic cable `VCC`.
  2. Temporary debug GPIO or `DEBUG_PORT=1` left active before Stage 5 cleanup.
  3. Unreleased PMU LDO/BUCK rail or floating GPIO pad.
- **Diagnostic Evidence**: `manifest audit`, `bes-chip-debug pmu1811-rails` / `gpio-inspect`, `i2c-reg dump` + `diff`, physical cable isolation check.
- **Troubleshooting Steps**:
  1. Verify Stage 5 cleanup removed all temporary GPIOs and `DEBUG_PORT=1`.
  2. Inspect PMU rail states and GPIO IOMUX pull configurations.
  3. Record back-powering risk in report section 30; disconnect debug UART/I2C cables for absolute µA floor validation if required.
- **Fix**: Clean temporary instrumentation, fix GPIO/LDO sleep config, or isolate external pull-up paths.
- **Exceptions / Non-Applicable Conditions**: Active peripherals intentionally kept powered in sleep.
- **Verification Status**: `FIELD_VERIFIED`.

---

## KB-006: VDI + VS Code Remote-SSH Bridge `401 Unauthorized` or `quality.clean == false`

- **Symptom**: Linux `bes_hil_runner.py` receives `HTTP 401` despite matching token, or PPK2 captures show USB stream gaps (`quality.clean == false`, `valid_i_coverage_pct < 100`).
- **Applicable Chips / Boards**: Any BES EVB on Windows VDI + shared Linux compile server.
- **Applicable SDK**: N/A (Cross-host transport & VDI USB redirection).
- **Possible Root Causes**:
  1. Shared Linux server port collision on `127.0.0.1:18765` (another engineer's `RemoteForward` owns the port).
  2. VDI USB redirection bandwidth jitter dropping 100 kS/s PPK2 CDC frames.
- **Diagnostic Evidence**: `bridge_url`, `~/.bes_hil_bridge.port`, `quality.event_counts.gap`.
- **Troubleshooting Steps**:
  1. Assign a unique per-user port in `~/.bes_hil_bridge.port`, Windows `~/.ssh/config` `RemoteForward`, and `win_lab_bridge.py --port`.
  2. For PPK2 USB gaps, retry capture with shorter `--duration` (e.g., 3–5 s) under lighter VDI load; never accept `INVALID_MEASUREMENT` as firmware failure.
- **Fix**: Per-user port isolation; recapture until `quality.clean == true`.
- **VDI Serial-Port Passthrough (`串口穿透`) CH9114F Note**: When VDI forwards serial ports without USB VID/PID descriptors, `ch9114f-gpio list` returns `count: 0` and `doctor` sets `ch9114f_port_required: true` with `available_com_ports`. Ask the user for the CH9114F COM port and pass `--ch9114f-port COMx` (or `BES_HIL_CH9114F_PORT` / Board Profile `devices.gpio.port`).
- **Exceptions / Non-Applicable Conditions**: Local Windows + Samba topology (no tunnel).
- **Verification Status**: `FIELD_VERIFIED`.

---

## KB-007: Uncalibrated BES RC32K Sleep Timer Drift (~2–4%)

- **Symptom**: Periodic deep-sleep wakeup targeted at `1000 ms` measures `~1025–1040 ms` (or `~960–975 ms`) with `hwtimer` / `hal_sys_timer_delay`.
- **Applicable Chips / Boards**: BES1700 / BES `noapp_test` / `CURRENT_TEST=1` without external 32.768 kHz XTAL or RC32K calibration.
- **Applicable SDK**: BES `noapp_test` / `NOSTD` targets.
- **Possible Root Causes**: Internal RC32K oscillator frequency tolerance.
- **Diagnostic Evidence**: `acceptance.metrics.cycle_period_ms`, `chip.rc32k_drift_tolerance_pct`.
- **Troubleshooting Steps**: Check whether board uses RC32K or XTAL32K and whether Stage 0 `acceptance_contract.period_tolerance_pct` accounts for `±4%`.
- **Fix**: Set explicit `period_tolerance_pct` in Stage 0 Board Profile (never relax threshold mid-run!).
- **Exceptions / Non-Applicable Conditions**: Boards with calibrated XTAL32K requiring tight `< 0.1%` timing.
- **Verification Status**: `FIELD_VERIFIED` (BES1700 EVB).

---

## KB-008: BootROM Sync or Cold-Boot Fails Under `vsys-pwron` (Requires `vsys-pwron-hold`)

- **Symptom**: `flash --mode vsys-pwron` times out at `waiting_sync`, or `boot-log`/`ppk2-capture --boot-mode vsys-pwron` fails to boot the chip despite valid polarity and `100 ms` pulse.
- **Applicable Chips / Boards**: BES EVBs that latch `PWRON` during the `Vsys` power-up ramp ("boot-on-ramp" PMU configs).
- **Possible Root Causes**: Pressing `PWRON` 200 ms *after* `Vsys` has already risen misses the board's ramp-latch window.
- **Diagnostic Evidence**: `flash` warning suggesting `--mode vsys-pwron-hold`, `boot_status == "PMU_OFF_SUSPECTED"`.
- **Fix**: Switch `flash --mode vsys-pwron-hold`, `boot-log --boot-mode vsys-pwron-hold`, `power --boot-mode vsys-pwron-hold`, and `ppk2-capture --boot-mode vsys-pwron-hold` (asserts `PWRON` before `Vsys` rises, holds `100 ms`, releases `hiz` in `try ... finally`). Record in Board Profile (`flash.default_mode`).
- **Verification Status**: `FIELD_VERIFIED`.

---

## KB-009: Bridge Lock Prevents Cold-Boot Logs or Confirmed Port Outputs 0 Bytes

- **Symptom**: Running `serial-peek` and `power --state on` as two separate calls misses early boot logs (blocked serially by `_hw_lock`); or confirmed `LOG_COM` outputs 0 bytes after cold boot.
- **Possible Root Causes**:
  1. Two separate Bridge/Local calls serialized by `_hw_lock`.
  2. Single-cable setup built with default `DEBUG_PORT=2` instead of `DEBUG_PORT=1` (or custom `UART1_IOMUX_INDEX`).
  3. Clock source/divider misconfiguration making UART baud rate off by orders of magnitude (not a wrong COM port or standard baud mismatch).
- **Fix**:
  1. Always use atomic **`bes_hil_runner.py boot-log --port <LOG_COM> --boot-mode <vsys-pwron|vsys-pwron-hold> --pwron-pin <PIN> --pwron-active <high|low> --pwron-ms 100`** (opens `serial-peek` first, then boots inside `_hw_lock`).
  2. If `boot-log` emits `zero_bytes_triage_hint` (0 bytes on confirmed port), **do NOT sweep COM4–COM7 or 921600/1M/2M baud rates** — immediately check `DEBUG_PORT=1`, `--boot-mode vsys-pwron-hold`, clock/UART init, or I2C `bes-chip-debug detect`.
- **Verification Status**: `FIELD_VERIFIED`.

---

## KB-010: Sparkline Flattening, Coarse-Bucket Aliasing & Order-of-Magnitude Clock Errors

- **Symptom**: Full-trace sparkline looks flat after startup, coarse overview buckets (`50–100 ms`) distort narrow `10 ms` steps or report bogus periods from 2 pulses, or measured period is `2x–40x` off nominal.
- **Possible Root Causes**:
  1. Startup inrush dominates sparkline Y-scale, hiding narrow periodic pulses.
  2. Coarse `--analyze-buckets` aliases narrow pulses; 2-pulse intervals misestimate period.
  3. Hardware clock source / CMU divider / `hwtimer` calibration bug (NOT normal 2–4% RC32K drift).
- **Fix**:
  1. Always zoom steady state via `ppk2-window` and check `metrics.measurement_warnings`.
  2. Compute period from `>= 3` steady-state pulses at fine resolution.
  3. Never hack around `> 10%` / `> 2x` clock deviations by multiplying nominal delays in software — fix the hardware clock/divider root cause.
- **Verification Status**: `FIELD_VERIFIED`.

---

## KB-011: Attribution Fallacies (32K Low-Current App, Flash-Doubt, Unverified `USER_EXISTING` Edits)

- **Symptom**: AI wastes 10–20 iterations assuming app didn't run, flash didn't write, or pre-existing workspace code is bug-free.
- **Rules**:
  1. **Low amplitude ≠ dead app**: Entering `< 100 µA` controlled sleep or showing periodic low-amplitude bursts (e.g., busy-wait on 32K clock) proves the app IS running.
  2. **Do not blame flash first**: Once SHA-256 changed and `dldtool` succeeded, identify which firmware variable changes behavior or verify via `boot-log` instead of re-flashing blindly.
  3. **`USER_EXISTING` ≠ hardware-verified**: Pre-existing workspace edits captured by `baseline` are protected from deletion, not proven working on silicon — audit them as part of root cause.
- **Verification Status**: `FIELD_VERIFIED`.

---

## KB-012: `noapp_test` + `CURRENT_TEST=1` Multi-Frequency WFI / Maxpower Sweep Hygiene

- **Symptom**: Agent spends 15–25 turns repeatedly grepping `config/noapp_test/target.mk`, `platform/main/noapp_main.cpp`, and `tests/hwtest/` one file at a time, then compiles 6 variants in 6 separate turns.
- **Fast Pattern**:
  1. Inspect macro switches in **one compound grep** (`grep -rnE "CURRENT_TEST|MAX_POWER|SYSFREQ|HWTEST|DEBUG_PORT" config/noapp_test/target.mk platform/main/noapp_main.cpp | head -n 80`) instead of dumping full 12 KB Makefiles.
  2. When enabling `CPU_MAX_POWER_TEST=1` on trimmed SDKs, check `tests/hwtest/` existence in the same one-shot probe before building so missing optional hwtest sources don't trigger multi-turn compile failures.
  3. Build all frequency/mode variants in **one shell loop** using isolated output directories (`O=out/wfi_24m`, `O=out/max_96m`, etc.), then execute all variants in **one** `bes_hil_runner.py run-matrix --summary` call.
- **Verification Status**: `FIELD_VERIFIED`.
