# Cross-Host Invocation & Hardware Playbooks (`bes-hil-loop`)

Companion reference for [SKILL.md](../SKILL.md). Covers BOTH autonomous topologies (Local Windows + Samba Mount AND Remote Linux + Bridge Tunnel), reset-less `Vsys + PWRON` flashing, PPK II verification, and real-board BES gotchas.

---

## 1. Topology 1: Local Windows Agent + Samba Mount (Zero Tunnel — Simplest!)

When the AI agent runs **locally on Windows** and the Linux SDK is mounted as a Samba drive (e.g. `X:\bes-code\bes-rc-sdk`):
- **Edit code**: Directly read/edit `X:\bes-code\bes-rc-sdk\...` with native file tools.
- **Compile on Linux**: Trigger `make` via one SSH command (no `scp` needed — output `.bin` appears immediately on `X:\...`!).
- **Hardware control**: `bes_hil_runner.py` automatically detects Windows (`--transport auto` → `local`), runs all 5 skills directly in-process with **no bridge server and no SSH tunnel**, and flashes directly from `X:\...`!

```powershell
$PY     = "python"  # Any Python 3 environment with pyserial + numpy (or your local .venv)
$RUNNER = "$env:USERPROFILE\.agents\skills\bes-hil-loop\scripts\bes_hil_runner.py"
$BIN    = "X:\bes-code\bes-rc-sdk\out\noapp_test\noapp_test.bin"

# 1. Verify all local hardware (COM4, CH9114F, PPK2)
& $PY $RUNNER doctor

# 2. Trigger fast compilation on remote Linux build host (Samba exposes output immediately!)
ssh mingyuanli@bsp01-starlit-star "export PATH=/opt/gcc-arm-none-eabi-10.3-2021.10/bin:`$PATH && cd ~/bes-code/bes-rc-sdk && make -j T=noapp_test BTH_AS_MAIN_MCU=1 CHIP_SUBSYS=bth CURRENT_TEST=1 CHIP=best1700 NO_STD=1"

# 3. Flash directly from Samba drive (100 ms PWRON pulse)
& $PY $RUNNER flash $BIN --port COM4 --vdd-mv 3800 --mode vsys-pwron --pwron-pin D0 --pwron-active high --pwron-ms 100

# 4. Capture PPK II waveform WITH atomic 100 ms PWRON boot in one shot (cold boot + 5 steady cycles)!
# (CRITICAL: source mode resets Vsys OFF->ON, putting BES into PMU-OFF until PWRON 100 ms is pulsed!)
# Omit --keep-power so Vsys cuts automatically after capture before offline window analysis.
& $PY $RUNNER ppk2-capture --mode source --vdd-mv 3800 --power-on-after-ms 50 --duration 9.0 --unverified-logic --analyze-buckets 200 --boot-mode vsys-pwron --pwron-pin D0 --pwron-active high --pwron-ms 100

# 5. Batch-zoom all 10 ms steps & sleep windows in ONE call (< 0.1 s in-process, includes p5/p25/median/p75/p95/p99)
& $PY $RUNNER ppk2-windows --windows "step24=3962.5:3972.0,step48=3972.0:3982.0,sleep=4100:4900"

# 6. Safe power-off when finished
& $PY $RUNNER power --mode source --vdd-mv 3800 --state off
```

---

## 2. Topology 2: Remote Linux Agent + Zero-Admin Windows Lab Bridge (`ssh -R` / VS Code Remote-SSH)

When the AI agent runs on the **remote Linux SDK workspace** (for native `clangd`, fast search, and direct local `make`) while hardware lives on Windows — **this ALSO includes the standard enterprise setup: Windows VDI + Samba Mount + VS Code Remote-SSH + Claude Code for VS Code!**

> **Why VS Code Remote-SSH + Claude Code uses Topology 2 (NOT Topology 1)**:
> Under VS Code Remote-SSH, the **Claude Code for VS Code** extension executes inside the **Remote Linux VS Code Server** (not on the Windows VDI desktop), even if Windows has the Linux code mounted as a Samba drive (`X:\`). Therefore `bash`, `make`, and `bes_hil_runner.py` all run on Linux and talk to Windows hardware through `win_lab_bridge.py` + SSH `RemoteForward`.

### 2.0 One-Click Windows Bridge Deployment (`scripts/win_bridge_deploy.py` — Recommended)

Instead of manually managing dependencies, ports, Bearer tokens, `~/.ssh/config` `RemoteForward`, stale processes, and background startup, run **one single zero-admin Python script** on Windows:

```powershell
# Interactive one-click deploy (auto-detects ~/.ssh/config hosts, allocates port, syncs token/port, starts background daemon & verifies /health)
python "$env:USERPROFILE\.agents\skills\bes-hil-loop\scripts\win_bridge_deploy.py"

# Non-interactive one-shot examples:
python "$env:USERPROFILE\.agents\skills\bes-hil-loop\scripts\win_bridge_deploy.py" --ssh-host <linux-host> --port 18766 --yes
python "$env:USERPROFILE\.agents\skills\bes-hil-loop\scripts\win_bridge_deploy.py" --ssh-host <linux-host> --sync-linux-skill --yes
python "$env:USERPROFILE\.agents\skills\bes-hil-loop\scripts\win_bridge_deploy.py" --samba-root X:\ --yes

# Lifecycle management (same script; reuses ~/.bes_hil_bridge.config.json):
python "$env:USERPROFILE\.agents\skills\bes-hil-loop\scripts\win_bridge_deploy.py" status
python "$env:USERPROFILE\.agents\skills\bes-hil-loop\scripts\win_bridge_deploy.py" restart   # Run after updating bes-hil-loop!
python "$env:USERPROFILE\.agents\skills\bes-hil-loop\scripts\win_bridge_deploy.py" stop      # Safe-shutdown if energized, then stop
python "$env:USERPROFILE\.agents\skills\bes-hil-loop\scripts\win_bridge_deploy.py" logs
python "$env:USERPROFILE\.agents\skills\bes-hil-loop\scripts\win_bridge_deploy.py" doctor --probe-hw
```
> Built-in auto-reconnecting SSH reverse tunnel supervisor (`tunnel-watch`) is **enabled by default** whenever an SSH host is configured (persisted across `restart`; view its log via `logs --tunnel`). Pass `--no-tunnel` if you prefer VS Code Remote-SSH to own `RemoteForward` in `~/.ssh/config`, `--install-startup` for zero-admin Windows login auto-start, or `--foreground` for interactive console output.

### 2.1 Enterprise Setup: Windows VDI + Samba + VS Code Remote-SSH + Claude Code for VS Code

**6-Point Pitfall Checklist (Verify ALL 6 during setup or troubleshooting)**:
1. **Dual-Side Skill Placement**: Under VS Code Remote-SSH, **Claude Code for VS Code runs on Remote Linux**, NOT Windows VDI! Install `bes-hil-loop` in Linux `~/.claude/skills/bes-hil-loop/` (or `<sdk>/.claude/skills/bes-hil-loop/`); keep `bes-hil-loop` + the 5 sibling hardware skills (`bes-download`, `ch9114f-gpio`, `ppk2-debug`, `bes-chip-debug`, `i2c-reg`) + Python 3 (`pyserial`, `numpy`) + USB drivers on Windows VDI (`%USERPROFILE%\.agents\skills\` or `%USERPROFILE%\.claude\skills\`). Zero external repo dependency.
2. **Per-User Bridge Port Isolation on Shared Linux Servers**: `127.0.0.1:18765` is host-wide on Linux. Assign each engineer a unique port (e.g. `18766`, `18767`, or `18000 + (uid % 1000)`), persist it in Linux `~/.bes_hil_bridge.port`, and match it in `win_lab_bridge.py --port <PORT>` + `~/.ssh/config` `RemoteForward` (prevents `HTTP 401` collisions).
3. **Use Windows `~/.ssh/config` `RemoteForward` — NEVER VS Code's "Ports" Panel**: VS Code's Ports panel creates `-L` (Remote → Local), NOT `-R` (Local VDI → Remote Linux). Add `RemoteForward 127.0.0.1:<PORT> 127.0.0.1:<PORT>`, `ServerAliveInterval 30`, `ServerAliveCountMax 3` to Windows `%USERPROFILE%\.ssh\config`.
4. **Check Linux `sshd_config` `AllowTcpForwarding`**: Reverse forwarding (`-R`) requires `AllowTcpForwarding yes` (or `remote`) on Linux `/etc/ssh/sshd_config`.
5. **Keep Bridge HTTP `/upload` (Artifact ID + Pre-Flash SHA-256) Instead of Direct Samba Flash**: Even with Samba mounted (`X:\`), upload `.bin` via HTTP `/upload` so SMB2/3 cache staleness never flashes a stale binary, and Bridge re-verifies SHA-256 right before flashing. Use Samba only for token sharing (`--token-file X:\.bes_hil_bridge.token`). Note: `win_lab_bridge.py` v2.0 redacts the raw Bearer token from stdout/logs and supports `--board-profile`, `--require-approval`, and `--require-lease`.
6. **VDI USB / Serial-Port Passthrough (`串口穿透`) & Claude Code Permissions**:
   - Keep VDI online during runs (reconnects can renumber `COMx` → always run `doctor` and bind PPK2/CH9114F serials in Board Profile); verify `quality.clean == true`; pre-allow `Bash(python3 *bes_hil_runner.py*)` and `Bash(make *)` in Linux `~/.claude/settings.json`.
   - **CH9114F under VDI Serial-Port Passthrough (`串口穿透`)**: If VDI redirects COM ports without USB VID/PID descriptors, `doctor` / `ch9114f-gpio list` cannot auto-detect CH9114F (`ch9114f_port_required: true`) and lists all visible COM ports. Ask the user for the CH9114F COM port and pass `--ch9114f-port COMx` (or set `BES_HIL_CH9114F_PORT=COMx` / Board Profile `devices.gpio.port: "COMx"` — automatically forwarded to `flash`, `power`, `boot-log`, `ppk2-capture`, and `emergency-stop`).

```powershell
# Start hardened bridge directly from the installed bes-hil-loop skill (any working directory, strictly 127.0.0.1, zero admin rights)
python "$env:USERPROFILE\.agents\skills\bes-hil-loop\scripts\win_lab_bridge.py" `
  --port 18766 --token-file X:\.bes_hil_bridge.token `
  --board-profile "$env:USERPROFILE\.agents\skills\bes-hil-loop\templates\board_profile.bes1700_evb.json"
```

### 2.2 Standalone Manual Tunnel Startup (Without VS Code `RemoteForward`)
```powershell
# 1. Fetch shared token (first time only; ensure bes-hil-loop & sibling hardware skills are installed under %USERPROFILE%\.agents\skills\)
scp <user>@<linux-host>:~/.bes_hil_bridge.token "$env:USERPROFILE\.bes_hil_bridge.token"

# 2. Start bridge directly from the skill directory (never copy win_lab_bridge.py alone without its sibling hil_core/)
python "$env:USERPROFILE\.agents\skills\bes-hil-loop\scripts\win_lab_bridge.py" --port 18765

# 3. Open reverse tunnel
ssh -N -o ServerAliveInterval=30 -R 127.0.0.1:18765:127.0.0.1:18765 <user>@<linux-host>
```

### 2.3 Autonomous Commands Run by AI on Linux (`--transport auto` → `bridge`)
```bash
# Point to your installed skill path (~/.claude/skills/ or ~/.agents/skills/)
RUNNER=~/.claude/skills/bes-hil-loop/scripts/bes_hil_runner.py

# 1. Verify bridge + COM ports + CH9114F + PPK2
python3 $RUNNER doctor

# 2. Upload .bin (SHA-256 verified) + atomic Vsys (default source 3.8V / 3800 mV) + 100 ms PWRON flash
python3 $RUNNER flash out/noapp_test/noapp_test.bin --port COM4 --vdd-mv 3800 \
  --mode vsys-pwron --pwron-pin D0 --pwron-active high --pwron-ms 100

# 3a. Dedicated extra log COM port (e.g. COM5, no contention with download COM4)
python3 $RUNNER serial-peek --port COM5 --baud 921600 --duration 3.5

# 3b. Atomic cold-boot log capture (opens serial-peek first, then cuts Vsys + boots inside _hw_lock!)
# Works for BOTH shared download COM (with DEBUG_PORT=1) and dedicated log COM — solves Bridge lock deadlock!
python3 $RUNNER boot-log --port COM4 --baud 921600 --duration 4.0 --vdd-mv 3800 \
  --boot-mode vsys-pwron --pwron-pin D0 --pwron-active high --pwron-ms 100

# 4. PPK II one-shot capture WITH atomic 100 ms PWRON boot + inline bucket analysis (covers cold boot + 5 cycles)
# Omit --keep-power by default so Vsys cuts cleanly before offline analysis (add --keep-power ONLY if immediately followed by I2C/UART debug).
# (Or pass --steady-cycles 5 --target-period-ms 1000 instead of --duration 9.0; use --boot-mode vsys-pwron-hold if needed!)
python3 $RUNNER ppk2-capture --mode source --vdd-mv 3800 --power-on-after-ms 50 \
  --duration 9.0 --unverified-logic --analyze-buckets 200 \
  --boot-mode vsys-pwron --pwron-pin D0 --pwron-active high --pwron-ms 100

# 4b. Power on Vsys + 100 ms PWRON boot (e.g. before I2C debug or serial-peek)
python3 $RUNNER power --mode source --vdd-mv 3800 --state on --boot-mode vsys-pwron --pwron-pin D0 --pwron-active high --pwron-ms 100

# 5. Batch-zoom into multiple exact ms slices in ONE call (runs in-process in Bridge in < 0.1 s, includes p5/p25/median/p75/p95/p99!)
python3 $RUNNER ppk2-windows --windows "step24=3962.5:3972.0,step48=3972.0:3982.0,step96=3982.0:3992.0,sleep=4100:4900"
# Single window (add --percentiles for p5/p25/median/p75/p95/p99 distribution):
python3 $RUNNER ppk2-window --start-ms 3962.5 --end-ms 3972.0 --percentiles

# 6. Passthrough to any allowlisted skill (CH9114F / I2C)
python3 $RUNNER run ch9114f-gpio -- get D0
python3 $RUNNER run bes-chip-debug -- detect

# 7. Safe power-off when finished
python3 $RUNNER power --mode source --vdd-mv 3800 --state off
```

---

## 3. Log Port Recipes (BES `DEBUG_PORT` 规则 & 严禁盲猜 COM 口)

> **BES Universal Driver Rule**: All BES chips select the debug log UART via **`DEBUG_PORT`**. Whenever **`DEBUG_PORT=1`** (without a special `UART1_IOMUX_INDEX` override), **every BES chip routes logs through the multiplexed download port (`LOG_COM == DL_COM`)**.
>
> **Strict No-Guessing Rule**: NEVER probe an unconfirmed COM port from `bes-download ports` (e.g. `"先试 COM5"` — extra ports are commonly PPK II CDC or unwired CH9114F channels). Always match `DEBUG_PORT` to the exact Stage 0 physical wiring, and confirm the chip is booted (not in PMU-OFF after a `ppk2` `source` reset) before calling `serial-peek`.

1. **额外独立日志串口 (Recommended for Debug + Logging when a 2nd UART Cable Is Wired)**:
   - Hardware: Separate USB-UART physically wired to DUT log UART (e.g. `DEBUG_PORT=2` / UART1 → Stage 0 confirmed `LOG_COM`), while download UART stays on `DL_COM`.
   - Advantages: Zero COM contention with `dldtool`, no Analog I2C pin conflict, no temporary `DEBUG_PORT=1` build override needed, and clean capture of early boot logs.
2. **复用下载串口 (`LOG_COM == DL_COM`, Single-Cable Setup)**:
   - Hardware: Only one USB-UART cable attached to the download port; diagnostic firmware **MUST** be built with **`DEBUG_PORT=1`** (and no conflicting `UART1_IOMUX_INDEX` override) — never leave default `DEBUG_PORT=2` and guess another COM port.
   - **Rule 1 (No Simultaneous Open)**: Always wait for `bes_hil_runner.py flash` to exit and close `DL_COM` before calling `bes_hil_runner.py serial-peek --port <DL_COM>`.
   - **Rule 2 (Atomic Full Cold-Boot Log Capture — Solves Bridge `_hw_lock` Deadlock!)**: Do **NOT** try to run `serial-peek` and `power --state on` concurrently as two separate Bridge commands (global `_hw_lock` serializes them!). Always use the atomic **`boot-log`** subcommand, which opens `serial-peek` first and then runs `Vsys OFF -> discharge -> Vsys ON + 100 ms PWRON` (or `vsys-pwron-hold`) inside `_hw_lock`:
     ```bash
     python3 $RUNNER boot-log --port COM4 --baud 921600 --duration 4.0 \
       --vdd-mv 3800 --boot-mode vsys-pwron-hold --pwron-pin D0 --pwron-active high --pwron-ms 100
     ```
     If `boot-log` captures 0 bytes on a confirmed port, **do NOT sweep COM ports or baud rates (921600/1M/2M)** — pivot immediately to checking `DEBUG_PORT=1`, `--boot-mode vsys-pwron-hold`, clock/UART init, or I2C `detect`.
   - **Rule 3 (Stage 5 Cleanup)**: Strip `DEBUG_PORT=1` before Stage 6 clean acceptance build, and note USB-UART TX pull-ups can back-power µA leakage in deep sleep.

---

## 4. Reset-Less Flashing Modes (`vsys-pwron` vs `vsys-pwron-hold`)

When `RESET` is not wired and only `PWRON` (`D0`) + PPK II `Vsys` (`source` mode) are connected:
- **`vsys-pwron` (Default — Persistent PPK II Hold + Wait-for-SYNC Trigger)**:
  1. Ensures `PWRON` (`D0`) is `hiz` (no boot signal asserted).
  2. Starts persistent `ppk2-debug power --state on --hold --cycle-off-ms 800` (cold-discharges `Vsys`, energizes `3.8 V`, and **keeps the PPK II USB CDC port open** for the entire download so Nordic PPK II firmware never cuts `VOUT` on port close).
  3. Launches `bes-download flash` with in-process CH9114F `powerkey` trigger: waits until `dldtool.exe` prints `Wait for SYNC started`, then fires **one** clean `100 ms` `PWRON` pulse (`--pwron-active high|low`) and releases to `hiz`.
  4. Completes download, verifies `ret = 0` and `PROGRAMMING SUCCEEDED`, then cleanly powers down PPK II and closes the port.
- **`vsys-pwron-hold`** (Supported on `flash`, `power`, `boot-log`, AND `ppk2-capture`):
  - Asserts `PWRON` *before* energizing `Vsys` (with persistent PPK II hold on `flash`/`boot-log`), holds across the ramp + `--pwron-ms 100`, then releases to `hiz` (guaranteed `try ... finally` Hi-Z release). Use only for boards that require `PWRON` asserted during the `Vsys` rise.

---

## 5. Field-Verified BES & PPK II Pitfalls

1. **PPK II `source` Mode `set_mode` Reset & Missing `PWRON` Boot Pitfall (#1 Token Waster!)**:
   - `ppk2_cli.py capture --mode source` ALWAYS calls `driver.set_mode("source")`, which momentarily cuts PPK2 `VOUT` (`Vsys` → `0 V`).
   - Even if Stage 3 (`flash --reboot`) succeeded and booted the chip, starting Stage 4 `ppk2-capture --mode source` power-cycles `Vsys` and puts the BES chip back into **PMU-OFF standby (`~1–5 µA`)**!
   - **Fix**: Always pass `--power on` (or `--power-on-after-ms 50`) **AND `--pwron-pin <PIN> --pwron-active <high|low> --pwron-ms 100`** to `bes_hil_runner.py ppk2-capture` (omit `--keep-power` unless immediately followed by live I2C/UART inspection, so Vsys powers down cleanly before offline analysis). `bes_hil_runner.py` watches for the new PPK2 session directory (proving `set_mode` + `settle_ms` finished) and atomically fires a **strict `100 ms` `PWRON` boot pulse**.
   - If you ever forget `--pwron-pin` and see `< 0.05 mA` (`~1–5 µA`), `bes_hil_runner.py` now emits `pwron_boot_warning` immediately — do **NOT** modify firmware code before checking `PWRON` boot!
2. **Confirm `PWRON` Polarity, Drive Voltage & Strictly `100 ms` Boot Width**:
   - Never assume active-low (`LOW`): some BES EVBs (e.g. `best1700`) use active-high `PWRON` (idle `level = 0` in Hi-Z). Driving `HIGH` blindly on a GND-tied pin would short the output; always confirm polarity in Stage 0 and inspect `ch9114f get <pin>`.
   - If `PWRON` is active-high referenced to `Vsys` (`3.8 V`), a CH9114F set to `1v8` (`1.8 V`) may be below `V_IH` once `Vsys` is already at `3.8 V`; confirm CH9114F jumper/level shifter matches board spec.
   - **Strictly keep `PWRON` boot pulse at `100 ms` (`--pwron-ms 100`) and release to `hiz`**: `100 ms` = clean boot; holding `PWRON` longer (`500 ms` / `1000 ms`+) can trigger **post-boot PWRKEY functions** (key callbacks, pairing, UART0↔I2C switch, or PMU long-press shutdown/reset).
3. **Programmer Binary Matching (`programmer*.bin`)**:
   - If `dldtool` confirms `[SYNC]` and `CODE INFO`, then fails mid-`Send CODE msg` with `Break detected`, verify the bundled `programmer<chip>.bin` matches the exact board/revision (or pass `--programmer <path>`).
   - Always verify both `returncode == 0` AND no `PROGRAMMING FAILED` in `dldtool` output.
4. **BES `DEBUG_PORT=1` (Download-Port Multiplexing) vs Analog I2C & Never Guessing COM Ports**:
   - Across all BES chips, `DEBUG_PORT` selects the log UART, and **`DEBUG_PORT=1`** (without a special `UART1_IOMUX_INDEX` override) always routes logs through the multiplexed download port (which also shares physical pins with Analog I2C; long-press `PWRON` toggles UART0 ↔ I2C).
   - Never leave default `DEBUG_PORT=2` on a single-cable setup and guess an unconfirmed COM port (like `COM5`): `ports` includes PPK II CDC and unwired CH9114F channels.
   - Remove `DEBUG_PORT=1` for clean Stage 6 current measurements, and watch for USB-UART TX / I2C pull-up back-powering inflating µA sleep floors.
5. **BES `noapp_test` vs `ibrt`/Complex App Post-Boot Power Measurement Settle Rule**:
   - **Never measure power immediately upon DUT boot** — early boot inrush, clock/PMU calibration, flash init, and Bluetooth/RTOS startup invalidate current readings.
   - **`noapp_test` (`--scenario noapp_test`)**: Must wait **at least `500 ms` after boot** before running the power test / starting the steady-state measurement window (`post_boot_settle_ms >= 500`).
     - In firmware (`noapp_test`) or when slicing PPK2 steady-state windows, exclude at least the first `500 ms` after boot (or use `power --state on --pwron-pin D0 --post-boot-wait-ms 500` when booting before a separate `ppk2-capture --power unchanged` / power test).
   - **`ibrt` or other complex applications (`--scenario ibrt` / `--scenario complex`)**: Default wait is **at least `1 s` (`1000 ms`) after boot**, and the AI **MUST proactively ask the user in Stage 0**:
     1. Exact post-boot wait duration needed for the scenario to reach steady state (default `1000 ms`; e.g., `3000–10000 ms` for BT advertising/connection/sniff convergence);
     2. Whether power measurement should gate on a specific UART log marker (`ready_log_pattern`, e.g., `boot-log --port <LOG_COM> --until "<MARKER>"` before triggering the power measurement window).
   - `CURRENT_TEST=1` sets `NOSTD ?= 1` (compiling `platform/main/nostd_main.c` which `#include "noapp_main.cpp"`), `SLEEP_TEST ?= 1`, `NO_TIMER ?= 1`, `DEBUG_PORT ?= 2`.
   - Use `hwtimer` (AON 32 kHz) for deep-sleep periodic wakeup and `hal_sys_timer_delay(MS_TO_TICKS(ms))` for active frequency steps. Uncalibrated internal RC32K typically runs ~2–4% off nominal (`1000 ms` → `~1034 ms`, `10 ms` → `~10.3 ms`).
