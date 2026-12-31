# Intake, Manifest & 33-Field Report Templates (`bes-hil-loop` v2.0)

Companion reference for [SKILL.md](../SKILL.md).

---

## 0. Concise User Input Template (Direct Output When User Asks for a Template)

**Usage Rule**: When the user asks for an input template or asks what information to provide (e.g., `输入模板`, `提问模板`, `需要提供哪些信息`, `怎么提需求`), reply **directly** with the concise copy-paste template below (plus the short example) — **do NOT run `doctor` or initiate Stage 0** until the user actually submits a task.

### 空白填写模板（可直接复制填写）

```markdown
### 背景
- **编译指令（必填）**：`<如 make -j T=noapp_test BTH_AS_MAIN_MCU=1 CHIP_SUBSYS=bth CURRENT_TEST=1 CHIP=best1700 NOSTD=1>`
- **分支 / 前置改动（选填）**：`<默认当前 SDK 工作区；如需指定分支、合入 patch 或限定代码修改范围请注明>`

### 目的
- **功能与测试目标（必填）**：`<要实现什么功能、测试哪些场景/状态、期望获取什么数据或验收指标>`
- **稳态等待/触发条件（选填，`ibrt`/蓝牙/音频等复杂场景建议注明）**：`<如开机后等待 3s 或出现指定日志关键字后再测功耗；noapp_test 默认 ≥ 500ms>`

### 条件
- **必填**：
  - **下载串口**：`<如 COM4>`
  - **PWRON IO**：`<如 D0（默认高有效、100ms；极性/电平跳帽不同可注明）>`
  - **日志串口**：`<独立 COMx / 复用下载口（如 COM4）/ 不抓日志>`
  - **DUT Vsys 电压**：`<如 3800 mV（默认 PPK II source 模式；若外部供电注明 ammeter）>`
  - **安全确认**：`OK`（已核对 PWRON 与电平跳帽、PPK II Vsys 无外电反灌、串口已释放）
- **选填**：
  - **RESET IO**：`<如 D1 / 未接>`
  - **Logic IO（PPK II D0–D7）**：`<如 D0=PWRON, D1=Marker / 未接>`
  - **其它（选填）**：`<如 CH9114F 串口（VDI 串口穿透时）、Board Profile、I2C 只读调试等>`
```

### 实际填写示例

```markdown
### 背景
- **编译指令**：`make -j T=noapp_test BTH_AS_MAIN_MCU=1 CHIP_SUBSYS=bth CURRENT_TEST=1 CHIP=best1700 NOSTD=1`
- **分支 / 前置改动**：当前工作区，注意先合入 `nostd_fs_build_fix.patch`

### 目的
- 测试 `24M`、`48M`、`96M` 三个主频的 WFI 电流；
- 同时测试上述三个主频对应的 Maxpower 功耗并汇总对比。

### 条件
- **必填**：下载串口 `COM4`；PWRON 接 `D0`；无额外串口，日志复用 `COM4`；DUT `Vsys = 3800 mV`（PPK II `source` 模式）；安全确认 `OK`
- **选填**：无 RESET、无 Logic IO
```

> 提示：若已填齐全部必填项（含**安全确认 `OK`**）且只读硬件探测（`doctor`）全部就绪（无 VDI 串口穿透缺口、非未写明等待策略的 `ibrt`/复杂场景），Agent 将**零追问**直接执行 `init --confirm-all-safety` 并全自动跑完 Stage 1–6；若有缺失项，则仅汇总追问一次。

---

## 1. Stage 0 One-Shot Pre-Flight Intake Template

**Mandatory Zero-Re-Interrupt Rules (Execute Before Sending the Stage 0 Message)**:
1. **Run non-invasive `doctor` FIRST** (read-only): probe Bridge reachability, visible COM ports (`bes-download ports`), PPK2 serial/port, and CH9114F auto-detection (`ch9114f_port_required`). Never wait until Stage 1 to discover VDI serial-port passthrough or a stopped Bridge!
2. **Pre-fill & Compress — Never Dump Blank Boilerplate**: Split your single Stage 0 message into two crisp sections:
   - **A. 已自动探测 / 已默认沿用（无误则无需回复）**：items already stated by the user, detected by `doctor`, or loaded from Board Profile.
   - **B. 仅需您本次一次性补充/确认（编号精简列表 + 3 项安全确认回复 OK）**：ONLY the genuinely missing items from the complete checklist below.
3. **Hard Rule**: Ask **every** missing item in **ONE single turn** so Stages 1–6 run autonomously without any second interruption.

### Complete Stage 0 Checklist (Audit All 4 Groups; Pre-Fill Known Items & Ask Only Missing Ones)

```markdown
### BES HIL 闭环任务信息一次性补全与安全确认（v2.0）

> 已先执行只读硬件探测（`doctor`）：Bridge `<在线/本地直连/未启动>` | 可见 COM 口 `<COMx, ...>` | PPK2 `<Serial / COM / 未检测到>` | CH9114F `<自动识别 COMx / 串口穿透需手动指定>`

#### A) 已确认 / 默认沿用（无异议无需重复填写）
- `<列出从首句、Board Profile、doctor 探测已确定的配置与默认预算>`

#### B) 请一次性补充/确认以下缺失项（完成后将全自主执行 Stage 1–6，不再中途打断）

##### 1) 执行拓扑、SDK 路径与编译配置
- **执行方式 & 连接信息**：
  - [ ] **方案 1（本地 Windows Agent + Samba 盘，免隧道）**：Windows Samba 路径 `<如 X:\bes-code\bes-rc-sdk>` + Linux SSH 编译机 `<user@host>` + Linux SDK 路径 `<如 ~/bes-code/bes-rc-sdk>` + 工具链 PATH `<如 /opt/gcc-arm-none-eabi-10.3-2021.10/bin>`
  - [ ] **方案 2（远端 Linux Agent + Windows Lab Bridge，含 VDI + Remote-SSH + Claude Code）**：Linux SDK 路径 `<绝对路径>` + Bridge 个人专属端口 `<127.0.0.1:PORT>` + Token 文件路径（若 `doctor` 未通，请确认 Windows 端 Bridge 与 `RemoteForward` 已启动）
- **Board Profile**（选填）：`<如 templates/board_profile.bes1700_evb.json / 自定义 JSON>`
- **芯片型号 / 子系统**：`<如 best1700 / BTH_AS_MAIN_MCU=1 CHIP_SUBSYS=bth>`
- **干净版编译命令**：`<make -j T=noapp_test ...>`
- **调试版附加参数**（选填）：`<复用下载口时加 DEBUG_PORT=1 / 独立日志口用默认 / 无>`
- **多配置/多频点构建策略**（如有对比测试）：`<单目录 / 独立 O=build24、build48、build96 隔离目录>`
- **产物 BIN 路径**：`<out/noapp_test/noapp_test.bin>`
- **Programmer 文件**：`<默认内置 programmer<chip>.bin / 自定义路径>`
- **允许修改的代码范围**：`<如仅 platform/main/noapp_main.cpp 与 config/noapp_test/target.mk>`
- **基线模式 (`baseline_mode`)**：`<skip / use_existing / measure_before_change / compare_known_good>`

##### 2) 硬件 IO、串口与供电映射
- **PWRON 按键（必填）**：CH9114F 引脚 `<如 D0>` | **有效极性 `<high / low>`** | 开机脉宽 **`100 ms` 默认**（板级最大安全脉宽 `<默认 200 ms>`）| 启动/烧录方式 `<vsys-pwron / vsys-pwron-hold（上电斜坡需拉住 PWRON 时选此项，flash/boot-log/ppk2-capture 全链路支持）/ ch9114f>` | CH9114F 电平跳帽 `<1v8 / 3v3>` | **CH9114F 串口** `<自动识别为 COMx / VDI 串口穿透请从可见 COM 列表中指定 COMx>`
- **RESET 按键（选填）**：`<如 D1，高有效 100 ms / 未连接>`
- **DUT 下载串口**：`<如 COM4>` | 波特率 `<默认 921600>`
- **DUT 日志串口（三选一，严禁未确认盲猜 COM 口或轮询试波特率；冷启动抓日志请用原子 `boot-log`）**：
  - [ ] **额外独立串口**：已接线的 `<COMy>` | 波特率 `<921600>` | 对应 `DEBUG_PORT=<如 2>`
  - [ ] **复用下载口**：同 `<DL_COM>` | **BES 全系列规则：编译加 `DEBUG_PORT=1`（无特殊 `UART1_IOMUX_INDEX`）**
  - [ ] **不抓串口日志**（仅 PPK II / 逻分 / I2C）
- **PPK II 供电配置**：模式 `<默认 source / ammeter>` | 电压 **`--vdd-mv 3800`** | 允许安全电压区间 `<默认 3000–4350 mV>` | 最大连续通电时长 `<默认 600 s>` | PPK2 设备 `<默认自动 / 多台或穿透时指定 Serial 或 COMx>`
- **PPK II 逻分 IO 映射**：`<如 D0=PWRON, D1=BootMarker / 未接逻分线>`
- **设备身份绑定（可选，推荐）**：PPK2 Serial `<可选>` | CH9114F Serial `<可选>`
- **CH341 USB-I2C 调试**（选填）：`<只读 / 未使用 / 仅允许指定寄存器写入>`

##### 3) 测试场景、开机后等待策略与量化验收合同（Stage 0 固化，执行中不得自行放宽）
- **测试目标**：`<简述功能与功耗目标>`
- **测试场景与开机后功耗测试等待策略（必填）**：
  - 场景类型：`<noapp_test / ibrt / 其它复杂应用（BT/BLE/TWS/ANC/音频等）>`
  - **开机后等待时长 (`post_boot_settle_ms`)**：
    - `noapp_test` 场景：**强制开机稳定 ≥ `500 ms` 后**才开始功耗测试/统计稳态窗口；
    - `ibrt` 或其它复杂场景：**默认开机 ≥ `1 s`（`1000 ms`）后**才开始功耗测试 —— **请确认实际需要等待多久（如 `1 s` / `3 s` / `5 s`）**；
  - **是否依赖串口日志标志 (`ready_log_pattern`)**（`ibrt`/复杂场景必问）：`<否，纯按时长等待 / 是，等待出现指定日志关键字（如 "ibrt_ready" / "enter_sniff"）后再开始功耗测试>`
  - **前置交互/触发方式**（`ibrt`/复杂场景必问）：`<全自动开机进入目标状态 / 需发特定串口 CLI/AT 命令 / 需外部设备配合（如手机连蓝牙、按键、出入盒）>`
- **量化验收指标**：`<周期与容差、稳态均值上限、深睡电流上限、工作阶段电流、单周期电荷/能量、功能行为指标>`
- **测量合同**：`<开机后稳定等待 >= 500 ms (noapp_test) 或 >= 1000 ms (ibrt/复杂场景)、采样时长 >= 5 s、最少完整周期数 >= 2、缺失率 <= 0.1%>`
- **自主执行预算**（默认可沿用）：`max_total_runtime_s=3600`, `max_iterations=6`, `max_build_attempts=10`, `max_flash_attempts=8`, `max_capture_attempts=15`, `max_same_failure_count=3`, `max_no_improvement_iterations=3`, `max_power_on_s=600`, `max_modified_files=12`
- **敏感硬件操作授权**（默认全部禁止）：`eFuse/OTP 写=禁止`、`全片擦除=禁止`、`自定义 Flash 地址写=禁止`、`任意 I2C/PMU 写=禁止`

##### 4) 硬件安全环境确认（请回复确认 OK，绑定本次 Run 与有效期）
- [ ] **PWRON / RESET**：最低已接 `PWRON` 且共 `GND`，CH9114F 电平跳帽与板子匹配（未接 `RESET` 时允许 PPK II `Vsys` 上下电 + `PWRON` 模拟复位）
- [ ] **PPK II Vsys**：`Vsys` 接 PPK II `VOUT`（`source` 模式 `VIN` 无外电，`--vdd-mv` 符合板子规格）；如接逻分线，`GND` 与 `VCC` 参考电平已接
- [ ] **下载与 Debug 环境**：串口 TX↔RX 交叉共 `GND`，所有串口助手已关闭释放 COM 口；如用 VDI + Remote-SSH，双端 Skill、`RemoteForward` 个人专属端口及 USB 重定向已核对；如用 I2C，CH341PAR 驱动就绪
```

---

## 2. Stage 1 Debug Instrumentation Manifest

Managed deterministically via `bes_hil_runner.py manifest add/clean/audit` and persisted in `<run_dir>/debug_manifest.json`.
Every entry records: `id`, `file_path`, `kind`, `change_class` (`DEBUG_INSTRUMENTATION` / `EXPERIMENTAL_CHANGE`), `purpose`, `before_hash`, `patch`, `run_id`, `iteration_id`, `expected_removal`, `cleaned`, `clean_verification`.
`USER_EXISTING` edits captured by `baseline` are **never** modified or cleaned (note: protected from deletion ≠ hardware-verified; include them when auditing anomalies).

---

## 3. Stage 6 Final Acceptance Report (33-Field Schema)

Generated automatically via `python3 scripts/bes_hil_runner.py report --run-id <RUN_ID>` into `<run_dir>/report.json` and `<run_dir>/report.md`.
Unmeasured values MUST be `null`, `NOT_MEASURED`, or `UNVERIFIED` — never fabricated, inferred from commands, or populated from Mock simulation data.

1. 任务目标 (`1_goal`)
2. Run ID (`2_run_id`)
3. 硬件和芯片信息 (`3_hardware_and_chip`)
4. 执行拓扑 (`4_topology`)
5. 板级配置 (`5_board_profile`)
6. 安全授权范围摘要 (`6_approval_summary`)
7. 用户原始工作区状态 (`7_initial_workspace_baseline`)
8. 正式功能修改 (`8_functional_changes`)
9. 调试插桩及清理结果 (`9_debug_manifest_cleanup`)
10. 每轮实验假设 (`10_experiment_hypotheses`)
11. 每轮修改及实验结果 (`11_experiment_iterations`)
12. 编译工具链和构建配置 (`12_build_toolchain_and_config`)
13. 最终固件 SHA-256 (`13_final_firmware_sha256`)
14. 烧录及版本验证结果 (`14_flash_and_version_verification`)
15. 供电与开机证据 (`15_power_and_boot_evidence`)
16. 实际测量窗口 (`16_measurement_window`)
17. 采样质量 (`17_sampling_quality`)
18. 完整周期数量 (`18_complete_cycles`)
19. 平均电流 (`19_mean_current_ma`)
20. 深睡电流 (`20_deep_sleep_current_ma`)
21. 工作电流 (`21_active_current_ma`)
22. 周期与占空比 (`22_period_and_duty`)
23. 单周期电荷和能量 (`23_charge_and_energy_per_cycle`)
24. 验收指标目标值与实际值 (`24_acceptance_targets_vs_actuals`)
25. Baseline 与最终版本差异 (`25_baseline_vs_final_diff`)
26. 失败项与未确认项 (`26_failures_and_unverified`)
27. 执行次数和预算消耗 (`27_execution_counts_and_budget`)
28. 最终 Vsys 状态 (`28_final_vsys_state`)
29. 最终 PWRON / RESET 状态 (`29_final_pwron_reset_state`)
30. 其他反向供电风险 (`30_back_power_risks`)
31. 硬件资源释放状态 (`31_hardware_lease_release`)
32. 原始证据文件索引 (`32_evidence_file_index`)
33. 最终验收结论 (`33_final_verdict` — 独立记录 `acceptance_verdict`, `task_outcome`, `hardware_safety_outcome`, `full_success`)
