# Intake, Manifest & 33-Field Report Templates (`bes-hil-loop` v2.0)

Companion reference for [SKILL.md](../SKILL.md).

---

## 1. Stage 0 One-Shot Pre-Flight Intake Template

**Rule**: Pre-fill everything the user already stated and ask for ALL remaining missing items in **ONE single turn** so Stages 1–6 run autonomously within approved boundaries.

```markdown
### BES HIL 闭环任务信息一次性补全与安全确认（v2.0）

为实现授权边界内全流程零中途打断，请一次性确认/补齐以下缺失项（已提供的已自动预填）：

#### 1) 执行拓扑、板级配置与代码路径
- **执行方式**：
  - [ ] **方案 1（本地 Windows Agent + Samba 盘，免隧道）**：Windows 本机 + Samba `X:\...` + Linux SSH 编译机
  - [ ] **方案 2（远端 Linux Agent + Windows Lab Bridge，含 Windows VDI + VS Code Remote-SSH + Claude Code）**：Linux `127.0.0.1:<个人专属端口>`
- **Board Profile**（选填）：`<如 templates/board_profile.bes1700_evb.json / 自定义 JSON>`
- **芯片型号 / 子系统**：`<如 best1700 / BTH_AS_MAIN_MCU=1 CHIP_SUBSYS=bth>`
- **干净版编译命令**：`<make -j T=noapp_test ...>`
- **调试版附加参数**（选填）：`<复用下载口时加 DEBUG_PORT=1 / 独立日志口用默认 / 无>`
- **产物 BIN 路径**：`<out/noapp_test/noapp_test.bin>`
- **Programmer 文件**：`<默认内置 programmer<chip>.bin / 自定义路径>`
- **允许修改的代码范围**：`<如仅 platform/main/noapp_main.cpp 与 config/noapp_test/target.mk>`
- **基线模式 (`baseline_mode`)**：`<skip / use_existing / measure_before_change / compare_known_good>`

#### 2) 硬件 IO、串口与供电映射
- **PWRON 按键（必填）**：CH9114F 引脚 `<如 D0>` | **有效极性 `<high / low>`** | 开机脉宽 **`100 ms` 默认**（板级最大安全脉宽 `<默认 200 ms>`）| 启动/烧录方式 `<vsys-pwron / vsys-pwron-hold（上电斜坡需拉住 PWRON 时选此项，flash/boot-log/ppk2-capture 全链路支持）/ ch9114f>` | CH9114F 电平跳帽 `<1v8 / 3v3>` | **CH9114F 串口** `<默认 auto；VDI 串口穿透无法按 USB VID/PID 自动识别时，请直接指定 COMx（传入 --ch9114f-port COMx 或写进 Board Profile devices.gpio.port）>`
- **RESET 按键（选填）**：`<如 D1，高有效 100 ms / 未连接>`
- **DUT 下载串口**：`<如 COM4>` | 波特率 `<默认 921600>`
- **DUT 日志串口（三选一，严禁未确认盲猜 COM 口或轮询试波特率；冷启动抓日志请用原子 `boot-log`）**：
  - [ ] **额外独立串口**：已接线的 `<COMy>` | 波特率 `<921600>` | 对应 `DEBUG_PORT=<如 2>`
  - [ ] **复用下载口**：同 `<DL_COM>` | **BES 全系列规则：编译加 `DEBUG_PORT=1`（无特殊 `UART1_IOMUX_INDEX`）**
  - [ ] **不抓串口日志**（仅 PPK II / 逻分 / I2C）
- **PPK II 供电配置**：模式 `<默认 source / ammeter>` | 电压 **`--vdd-mv 3800`** | 允许安全电压区间 `<默认 3000–4350 mV>` | 最大连续通电时长 `<默认 600 s>`
- **PPK II 逻分 IO 映射**：`<如 D0=PWRON, D1=BootMarker / 未接逻分线>`
- **设备身份绑定（可选，推荐）**：PPK2 Serial `<可选>` | CH9114F Serial `<可选>`
- **CH341 USB-I2C 调试**（选填）：`<只读 / 未使用 / 仅允许指定寄存器写入>`

#### 3) 量化验收合同与执行预算（Stage 0 固化，执行中不得自行放宽）
- **测试目标**：`<简述功能与功耗目标>`
- **量化验收指标**：`<周期与容差、稳态均值上限、深睡电流上限、工作阶段电流、单周期电荷/能量、功能行为指标>`
- **测量合同**：`<预热时间 500 ms、采样时长 5 s、最少完整周期数 >= 2、缺失率 <= 0.1%>`
- **自主执行预算**（默认可沿用）：`max_total_runtime_s=3600`, `max_iterations=6`, `max_build_attempts=10`, `max_flash_attempts=8`, `max_capture_attempts=15`, `max_same_failure_count=3`, `max_no_improvement_iterations=3`, `max_power_on_s=600`, `max_modified_files=12`
- **敏感硬件操作授权**（默认全部禁止）：`eFuse/OTP 写=禁止`、`全片擦除=禁止`、`自定义 Flash 地址写=禁止`、`任意 I2C/PMU 写=禁止`

#### 4) 硬件安全环境确认（请回复确认 OK，绑定本次 Run 与有效期）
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
