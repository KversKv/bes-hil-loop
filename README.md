# `bes-hil-loop` 使用指南（BES 芯片硬件在环全链路闭环系统）

`bes-hil-loop`（v2.0）是一套面向 **BES（恒玄）SoC** 的端到端硬件在环（Hardware-in-the-Loop, HIL）研发、烧录与功耗/逻辑自动化验证系统。它将 **固件代码修改 → Linux 交叉编译 → SHA-256 校验上传 → 免复位/按键触发烧录 → PPK II 100 kS/s 电流与逻分实测 → 细粒度波形分析 → 调试插桩自动清理 → 33 项标准化验收报告 → 安全断电与资源释放** 串联为可审计、可恢复的闭环工作流。

---

## 1. 架构与核心特性

### 职责分离
| 层级 | 负责内容 |
|---|---|
| **AI Agent** | 理解需求、阅读 SDK、实现/修改固件、分析波形与串口日志、制定最小决断性实验 |
| **确定性 Python 运行时 (`scripts/bes_hil_runner.py` + `scripts/hil_core/`)** | Stage 0 参数与安全门禁、跨进程硬件租约（Lease + Fencing Token）、操作幂等账本（防重复烧录）、SHA-256 产物校验、子进程超时与看门狗 `emergency-stop`、工作区基线保护、`debug_manifest` 清理审计、33 项验收报告生成 |

### 依赖的 5 个底层硬件子技能（部署在 Windows 侧）
- `ch9114f-gpio`：控制 CH9114F / BES_DEBUG_TOOL 的 `D0/D1/D6/D7` 模拟 `PWRON` / `RESET` 按键并释放为 `hiz`
- `bes-download`：调用 `dldtool.exe` 与内置 `programmer*.bin` 完成串口烧录与启动日志捕获
- `ppk2-debug`：控制 Nordic Power Profiler Kit II（PPK II）的 `Vsys` 供电、100 kS/s 电流采样与 D0–D7 逻辑通道分析
- `bes-chip-debug` / `i2c-reg`：通过 CH341 USB-I2C 进行芯片识别、PMU/GPIO 寄存器只读诊断

---

## 2. 支持的执行拓扑与环境准备

`bes_hil_runner.py` 默认 `--transport auto`，自动识别当前宿主环境：

### 方案 1：远端 Linux Agent + Windows Lab Bridge（推荐，含 VDI + VS Code Remote-SSH）
适合代码在 Linux 服务器编译、硬件接在 Windows PC / VDI 的场景（**本指南及下方 BES1700 实战案例均基于此拓扑实测**）：

1. **双端部署 Skill**：
   - **Linux 侧**：将 `bes-hil-loop` 安装到 `~/.agents/skills/bes-hil-loop/`（或 `~/.claude/skills/bes-hil-loop/`）。
   - **Windows 侧**：准备任意 Python 3 环境（安装 `pyserial`、`numpy`）与 USB 驱动，将 `bes-hil-loop` 与 5 个自包含硬件子技能同级放置于 `%USERPROFILE%\.agents\skills\`（或 `%USERPROFILE%\.claude\skills\`）；完全独立运行，不依赖任何外部代码仓库。
2. **分配独立 Bridge 端口**（多人共用 Linux 编译机时避免 `18765` 冲突导致 `HTTP 401`）：
   - 在 Linux 写入 `~/.bes_hil_bridge.port`（如 `18766`）。
3. **配置 SSH 反向隧道（`RemoteForward`）**：
   - 在 Windows `%USERPROFILE%\.ssh\config` 对应 Host 下添加（**不要**用 VS Code 的 Ports 面板，那是 `-L` 正向转发）：
     ```sshconfig
     RemoteForward 127.0.0.1:18766 127.0.0.1:18766
     ServerAliveInterval 30
     ServerAliveCountMax 3
     ```
4. **在 Windows 启动硬化 Bridge**（仅绑定 `127.0.0.1`，无需管理员权限，可在任意目录直接运行 Skill 内单一入口脚本）：
   ```powershell
   python "$env:USERPROFILE\.agents\skills\bes-hil-loop\scripts\win_lab_bridge.py" `
     --port 18766 `
     --token-file X:\.bes_hil_bridge.token `
     --board-profile "$env:USERPROFILE\.agents\skills\bes-hil-loop\templates\board_profile.bes1700_evb.json"
   ```
   > **重要提醒**：每次更新 `bes-hil-loop` 脚本后，**必须重启 Windows 端的 `win_lab_bridge.py` 进程**，否则运行中的旧进程会继续执行旧逻辑（例如缺少持久化 PPK II `--hold` 供电保持）。
5. **VDI 串口穿透（`串口穿透`）兜底**：
   - 若 VDI 仅透传 COM 口而丢失 USB VID/PID，`doctor` 会返回 `ch9114f_port_required: true` 并列出可用 COM 口；此时直接通过 `--ch9114f-port COMx`（或环境变量 `BES_HIL_CH9114F_PORT=COMx` / Board Profile `devices.gpio.port`）指定 CH9114F 端口即可。

### 方案 2：本地 Windows Agent + Samba 盘（免隧道）
AI 运行在本地 Windows，通过 Samba（如 `X:\bes-code\bes-rc-sdk`）直接改码、SSH 触发 Linux 编译，硬件由 `bes_hil_runner.py` 本地进程直调，无需启动 Bridge 和 SSH 隧道。

### 方案 3：受控仿真模式（Mock）
```bash
python3 scripts/bes_hil_runner.py --transport mock --mock-scenario normal doctor
```
支持 16 种故障注入场景，所有结果带 `"simulation": true` 标记，**严禁用于真实硬件验收**。

---

## 3. 硬件接线与上电前安全检查清单

开始任务前请核对以下 3 项必选安全条件：

1. **PWRON / RESET（CH9114F）**：
   - 至少已接 `PWRON`（默认 `D0`）且与开发板共 `GND`；**确认 CH9114F 电平跳帽（`1v8` / `3v3`）与开发板 IO 电平匹配**。
   - 确认 `PWRON` 有效极性（如 BES1700 EVB 为 `high` 有效，Hi-Z 空闲电平为 `0`），开机脉宽严格保持 **`100 ms`**（过长脉宽会触发长按关机或 UART0↔I2C 切换）。
   - 未接 `RESET` 时，使用 PPK II `Vsys` 上下电 + `PWRON` 模拟冷启动复位。
2. **PPK II 供电（`Vsys`）**：
   - `source` 模式下将 PPK II `VOUT` 接开发板 `Vsys`，确保 `VIN` 无外部电源反灌，设定电压（如 `3800 mV`）位于板级安全区间（默认 `3000–4350 mV`）。
   - 若接入 PPK II 逻辑分析仪线（D0–D7），确认 `GND` 与 `VCC` 参考电平与板子一致。
3. **下载与日志串口**：
   - USB-UART 的 `TX ↔ RX` 交叉连接且共 `GND`，关闭本机所有串口助手释放 COM 口。
   - 明确日志串口策略（三选一，**严禁盲猜未确认的 COM 口或轮询试波特率**）：
     - **不抓串口日志**：仅通过 PPK II 电流/逻分波形验收（推荐用于纯功耗测试）。
     - **独立日志口**：指定已接线的独立 `LOG_COM`（如 `COM5`）与对应 `DEBUG_PORT=2`。
     - **复用下载口**：与 `DL_COM` 共口，临时调试编译加 `DEBUG_PORT=1`（Stage 5 清理后重编干净版），抓冷启动日志必须使用原子命令 `boot-log`。

---

## 4. 快速上手：如何用 AI 执行一次 HIL 闭环任务

### 4.1 推荐的提问模板（一步到位，减少来回确认）
在对话中输入 `/bes-hil-loop` 并附带编译命令、功能目标、量化验收标准和已知板级参数：

```text
/bes-hil-loop 请帮我完成以下 BES1700 开发板闭环开发与功耗验收：
1. 编译命令：make -j T=noapp_test BTH_AS_MAIN_MCU=1 CHIP_SUBSYS=bth CURRENT_TEST=1 CHIP=best1700 NO_STD=1
2. 功能目标：每 1s 唤醒 1 次（唤醒间隔 1s），每次唤醒主频依次切换 24M、48M、96M 各忙等 10ms（while(1)），随后进入深睡。
3. 硬件参数（如与默认 board_profile.bes1700_evb.json 一致可省略）：
   - 下载口 COM4，无独立日志口，PWRON=D0（高有效，100ms，1v8 跳帽），无 RESET
   - PPK2 source 3800mV，烧录模式 vsys-pwron-hold，采样启动模式 vsys-pwron
4. 验收指标：周期 1000ms ± 4%（至少 3 个稳态周期）、三阶电流递增且每档 ~10ms、深睡 <= 0.2mA、稳态均值 <= 2.0mA。
```

### 4.2 Stage 0–6 闭环流程
```text
Stage 0: 一次性补齐参数 + 3 项硬件安全确认（`init --confirm-all-safety`）
   ↓  [确认后全自动执行，授权边界内零中途打断]
Stage 1: 非侵入式 `doctor` + 获取硬件租约 `lease acquire` + 捕获工作区基线 `baseline` + 代码审计/修改
   ↓
Stage 2: Linux 本地/SSH 编译 + 校验产物 ELF 符号与 BIN SHA-256
   ↓
Stage 3: 发送 `heartbeat` + HTTP 分阶段上传（SHA-256 复验）+ 受控烧录 `flash`
   ↓
Stage 4: 原子 `ppk2-capture` 采样 + `ppk2-window` 精细窗口放大定位 + 问题排查迭代（受预算约束）
   ↓
Stage 5: 清理本次引入的临时调试插桩 + `manifest audit`（严格保留用户原有未提交改动）
   ↓
Stage 6: 干净版多周期 PPK II 实测验收 + `power --state off` / Hi-Z 核验 + `lease release` + 生成 33 项 `report.md`
```

---

## 5. `bes_hil_runner.py` 常用命令速查

> **⚠️ 重要 CLI 语法规则**：`--board-profile`、`--run-id`、`--lease-id`、`--fencing-token`、`--idempotency-key`、`--ch9114f-port` 均为**顶层全局参数**，**必须写在子命令（`init` / `lease` / `flash` / `ppk2-capture` 等）之前**！

```bash
RUNNER=~/.agents/skills/bes-hil-loop/scripts/bes_hil_runner.py
PROFILE=~/.agents/skills/bes-hil-loop/templates/board_profile.bes1700_evb.json
SDK_DIR=~/bes-code/bes-rc-sdk

# 1. 非侵入式环境自检（连通性、COM 口、CH9114F、PPK II）
python3 $RUNNER --board-profile $PROFILE doctor

# 2. Stage 0 初始化并绑定 3 项硬件安全确认（记下返回的 RUN_ID）
python3 $RUNNER --board-profile $PROFILE init \
  --goal "BES1700 1s wakeup + 24M/48M/96M 10ms steps + deep sleep" \
  --baseline-mode skip --confirm-all-safety

# 3. Stage 1 获取硬件租约（记下 LEASE_ID 与 FENCING_TOKEN）并捕获工作区基线
python3 $RUNNER --board-profile $PROFILE --run-id $RUN_ID lease acquire --ttl-s 600
python3 $RUNNER --board-profile $PROFILE --run-id $RUN_ID baseline --repo-dir $SDK_DIR

# 4. 每次上电/烧录/采样前刷新看门狗心跳（防止 Bridge 空闲超 300s 触发 emergency-stop）
python3 $RUNNER --board-profile $PROFILE --run-id $RUN_ID heartbeat

# 5. Stage 3 上传并烧录固件（BES1700 推荐使用 vsys-pwron-hold）
python3 $RUNNER --board-profile $PROFILE --run-id $RUN_ID \
  --lease-id $LEASE_ID --fencing-token $FENCE --idempotency-key flash-iter1 \
  flash out/noapp_test/noapp_test.bin --port COM4 --vdd-mv 3800 \
  --mode vsys-pwron-hold --pwron-pin D0 --pwron-active high --pwron-ms 100

# 6. （可选）原子抓冷启动串口日志（避免并发锁死锁；复用下载口需编译加 DEBUG_PORT=1）
python3 $RUNNER --board-profile $PROFILE --run-id $RUN_ID \
  --lease-id $LEASE_ID --fencing-token $FENCE \
  boot-log --port COM4 --baud 921600 --duration 4.0 --vdd-mv 3800 \
  --boot-mode vsys-pwron --pwron-pin D0 --pwron-active high --pwron-ms 100

# 7. Stage 4/6 PPK II 多周期电流采样（9.0s 可覆盖约 3.4s 启动 + 5 个完整 1s 稳态周期）
python3 $RUNNER --board-profile $PROFILE --run-id $RUN_ID \
  --lease-id $LEASE_ID --fencing-token $FENCE --idempotency-key cap-stage6 \
  ppk2-capture --mode source --vdd-mv 3800 --power-on-after-ms 50 \
  --duration 9.0 --keep-power --unverified-logic --analyze-buckets 450 \
  --boot-mode vsys-pwron --pwron-pin D0 --pwron-active high --pwron-ms 100 \
  > capture_stage6.json

# 8. 精细放大单个唤醒脉冲（查看 24M / 48M / 96M 毫秒级阶梯电流）与纯深睡窗口
python3 $RUNNER --board-profile $PROFILE --run-id $RUN_ID \
  ppk2-window --session "<PPK2_SESSION_DIR>" --start-ms 4474 --end-ms 4520
python3 $RUNNER --board-profile $PROFILE --run-id $RUN_ID \
  ppk2-window --session "<PPK2_SESSION_DIR>" --start-ms 4600 --end-ms 5400

# 9. Stage 5 调试插桩审计 & Stage 6 评估、安全断电、释放租约、生成 33 项报告
python3 $RUNNER --board-profile $PROFILE --run-id $RUN_ID manifest audit --repo-dir $SDK_DIR
python3 $RUNNER --board-profile $PROFILE --run-id $RUN_ID --lease-id $LEASE_ID --fencing-token $FENCE \
  power --mode source --vdd-mv 3800 --state off
python3 $RUNNER --board-profile $PROFILE run ch9114f-gpio -- get D0
python3 $RUNNER --board-profile $PROFILE --run-id $RUN_ID evaluate capture_stage6.json > acceptance.json
python3 $RUNNER --board-profile $PROFILE --run-id $RUN_ID report --acceptance-json acceptance.json
python3 $RUNNER --board-profile $PROFILE --run-id $RUN_ID --lease-id $LEASE_ID --fencing-token $FENCE \
  lease release

# 10. 异常处理：查询幂等操作结果 / 人工确认物理安全后解除看门狗隔离
python3 $RUNNER --board-profile $PROFILE --run-id $RUN_ID --idempotency-key flash-iter1 op-status
python3 $RUNNER --board-profile $PROFILE --run-id $RUN_ID lease clear-quarantine --note "Verified safe"
```

---

## 6. 实战参考：BES1700 1 s 周期三频台阶实测效果

基于本次实测（`best1700` BTH，`T=noapp_test CURRENT_TEST=1`，`Vsys = 3.8 V`，PPK II `100 kS/s`，连续 5 个稳态周期）：

| 实测项 | 实测结果 | 说明 |
|---|---|---|
| **唤醒周期**（4 周期均值） | **`1035.87 ms`**（抖动 `< 0.2 ms`） | `hwtimer`（未校准 RC32K）漂移 `+3.59%`，在 `±4%` 容差内 |
| **24 MHz 阶段**（`while(1)`） | **`~10.0 ms`** / **`~0.80 mA`** | `hal_fast_sys_timer_get()` 晶振快时钟精准计时 |
| **48 MHz 阶段**（`while(1)`） | **`~10.0 ms`** / **`~1.09 mA`** | 清晰阶梯跃升 |
| **96 MHz 阶段**（`while(1)`） | **`~10.0 ms`** / **`~1.44 mA`** | 清晰阶梯跃升，总活跃脉宽 `32.4 ms`（含 ~2 ms 唤醒开销） |
| **纯深睡电流** | **`72.3 µA`**（底噪 `4.7 µA`） | `DIG_DCDC` + `ULTRA_LOW_POWER`（串口线在位存在微安级反灌） |
| **稳态平均电流**（4 完整周期） | **`103.6 µA`**（`0.394 mW`） | 单周期电荷 `107.29 µC` / 能量 `407.69 µJ` |

---

## 7. 实战避坑与效率优化（实测总结）

1. **烧录与采样的 `PWRON` 模式选择不同**：
   - **烧录（`flash`）**：BES1700 EVB 需使用 `--mode vsys-pwron-hold`（上电斜坡期间保持 `PWRON` 拉起），使用 `vsys-pwron` 容易在 `waiting_sync` 超时 `45 s`。建议在 Board Profile 中直接将 `flash.default_mode` 设为 `"vsys-pwron-hold"`。
   - **采样（`ppk2-capture`）**：推荐使用 `--boot-mode vsys-pwron --pwron-ms 100`（单进程精确 `100 ms` 脉冲）。`ppk2-capture` 下使用 `vsys-pwron-hold` 会拆成两次独立 `ch9114f-gpio` 调用，因 Windows 进程启动开销导致 `PWRON` 实际拉高超过 `500 ms`，触发长按/延迟启动。
2. **PPK II `source` 模式切模式必然掉电**：
   - 即使刚烧录完重启，进入 `ppk2-capture --mode source` 时 PPK II 会瞬间断开 `VOUT`，芯片回到 PMU-OFF（`~1–5 µA`）。**必须**同时传入 `--power-on-after-ms 50 --pwron-pin D0 --pwron-active high --pwron-ms 100`，否则测到平直微安电流不是固件故障。
3. **防止看门狗误触发 Quarantine**：
   - Windows Bridge 默认看门狗 `heartbeat_timeout_s = 300 s`。若 Bridge 闲置超过 5 分钟再直接上电，会立即触发 `emergency-stop` 切断 `Vsys`、释放 GPIO 为 `hiz` 并隔离（`QUARANTINED`）工作台。
   - **做法**：上电/烧录/采样前先发一次 `heartbeat`；更新脚本后务必重启 `win_lab_bridge.py`；确认物理安全后用 `lease clear-quarantine` 恢复。
4. **一次性采足稳态周期 + 用 `ppk2-window` 看窄脉冲**：
   - Windows 侧 `ch9114f-gpio` 打开串口 + 芯片冷启动约占前 `3.4 s`。对于 `1 s` 周期的固件，直接用 `--duration 9.0` 一次采齐 5 个稳态周期，避免反复短采样。
   - 切勿仅凭全时段 sparkline 或 `50–100 ms` 粗桶判断窄脉冲（启动浪涌会压扁 `30 ms` 的低电流工作脉冲），务必用 `ppk2-window` 对稳态单周期做局部放大核验。
5. **耗时参考与优化方向**：
   - 理想单次闭环的**纯硬件执行时间仅约 `38.6 s`**（`flash` `17.8 s` + 9 s 采样 `15.4 s` + 安全断电与 Hi-Z 核验 `5.4 s`），Linux 增量编译仅 `0.36 s`。
   - Windows 侧每次调用 `ch9114f-gpio` / `ppk2-debug` / `ppk2-window` 存在约 `2.3–2.6 s` 的 Python 子进程冷启动开销，尽量减少不必要的零散探测与重复窗口调用。

---

## 8. 进阶参考文档

- 核心协议与安全不变量：[SKILL.md](./SKILL.md)
- 跨主机拓扑（VDI + Remote-SSH 6 点排坑）与硬件配方：[references/cross_host_and_recipes.md](./references/cross_host_and_recipes.md)
- Stage 0 确认单、Debug Manifest 与 33 项验收报告模板：[references/intake_and_report_templates.md](./references/intake_and_report_templates.md)
- JSON v2.0 协议、14 类错误码、租约/幂等与能力边界：[references/protocol_and_contracts.md](./references/protocol_and_contracts.md)
- BES 现场排障知识库（KB-001 ~ KB-011）：[references/troubleshooting/bes_knowledge_base.md](./references/troubleshooting/bes_knowledge_base.md)
- 板级配置与授权策略模板：[templates/board_profile.bes1700_evb.json](./templates/board_profile.bes1700_evb.json)、[templates/approval_policy.default.json](./templates/approval_policy.default.json)
