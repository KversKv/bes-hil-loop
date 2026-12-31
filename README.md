# `bes-hil-loop` 使用指南

让 AI 自动完成 BES（恒玄）芯片的 **「改码 → 编译 → 烧录 → PPK II 实测功耗/波形 → 清理调试代码 → 验收报告」** 硬件在环（HIL）全链路闭环。

---

## 1. 需要什么？

### 硬件与接线（上电前必核对）
| 硬件 | 必备/可选 | 接线与安全要求 |
|---|---|---|
| **PPK II** | 必备 | `source` 供电模式：`VOUT` 接开发板 `Vsys`，**确保 `VIN` 无外部电源反灌**，确认供电电压（如 `3800 mV`）；若接 D0–D7 逻分线，需共 `GND` 且接 `VCC` 参考电平 |
| **CH9114F / BES_DEBUG_TOOL** | 必备 | 至少接 **`PWRON`**（默认 `D0`）且共 `GND`；**确认电平跳帽（`1v8` / `3v3`）与开发板一致**；`RESET` 可选（未接时用 `Vsys` 上下电 + `PWRON` 冷启动） |
| **USB-UART 串口** | 必备 | `TX ↔ RX` 交叉且共 `GND`，**关闭本机所有串口助手释放 COM 口**；日志串口支持：独立日志口 / 复用下载口 / 不抓日志 |
| **CH341 USB-I2C** | 可选 | 仅在需要读 PMU/GPIO 寄存器诊断时接入，需安装 CH341 驱动 |

### 软件与 Skill 部署
- **Windows 侧（接硬件）**：
  - Python 3 环境（需 `pyserial`、`numpy`，下方一键部署脚本会自动检查安装）。
  - 将 `bes-hil-loop` 与底层硬件子技能同级放在 `%USERPROFILE%\.agents\skills\`（或 `.claude\skills\`）：
    - **核心必选**：`ch9114f-gpio`、`bes-download`、`ppk2-debug`
    - **按需可选**：`bes-chip-debug`、`i2c-reg`（仅 I2C 诊断需要）
- **Linux 侧（编代码，仅远端编译 / VS Code Remote-SSH 模式需要）**：
  - 将 `bes-hil-loop` 放到 `~/.agents/skills/`（或 `~/.claude/skills/`）；也可在 Windows 跑一键部署时加 `--sync-linux-skill` 自动推送。

---

## 2. 怎么用？

### 2.1 开启 Windows Bridge

> **什么时候需要开？**
> - **远端 Linux Agent / VS Code Remote-SSH + Claude Code（推荐/常见）**：**需要开 Bridge**（AI 运行在远端 Linux，通过 Bridge + SSH 反向隧道操控你本地 Windows 上的硬件）。
> - **本地 Windows Agent + Samba 盘**：**无需开 Bridge**，直接跳过本节去 2.2 提需求即可。

在 **Windows PowerShell** 运行一键部署脚本（纯标准库、无需管理员权限；自动装依赖、分端口、同步 Token、拉起 Bridge 与自动重连 SSH 隧道）：

```powershell
# 首次部署（交互引导：按提示选 SSH Host / 端口 / 可选 Samba 盘即可）
python "$env:USERPROFILE\.agents\skills\bes-hil-loop\scripts\win_bridge_deploy.py"

# 或无交互一键启动（首次可顺便把 skill 同步到 Linux）
python "$env:USERPROFILE\.agents\skills\bes-hil-loop\scripts\win_bridge_deploy.py" --ssh-host <linux-host> --port 18766 --sync-linux-skill --yes
```

日常管理（配置自动保存在 `~/.bes_hil_bridge.config.json`，后续零参数执行）：

```powershell
python "$env:USERPROFILE\.agents\skills\bes-hil-loop\scripts\win_bridge_deploy.py" status            # 查看 Bridge 与隧道状态
python "$env:USERPROFILE\.agents\skills\bes-hil-loop\scripts\win_bridge_deploy.py" restart           # 更新 skill 后一键平滑重启
python "$env:USERPROFILE\.agents\skills\bes-hil-loop\scripts\win_bridge_deploy.py" stop              # 安全下电并停止
python "$env:USERPROFILE\.agents\skills\bes-hil-loop\scripts\win_bridge_deploy.py" logs              # 查看 Bridge 日志（加 --tunnel 看隧道日志）
python "$env:USERPROFILE\.agents\skills\bes-hil-loop\scripts\win_bridge_deploy.py" doctor --probe-hw # 环境 + 硬件连通性体检
```

> **隧道模式选择**：
> - **默认模式（推荐）**：内置后台 `ssh -N -R` 守护进程，网络抖动或 VDI 重连会自动重连。
> - **VS Code Remote-SSH 托管模式**：部署时加 `--no-tunnel`，脚本会自动把 `RemoteForward` 写入 `~/.ssh/config`（改完后重载一次 VS Code Remote-SSH 窗口即可），避免与 VS Code 抢占端口。
> - 另支持 `--install-startup` 注册零管理员权限开机自启，或 `--samba-root X:\` 通过 Samba 盘同步 Token。

---

### 2.2 给 AI 发 Prompt（要求与模板）

#### Prompt 编写要求
1. **想“一步到位、零追问直接跑完”**：一次给齐 **背景（编译指令）**、**目的（测试目标）**、**条件（4 项硬件必填 + `安全确认：OK`）**。只要硬件在线且无缺失项，AI 不会反复反问，直接自主跑完编译、烧录、测流、清理和报告。
2. **复杂工程（`ibrt` / 蓝牙 / 音频等）**：建议在模板里写清**开机后等待多久**或**等哪条串口日志关键字**再测功耗（`noapp_test` 默认开机稳 `≥ 500 ms`）。
3. **忘了模板怎么办**：直接对 AI 说 `给我 bes-hil-loop 的输入模板`，AI 会直接输出空白模板，不会提前动硬件。

#### 复制即用模板

```markdown
/bes-hil-loop

### 背景
- **编译指令（必填）**：`<如 make -j T=noapp_test BTH_AS_MAIN_MCU=1 CHIP_SUBSYS=bth CURRENT_TEST=1 CHIP=best1700 NOSTD=1>`
- **分支 / 前置改动（选填）**：`<默认当前 SDK 工作区；如需指定分支、合入 patch 或限定代码修改范围请注明>`

### 目的
- **功能与测试目标（必填）**：`<要实现什么功能、测试哪些场景/状态、期望指标>`
- **稳态等待/触发条件（选填，`ibrt`/蓝牙/音频等复杂场景建议注明）**：`<如开机后等待 3s 或出现指定日志关键字后再测功耗；noapp_test 默认 ≥ 500ms>`

### 条件
- **必填**：
  - **下载串口**：`<如 COM4>`
  - **PWRON IO**：`<如 D0（默认高有效、100ms；极性/电平跳帽不同请注明）>`
  - **日志串口**：`<独立 COMx / 复用下载口（如 COM4）/ 不抓日志>`
  - **DUT Vsys 电压**：`<如 3800 mV（默认 PPK II source；若外接供电注明 ammeter）>`
  - **安全确认**：`OK`（已核对 PWRON 与电平跳帽、PPK II Vsys 无外电反灌、串口已释放）
- **选填**：
  - **RESET IO**：`<如 D1 / 未接>`
  - **Logic IO（PPK II D0–D7）**：`<如 D0=PWRON, D1=Marker / 未接>`
  - **其它**：`<如 VDI 串口穿透时的 CH9114F 串口、Board Profile、I2C 只读调试等>`
```

#### 极简填写示例

```text
/bes-hil-loop
背景：使用 make -j T=noapp_test BTH_AS_MAIN_MCU=1 CHIP_SUBSYS=bth CURRENT_TEST=1 CHIP=best1700 NOSTD=1 编译，注意先合入 nostd_fs_build_fix.patch。
目的：测试 24M、48M、96M 三个主频的 WFI 电流，以及对应的 Maxpower 功耗。
条件：下载串口 COM4；PWRON 接 D0；日志复用 COM4；DUT Vsys = 3800 mV（PPK II source）；安全确认 OK；无 RESET / Logic IO。
```

---

## 3. 额外的坑与提示

1. **多人共用 Linux 编译机，务必一人一个端口**
   - `127.0.0.1:18765` 是 Linux 整机共享的；多人挤在同一端口会串台报 **`HTTP 401`**。首次部署时用 `--port <个人专属端口>`（如 `18766`）隔离。
2. **别用 VS Code 的 Ports 面板配隧道**
   - VS Code Ports 面板创建的是正向转发（`-L`），Bridge 需要的是**反向转发（`RemoteForward` / `-R`）**；直接使用 `win_bridge_deploy.py` 自动配置即可。同时确认 Linux `/etc/ssh/sshd_config` 开启了 `AllowTcpForwarding yes`（或 `remote`）。
3. **更新 Skill 后必须重启 Windows Bridge**
   - 拉取或修改 `bes-hil-loop` 脚本后，务必执行 `win_bridge_deploy.py restart`，否则后台老进程仍会运行旧逻辑。
4. **VDI 串口穿透识别不到 CH9114F / 重连后 COM 口变化**
   - VDI 仅透传 COM 口会丢失 USB VID/PID，导致无法自动识别 CH9114F。遇到这种情况，直接在 Prompt 的“其它”栏填上 CH9114F 的 `COMx`（或等 AI 探测列出可见 COM 口后补充）。
   - VDI 断线重连可能导致 `COMx` 重排，重连后先跑一次 `doctor` 核对串口号。
5. **单串口复用下载口抓日志的规则**
   - 仅接一根下载串口线时，BES 需临时加 `DEBUG_PORT=1` 编译才能在下载口出日志（AI 会在临时调试阶段处理，并在最终验收前自动清掉重编干净版）；**不要盲猜多余的 COM 口**（多出来的通常是 PPK II CDC 或未接线的 CH9114F 通道）。
6. **`PWRON` 极性、电平跳帽与 100 ms 脉宽**
   - 不同 BES 开发板 `PWRON` 有效极性可能不同（如 BES1700 EVB 为 `high` 有效），请务必核对板子极性与 CH9114F 的 `1v8/3v3` 跳帽。
   - 开机脉宽默认严格保持 `100 ms` 并释放为 `hiz`；脉宽过长容易触发长按关机或 UART0↔I2C 切换。
7. **深睡底电流偏高先排查外设反灌**
   - 串口线 TX 上拉、I2C 上拉或逻分线参考电平都会带来几十 µA 的漏电；如果要测绝对 µA 级深睡底噪，需要考虑外接调试线缆的反灌影响。
8. **闲置超 5 分钟触发看门狗锁定（Quarantine）**
   - Bridge 默认 300 s 无心跳会自动急停断电并锁定工作台以防干烧。如触发锁定，确认板子物理安全后让 AI 执行解除隔离（`lease clear-quarantine`）即可继续。
9. **你的未提交代码是安全的**
   - 闭环开始前会自动记录你原有的未提交改动，收尾阶段只清理本次 AI 引入的调试插桩，不会执行 `git reset --hard` 清掉你的工作区代码。

---

## 进阶参考（按需查阅）

- Agent 内部协议与完整 CLI：[SKILL.md](./SKILL.md)
- 跨主机拓扑细节与手动配置：[references/cross_host_and_recipes.md](./references/cross_host_and_recipes.md)
- BES 现场排障知识库（KB-001 ~ KB-011）：[references/troubleshooting/bes_knowledge_base.md](./references/troubleshooting/bes_knowledge_base.md)
- Stage 0 清单、报告结构与协议契约：[references/intake_and_report_templates.md](./references/intake_and_report_templates.md) · [references/protocol_and_contracts.md](./references/protocol_and_contracts.md)
