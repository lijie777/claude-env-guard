# ClaudeEnvGuard — Windows 原生 Claude 使用环境检测与修复工具设计规格

- **日期**：2026-12-10
- **目标平台**：Windows 10 / 11 (x64)，`.NET 5.0-windows` (WPF)
- **外部依赖**：零第三方 NuGet 包，零外部脚本依赖，输出轻量单文件 `ClaudeEnvGuard.exe`

---

## 1. 目标与范围

### 1.1 目标
提供一个双击即用的 Windows 原生桌面 GUI 工具，在每次开始 Claude 网页版或 Claude Code CLI 任务前，快速核验本机网络与环境是否存在风控红线（地区不支持、DNS 泄露、IPv6 泄露、WebRTC 泄露、时区/代理冲突），并对高频、安全、可逆的问题提供一键修复。

### 1.2 非目标（边界约束）
- 不修改或管理用户的代理订阅链接、节点密码或分流规则文件；
- 不强杀、重启或暴力覆写正在运行的 Clash Verge 配置；
- 不内置任何绕过 CAPTCHA / 人机校验或伪造浏览器指纹的功能；
- 不后台常驻轮询切换节点（按需双击运行检测）。

---

## 2. 架构与模块划分

采用清晰分层的 WPF MVVM 架构，各模块职责单一、可独立测试：

```text
claude-env-guard\
├── docs\superpowers\specs\2026-12-10-claude-env-guard-design.md
├── src\ClaudeEnvGuard\
│   ├── ClaudeEnvGuard.csproj          # net5.0-windows, UseWPF=true, 零 NuGet 依赖
│   ├── App.xaml / App.xaml.cs
│   ├── Models\
│   │   ├── CheckModels.cs             # CheckStatus, CheckCategory, CheckItemResult, FixActionType, EnvContext
│   │   └── AppSettings.cs             # 可选外置配置 (appsettings.json)
│   ├── Services\
│   │   ├── Parsers\
│   │   │   └── EnvParsers.cs          # 纯函数解析层：Trace / ip-api / Scamalytics / Clash YAML / Chrome JSON / ipleak DOM / IANA 时区映射
│   │   ├── Checks\
│   │   │   ├── IEnvCheck.cs           # 统一检测接口
│   │   │   ├── QuickChecks.cs         # 快速体检全部检测器（本地网络、代理、Cloudflare、IPv6、IP 信誉、时区、DNS 泄露、Chrome、内网）
│   │   │   └── DeepWebRtcCheck.cs     # 本机 Chrome/Edge Headless + 原生 CDP (ClientWebSocket) 实测 ipleak.net
│   │   ├── Fixes\
│   │   │   └── FixExecutor.cs         # 白名单一键修复与按需 UAC 提权执行器
│   │   └── EnvCheckOrchestrator.cs    # 并发调度、上下文传递、报告导出
│   ├── ViewModels\
│   │   ├── MainViewModel.cs           # 绑定状态、并发进度、命令与一键修复触发
│   │   └── CheckItemViewModel.cs      # 单条检测项卡片视图模型
│   └── Views\
│       ├── MainWindow.xaml / .cs      # 现代深色高分屏单窗口仪表盘
│       └── Styles\Theme.xaml          # 统一色板、卡片、徽章与按钮样式
└── tests\ClaudeEnvGuard.Tests\        # 纯逻辑自动化验证控制台测试器（零外部测试框架依赖，dotnet run 直接断言）
    ├── ClaudeEnvGuard.Tests.csproj
    └── Program.cs
```

> 注：测试采用零 NuGet 的轻量断言项目（直接引用核心解析与判定类库/源码并通过 `dotnet run` 返回退出码 0/非 0），避免在离线或受限网络下因 NuGet 包下载失败导致测试不可跑。

---

## 3. 检测项清单与判定标准

### 3.1 快速体检（启动自动运行，并发执行，预计 5～12 秒）

执行分两个阶段，避免串行等待：
- **阶段 1（并发，无依赖）**：TUN 网卡与 `strict-route`、Windows 多宿主 DNS 策略、系统/环境变量代理、Cloudflare Trace (`claude.ai`)、IPv6 泄露、Chrome 配置、公司内网 GitLab。
- **阶段 2（拿到阶段 1 出口 IP 与国家码后并发）**：`ip-api.com` 归属与时区差、`scamalytics.com` 欺诈分、`bash.ws` 5 组随机域名 DNS 泄露与跨区脱节判定。

| 分组 | 检查项 | 实测方式 | 判定标准 |
| :--- | :--- | :--- | :--- |
| **红线防泄露** | Claude 接入地区 | `GET https://claude.ai/cdn-cgi/trace` | `loc` 在不支持列表（`CN/HK/MO/RU/BY/KP/IR/SY/CU`）或不可达 → `FAIL`；其他受支持地区 → `OK` |
| **红线防泄露** | DNS 泄露与跨区脱节 | `bash.ws` 5 组随机域名探测 + 结果 JSON | 任意 `country == cn` → `FAIL`；0 `cn` 但国家集合与出口国不一致 → `WARN`；0 `cn` 且全同国 → `OK` |
| **红线防泄露** | IPv6 泄露 | `GET https://api6.ipify.org?format=json`（5s 超时）+ 检查物理网卡 IPv6 绑定 | 不可达 → `OK`；可达 → `WARN`（附带公网 IPv6 与禁用修复按钮） |
| **红线防泄露** | Clash 严格路由 | 读取 `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\clash-verge.yaml` 的 `strict-route` 及活跃 TUN 网卡 | TUN 活跃且 `strict-route: true` → `OK`；未开严格路由或无 TUN → `WARN` |
| **红线防泄露** | Windows 多宿主 DNS | 读取 `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DisableSmartNameResolution` | 值等于 `1` → `OK`；未设置或为 `0` → `WARN` |
| **IP 与环境** | IP 归属与类型 | `http://ip-api.com/json/{ip}` | `proxy == true` → `FAIL`；`hosting == true` → `INFO`；住宅/移动 → `OK` |
| **IP 与环境** | Scamalytics 欺诈分 | `GET https://scamalytics.com/ip/{ip}` 解析 `Fraud Score` | `<= 25` → `OK`；`26~60` → `WARN`；`> 60` → `FAIL`；限流/超时 → `INFO` |
| **IP 与环境** | 时区一致性 | 对比本机当前 UTC 偏移（含夏令时）与 `ip-api.com` 返回的 `offset` | 差值 `0` 小时 → `OK`；非 `0` → `WARN`（显示相差小时数与目标时区） |
| **IP 与环境** | 多端出口一致性 | 检查 `HKCU\...\Internet Settings\ProxyEnable` 与 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` | 均为空/关闭 → `OK`；存在开启的系统代理或代理环境变量 → `WARN` |
| **IP 与环境** | Chrome 安全 DNS 与代理 | 只读解析 Chrome `Local State` (`dns_over_https`) 与 `Default\Preferences` (`intl.accept_languages`、`proxy`) | 无国内 DoH 模板且无冲突代理 → `OK`；指向国内 DoH 或存在浏览器级代理 → `WARN` |
| **本地兼容** | 公司内网域名 | DNS 查询 `appsettings.json` 中的 `InternalHost`（默认为空则跳过，示例 `gitlab.internal.example.com`） | 解析到私有内网 IP（`10.*`/`172.16-31.*`/`192.168.*`）→ `OK`；解析失败 → `INFO` |

### 3.2 深度浏览器检测（按需点击按钮触发，预计 10～15 秒）

| 分组 | 检查项 | 实测方式 | 判定标准 |
| :--- | :--- | :--- | :--- |
| **红线防泄露** | 浏览器 WebRTC & `ipleak.net` DNS | 拉起本机 `chrome.exe`（回退 `msedge.exe`）`--headless=new --remote-debugging-port={randomPort} --user-data-dir={tempDir}`，通过原生 `HttpClient` + `ClientWebSocket` 打开 `https://ipleak.net` 等待 9 秒后提取 `document.body.innerText` 解析 WebRTC 与 DNS 块 | WebRTC 仅含 mDNS + 与出口一致的公网 IP，且 DNS 列表无 `China` → `OK`；暴露非出口公网 IP 或出现 `China` DNS → `FAIL` |

**进程清理保证**：所有临时无头浏览器实例均绑定在 `try/finally` 与窗口 `Closing` 事件中，结束时强制 `Kill(entireProcessTree: true)` 并删除临时 `--user-data-dir`，不残留僵尸进程或磁盘垃圾。

---

## 4. 一键修复清单与安全边界

程序默认以**普通用户权限**运行；需要管理员权限的修复项采用“拉起提权后的单次系统命令（`UseShellExecute = true, Verb = "runas"`）”，等待执行完成后自动重跑关联检测项：

| 修复项 | 执行命令 / 机制 | 权限 | 安全与回滚 |
| :--- | :--- | :--- | :--- |
| **禁用多宿主 DNS 并刷新策略** | 写 `HKLM\...\DNSClient\DisableSmartNameResolution=1` + `gpupdate /target:computer /force` + `ipconfig /flushdns` | UAC 提权 | 删除该注册表键值即恢复默认 |
| **同步系统时区到节点时区** | IANA → Windows 时区映射表 + `tzutil /s "{WindowsTzId}"` | UAC 提权 | 界面底部常驻「恢复北京时间 (`China Standard Time`)」快捷按钮 |
| **关闭物理网卡 IPv6** | 弹窗二次确认后执行 `Disable-NetAdapterBinding -Name '{iface}' -ComponentID ms_tcpip6` | UAC 提权 | 明确提示可能影响国内校园网/NAS/PT，可在网卡属性勾选恢复 |
| **关闭残留 Windows 系统代理** | 将当前用户注册表 `ProxyEnable` 设为 `0` | 普通权限 | 保留原 `ProxyServer` 字符串，不破坏原设置 |
| **Clash 严格路由引导** | 唤醒运行中的 Clash Verge 窗口（或启动程序）并弹出简明勾选步骤 | 普通权限 | 不擅自改写 Clash YAML 或重启代理内核 |

---

## 5. 界面与交互设计

- **窗口规格**：单窗口，默认 `920 × 720`（最小 `780 × 580`），深色现代仪表盘风格（Slate 深底 + 卡片分层 + 清晰绿/黄/红语义徽章 + 微软雅黑 / Segoe UI 清晰渲染）。
- **顶部总览区**：
  - 左侧：大号状态圆灯 + 总体结论（`全部通过，可以开始 Claude 任务` / `无红线泄露，有 N 项提示` / `发现 N 项高风险项，建议先修复`）+ 关键信息胶囊（`出口 IP · 地区`、`Scamalytics`、`DNS`）。
  - 右侧：主按钮 **`重新快速体检`**、次按钮 **`WebRTC 深度检测`**、辅助按钮 **`复制报告`**。
- **中部滚动卡片区**：按「红线防泄露」「IP 与环境一致性」「本地兼容项」三组展示；每项显示状态徽章、标题、结果摘要，失败/警告且支持修复的项在右侧动态显示 **`一键修复`** 按钮；点击可展开/查看详情。
- **底部状态栏**：最近体检时间与耗时、管理员权限标识、`恢复北京时间`、`打开 Clash Verge`、`打开 ipleak.net`。

---

## 6. 容错与边界处理

- **超时隔离**：每项网络探测独立 `CancellationTokenSource`（5～10s）；取消上一轮未结束的体检后再开启新一轮，防止竞态覆盖 UI。
- **反爬/限流降级**：`scamalytics.com` 或 `ip-api.com` 偶发限流/网络波动时仅标 `INFO/WARN`，不影响其他项判定。
- **无本机 Chrome/Edge**：深度检测时若均未找到可执行文件，给出友好提示并引导点击底部 `打开 ipleak.net`。
- **可选外置配置**：同目录若存在 `appsettings.json`，读取 `InternalHost`（默认空，跳过内网检查；可按需配置如 `gitlab.internal.example.com`）与 `ClashConfigPath`（默认 `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\clash-verge.yaml`）；文件缺失时直接使用默认值。

---

## 7. 验收标准

1. `tests\ClaudeEnvGuard.Tests` 全部单元断言通过（退出码 `0`），覆盖所有解析器、时区映射、DNS 泄露/跨区判定与 `ipleak.net` 文本解析。
2. `dotnet publish` 产出独立可运行的 `ClaudeEnvGuard.exe`，本机启动正常、高分屏排版无重叠/截断。
3. 本机实测快速体检全部项实时刷新、WebRTC 深度检测能拉起无头 Chrome 获取真实结果并零进程残留、一键修复（如时区切换与恢复）实测生效。
