# ClaudeEnvGuard

<p align="left">
  <strong>简体中文</strong> | <a href="README.en.md">English</a>
</p>

<p align="left">
  <a href="https://github.com/lijie777/claude-env-guard/releases/latest"><img src="https://img.shields.io/github/v/release/lijie777/claude-env-guard?style=flat-square&color=10b981" alt="Latest Release"></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0ea5e9?style=flat-square" alt="Platform">
  <img src="https://img.shields.io/badge/Stack-C%23%20%2F%20WPF%20(.NET%205)-6366f1?style=flat-square" alt="Stack">
  <img src="https://img.shields.io/badge/Dependencies-Zero%20NuGet-f59e0b?style=flat-square" alt="Zero Dependencies">
  <a href="LICENSE"><img src="https://img.shields.io/github/license/lijie777/claude-env-guard?style=flat-square" alt="License"></a>
</p>

**Windows 原生 Claude 使用环境自检与一键修复工具（C# / WPF · 零外部依赖 · 轻量单文件仅 ~400 KB / 另提供免运行库自包含版）**

> 启动自动执行 15 项本地和第三方体检。仅在点击官方检测时请求 Claude 官方服务。另有 WebRTC 和 UDP 两项可选诊断。

**v1.5.2 检测分流**

联网检测要求 Windows 上的 Clash Verge Rev 以规则模式运行，并开启 TUN、自动路由、严格路由和 DNS 劫持。程序通过本地命名管道只读检查 Mihomo 的运行状态、规则顺序和 `Claude-US` 选择，并核对生成配置中的 `no-resolve`、Fake-IP 及指向 `#Claude-US` 的 HTTPS DNS 策略。程序不改 Clash 配置，也不切换节点。

无法确认分流时，该项会显示「已跳过」。例如 `ip-api.com`、`proxycheck.io` 缺少专用规则时，归属地和信誉检查不会使用默认组。DNS 比对可使用同一轮 `bash.ws` 返回的客户端国家码，前提是客户端 IP 与 ipify 一致。浏览器子请求、STUN 和内网域名解析也受检查。请勿为了通过检测而将内网域名发往公网 DNS。手动启动 Claude 客户端不在检测分流范围内。规则预检无法保证发出请求后配置或网络不会变化。

<p align="center">
  <img src="docs/assets/screenshot-main.png" alt="ClaudeEnvGuard 主界面截图" width="840" />
</p>

---

## 目录

- [为什么做这个工具](#为什么做这个工具)
- [核心特性](#核心特性)
- [检测项与判定标准](#检测项与判定标准)
- [一键修复清单与安全边界](#一键修复清单与安全边界)
- [快速开始](#快速开始)
- [可选外置配置（appsettings.json）](#可选外置配置appsettingsjson)
- [为什么开了 TUN 仍会泄露 DNS？](#为什么开了-tun-仍会泄露-dns)
- [推荐配套 Clash Verge / Mihomo 覆写配置](#推荐配套-clash-verge--mihomo-覆写配置)
- [架构与目录结构](#架构与目录结构)
- [运行测试](#运行测试)
- [常见问题（FAQ）](#常见问题faq)
- [免责声明](#免责声明)

---

## 为什么做这个工具

日常在 Windows 上同时使用 **Claude 网页版** 与 **Claude Code CLI** 时，最容易踩的隐蔽网络坑包括：

1. **以为开了 TUN 模式就万事大吉，其实仍在泄露国内 DNS**：Windows 默认开启“智能多宿主名称解析”，而 Chrome 内置异步 DNS 又不走 Windows 组策略；如果 Clash Verge 未开 `strict-route`，系统或浏览器仍会向物理网卡的国内运营商 DNS 发包。
2. **浏览器与 CLI 出口割裂**：残留的系统代理开关或终端 `HTTP_PROXY` 环境变量，导致网页和终端走不同出口。
3. **DNS 跨区脱节**：订阅把 DNS 硬绑在 `#自动选择` 测速组，后台自动切换后出现“网页 IP 在美国、DNS 在香港/日本”。
4. **换节点后难以快速复核**：每次切完节点要分别打开 `ipleak.net`、`scamalytics.com`、`ip-api.com`、检查时区和 `claude.ai/cdn-cgi/trace`，繁琐且容易漏项。

**ClaudeEnvGuard** 将上述整套排查与修复流程整合进一个轻量原生 Windows 桌面程序中，双击即测、实时刷新、按需一键修复。

---

## 核心特性

- **极简原生单文件**：基于 `.NET 5.0-windows` WPF 构建，**零第三方 NuGet 依赖**，内嵌 7 档分辨率专属护盾图标；提供仅 **~400 KB** 的极小轻量版与免安装运行库的完全自包含单文件版，启动极快。
- **三组检测**
  - **启动自动快速体检（并发执行，约 5～14 秒）**：15 项系统与网络指标并行探测，完成一项立刻刷新卡片。
  - **Claude 官方检测（3 项）**：快速体检完成后，点击右上角「Claude 官方检测」或官方分组右侧「运行官方检测」。两个按钮执行同一组检测。
  - **按需 WebRTC 深度检测（约 10～12 秒）**：直接驱动本机已安装的 Chrome / Edge 无头实例（原生 `ClientWebSocket` CDP 协议，无需 Playwright 或 Electron），一次实测 `https://ipleak.net` 的真实 WebRTC mDNS/公网 IP、浏览器端 DNS 列表、浏览器 IPv6 探针与真实 `Intl` 时区/语言，结束后通过 `Browser.close` 自动零残留清理。
- **白名单可逆一键修复**：默认以**普通权限**启动（不弹烦人的 UAC 窗口）；仅点击需要管理员权限的修复按钮时按需触发单次 UAC 提权，所有修复项均经过系统白名单校验且完全可逆。
- **启动规则**：快速体检完成且无阻断项时，官方检测和 WebRTC 可跳过。已执行的官方检测或 WebRTC 若有高风险或未确认项，须手动复测对应组。快速复测会清除上轮样本，保留未解除的阻断。UDP 始终不参与启动门控。
- **凭据隔离**：检测用 HTTP 客户端禁用 Cookie 和自动重定向。浏览器与 IPv6 探测子进程只继承指定的系统变量。CLI 配置在本机解析，仅保留端点的协议、主机、端口和代理变量名。检测不调用 Claude 登录命令。手动打开网页或启动 CLI 时仍使用原有账号环境。
- **检测详情与报告**：20 项检查分别展示【数据来源】【实测数据】【判定依据】，跳过或失败时说明原因。报告隐藏代理凭据、URL 查询参数、用户目录和内网检查中的域名与地址。仍包含公网出口 IP、地区和 DNS 等诊断信息，分享前请检查。

---

## 检测项与判定标准

### 1. 快速体检（启动自动运行，15 项）

第三方出口由 `api.ipify.org` 提供，失败后尝试 `api64.ipify.org`，均失败时不会改查 Claude。第三方结果不能代表 Claude 网页或 API 看到的 IP。新版使用 `ipify-history.json` 单独记录，原 `egress-history.json` 保留。

| 分组 | 检查项 | 检测原理 | 判定标准 |
| :--- | :--- | :--- | :--- |
| **红线防泄露** | **DNS 泄露与跨区脱节检测** | 并发向 `bash.ws` 发送 5 组随机域名探测并读取权威 DNS 记录 | 检出任意中国 DNS → `高风险`；0 中国 DNS 但 DNS 国家与出口 IP 国家不一致 → `提示`；0 中国 DNS 且全部同国 → `通过`，无记录或关键字段不足 → `未确认` |
| **红线防泄露** | **IPv6 泄露检测** | 并行检查 Windows IPv6 绑定、默认路由、全局单播地址和 `api6.ipify.org`，结合本轮 Clash 配置 | 外部返回 IPv6 → `提示`。系统明确报告网络不可达或不支持地址族 → `通过`。遇到 EOF、超时等连接失败，仅在有活跃物理网卡且全部禁用 IPv6、无 IPv6 默认路由和全局单播地址、Clash 的 `ipv6` 与 `dns.ipv6` 均为 `false` 时按本机状态通过。证据不足、HTTP 错误或无效响应 → `未确认`。 |
| **红线防泄露** | **TUN 虚拟网卡与 Clash 严格路由** | 检查活跃 TUN 网卡（`Meta/Mihomo/Clash/Wintun`）与 `clash-verge.yaml` 中的 `tun.strict-route` | TUN 活跃且 `strict-route: true` → `通过`；未开严格路由或未检测到 TUN → `提示` |
| **红线防泄露** | **Clash DNS 与硬熔断配置深度审计** | 解析 `clash-verge.yaml` 校验 `dns.enable`、`enhanced-mode`、`fake-ip-filter-mode`、`dns.ipv6`、`respect-rules`、`nameserver`、`nameserver-policy` 受保护域名冲突、`sniffer`（`enable` + `parse-pure-ip`）、残留自动测速组/provider 健康检查，以及 `Claude-US` 熔断组纯净度（与排除词一致）、Anthropic 官方三段入口 IP（`160.79.104.0/23`、`153.61.224.0/22`、`2607:6bc0::/48`）、`claude.exe`/`codex`/`ChatGPT` 主进程正则与内网直连顺序、附属域名（`claudemcpcontent.com`、`oaistatsig.com`、`openaimerge.com`）规则与 DNS 策略 | 全部合规且 `Claude-US` 仅含美国节点与 `REJECT` → `通过`；缺 `sniffer`/IP 段/主进程正则/附属域名、规则顺序有误伤风险、存在冲突 DNS 策略或自动测速组 → `提示`；关键字段缺失、列表无法识别或组缺少节点/`REJECT` → `未确认`；`Claude-US` 混入非美/`DIRECT`/信息节点 → `高风险` |
| **红线防泄露** | **Windows 多宿主 DNS 防并发策略** | 读取 `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DisableSmartNameResolution` | 值为 `1` → `通过`；未配置或为 `0` → `提示` |
| **IP 与环境** | **IP 归属、类型与 Proxy 标记** | 查询 `ip-api.com` 获取国家/城市、ASN、`hosting`/`mobile`/`proxy` 标记（使用第三方检测出口） | `proxy=true` → `高风险`；`hosting=true` → `信息`（提示机房属性）；住宅/移动 → `通过` |
| **IP 与环境** | **Scamalytics IP 欺诈分** | 请求 `https://scamalytics.com/ip/{ip}` 提取 `Fraud Score` | `<= 25` → `通过`；`26~60` → `提示`；`> 60` → `高风险`；限流/超时 → `信息` |
| **IP 与环境** | **多源代理/VPN 标记与共享设备估算（proxycheck.io）** | 调用免 Key `proxycheck.io` v2（`vpn=3&asn=1&risk=2`）交叉核验 `VPN`/`Proxy` 标记、风险分与 `devices` 估算设备数 | `VPN=是`/`Proxy=是` 或风险分 `>= 67` → `高风险`；单 IP 估算设备 `>= 20` 或风险分 `50~66` → `提示`；其余字段齐全 → `通过`，数据不足、限额或超时 → `信息`（遥测估算值不等于机场实时在线人数） |
| **IP 与环境** | **多库 GeoIP 归属地一致性（防广播/假地区 IP）** | 比对 `ip-api countryCode` 与 `proxycheck.io isocode` 两库国家码 | 任一来源命中不支持地区优先判为 `高风险`。仅比对同一 IP 的国家码，一致 → `通过`，分歧 → `提示`，来源不足 → `信息` |
| **IP 与环境** | **出口 IP 历史漂移监测（本机记录）** | 对比本机 `%LOCALAPPDATA%\ClaudeEnvGuard\ipify-history.json` 上次基准出口 IP/国家 | 未变 → `通过`；同国换 IP 或同 `/32` IPv6 池变动 → `信息`；24 小时内跨国漂移 → `提示` |
| **IP 与环境** | **系统时区与节点一致性** | 对比本机当前 UTC 偏移（含夏令时）与节点 `offset` | 差值 `0` 小时 → `通过`；非 `0` → `提示`（显示相差小时数，支持一键同步） |
| **IP 与环境** | **多端出口一致性** | 检查 `HKCU\...\Internet Settings\ProxyEnable` 与 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` | 均关闭/未设置 → `通过`；存在系统代理开关或代理环境变量 → `提示` |
| **IP 与环境** | **Chrome 安全 DNS、语言、定位与代理配置** | 按 `HKLM 策略 → HKCU 策略 → Local State` 优先级解析 `DnsOverHttpsMode`，并只读检查 `Default\Preferences`（`intl.accept_languages`、`geolocation`、`proxy`） | 安全 DNS 已关闭（`off`，防 DoH/ECH 绕过 Clash 分流）、无国内 DoH、无代理覆盖、首选语言为英文（如 `en-US`）且未对 `claude.ai`/`anthropic.com` 开启定位授权 → `通过`；任一项异常 → `提示` |
| **IP 与环境** | **Claude Code CLI 配置洁净度** | 只读检查环境变量与 `~/.claude/settings.json` 中的 `ANTHROPIC_BASE_URL` 与代理设置（不提取密钥或 Token 字段） | 未发现第三方中转 `ANTHROPIC_BASE_URL` 或冲突代理 → `通过`；指向非 `api.anthropic.com` 或含冲突代理 → `提示` |
| **本地兼容** | **公司内网域名兼容检查** | 对 `appsettings.json` 中的 `InternalHost` 做 4 秒超时 DNS 解析 | 解析到 RFC1918 私网 IP（`10.*`/`172.16-31.*`/`192.168.*`）→ `通过`；未配置则跳过 |

### 2. Claude 官方检测（手动执行，3 项）

一次点击发起 4 个 GET 请求。对 `claude.ai/cdn-cgi/trace` 进行 3 次独立采样，首个有效样本用于展示 Claude 网页出口，全部样本用于核对地区和多连接稳定性。样本不足时提示复测，已发现的高风险优先。另用 1 次未认证的 `api.anthropic.com/v1/messages` 请求检查 API 连通性，不发送对话、不判断账号状态，也不能推断 API 出口 IP。

### 3. 可选深度诊断（2 项）

| 分组 | 检查项 | 检测原理 | 判定标准 |
| :--- | :--- | :--- | :--- |
| **红线防泄露** | **浏览器 WebRTC、`ipleak.net` DNS、IPv6 与真实 `Intl` 时区** | 以独立临时 `--user-data-dir` 启动本机 Chrome / Edge `--headless=new`，通过原生 CDP WebSocket 一次核验 `ipleak.net` WebRTC/DNS/IPv6 与浏览器真实 `Intl` 时区/语言 | WebRTC/DNS/IPv6 均 0 泄露且浏览器时区与节点一致 → `通过`；浏览器时区不一致 → `提示`；检出泄露 → `高风险`，实测数据不全或超时 → `未确认` |
| **可选深度诊断** | **UDP STUN 连通性与出口一致性** | 快速体检完成后，在列表底部点击「运行 UDP 诊断」，用 Cloudflare / Google STUN 核对本轮 IPv4 出口 | 一致时通过，未获有效响应或出口不一致时提示。仅供参考，不测试 QUIC。重新体检会清空上轮结果。 |

---

## 一键修复清单与安全边界

本工具坚持**克制、最小化、完全可逆**的修复原则：**绝不修改你的订阅链接/节点密码，绝不强杀或暴力改写正在运行的 Clash Verge 配置文件**。

| 修复按钮 | 实际执行动作 | 权限 | 安全校验与回滚方式 |
| :--- | :--- | :---: | :--- |
| **一键禁用并刷新**（多宿主 DNS） | 写入 `DisableSmartNameResolution = 1` + 执行 `gpupdate /target:computer /force` + `Clear-DnsClientCache` | UAC 单次提权 | 删除该注册表值即可恢复 Windows 默认行为 |
| **同步节点时区** | 将出口 IP 的 IANA 时区映射为标准 Windows 时区并执行 `Set-TimeZone` + 刷新 .NET 时区缓存 | UAC 单次提权 | 严格校验目标时区位于 `TimeZoneInfo.GetSystemTimeZones()` 白名单；界面底部常驻 **「恢复北京时间」** 按钮 |
| **关闭物理网卡 IPv6** | 弹窗二次确认后，仅对当前存在的活跃物理网卡执行 `Disable-NetAdapterBinding -ComponentID ms_tcpip6` | UAC 单次提权 | 执行前复核活跃物理网卡，执行后逐项读回绑定状态；在 Windows 网卡属性中重新勾选 IPv6 即可恢复 |
| **关闭系统代理** | 将当前用户注册表 `ProxyEnable` 设为 `0` | 普通权限 | 保留原 `ProxyServer` 字符串不删除，随时可重开 |
| **一键关闭安全 DNS**（Chrome DoH） | 写入 `HKCU\Software\Policies\Google\Chrome\DnsOverHttpsMode = off` | 普通权限 | 免 UAC 提权；若检测到被 `HKLM` 策略强制锁定则拒写并提示；删除该值即可恢复默认 |
| **打开设置指引**（Clash 严格路由） | 自动唤醒 Clash Verge 窗口并在顶部提示栏展示勾选路径 | 普通权限 | 不改动运行中的配置文件，避免与 GUI 冲突或中断任务 |
| **打开 Chrome 设置** | 按异常类型直达 Chrome 对应设置页（`security` / `content/location` / `languages`） | 普通权限 | 仅在本地 Chrome 打开对应设置页，不直接改写用户 Profile 文件 |

---

## 快速开始

### 方式一：直接下载预编译版本（推荐）

前往 [GitHub Latest Release](https://github.com/lijie777/claude-env-guard/releases/latest) 按需下载，无需配置环境：

| 下载文件 | 体积 | 适用场景 |
| :--- | :---: | :--- |
| **`ClaudeEnvGuard-win-x64-standalone.exe`** | ~144 MB | **免安装任何运行库**（内置 .NET 运行时），Windows 10/11 x64 双击即用 |
| **`ClaudeEnvGuard.exe`** | ~400 KB | **极小轻量版**，需本机已安装 [.NET 5.0 Desktop Runtime](https://dotnet.microsoft.com/en-us/download/dotnet/5.0) |

> 若使用「WebRTC 深度检测」功能，需本机已安装 Google Chrome 或 Microsoft Edge（Windows 10/11 默认自带 Edge）。

### 方式二：源码构建并运行

```powershell
git clone https://github.com/lijie777/claude-env-guard.git
cd claude-env-guard

# 运行单元测试（261 项断言）
dotnet run --project tests/ClaudeEnvGuard.Tests/ClaudeEnvGuard.Tests.csproj

# 直接启动 GUI
dotnet run --project src/ClaudeEnvGuard/ClaudeEnvGuard.csproj
```

### 方式三：自行打包单文件 `ClaudeEnvGuard.exe`

```powershell
# 框架依赖单文件（约 400 KB，需本机已有 .NET 5 Desktop Runtime）
dotnet publish src/ClaudeEnvGuard/ClaudeEnvGuard.csproj -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true -p:DebugType=None -p:DebugSymbols=false -o publish

# 完全自包含单文件（约 144 MB，目标机免安装 .NET Runtime）
dotnet publish src/ClaudeEnvGuard/ClaudeEnvGuard.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -p:DebugSymbols=false -o publish/standalone
```

发布完成后直接双击 `publish\ClaudeEnvGuard.exe` 即可使用（可右键发送到桌面创建快捷方式）。

---

## 可选外置配置（`appsettings.json`）

程序开箱即用，无需任何配置文件。如需开启**公司内网域名兼容检查**或自定义 Clash Verge 配置路径，可复制仓库根目录的 [appsettings.example.json](appsettings.example.json) 到 `ClaudeEnvGuard.exe` 同目录并重命名为 `appsettings.json`：

```json
{
  "InternalHost": "gitlab.internal.example.com",
  "ClaudeWorkDir": "D:\\work",
  "ClashConfigPath": "%APPDATA%\\io.github.clash-verge-rev.clash-verge-rev\\clash-verge.yaml"
}
```

- `InternalHost`：留空 `""` 时自动跳过内网检查；填入内网域名后，每次体检都会核验它仍能正常解析为私有内网 IP，确保防泄露配置没有误伤内网访问。
- `ClaudeWorkDir`：可选，指定点击「启动 Claude Code CLI」时的默认工作目录（留空则默认打开用户主目录 `%USERPROFILE%`）。
- `ClashConfigPath`：支持 `%APPDATA%` 等环境变量展开，默认为 Clash Verge Rev 的 `clash-verge.yaml`。

> `appsettings.json` 已被加入 `.gitignore`，避免提交私人内网域名。

---

## 为什么开了 TUN 仍会泄露 DNS？

```mermaid
flowchart TD
    A["海外域名解析请求"] --> B["Windows 系统服务 (Dnscache)"]
    A --> C["Chrome / Chromium 内置异步 DNS"]
    B -->|"未设 DisableSmartNameResolution=1 或未 gpupdate"| D["并发/回退发往物理网卡国内 DNS"]
    C -->|"不受 Windows 组策略约束 + strict-route: false"| D
    D --> E["权威 DNS 抓到国内运营商 DNS (泄露)"]
    B -->|"禁用多宿主 DNS + gpupdate /force"| F["全部收敛到 TUN 虚拟网卡"]
    C -->|"Clash Verge 开启 strict-route: true"| F
    F --> G["Mihomo Fake-IP + 跟随主策略组的海外 DoH (0 泄露)"]
```

这就是为什么很多用户在命令行测着没漏、一开浏览器去 `ipleak.net` 依然能看到本地运营商 DNS 的根本原因：**系统层和浏览器层必须双管齐下**。

---

## 推荐配套 Clash Verge / Mihomo 覆写配置

如果你的机场订阅默认把 `dns.nameserver` 绑定在 `#自动选择`（自动测速组后台切去港/日会导致 DNS 与主节点跨区脱节），可以参考下面这份覆写脚本（在 Clash Verge「订阅 → 右键编辑脚本」中配置）：

```javascript
function main(config, profileName) {
  const cnDns = ["https://223.5.5.5/dns-query", "https://doh.pub/dns-query"];

  const dns = config.dns || {};
  dns.ipv6 = false;
  dns["respect-rules"] = true;
  dns.nameserver = ["https://1.1.1.1/dns-query"]; // 遵循规则自动走主策略组，不硬绑 #自动选择
  dns["proxy-server-nameserver"] = cnDns;
  dns["direct-nameserver"] = cnDns;
  dns["direct-nameserver-follow-policy"] = true;
  dns["nameserver-policy"] = Object.assign({}, dns["nameserver-policy"], {
    "geosite:cn,private": cnDns,
  });

  config.dns = dns;
  return config;
}
```

---

## 架构与目录结构

```text
claude-env-guard/
├── README.md                                             # 简体中文文档
├── README.en.md                                          # English documentation
├── LICENSE
├── .gitignore
├── appsettings.example.json
├── docs/
│   └── superpowers/
│       ├── specs/2026-12-10-claude-env-guard-design.md   # 设计规格文档
│       └── plans/2026-12-10-claude-env-guard.md          # 分步实施计划
├── src/
│   ├── ClaudeEnvGuard.Core/                              # 纯核心类库（可独立单测）
│   │   ├── Models/
│   │   │   ├── CheckModels.cs                            # 强类型结果与上下文模型
│   │   │   └── AppSettings.cs                            # 可选 JSON 配置加载
│   │   ├── Parsers/
│   │   │   └── EnvParsers.cs                             # 纯函数解析与判定引擎（含 RFC 5389 STUN 解码）
│   │   ├── Checks/
│   │   │   ├── IEnvCheck.cs                              # 统一检查器接口
│   │   │   ├── WindowsIpv6State.cs                       # 只读核对 Windows IPv6 绑定、路由与地址
│   │   │   ├── OfficialChecks.cs                         # 官方手动检测
│   │   │   ├── ProbeIsolation.cs                         # 检测子进程环境与调试地址限制
│   │   │   ├── QuickChecks.cs                            # 15 项快速体检与按需 UDP 诊断
│   │   │   └── DeepWebRtcCheck.cs                        # 原生 CDP 无头浏览器深度检测
│   │   ├── Fixes/
│   │   │   └── FixExecutor.cs                            # 白名单可逆一键修复、提权与 Claude 启动器
│   │   └── Services/
│   │       ├── EgressHistoryStore.cs                     # 本机出口 IP 基准历史存储
│   │       └── EnvCheckOrchestrator.cs                   # 多阶段并发调度与报告导出
│   └── ClaudeEnvGuard/                                   # WPF 桌面应用层 (MVVM)
│       ├── Assets/app.ico                                # 7 档分辨率专属护盾图标
│       ├── App.xaml / App.xaml.cs                        # 应用入口与全局异常兜底
│       ├── Styles/Theme.xaml                             # Slate Dark 主题样式
│       ├── ViewModels/
│       │   ├── RelayCommand.cs                           # 同步/异步命令（带异常保护）
│       │   ├── CheckItemViewModel.cs                     # 单项卡片视图模型
│       │   └── MainViewModel.cs                          # 主界面编排、门控与交互逻辑
│       └── Views/
│           └── MainWindow.xaml / MainWindow.xaml.cs      # 主窗口界面
└── tests/
    └── ClaudeEnvGuard.Tests/                             # 零依赖断言测试器（261 项离线单测 + 实机烟雾测）
        └── Program.cs
```

---

## 运行测试

### 1. 离线单元测试（261 项断言，秒级完成）

覆盖 Cloudflare Trace 解析、不支持地区判定、Anthropic API WAF 响应判定、`ip-api` 与时区偏差/映射、Scamalytics 解析、`proxycheck.io` 多源代理/VPN 与共享设备估算、第三方 GeoIP 差异与官方检测隔离、本机出口历史漂移与读写、多连接出口锁定与同 `/32` IPv6 池识别、`bash.ws` DNS 泄露/跨区/畸形 JSON、Clash YAML 注释/`strict-route`、`sniffer`、Anthropic IP 段、主进程正则与内网直连顺序、附属域名与 `Claude-US` 硬熔断审计、Chrome `HKLM`/`HKCU` DoH 策略优先级/首选语言/定位授权识别、Claude Code CLI 设置解析与官方端点校验、RFC 5389 STUN 解码与 Transaction ID 校验、RFC1918 私网判定、`ipleak.net` IPv4/IPv6 解析、时区与网卡命令注入白名单拦截、`CheckItemViewModel.CanFix` 通知回归、配置加载与报告生成。另包含缺失数据、脱敏、启动门控和修复结果校验的回归测试。网卡测试在本机 Windows PowerShell 中使用模拟命令，无需提权，不修改真实网卡。

```powershell
dotnet run --project tests/ClaudeEnvGuard.Tests/ClaudeEnvGuard.Tests.csproj
```

### 2. 实机端到端集成测试（连接真实外网与本机无头 Chrome）

```powershell
dotnet run --project tests/ClaudeEnvGuard.Tests/ClaudeEnvGuard.Tests.csproj -- --live
```

---

## 常见问题（FAQ）

**Q1：每次切换代理节点时，程序会自动弹出检测吗？**
不会。本工具不常驻后台监听节点切换，避免额外资源占用和频繁探测外部检测站；在换完节点或准备开始 Claude 任务前双击运行即可，约 10 秒出快速体检结果。

**Q2：为什么 `Scamalytics` 或 `proxycheck.io` 有时显示限流/限额已满？**
`Scamalytics` 对短时间高频访问可能触发限流，`proxycheck.io` 免 Key 接口每 IP 每日限 100 次查询（共享出口节点容易被同 IP 其他用户提前用完额度）。这两项在受限时均会自动降级为参考信息（`INFO`），不会阻塞其他核心防泄露检测。

**Q3：为什么不直接在 Chrome 里把安全 DNS 设为 `automatic` 或强制 Cloudflare（`secure` 模式）？**
Chrome 开启内置安全 DNS 时，不仅可能导致无法解析公司内网域名，还会走 DoH 直连纯 IP 或触发 Cloudflare ECH（`cloudflare-ech.com`）隐藏真实 SNI，导致网页版 Claude/ChatGPT 绕过 Clash 域名分流掉进兜底组。推荐通过本工具「一键关闭安全 DNS」（`DnsOverHttpsMode = off`），再配合 Clash Verge 的 `strict-route: true`、`sniffer` 与 `nameserver-policy`（加密 DoH），即可兼顾 0 泄露、精准分流与内网访问。

**Q4：修改系统时区后，为什么已经打开的 Chrome 标签页时间没变？**
Chromium 会为已打开的渲染进程缓存启动时的系统时区。新建标签页或重启一次 Chrome 后，网页读取到的 `Intl` 时区即会同步更新。

---

## 免责声明

本工具仅用于本地网络配置诊断、DNS/IPv6/WebRTC 隐私泄露自检与系统网络排障学习，不包含任何代理服务、绕过人机验证或自动化账号操作功能。请遵守所在地法律法规及各服务提供商的使用条款（ToS）。
