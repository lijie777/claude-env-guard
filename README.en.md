# ClaudeEnvGuard

<p align="left">
  <a href="README.md">简体中文</a> | <strong>English</strong>
</p>

<p align="left">
  <a href="https://github.com/lijie777/claude-env-guard/releases/latest"><img src="https://img.shields.io/github/v/release/lijie777/claude-env-guard?style=flat-square&color=10b981" alt="Latest Release"></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0ea5e9?style=flat-square" alt="Platform">
  <img src="https://img.shields.io/badge/Stack-C%23%20%2F%20WPF%20(.NET%205)-6366f1?style=flat-square" alt="Stack">
  <img src="https://img.shields.io/badge/Dependencies-Zero%20NuGet-f59e0b?style=flat-square" alt="Zero Dependencies">
  <a href="LICENSE"><img src="https://img.shields.io/github/license/lijie777/claude-env-guard?style=flat-square" alt="License"></a>
</p>

**A native Windows pre-flight environment checker & safe one-click fixer for Claude Web and Claude Code CLI (C# / WPF · Zero third-party dependencies · ~400 KB lightweight or self-contained single-file `.exe`)**

> Startup runs 15 local and third-party checks. Only a manual official check contacts Claude services. WebRTC and UDP diagnostics are optional.

**Probe routing in v1.5.2**

Network probes require Clash Verge Rev on Windows in rule mode with TUN, auto-routing, strict routing and DNS interception enabled. The app reads the current Mihomo rules and the selected member of `Claude-US` over the local named pipe. It checks `no-resolve`, Fake-IP and HTTPS DNS policies bound to `#Claude-US` in the generated configuration. It never changes Clash settings or switches nodes.

Checks with unconfirmed routes are skipped. For example, without matching rules, `ip-api.com` and `proxycheck.io` receive no requests. DNS comparisons can reuse the country from the same `bash.ws` client record only when its IP matches ipify. Browser subrequests, STUN and internal hostname lookups also require routing evidence. Keep internal names off public DNS. Manually launched Claude clients are outside the scope of this guard. The preflight cannot guarantee that the network or rules will stay unchanged.

<p align="center">
  <img src="docs/assets/screenshot-main.png" alt="ClaudeEnvGuard Main Dashboard Screenshot" width="840" />
</p>

---

## Table of Contents

- [Why ClaudeEnvGuard?](#why-claudeenvguard)
- [Key Features](#key-features)
- [Check Matrix & Evaluation Criteria](#check-matrix--evaluation-criteria)
- [Whitelisted One-Click Fixes & Safety Boundaries](#whitelisted-one-click-fixes--safety-boundaries)
- [Quick Start](#quick-start)
- [Optional Configuration (`appsettings.json`)](#optional-configuration-appsettingsjson)
- [Why DNS Still Leaks Even With TUN Mode Enabled](#why-dns-still-leaks-even-with-tun-mode-enabled)
- [Recommended Clash Verge / Mihomo Override Script](#recommended-clash-verge--mihomo-override-script)
- [Architecture & Project Layout](#architecture--project-layout)
- [Running Tests](#running-tests)
- [FAQ](#faq)
- [Disclaimer](#disclaimer)

---

## Why ClaudeEnvGuard?

When using **Claude Web** and **Claude Code CLI** together on Windows behind a TUN proxy (such as Clash Verge Rev / Mihomo), several subtle networking pitfalls are easy to miss:

1. **Silent DNS leaks even in TUN mode**: Windows enables *Smart Multi-Homed Name Resolution* by default, while Chromium's built-in async DNS resolver bypasses Windows Group Policy. Without both `DisableSmartNameResolution=1` and Clash `strict-route: true`, DNS probes still leak to physical ISP resolvers.
2. **Split egress between Browser and CLI**: Leftover Windows system proxy flags (`ProxyEnable=1`) or `HTTP_PROXY` / `ANTHROPIC_BASE_URL` environment variables can silently route browser and terminal traffic through different paths.
3. **Cross-region DNS drift**: Subscriptions binding `dns.nameserver` to an auto-select (`url-test`) group can switch DNS resolution to a different country in the background while your main traffic stays fixed.
4. **Tedious manual checks after switching nodes**: Manually visiting `ipleak.net`, `scamalytics.com`, `ip-api.com`, `claude.ai/cdn-cgi/trace`, and checking timezones every time you change a node is repetitive and error-prone.

**ClaudeEnvGuard** consolidates all of these checks and reversible fixes into a fast, native Windows GUI tool.

---

## Key Features

- **Zero-Dependency Native Single File**: Built on `.NET 5.0-windows` WPF with **zero third-party NuGet packages** and a custom 7-size multi-resolution icon. Available as a tiny **~400 KB** framework-dependent `.exe` or a **~144 MB** self-contained `.exe` requiring no .NET runtime installation.
- **Three groups of checks**
  - **Automatic Quick Scan (15 concurrent checks, ~5–14s)**: Runs on startup with progressive per-card updates and built-in cold-start retry handling.
  - **Manual official checks** run three checks from the top **Claude 官方检测** button or **运行官方检测** in the official section. Both buttons run the same checks.
  - **On-Demand Deep Browser Check (~10–12s)**: Launches your local Chrome or Edge in `--headless=new` mode using native `ClientWebSocket` CDP (no Playwright or Electron bundle), inspects live WebRTC, DNS, browser IPv6 probes on `https://ipleak.net`, and live `Intl` timezone/languages, then cleanly shuts down via `Browser.close` with zero temp directory leftovers.
- **Safe, Reversible One-Click Fixes**: Starts with standard user privileges (no annoying UAC prompt on launch). Elevates on demand (`runas`) only when you click an admin fix, with strict system whitelists for timezone IDs and network adapter names.
- **Launch rules** allow launch after the quick scan if there are no blocking results. Skipping official checks and WebRTC is allowed. A failed or inconclusive official or WebRTC check requires a manual recheck of that group. A new quick scan clears old samples without lifting an unresolved block. UDP never blocks launch.
- **Credential isolation** disables cookies and automatic redirects for diagnostic HTTP clients. Browser and IPv6 probe processes inherit only a limited set of system environment variables. CLI configuration is parsed locally, keeping endpoint origins and proxy variable names only. The app does not run Claude sign-in commands. Manually launching Claude uses your normal account environment.
- **Evidence and reporting** include the source, observations and verdict criteria for all 20 items, including skipped checks. Reports omit proxy credentials, URL queries, user profile paths and the internal host check’s hostname and addresses. Review the public egress IP, location and DNS information before sharing.

---

## Check Matrix & Evaluation Criteria

### 1. Automatic Quick Scan (15 Checks)

The reference IP comes from `api.ipify.org`, with `api64.ipify.org` as fallback. No official service is queried if both fail. History starts in `ipify-history.json` and the old `egress-history.json` is preserved. These third-party results do not establish the IP seen by Claude.

| Category | Check | Method | Pass / Warn / Fail Criteria |
| :--- | :--- | :--- | :--- |
| **Red-Line** | **DNS Leak & Region Consistency** | 5 concurrent random subdomain probes against `bash.ws` (with empty-result re-poll) | Any `CN` resolver → `FAIL`; 0 `CN` but resolver country differs from egress country → `WARN`; all match → `OK`, missing DNS evidence → `UNKNOWN` |
| **Red-Line** | **IPv6 Leak Detection** | Check Windows bindings, default routes and global unicast addresses alongside `api6.ipify.org` and the current Clash configuration. | IPv6 response → `WARN`. Explicit network unreachable or unsupported address family → `OK`. On connection failure (including EOF or timeout), local checks pass only with at least one active physical adapter, all such adapters unbound from IPv6, no IPv6 default route or global unicast address, and both `ipv6` and `dns.ipv6` explicitly false in Clash. Insufficient evidence, HTTP errors or malformed responses → `UNKNOWN`. |
| **Red-Line** | **TUN Adapter & Clash Strict Route** | Inspects active TUN adapters (`Meta/Mihomo/Clash/Wintun`) and `tun.strict-route` in `clash-verge.yaml` | Active TUN + `strict-route: true` → `OK`; missing TUN or `strict-route: false` → `WARN` |
| **Red-Line** | **Clash DNS & Kill-Switch Config Audit** | Audits `clash-verge.yaml` for `dns.enable`, `enhanced-mode`, `fake-ip-filter-mode`, `dns.ipv6`, `respect-rules`, `nameserver`, conflicting protected-domain `nameserver-policy`, `sniffer` (`enable` + `parse-pure-ip`), lingering auto-test groups / provider health-checks, `Claude-US` group purity (with negative-pattern exclusions), Anthropic's 3 official inbound IP ranges (`160.79.104.0/23`, `153.61.224.0/22`, `2607:6bc0::/48`), `claude.exe`/`codex`/`ChatGPT` process regex & loopback/LAN ordering, and auxiliary domains (`claudemcpcontent.com`, `oaistatsig.com`, `openaimerge.com`) | Clean DNS, sniffer, pure US+`REJECT` `Claude-US`, and complete anti-leak rules → `OK`; missing `sniffer`/IP ranges/process regex/auxiliary domains, rule ordering issues, conflicting DNS policy, or auto-test groups → `WARN`; missing key fields or unsupported lists → `UNKNOWN`; non-US/`DIRECT`/info nodes inside `Claude-US` → `FAIL` |
| **Red-Line** | **Windows Smart Multi-Homed DNS** | Reads `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DisableSmartNameResolution` | Value `1` → `OK`; unset or `0` → `WARN` |
| **IP & Env** | **IP Geolocation, ASN Type & Proxy Flag** | Queries `ip-api.com` for the third-party egress IP for country/city, ASN, `hosting`, `mobile`, `proxy` | `proxy=true` → `FAIL`; `hosting=true` → `INFO`; residential/mobile → `OK` |
| **IP & Env** | **Scamalytics Fraud Score** | Extracts `Fraud Score` from `https://scamalytics.com/ip/{ip}` | `<= 25` → `OK`; `26–60` → `WARN`; `> 60` → `FAIL`; rate-limited → `INFO` |
| **IP & Env** | **Multi-Source Proxy/VPN & Shared Device Estimate (`proxycheck.io`)** | Queries keyless `proxycheck.io` v2 (`vpn=3&asn=1&risk=2`) for independent `vpn`/`proxy` flags, risk score, operator, and `devices` estimate | `vpn=yes`/`proxy=yes` or `risk >= 67` → `FAIL`; single-IP device estimate `>= 20` or `risk 50–66` → `WARN`; otherwise with complete fields → `OK`, missing data or quota/timeout → `INFO` (*telemetry estimate, not live proxy user count*) |
| **IP & Env** | **Multi-DB GeoIP Consistency (Broadcast IP Check)** | Zero-extra-request cross-check of country codes from `ip-api` and `proxycheck.io` | Any restricted region → `FAIL` first. Only compare sources for the same IP. Agreement → `OK`, divergence → `WARN`, insufficient coverage → `INFO` |
| **IP & Env** | **Local Egress IP Drift History** | Compares current egress against `%LOCALAPPDATA%\ClaudeEnvGuard\ipify-history.json` baseline | Unchanged → `OK`; same-country or same-`/32` IPv6 pool rotation → `INFO`; cross-country drift within 24h → `WARN` |
| **IP & Env** | **System vs. Node Timezone Alignment** | Compares local UTC offset (DST-aware) against egress node `offset` | `0h` delta → `OK`; mismatch → `WARN` (with one-click sync) |
| **IP & Env** | **Multi-Client Egress Consistency** | Checks `HKCU\...\Internet Settings\ProxyEnable` and `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` | All disabled/unset → `OK`; active system proxy or proxy env vars → `WARN` |
| **IP & Env** | **Chrome DoH, Language, Location & Proxy** | Resolves `DnsOverHttpsMode` in `HKLM → HKCU → Local State` priority order and parses Chrome `Default\Preferences` | Safe DNS disabled (`off`, preventing DoH/ECH bypass of Clash routing), no domestic DoH, no conflicting proxy, English primary language (`en-*`), and no `claude.ai`/`anthropic.com` geolocation allow → `OK`; otherwise → `WARN` |
| **IP & Env** | **Claude Code CLI Config Cleanliness** | Read-only check of `ANTHROPIC_BASE_URL` & proxy entries in env and `~/.claude/settings.json` (does not extract API key or token fields) | Official or unset base URL & no conflicting proxies → `OK`; non-official relay URL or proxy override → `WARN` |
| **Compat** | **Internal Corporate Host Check** | 4s-timeout DNS lookup for optional `InternalHost` in `appsettings.json` | Resolves to RFC1918 private IP → `OK`; empty setting → skipped (`INFO`) |

### 2. Manual official checks (3)

Each click sends three separate GET requests to `claude.ai/cdn-cgi/trace` and one unauthenticated GET to `api.anthropic.com/v1/messages`. The first valid Trace sample provides the displayed web IP. All three samples contribute to region and stability checks. The API check measures connectivity only. It does not reveal the API egress IP, send a model message or verify account status.

### 3. Optional diagnostics (2)

| Category | Check | Method | Pass / Fail Criteria |
| :--- | :--- | :--- | :--- |
| **Red-Line** | **Browser WebRTC, `ipleak.net` DNS, IPv6 & Live `Intl` Timezone** | Local Chrome/Edge `--headless=new` with isolated temp profile + native CDP WebSocket verifying WebRTC, DNS, browser IPv6, and live `Intl` timezone/languages | Zero WebRTC/DNS/IPv6 leaks and browser timezone matches node → `OK`; browser timezone mismatch → `WARN`; any leak → `FAIL`, incomplete evidence or timeout → `UNKNOWN` |
| **Optional** | **UDP STUN connectivity and egress** | After a quick scan, click **运行 UDP 诊断** at the bottom of the list to compare Cloudflare / Google STUN results with the latest IPv4 egress. | A match passes. Missing responses and mismatches are advisory. QUIC is not tested. The next quick scan clears this result. |

---

## Whitelisted One-Click Fixes & Safety Boundaries

ClaudeEnvGuard **never** modifies your proxy subscription URLs, node credentials, or active Clash Verge YAML files, and never forcefully kills your proxy client.

| Fix Action | Exact Operation | Elevation | Rollback & Validation |
| :--- | :--- | :---: | :--- |
| **Disable Smart DNS & Refresh** | Sets `DisableSmartNameResolution = 1`, runs `gpupdate /target:computer /force`, and flushes DNS cache | Single UAC | Delete the registry value to restore Windows default |
| **Sync Node Timezone** | Maps IANA timezone to Windows ID, runs `Set-TimeZone`, clears .NET timezone cache | Single UAC | Whitelisted against `TimeZoneInfo.GetSystemTimeZones()`; footer provides one-click restore to Beijing time |
| **Disable Physical NIC IPv6** | Prompts confirmation, then disables `ms_tcpip6` on active physical adapters only | Single UAC | Recheck active physical adapters and verify each binding after the change; re-enable in adapter properties anytime |
| **Disable System Proxy** | Sets `HKCU\...\Internet Settings\ProxyEnable = 0` | Standard | Preserves `ProxyServer` value for easy re-enabling |
| **Disable Chrome Safe DNS** | Sets `HKCU\Software\Policies\Google\Chrome\DnsOverHttpsMode = off` | Standard | No UAC needed; refuses and warns if overridden by `HKLM` machine policy; delete the value to restore default |
| **Clash Strict-Route Guide** | Brings Clash Verge to front and shows exact UI navigation path | Standard | Avoids GUI/config overwrite conflicts |
| **Open Chrome Settings** | Opens the exact Chrome settings page (`security` / `content/location` / `languages`) matching the detected warning | Standard | Launches local Chrome settings only; never mutates user profile files directly |

---

## Quick Start

### Option 1: Download Prebuilt Binary (Recommended)

Grab the latest release from [GitHub Latest Release](https://github.com/lijie777/claude-env-guard/releases/latest):

| Binary | Size | Best For |
| :--- | :---: | :--- |
| **`ClaudeEnvGuard-win-x64-standalone.exe`** | ~144 MB | **Zero prerequisites** — includes the .NET runtime; double-click on any Windows 10/11 x64 machine |
| **`ClaudeEnvGuard.exe`** | ~400 KB | **Ultra-lightweight** — requires [.NET 5.0 Desktop Runtime](https://dotnet.microsoft.com/en-us/download/dotnet/5.0) |

> *Note: The optional Deep WebRTC check uses your locally installed Google Chrome or Microsoft Edge (built into Windows 10/11).*

### Option 2: Build & Run from Source

```powershell
git clone https://github.com/lijie777/claude-env-guard.git
cd claude-env-guard

# Run unit tests (261 offline assertions)
dotnet run --project tests/ClaudeEnvGuard.Tests/ClaudeEnvGuard.Tests.csproj

# Launch WPF GUI
dotnet run --project src/ClaudeEnvGuard/ClaudeEnvGuard.csproj
```

### Option 3: Publish Single-File `.exe`

```powershell
# Lightweight framework-dependent single file (~400 KB)
dotnet publish src/ClaudeEnvGuard/ClaudeEnvGuard.csproj -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true -p:DebugType=None -p:DebugSymbols=false -o publish

# Fully self-contained single file (~144 MB, no .NET runtime required on target PC)
dotnet publish src/ClaudeEnvGuard/ClaudeEnvGuard.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -p:DebugSymbols=false -o publish/standalone
```

---

## Optional Configuration (`appsettings.json`)

Works out of the box with no configuration file. To check internal corporate DNS compatibility or customize the Claude Code CLI launch directory, copy [appsettings.example.json](appsettings.example.json) next to `ClaudeEnvGuard.exe` as `appsettings.json`:

```json
{
  "InternalHost": "gitlab.internal.example.com",
  "ClaudeWorkDir": "D:\\work",
  "ClashConfigPath": "%APPDATA%\\io.github.clash-verge-rev.clash-verge-rev\\clash-verge.yaml"
}
```

- `InternalHost`: Leave empty `""` to skip; set to an intranet hostname to verify your anti-leak config does not break corporate intranet resolution.
- `ClaudeWorkDir`: Default working directory when clicking **Launch Claude Code CLI** (defaults to `%USERPROFILE%`).
- `ClashConfigPath`: Supports environment variable expansion; defaults to Clash Verge Rev's `clash-verge.yaml`.

---

## Why DNS Still Leaks Even With TUN Mode Enabled

```mermaid
flowchart TD
    A["Outbound Domain Lookup"] --> B["Windows Dnscache Service"]
    A --> C["Chrome Built-in Async DNS"]
    B -->|"Smart Multi-Homed DNS enabled or not gpupdate'd"| D["Parallel/Fallback Query via Physical NIC ISP DNS"]
    C -->|"Ignores Windows GPO + strict-route: false"| D
    D --> E["Authoritative DNS Sees Domestic ISP Resolver (Leak)"]
    B -->|"DisableSmartNameResolution=1 + gpupdate /force"| F["Strictly Routed Through TUN Adapter"]
    C -->|"Clash Verge strict-route: true"| F
    F --> G["Mihomo Fake-IP + Main-Group DoH (Zero Leak)"]
```

---

## Recommended Clash Verge / Mihomo Override Script

If your subscription binds `dns.nameserver` to an `url-test` auto-select group (causing DNS region drift when the auto group switches countries), use this profile override script in Clash Verge:

```javascript
function main(config, profileName) {
  const cnDns = ["https://223.5.5.5/dns-query", "https://doh.pub/dns-query"];

  const dns = config.dns || {};
  dns.ipv6 = false;
  dns["respect-rules"] = true;
  dns.nameserver = ["https://1.1.1.1/dns-query"]; // Follows main MATCH group via respect-rules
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

## Architecture & Project Layout

```text
claude-env-guard/
├── README.md                                             # Simplified Chinese documentation
├── README.en.md                                          # English documentation
├── LICENSE
├── .gitignore
├── appsettings.example.json
├── docs/superpowers/
│   ├── specs/2026-12-10-claude-env-guard-design.md       # Design specification
│   └── plans/2026-12-10-claude-env-guard.md              # Implementation plan
├── src/
│   ├── ClaudeEnvGuard.Core/                              # Core library (UI-free, unit-testable)
│   │   ├── Models/                                       # CheckModels, AppSettings
│   │   ├── Parsers/                                      # Pure parsers & RFC 5389 STUN decoder
│   │   ├── Checks/                                       # 15 quick checks, 3 official checks and 2 optional diagnostics
│   │   ├── Fixes/                                        # Whitelisted fixes & Claude launchers
│   │   └── Services/                                     # Concurrent orchestrator, drift store & reporter
│   └── ClaudeEnvGuard/                                   # WPF desktop app (MVVM)
│       ├── Assets/app.ico                                # 7-size multi-resolution icon
│       ├── Styles/Theme.xaml                             # Slate Dark UI theme
│       ├── ViewModels/                                   # Commands, item & main ViewModels
│       └── Views/                                        # MainWindow.xaml / .cs
└── tests/ClaudeEnvGuard.Tests/                           # Zero-NuGet test runner (261 unit + live E2E)
```

---

## Running Tests

```powershell
# Offline unit tests (261 assertions). Adapter tests use Windows PowerShell with mock commands and no elevation.
dotnet run --project tests/ClaudeEnvGuard.Tests/ClaudeEnvGuard.Tests.csproj

# Live end-to-end verification (hits live network endpoints + local headless Chrome)
dotnet run --project tests/ClaudeEnvGuard.Tests/ClaudeEnvGuard.Tests.csproj -- --live
```

---

## FAQ

**Q1: Does it automatically run in the background whenever I switch proxy nodes?**
No. It intentionally avoids background daemons and constant polling. Double-click it after switching nodes or before starting a Claude session (~10s for a full scan).

**Q2: Why do Scamalytics or proxycheck.io occasionally show rate-limit / quota warnings?**
Scamalytics may rate-limit frequent queries, and keyless `proxycheck.io` allows 100 queries/day per IP (which shared proxy nodes can exhaust). Both automatically degrade to informational (`INFO`) and never block core leak checks.

**Q3: Why not leave Chrome Secure DNS enabled (`automatic` or `secure` Cloudflare mode)?**
Besides breaking internal corporate DNS resolution, Chrome's built-in DoH can bypass Clash Fake-IP via raw IPs or trigger Cloudflare ECH (`cloudflare-ech.com`), masking the real SNI so Claude/ChatGPT web requests fall through to the default proxy group. Disable Chrome Safe DNS (`DnsOverHttpsMode = off`) and let Clash Verge handle encrypted DoH via `strict-route: true`, `sniffer`, and `nameserver-policy`.

**Q4: Why didn't an already-open Chrome tab reflect the new timezone after syncing?**
Chromium caches the OS timezone per renderer process at startup. Open a new tab or restart Chrome to pick up the updated `Intl` timezone.

---

## Disclaimer

This tool is strictly for local network diagnostics, DNS/IPv6/UDP/WebRTC privacy leak inspection, and system configuration troubleshooting. It does not provide proxy services, bypass anti-bot challenges, or automate account operations. Please comply with applicable local laws and service Terms of Service.
