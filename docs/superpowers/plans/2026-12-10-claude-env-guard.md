# ClaudeEnvGuard Implementation Plan

> **For agentic workers:** Execute task-by-task with TDD verification after each module. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a zero-dependency Windows native WPF desktop application (`ClaudeEnvGuard.exe`) that verifies Claude web/CLI network & environment safety (quick checks + on-demand headless Chrome WebRTC deep check) and provides safe, reversible one-click fixes.

**Architecture:** Split into three .NET 5.0 projects: `ClaudeEnvGuard.Core` (models, pure parsers, async checks, CDP WebRTC checker, fix executor, orchestrator), `ClaudeEnvGuard` (modern dark-theme WPF MVVM desktop UI), and `ClaudeEnvGuard.Tests` (zero-NuGet assertion runner).

**Tech Stack:** C# 9, .NET 5.0 (`net5.0-windows`), WPF, `System.Net.Http`, `System.Net.WebSockets.ClientWebSocket`, `System.Text.Json`, `Microsoft.Win32.Registry`.

**Spec:** `docs/superpowers/specs/2026-12-10-claude-env-guard-design.md`

## Global Constraints

- Target framework: `net5.0-windows` (installed SDK: `5.0.408`).
- Zero third-party NuGet dependencies (offline-safe `dotnet build` and `dotnet publish`).
- Default non-elevated startup; on-demand single-action UAC elevation (`Verb = "runas"`) only for admin fixes.
- Zero leftover browser processes or temp user-data directories after deep WebRTC checks.
- All user-visible UI labels and reports in Simplified Chinese.

---

### Task 1: Project Scaffolding

**Files:**
- Create: `src/ClaudeEnvGuard.Core/ClaudeEnvGuard.Core.csproj`
- Create: `src/ClaudeEnvGuard/ClaudeEnvGuard.csproj`
- Create: `tests/ClaudeEnvGuard.Tests/ClaudeEnvGuard.Tests.csproj`

- [ ] **Step 1:** Create all three `.csproj` files targeting `net5.0-windows` with zero external packages.
- [ ] **Step 2:** Verify `dotnet build` succeeds on empty stubs.

### Task 2: Models, Pure Parsers & Unit Tests (TDD)

**Files:**
- Create: `src/ClaudeEnvGuard.Core/Models/CheckModels.cs`
- Create: `src/ClaudeEnvGuard.Core/Models/AppSettings.cs`
- Create: `src/ClaudeEnvGuard.Core/Parsers/EnvParsers.cs`
- Create: `tests/ClaudeEnvGuard.Tests/Program.cs`

- [ ] **Step 1:** Implement models and write failing assertions in `tests/ClaudeEnvGuard.Tests/Program.cs` for Cloudflare Trace parsing, `ip-api` + timezone delta + IANA-to-Windows mapping, Scamalytics score extraction, `bash.ws` DNS leak / cross-region classification, Clash `strict-route` parsing, Chrome DoH/Preferences parsing, and `ipleak.net` WebRTC/DNS text parsing.
- [ ] **Step 2:** Implement `EnvParsers.cs` to satisfy all tests.
- [ ] **Step 3:** Run `dotnet run --project tests/ClaudeEnvGuard.Tests` and verify exit code `0`.

### Task 3: Quick Checks & Concurrent Orchestrator

**Files:**
- Create: `src/ClaudeEnvGuard.Core/Checks/IEnvCheck.cs`
- Create: `src/ClaudeEnvGuard.Core/Checks/QuickChecks.cs`
- Create: `src/ClaudeEnvGuard.Core/Services/EnvCheckOrchestrator.cs`

- [ ] **Step 1:** Implement all 11 quick checks (TUN & Clash `strict-route`, Windows `DisableSmartNameResolution`, system/env proxy conflicts, Cloudflare Trace, IPv6 reachability & adapter binding, `ip-api` & timezone, Scamalytics, `bash.ws` DNS leak, Chrome `Local State` & `Preferences`, internal GitLab host).
- [ ] **Step 2:** Implement `EnvCheckOrchestrator` with two-phase parallel execution, cancellation, progressive item updates, and plain-text report export.
- [ ] **Step 3:** Build and verify zero compiler warnings/errors.

### Task 4: Headless Chrome CDP Deep WebRTC Check & One-Click Fix Executor

**Files:**
- Create: `src/ClaudeEnvGuard.Core/Checks/DeepWebRtcCheck.cs`
- Create: `src/ClaudeEnvGuard.Core/Fixes/FixExecutor.cs`

- [ ] **Step 1:** Implement `DeepWebRtcCheck` using local `chrome.exe`/`msedge.exe` `--headless=new` + random localhost CDP port via native `HttpClient` and `ClientWebSocket`, with strict `try/finally` process tree kill and temp directory deletion.
- [ ] **Step 2:** Implement `FixExecutor` supporting the 5 whitelisted reversible fixes (`DisableSmartDns`, `SyncTimezone`, `RestoreBeijingTimezone`, `DisableIpv6`, `DisableSystemProxy`, `OpenClashVergeGuide`).
- [ ] **Step 3:** Build and verify tests still pass.

### Task 5: Modern Dark WPF Desktop UI & ViewModels

**Files:**
- Create: `src/ClaudeEnvGuard/App.xaml` & `App.xaml.cs`
- Create: `src/ClaudeEnvGuard/Styles/Theme.xaml`
- Create: `src/ClaudeEnvGuard/ViewModels/RelayCommand.cs`
- Create: `src/ClaudeEnvGuard/ViewModels/CheckItemViewModel.cs`
- Create: `src/ClaudeEnvGuard/ViewModels/MainViewModel.cs`
- Create: `src/ClaudeEnvGuard/Views/MainWindow.xaml` & `MainWindow.xaml.cs`

- [ ] **Step 1:** Implement theme styles (dark slate palette, semantic badges, rounded cards, clear typography).
- [ ] **Step 2:** Implement ViewModels with async auto-check on startup, per-item progressive updates, deep WebRTC button, copy report, one-click fix buttons (with confirmation dialog for IPv6), and clean cancellation/process teardown on window close.
- [ ] **Step 3:** Implement `MainWindow.xaml` with top status banner, summary pills, grouped check cards, and footer quick-action bar.
- [ ] **Step 4:** Build WPF application cleanly with zero errors.

### Task 6: Publish Single-File EXE & End-to-End Verification

- [ ] **Step 1:** Run `dotnet run --project tests/ClaudeEnvGuard.Tests` and verify all unit assertions pass.
- [ ] **Step 2:** Publish single-file `ClaudeEnvGuard.exe` (`dotnet publish -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true`).
- [ ] **Step 3:** Smoke-test the built app (live check execution + deep WebRTC check + verify zero leftover headless chrome processes).
