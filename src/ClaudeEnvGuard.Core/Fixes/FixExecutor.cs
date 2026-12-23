using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Security.Principal;
using System.Threading.Tasks;
using ClaudeEnvGuard.Core.Models;
using Microsoft.Win32;

[assembly: System.Runtime.CompilerServices.InternalsVisibleTo("ClaudeEnvGuard.Tests")]

namespace ClaudeEnvGuard.Core.Fixes
{
    public sealed class FixOutcome
    {
        public bool Success { get; init; }
        public string Message { get; init; } = "";
        public bool ShouldRecheck { get; init; }
    }

    public static class FixExecutor
    {
        public static bool IsRunningAsAdministrator()
        {
            try
            {
                using var identity = WindowsIdentity.GetCurrent();
                var principal = new WindowsPrincipal(identity);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch
            {
                return false;
            }
        }

        public static bool IsValidWindowsTimezoneId(string? windowsTzId)
        {
            if (string.IsNullOrWhiteSpace(windowsTzId)) return false;
            return TimeZoneInfo.GetSystemTimeZones()
                .Any(t => string.Equals(t.Id, windowsTzId.Trim(), StringComparison.Ordinal));
        }

        public static List<string> FilterExistingAdapters(string? adapterNamesCsv)
        {
            var requested = (adapterNamesCsv ?? "")
                .Split(',', StringSplitOptions.RemoveEmptyEntries)
                .Select(s => s.Trim())
                .Where(s => s.Length > 0)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            if (requested.Count == 0) return new List<string>();

            return NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up &&
                    (n.NetworkInterfaceType == NetworkInterfaceType.Ethernet || n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211))
                .Select(n => n.Name)
                .Where(name => requested.Contains(name))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        public static Task<FixOutcome> ExecuteAsync(FixActionType action, string? payload = null)
        {
            return action switch
            {
                FixActionType.DisableSmartDns => RunDisableSmartDnsAsync(),
                FixActionType.SyncTimezone => RunSetTimezoneAsync(payload),
                FixActionType.RestoreBeijingTimezone => RunSetTimezoneAsync("China Standard Time"),
                FixActionType.DisableIpv6 => RunDisableIpv6Async(payload),
                FixActionType.DisableSystemProxy => Task.FromResult(RunDisableSystemProxy()),
                FixActionType.DisableChromeDoh => Task.FromResult(RunDisableChromeDoh()),
                FixActionType.OpenClashVergeGuide => Task.FromResult(OpenClashVerge()),
                FixActionType.OpenChromeSettings => Task.FromResult(OpenChromeSettings(payload)),
                _ => Task.FromResult(new FixOutcome { Success = false, Message = "该检查项暂无自动修复动作。" })
            };
        }

        private static async Task<FixOutcome> RunDisableSmartDnsAsync()
        {
            const string script =
                "$p='HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient';" +
                "if(-not(Test-Path $p)){New-Item -Path $p -Force|Out-Null};" +
                "New-ItemProperty -Path $p -Name 'DisableSmartNameResolution' -Value 1 -PropertyType DWord -Force|Out-Null;" +
                "gpupdate /target:computer /force|Out-Null;" +
                "if($LASTEXITCODE -ne 0){throw 'gpupdate'};" +
                "Clear-DnsClientCache;" +
                "if((Get-ItemProperty -Path $p -Name DisableSmartNameResolution).DisableSmartNameResolution -ne 1){throw 'DNS policy'}";

            var (ok, err, started) = await RunPowerShellCommandAsync(script, requireAdmin: true).ConfigureAwait(false);
            return new FixOutcome
            {
                Success = ok,
                Message = ok ? "已禁用 Windows 多宿主并发 DNS 并刷新组策略与缓存。" : $"修复失败或已取消：{err}",
                ShouldRecheck = started
            };
        }

        private static async Task<FixOutcome> RunSetTimezoneAsync(string? windowsTzId)
        {
            if (!IsValidWindowsTimezoneId(windowsTzId))
                return new FixOutcome { Success = false, Message = "目标时区 ID 不在系统合法时区列表中，已拒绝执行。" };

            var safeId = windowsTzId!.Trim().Replace("'", "''");
            var script = $"Set-TimeZone -Id '{safeId}';[TimeZoneInfo]::ClearCachedData();" +
                $"if((Get-TimeZone).Id -ne '{safeId}'){{throw 'time zone'}}";
            var (ok, err, started) = await RunPowerShellCommandAsync(script, requireAdmin: true).ConfigureAwait(false);
            if (started)
            {
                TimeZoneInfo.ClearCachedData();
            }
            return new FixOutcome
            {
                Success = ok,
                Message = ok ? $"系统时区已切换为：{windowsTzId}（重开 Chrome 标签页后浏览器侧同步生效）。" : $"切换时区失败或已取消：{err}",
                ShouldRecheck = started
            };
        }

        internal static string BuildIpv6Script(IEnumerable<string> names)
        {
            var quoted = string.Join(",", names.Select(n => $"'{n.Replace("'", "''")}'"));
            // Re-enumerate at elevation time. Pass binding objects, never wildcard patterns.
            return "$requested=@(" + quoted + ");" +
                "$targets=@(Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' -and $_.Name -in $requested });" +
                "if(!$targets.Count){throw 'no active physical adapter'};" +
                "$before=@(Get-NetAdapterBinding -ComponentID ms_tcpip6);" +
                "foreach($nic in $targets){" +
                    "$binding=@($before | Where-Object { $_.Name -eq $nic.Name });" +
                    "if($binding.Count -ne 1){throw 'binding missing'};" +
                    "if($binding[0].Enabled){Disable-NetAdapterBinding -InputObject $binding[0] -Confirm:$false}" +
                "};" +
                "$after=@(Get-NetAdapterBinding -ComponentID ms_tcpip6);" +
                "foreach($nic in $targets){" +
                    "$binding=@($after | Where-Object { $_.Name -eq $nic.Name });" +
                    "if($binding.Count -ne 1 -or $binding[0].Enabled -ne $false){throw 'binding not verified'}" +
                "}";
        }

        private static async Task<FixOutcome> RunDisableIpv6Async(string? adapterNamesCsv)
        {
            var validNames = FilterExistingAdapters(adapterNamesCsv);
            if (validNames.Count == 0)
                return new FixOutcome { Success = false, Message = "未匹配到系统中存在的活跃物理网卡，已取消执行。" };

            var commands = BuildIpv6Script(validNames);
            var (ok, err, started) = await RunPowerShellCommandAsync(commands, requireAdmin: true).ConfigureAwait(false);
            return new FixOutcome
            {
                Success = ok,
                Message = ok ? "已逐项确认匹配的活跃物理网卡 IPv6 绑定均已关闭。" : $"关闭 IPv6 失败或已取消：{err}",
                ShouldRecheck = started
            };
        }

        private static FixOutcome RunDisableSystemProxy()
        {
            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", writable: true);
                if (key == null) return new FixOutcome { Success = false, Message = "无法打开系统代理注册表项。" };
                key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                if (key.GetValue("ProxyEnable") is not int actual || actual != 0)
                    return new FixOutcome { Success = false, Message = "写入后未能确认系统代理已关闭。", ShouldRecheck = true };
                return new FixOutcome
                {
                    Success = true,
                    Message = "已关闭 Windows 系统代理开关（ProxyEnable = 0）。",
                    ShouldRecheck = true
                };
            }
            catch (Exception ex)
            {
                return new FixOutcome { Success = false, Message = $"关闭系统代理失败：{ex.Message}" };
            }
        }

        private static FixOutcome RunDisableChromeDoh()
        {
            try
            {
                using var hklm = Registry.LocalMachine.OpenSubKey(@"Software\Policies\Google\Chrome");
                var hklmMode = hklm?.GetValue("DnsOverHttpsMode") as string;
                if (!string.IsNullOrWhiteSpace(hklmMode) && !string.Equals(hklmMode.Trim(), "off", StringComparison.OrdinalIgnoreCase))
                {
                    return new FixOutcome
                    {
                        Success = false,
                        Message = $"检测到 HKLM 机器级策略已强制设置 DnsOverHttpsMode={hklmMode.Trim()}，优先级高于当前用户策略，需管理员修改 HKLM 注册表或组策略。"
                    };
                }

                using var key = Registry.CurrentUser.CreateSubKey(@"Software\Policies\Google\Chrome", writable: true);
                if (key == null) return new FixOutcome { Success = false, Message = "无法打开或创建 HKCU Chrome 策略注册表项。" };
                key.SetValue("DnsOverHttpsMode", "off", RegistryValueKind.String);
                var actual = key.GetValue("DnsOverHttpsMode") as string;
                if (!string.Equals(actual, "off", StringComparison.OrdinalIgnoreCase))
                {
                    return new FixOutcome { Success = false, Message = "写入后未能确认 DnsOverHttpsMode = off。", ShouldRecheck = true };
                }

                return new FixOutcome
                {
                    Success = true,
                    Message = "已写入 HKCU 策略 DnsOverHttpsMode = off（请在 Chrome 打开 chrome://policy 点「重新加载政策」或重启浏览器，并清理连接池）。",
                    ShouldRecheck = true
                };
            }
            catch (Exception ex)
            {
                return new FixOutcome { Success = false, Message = $"写入 Chrome 安全 DNS 策略失败：{ex.Message}" };
            }
        }

        public static FixOutcome OpenClashVerge()
        {
            try
            {
                var exePath = FindClashVergeExecutable();
                if (!string.IsNullOrWhiteSpace(exePath) && File.Exists(exePath))
                {
                    Process.Start(new ProcessStartInfo { FileName = exePath, UseShellExecute = true });
                }

                return new FixOutcome
                {
                    Success = true,
                    Message = "请在 Clash Verge 界面操作：左侧「设置」→「TUN 模式」旁小齿轮 → 开启「严格路由 (strict-route)」并保存，随后点「重新快速体检」。",
                    ShouldRecheck = false
                };
            }
            catch (Exception ex)
            {
                return new FixOutcome
                {
                    Success = false,
                    Message = $"未能自动唤醒 Clash Verge（{ex.Message}），请手动打开：设置 → TUN 模式小齿轮 → 开启「严格路由」。"
                };
            }
        }

        public static FixOutcome OpenChromeSettings(string? chromeSettingsUrl)
        {
            var url = string.IsNullOrWhiteSpace(chromeSettingsUrl)
                      || !chromeSettingsUrl.StartsWith("chrome://settings/", StringComparison.OrdinalIgnoreCase)
                ? "chrome://settings/languages"
                : chromeSettingsUrl.Trim();

            try
            {
                var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                var progFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                var progFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
                var chromeExe = new[]
                {
                    Path.Combine(progFiles, "Google", "Chrome", "Application", "chrome.exe"),
                    Path.Combine(progFilesX86, "Google", "Chrome", "Application", "chrome.exe"),
                    Path.Combine(localApp, "Google", "Chrome", "Application", "chrome.exe")
                }.FirstOrDefault(File.Exists);

                if (chromeExe != null)
                {
                    Process.Start(new ProcessStartInfo { FileName = chromeExe, Arguments = url, UseShellExecute = true });
                    return new FixOutcome
                    {
                        Success = true,
                        Message = $"已在 Chrome 打开 {url}（修改完成并关闭设置页后，点「重新快速体检」确认）。"
                    };
                }

                return new FixOutcome
                {
                    Success = false,
                    Message = $"未找到 Chrome 安装路径，请手动在 Chrome 地址栏访问：{url}"
                };
            }
            catch (Exception ex)
            {
                return new FixOutcome { Success = false, Message = $"打开 Chrome 设置失败：{ex.Message}，请手动访问 {url}" };
            }
        }

        private static string? FindClashVergeExecutable()
        {
            try
            {
                var running = Process.GetProcessesByName("clash-verge").FirstOrDefault();
                var runningPath = running?.MainModule?.FileName;
                if (!string.IsNullOrWhiteSpace(runningPath) && File.Exists(runningPath))
                    return runningPath;
            }
            catch { }

            var candidates = new[]
            {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Clash Verge", "clash-verge.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Clash Verge", "clash-verge.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "Clash Verge", "clash-verge.exe")
            };
            return candidates.FirstOrDefault(File.Exists);
        }

        public static string ResolveSafeWorkDir(string? configuredWorkDir)
        {
            if (!string.IsNullOrWhiteSpace(configuredWorkDir) && Directory.Exists(configuredWorkDir))
                return configuredWorkDir;
            return Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        }

        public static FixOutcome LaunchClaudeWeb()
        {
            try
            {
                Process.Start(new ProcessStartInfo { FileName = "https://claude.ai", UseShellExecute = true });
                return new FixOutcome { Success = true, Message = "已在默认浏览器打开 https://claude.ai。" };
            }
            catch (Exception ex)
            {
                return new FixOutcome { Success = false, Message = $"打开 claude.ai 失败：{ex.Message}" };
            }
        }

        public static FixOutcome LaunchClaudeCodeCli(string? configuredWorkDir = null)
        {
            var claudeExe = FindExecutableOnPath("claude.exe", "claude.cmd")
                            ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".local", "bin", "claude.exe");
            if (!File.Exists(claudeExe))
            {
                return new FixOutcome
                {
                    Success = false,
                    Message = "未检测到本地安装的 Claude Code CLI（未找到 claude 命令）。"
                };
            }

            var workDir = ResolveSafeWorkDir(configuredWorkDir);
            try
            {
                var wtExe = FindExecutableOnPath("wt.exe");
                if (!string.IsNullOrWhiteSpace(wtExe))
                {
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = wtExe,
                        Arguments = $"-d \"{workDir}\" powershell.exe -NoExit -Command \"claude\"",
                        UseShellExecute = true
                    });
                }
                else
                {
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = "powershell.exe",
                        Arguments = "-NoExit -Command \"claude\"",
                        WorkingDirectory = workDir,
                        UseShellExecute = true
                    });
                }

                return new FixOutcome { Success = true, Message = $"已启动 Claude Code CLI（工作目录：{workDir}）。" };
            }
            catch (Exception ex)
            {
                return new FixOutcome { Success = false, Message = $"启动 Claude Code CLI 失败：{ex.Message}" };
            }
        }

        private static string? FindExecutableOnPath(params string[] names)
        {
            var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
            foreach (var dir in pathEnv.Split(';', StringSplitOptions.RemoveEmptyEntries))
            {
                var trimmed = dir.Trim().Trim('"');
                if (string.IsNullOrWhiteSpace(trimmed)) continue;
                foreach (var name in names)
                {
                    try
                    {
                        var full = Path.Combine(trimmed, name);
                        if (File.Exists(full)) return full;
                    }
                    catch { }
                }
            }
            return null;
        }

        internal static string CheckedScript(string command) =>
            "$ErrorActionPreference='Stop';try{" + command + "}catch{exit 1}";

        private static async Task<(bool Ok, string Error, bool Started)> RunPowerShellCommandAsync(string command, bool requireAdmin)
        {
            return await Task.Run(() =>
            {
                bool started = false;
                try
                {
                    var encoded = Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(CheckedScript(command)));
                    var needElevate = requireAdmin && !IsRunningAsAdministrator();
                    var psi = new ProcessStartInfo
                    {
                        FileName = "powershell.exe",
                        Arguments = $"-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand {encoded}",
                        UseShellExecute = needElevate,
                        CreateNoWindow = !needElevate
                    };
                    if (needElevate)
                    {
                        psi.Verb = "runas";
                        psi.WindowStyle = ProcessWindowStyle.Hidden;
                    }

                    using var proc = Process.Start(psi);
                    if (proc == null) return (false, "无法启动 PowerShell 进程", false);
                    started = true;
                    proc.WaitForExit(30000);
                    if (!proc.HasExited)
                    {
                        try { proc.Kill(); } catch { }
                        return (false, "命令执行超时，可能仅部分生效", true);
                    }
                    if (proc.ExitCode == 0) return (true, "", true);
                    return (false, $"命令或结果校验失败（退出码 {proc.ExitCode}），可能仅部分生效。", true);
                }
                catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
                {
                    return (false, "用户取消了管理员 UAC 授权", false);
                }
                catch (Exception ex)
                {
                    return (false, ex.Message, started);
                }
            }).ConfigureAwait(false);
        }
    }
}
