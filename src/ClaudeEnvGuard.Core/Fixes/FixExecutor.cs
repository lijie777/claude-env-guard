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
                FixActionType.OpenClashVergeGuide => Task.FromResult(OpenClashVerge()),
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
                "Clear-DnsClientCache";

            var (ok, err) = await RunPowerShellCommandAsync(script, requireAdmin: true).ConfigureAwait(false);
            return new FixOutcome
            {
                Success = ok,
                Message = ok ? "已禁用 Windows 多宿主并发 DNS 并刷新组策略与缓存。" : $"修复失败或已取消：{err}",
                ShouldRecheck = ok
            };
        }

        private static async Task<FixOutcome> RunSetTimezoneAsync(string? windowsTzId)
        {
            if (!IsValidWindowsTimezoneId(windowsTzId))
                return new FixOutcome { Success = false, Message = "目标时区 ID 不在系统合法时区列表中，已拒绝执行。" };

            var safeId = windowsTzId!.Trim().Replace("'", "''");
            var script = $"Set-TimeZone -Id '{safeId}'";
            var (ok, err) = await RunPowerShellCommandAsync(script, requireAdmin: true).ConfigureAwait(false);
            if (ok)
            {
                TimeZoneInfo.ClearCachedData();
            }
            return new FixOutcome
            {
                Success = ok,
                Message = ok ? $"系统时区已切换为：{windowsTzId}（重开 Chrome 标签页后浏览器侧同步生效）。" : $"切换时区失败或已取消：{err}",
                ShouldRecheck = ok
            };
        }

        private static async Task<FixOutcome> RunDisableIpv6Async(string? adapterNamesCsv)
        {
            var validNames = FilterExistingAdapters(adapterNamesCsv);
            if (validNames.Count == 0)
                return new FixOutcome { Success = false, Message = "未匹配到系统中存在的活跃物理网卡，已取消执行。" };

            var commands = string.Join(";", validNames.Select(n => $"Disable-NetAdapterBinding -Name '{n.Replace("'", "''")}' -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue"));
            var (ok, err) = await RunPowerShellCommandAsync(commands, requireAdmin: true).ConfigureAwait(false);
            return new FixOutcome
            {
                Success = ok,
                Message = ok ? $"已关闭物理网卡 ({string.Join(", ", validNames)}) 的 IPv6 绑定。" : $"关闭 IPv6 失败或已取消：{err}",
                ShouldRecheck = ok
            };
        }

        private static FixOutcome RunDisableSystemProxy()
        {
            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", writable: true);
                if (key == null) return new FixOutcome { Success = false, Message = "无法打开系统代理注册表项。" };
                key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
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

        private static async Task<(bool Ok, string Error)> RunPowerShellCommandAsync(string command, bool requireAdmin)
        {
            return await Task.Run(() =>
            {
                try
                {
                    var encoded = Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(command));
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
                    else
                    {
                        psi.RedirectStandardError = true;
                    }

                    using var proc = Process.Start(psi);
                    if (proc == null) return (false, "无法启动 PowerShell 进程");
                    proc.WaitForExit(30000);
                    if (!proc.HasExited)
                    {
                        try { proc.Kill(); } catch { }
                        return (false, "命令执行超时");
                    }
                    if (proc.ExitCode == 0) return (true, "");
                    var err = needElevate ? $"退出码 {proc.ExitCode}" : proc.StandardError.ReadToEnd().Trim();
                    return (false, string.IsNullOrWhiteSpace(err) ? $"退出码 {proc.ExitCode}" : err);
                }
                catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
                {
                    return (false, "用户取消了管理员 UAC 授权");
                }
                catch (Exception ex)
                {
                    return (false, ex.Message);
                }
            }).ConfigureAwait(false);
        }
    }
}
