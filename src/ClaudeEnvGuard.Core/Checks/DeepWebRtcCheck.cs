using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using ClaudeEnvGuard.Core.Models;
using ClaudeEnvGuard.Core.Parsers;

namespace ClaudeEnvGuard.Core.Checks
{
    public sealed class DeepWebRtcCheck
    {
        private Process? _activeBrowser;
        private int _activePort;
        private readonly object _procLock = new();

        public string Id => "deep_webrtc";
        public string Title => "浏览器 WebRTC 与 ipleak.net DNS（深度）";
        public CheckCategory Category => CheckCategory.RedLine;

        public void ForceCleanup()
        {
            Process? proc;
            int port;
            lock (_procLock)
            {
                proc = _activeBrowser;
                port = _activePort;
                _activeBrowser = null;
                _activePort = 0;
            }

            if (port > 0)
            {
                try { CloseBrowserViaCdpAsync(port).Wait(1500); } catch { }
            }
            if (proc != null)
            {
                try
                {
                    if (!proc.HasExited) proc.Kill(entireProcessTree: true);
                }
                catch { }
            }
        }

        public async Task<CheckItemResult> RunAsync(EnvContext context, CancellationToken cancellationToken)
        {
            CleanupStaleTempDirs();

            var browserExe = FindChromiumExecutable();
            if (browserExe == null)
            {
                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Info,
                    Summary = "未找到本机 Chrome 或 Edge，请点击底部「打开 ipleak.net」手工核对",
                    Detail = "已检索常见 Program Files 与 LocalAppData 路径。"
                };
            }

            var port = GetFreeTcpPort();
            var tempDir = Path.Combine(Path.GetTempPath(), "ClaudeEnvGuard_CDP_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);

            Process? proc = null;
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = browserExe,
                    Arguments = $"--headless=new --disable-gpu --no-first-run --no-default-browser-check --remote-debugging-port={port} --user-data-dir=\"{tempDir}\" \"https://ipleak.net\"",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };

                proc = Process.Start(psi);
                if (proc == null)
                {
                    return new CheckItemResult
                    {
                        Id = Id,
                        Title = Title,
                        Category = Category,
                        Status = CheckStatus.Warn,
                        Summary = "无法启动无头浏览器实例",
                        Detail = $"路径：{browserExe}"
                    };
                }

                lock (_procLock)
                {
                    _activeBrowser = proc;
                    _activePort = port;
                }

                using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                cts.CancelAfter(TimeSpan.FromSeconds(30));

                var wsUrl = await WaitForTargetWebSocketAsync(port, cts.Token).ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(wsUrl))
                {
                    return new CheckItemResult
                    {
                        Id = Id,
                        Title = Title,
                        Category = Category,
                        Status = CheckStatus.Warn,
                        Summary = "无头浏览器 CDP 接口未能就绪（可重试或打开 ipleak.net）",
                        Detail = $"浏览器：{browserExe}，端口：{port}"
                    };
                }

                // Wait for ipleak.net initial load, then poll DOM over a single CDP WebSocket until probes populate
                await Task.Delay(TimeSpan.FromSeconds(6), cts.Token).ConfigureAwait(false);
                var parsed = await PollIpLeakResultAsync(wsUrl, cts.Token).ConfigureAwait(false);

                if (parsed.WebRtcPublicIps.Count == 0 && parsed.WebRtcMdnsHosts.Count == 0 && parsed.DnsLines.Count == 0)
                {
                    return new CheckItemResult
                    {
                        Id = Id,
                        Title = Title,
                        Category = Category,
                        Status = CheckStatus.Warn,
                        Summary = "未能从 ipleak.net 读取到有效 WebRTC/DNS 探测结果（网络较慢，请重试）",
                        Detail = $"检测内核：{Path.GetFileName(browserExe)} (Headless)"
                    };
                }

                var allowedIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                if (!string.IsNullOrWhiteSpace(context.ExitIp)) allowedIps.Add(context.ExitIp.Trim());
                if (!string.IsNullOrWhiteSpace(context.ExitIpv4)) allowedIps.Add(context.ExitIpv4.Trim());

                var unexpectedIps = allowedIps.Count == 0
                    ? new List<string>()
                    : parsed.WebRtcPublicIps.Where(ip => !allowedIps.Contains(ip.Trim())).ToList();

                var webrtcLeaked = unexpectedIps.Count > 0;
                var dnsLeaked = parsed.ChinaDnsLines.Count > 0;
                var ipv6Leaked = !string.IsNullOrWhiteSpace(parsed.ExposedIpv6);
                var tzMismatch = !string.IsNullOrWhiteSpace(context.IanaTimezone)
                                 && !string.IsNullOrWhiteSpace(parsed.BrowserTimezone)
                                 && !string.Equals(parsed.BrowserTimezone, context.IanaTimezone, StringComparison.OrdinalIgnoreCase);

                var deepSource = $"本机 {Path.GetFileName(browserExe)} --headless=new（独立临时空白 Profile + 原生 CDP）实测 https://ipleak.net + JS Intl.DateTimeFormat/navigator.languages";
                var obsSb = new StringBuilder();
                obsSb.Append($"浏览器真实 Intl 时区={parsed.BrowserTimezone ?? "(未知)"}（节点时区={context.IanaTimezone ?? "(未知)"}）");
                obsSb.Append($" · 浏览器语言={(parsed.BrowserLanguages.Count > 0 ? string.Join(", ", parsed.BrowserLanguages) : "(默认)")}");
                obsSb.Append($" · IPv6 探针={(ipv6Leaked ? $"暴露 {parsed.ExposedIpv6}" : (parsed.Ipv6NotReachable ? "不可达(无泄露)" : "未检出"))}");
                obsSb.Append($" · WebRTC 公网 IP={(parsed.WebRtcPublicIps.Count > 0 ? string.Join(", ", parsed.WebRtcPublicIps) : "(无)")}");
                obsSb.Append($" · WebRTC mDNS={(parsed.WebRtcMdnsHosts.Count > 0 ? string.Join(", ", parsed.WebRtcMdnsHosts) : "(无)")}");
                obsSb.Append($" · DNS 检出={parsed.DnsLines.Count} 条（中国 DNS={parsed.ChinaDnsLines.Count} 条）");
                if (parsed.DnsLines.Count > 0)
                {
                    foreach (var line in parsed.DnsLines.Take(15)) obsSb.Append($"\n  DNS: {line}");
                }

                if (webrtcLeaked || dnsLeaked || ipv6Leaked)
                {
                    var issues = new List<string>();
                    if (webrtcLeaked) issues.Add($"WebRTC 暴露异常公网 IP: {string.Join(", ", unexpectedIps)}");
                    if (dnsLeaked) issues.Add($"浏览器端检出 {parsed.ChinaDnsLines.Count} 条中国 DNS");
                    if (ipv6Leaked) issues.Add($"浏览器暴露 IPv6: {parsed.ExposedIpv6}");
                    return new CheckItemResult
                    {
                        Id = Id,
                        Title = Title,
                        Category = Category,
                        Status = CheckStatus.Fail,
                        Summary = string.Join("；", issues),
                        Detail = EnvParsers.FormatEvidence(
                            deepSource,
                            obsSb.ToString(),
                            $"红线规则：真实浏览器环境下检出 WebRTC 异常公网 IP（允许出口：{(allowedIps.Count > 0 ? string.Join("/", allowedIps) : "无")}）、中国 DNS 或浏览器公网 IPv6 泄露，判定高风险。"),
                        FixAction = dnsLeaked ? FixActionType.OpenClashVergeGuide : FixActionType.None,
                        FixLabel = dnsLeaked ? "检查严格路由" : ""
                    };
                }

                var webrtcSummary = parsed.WebRtcPublicIps.Count > 0
                    ? $"WebRTC 仅显示出口 {string.Join(",", parsed.WebRtcPublicIps)}"
                    : "WebRTC 未暴露公网 IP";
                var mdnsSummary = parsed.WebRtcMdnsHosts.Count > 0 ? "（mDNS 隐藏）" : "";
                var dnsSummary = parsed.DnsLines.Count > 0 ? $" · DNS {parsed.DnsLines.Count} 条全海外" : "";
                var tzSummary = !string.IsNullOrWhiteSpace(parsed.BrowserTimezone) ? $" · 浏览器时区 {parsed.BrowserTimezone}" : "";

                if (tzMismatch)
                {
                    return new CheckItemResult
                    {
                        Id = Id,
                        Title = Title,
                        Category = Category,
                        Status = CheckStatus.Warn,
                        Summary = $"WebRTC/DNS/IPv6 无泄露，但浏览器时区 ({parsed.BrowserTimezone}) 与节点 ({context.IanaTimezone}) 不一致（请重启浏览器同步）",
                        Detail = EnvParsers.FormatEvidence(
                            deepSource,
                            obsSb.ToString(),
                            "规则：WebRTC、浏览器 DNS 与 IPv6 均 0 泄露，但浏览器实测 Intl 时区与节点时区不一致，标为提示（同步系统时区后重启 Chrome 即可对齐）。")
                    };
                }

                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Ok,
                    Summary = $"{webrtcSummary}{mdnsSummary}{dnsSummary}{tzSummary}",
                    Detail = EnvParsers.FormatEvidence(
                        deepSource,
                        obsSb.ToString(),
                        "规则：真实无头浏览器实测 WebRTC 公网 IP 仅限代理出口、mDNS 隐藏局域网 IP、0 中国 DNS、无 IPv6 泄露且浏览器 Intl 时区与节点一致，判定通过。")
                };
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Warn,
                    Summary = $"深度检测异常：{ex.Message}",
                    Detail = ex.ToString()
                };
            }
            finally
            {
                lock (_procLock)
                {
                    if (_activeBrowser == proc)
                    {
                        _activeBrowser = null;
                        _activePort = 0;
                    }
                }

                // Gracefully shut down the entire headless Chrome instance via CDP Browser.close
                await CloseBrowserViaCdpAsync(port).ConfigureAwait(false);

                if (proc != null)
                {
                    try
                    {
                        if (!proc.WaitForExit(2000) && !proc.HasExited)
                        {
                            proc.Kill(entireProcessTree: true);
                            proc.WaitForExit(2000);
                        }
                    }
                    catch { }
                    proc.Dispose();
                }

                TryDeleteDirectory(tempDir);
            }
        }

        private static async Task<IpLeakWebRtcReport> PollIpLeakResultAsync(string wsUrl, CancellationToken ct)
        {
            using var ws = new ClientWebSocket();
            await ws.ConnectAsync(new Uri(wsUrl), ct).ConfigureAwait(false);

            var best = new IpLeakWebRtcReport();
            for (int reqId = 1; reqId <= 7; reqId++)
            {
                var jsonPayload = await EvaluateOnceAsync(ws, reqId, ct).ConfigureAwait(false);
                var parsed = ParseCdpBundle(jsonPayload);
                if (parsed.DnsLines.Count >= best.DnsLines.Count
                    || parsed.WebRtcPublicIps.Count > best.WebRtcPublicIps.Count
                    || (!string.IsNullOrWhiteSpace(parsed.BrowserTimezone) && string.IsNullOrWhiteSpace(best.BrowserTimezone)))
                {
                    best = parsed;
                }

                if ((best.WebRtcPublicIps.Count > 0 || best.WebRtcMdnsHosts.Count > 0) && best.DnsLines.Count >= 5)
                    break;

                await Task.Delay(1000, ct).ConfigureAwait(false);
            }
            return best;
        }

        private static IpLeakWebRtcReport ParseCdpBundle(string json)
        {
            if (string.IsNullOrWhiteSpace(json)) return new IpLeakWebRtcReport();
            try
            {
                using var doc = JsonDocument.Parse(json);
                var root = doc.RootElement;
                var text = root.TryGetProperty("text", out var t) && t.ValueKind == JsonValueKind.String ? (t.GetString() ?? "") : "";
                var report = EnvParsers.ParseIpLeakPageText(text);
                if (root.TryGetProperty("tz", out var tz) && tz.ValueKind == JsonValueKind.String)
                    report.BrowserTimezone = tz.GetString();
                if (root.TryGetProperty("langs", out var langs) && langs.ValueKind == JsonValueKind.Array)
                {
                    foreach (var l in langs.EnumerateArray())
                    {
                        if (l.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(l.GetString()))
                            report.BrowserLanguages.Add(l.GetString()!);
                    }
                }
                return report;
            }
            catch
            {
                return EnvParsers.ParseIpLeakPageText(json);
            }
        }

        private static async Task<string> EvaluateOnceAsync(ClientWebSocket ws, int id, CancellationToken ct)
        {
            var expr = "JSON.stringify({text: document.body ? document.body.innerText : '', tz: Intl.DateTimeFormat().resolvedOptions().timeZone, langs: Array.from(navigator.languages || [])})";
            var payload = $"{{\"id\":{id},\"method\":\"Runtime.evaluate\",\"params\":{{\"expression\":{JsonSerializer.Serialize(expr)},\"returnByValue\":true}}}}";
            var sendBytes = Encoding.UTF8.GetBytes(payload);
            await ws.SendAsync(new ArraySegment<byte>(sendBytes), WebSocketMessageType.Text, true, ct).ConfigureAwait(false);

            var buffer = new byte[16384];
            for (int guard = 0; guard < 30; guard++)
            {
                using var ms = new MemoryStream();
                WebSocketReceiveResult result;
                do
                {
                    result = await ws.ReceiveAsync(new ArraySegment<byte>(buffer), ct).ConfigureAwait(false);
                    if (result.MessageType == WebSocketMessageType.Close) return "";
                    ms.Write(buffer, 0, result.Count);
                } while (!result.EndOfMessage);

                var msg = Encoding.UTF8.GetString(ms.ToArray());
                using var doc = JsonDocument.Parse(msg);
                if (doc.RootElement.TryGetProperty("id", out var idEl) && idEl.ValueKind == JsonValueKind.Number && idEl.GetInt32() == id)
                {
                    if (doc.RootElement.TryGetProperty("result", out var resEl)
                        && resEl.TryGetProperty("result", out var inner)
                        && inner.TryGetProperty("value", out var valEl)
                        && valEl.ValueKind == JsonValueKind.String)
                    {
                        return valEl.GetString() ?? "";
                    }
                    return "";
                }
            }
            return "";
        }

        private static async Task CloseBrowserViaCdpAsync(int port)
        {
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                var verJson = await SharedHttp.Client.GetStringAsync($"http://127.0.0.1:{port}/json/version", cts.Token).ConfigureAwait(false);
                using var doc = JsonDocument.Parse(verJson);
                if (doc.RootElement.TryGetProperty("webSocketDebuggerUrl", out var wsEl) && wsEl.ValueKind == JsonValueKind.String)
                {
                    var browserWsUrl = wsEl.GetString();
                    if (!string.IsNullOrWhiteSpace(browserWsUrl))
                    {
                        using var ws = new ClientWebSocket();
                        await ws.ConnectAsync(new Uri(browserWsUrl), cts.Token).ConfigureAwait(false);
                        var bytes = Encoding.UTF8.GetBytes("{\"id\":99,\"method\":\"Browser.close\"}");
                        await ws.SendAsync(new ArraySegment<byte>(bytes), WebSocketMessageType.Text, true, cts.Token).ConfigureAwait(false);
                        await Task.Delay(300, cts.Token).ConfigureAwait(false);
                    }
                }
            }
            catch { }
        }

        private static string? FindChromiumExecutable()
        {
            var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            var progFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            var progFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);

            var candidates = new[]
            {
                Path.Combine(progFiles, "Google", "Chrome", "Application", "chrome.exe"),
                Path.Combine(progFilesX86, "Google", "Chrome", "Application", "chrome.exe"),
                Path.Combine(localApp, "Google", "Chrome", "Application", "chrome.exe"),
                Path.Combine(progFilesX86, "Microsoft", "Edge", "Application", "msedge.exe"),
                Path.Combine(progFiles, "Microsoft", "Edge", "Application", "msedge.exe")
            };

            return candidates.FirstOrDefault(File.Exists);
        }

        private static int GetFreeTcpPort()
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            listener.Stop();
            return port;
        }

        private static async Task<string?> WaitForTargetWebSocketAsync(int port, CancellationToken ct)
        {
            var endpoint = $"http://127.0.0.1:{port}/json/list";
            for (int attempt = 0; attempt < 25; attempt++)
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    var json = await SharedHttp.Client.GetStringAsync(endpoint, ct).ConfigureAwait(false);
                    using var doc = JsonDocument.Parse(json);
                    if (doc.RootElement.ValueKind == JsonValueKind.Array)
                    {
                        string? fallback = null;
                        foreach (var item in doc.RootElement.EnumerateArray())
                        {
                            var type = item.TryGetProperty("type", out var t) ? t.GetString() : null;
                            var ws = item.TryGetProperty("webSocketDebuggerUrl", out var w) ? w.GetString() : null;
                            var url = item.TryGetProperty("url", out var u) ? u.GetString() : null;
                            if (type == "page" && !string.IsNullOrWhiteSpace(ws))
                            {
                                fallback ??= ws;
                                if (url != null && url.Contains("ipleak.net", StringComparison.OrdinalIgnoreCase))
                                    return ws;
                            }
                        }
                        if (!string.IsNullOrWhiteSpace(fallback)) return fallback;
                    }
                }
                catch { }
                await Task.Delay(300, ct).ConfigureAwait(false);
            }
            return null;
        }

        private static void CleanupStaleTempDirs()
        {
            try
            {
                var cutoff = DateTime.UtcNow.AddMinutes(-5);
                foreach (var dir in Directory.GetDirectories(Path.GetTempPath(), "ClaudeEnvGuard_CDP_*"))
                {
                    try
                    {
                        if (Directory.GetCreationTimeUtc(dir) < cutoff)
                            Directory.Delete(dir, true);
                    }
                    catch { }
                }
            }
            catch { }
        }

        private static void TryDeleteDirectory(string path)
        {
            for (int i = 0; i < 10; i++)
            {
                try
                {
                    if (Directory.Exists(path))
                        Directory.Delete(path, true);
                    return;
                }
                catch
                {
                    Thread.Sleep(250);
                }
            }
        }
    }
}
