using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using ClaudeEnvGuard.Core.Models;
using ClaudeEnvGuard.Core.Parsers;
using ClaudeEnvGuard.Core.Services;
using Microsoft.Win32;

namespace ClaudeEnvGuard.Core.Checks
{
    internal static class SharedHttp
    {
        public static readonly HttpClient Client = CreateClient();

        private static HttpClient CreateClient()
        {
            var handler = new SocketsHttpHandler
            {
                PooledConnectionLifetime = TimeSpan.FromMinutes(2),
                AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate
            };
            var client = new HttpClient(handler)
            {
                Timeout = TimeSpan.FromSeconds(20)
            };
            client.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36");
            return client;
        }

        public static async Task<string> GetStringWithRetryAsync(string url, TimeSpan perAttemptTimeout, int maxAttempts, CancellationToken ct)
        {
            Exception? lastEx = null;
            for (int attempt = 1; attempt <= maxAttempts; attempt++)
            {
                ct.ThrowIfCancellationRequested();
                using var attemptCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                attemptCts.CancelAfter(perAttemptTimeout);
                try
                {
                    return await Client.GetStringAsync(url, attemptCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    lastEx = ex;
                    if (attempt < maxAttempts)
                        await Task.Delay(450, ct).ConfigureAwait(false);
                }
            }
            throw lastEx ?? new HttpRequestException($"Request failed: {url}");
        }
    }

    public sealed class ClashTunStrictRouteCheck : IEnvCheck
    {
        private readonly AppSettings _settings;
        public ClashTunStrictRouteCheck(AppSettings settings) => _settings = settings;

        public string Id => "clash_tun";
        public string Title => "TUN 虚拟网卡与 Clash 严格路由";
        public CheckCategory Category => CheckCategory.RedLine;

        public Task<CheckItemResult> RunAsync(EnvContext context, CancellationToken cancellationToken)
        {
            var upNics = NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .ToList();

            var tunNics = upNics.Where(n =>
                Regex.IsMatch(n.Name, "Meta|Mihomo|Clash|sing-box|Wintun", RegexOptions.IgnoreCase) ||
                Regex.IsMatch(n.Description, "Meta|Mihomo|Wintun|TUN|Clash", RegexOptions.IgnoreCase)).ToList();

            var physicalNics = upNics.Where(n =>
                !tunNics.Contains(n) &&
                (n.NetworkInterfaceType == NetworkInterfaceType.Ethernet || n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211)).ToList();

            lock (context.ActivePhysicalAdapters)
            {
                context.ActivePhysicalAdapters.Clear();
                foreach (var p in physicalNics) context.ActivePhysicalAdapters.Add(p.Name);
            }

            bool? strictRoute = null;
            if (File.Exists(_settings.ClashConfigPath))
            {
                try
                {
                    var yaml = File.ReadAllText(_settings.ClashConfigPath);
                    strictRoute = EnvParsers.ParseClashStrictRoute(yaml);
                }
                catch { }
            }

            const string tunSource = "Windows NetworkInterface 网卡枚举 + Clash 配置 tun.strict-route";
            if (tunNics.Count == 0)
            {
                return Task.FromResult(new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Warn,
                    Summary = "未检测到活跃 TUN 网卡（可能未开 TUN 模式）",
                    Detail = EnvParsers.FormatEvidence(
                        tunSource,
                        $"当前活跃网卡 {upNics.Count} 张，未匹配到已知 TUN 虚拟网卡",
                        "规则：未开启 TUN 时仅靠系统代理容易漏走终端 CLI、UDP STUN 或 Chrome 异步 DNS，标为提示。建议在 Clash Verge 开启 TUN 与严格路由。"),
                    FixAction = FixActionType.OpenClashVergeGuide,
                    FixLabel = "去 Clash Verge 设置"
                });
            }

            var tunNames = $"{tunNics.Count} 张匹配网卡";
            if (strictRoute == false)
            {
                return Task.FromResult(new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Warn,
                    Summary = $"TUN 已启用 ({tunNames})，但 strict-route 为 false",
                    Detail = EnvParsers.FormatEvidence(
                        tunSource,
                        $"活跃 TUN：{tunNames}；候选网卡数：{physicalNics.Count}；tun.strict-route = false",
                        "规则：未开启 strict-route: true 时，Chrome 内置异步 DNS 仍可能绕过 TUN 经物理网卡向国内运营商 DNS 发包造成泄露，标为提示。"),
                    FixAction = FixActionType.OpenClashVergeGuide,
                    FixLabel = "打开设置指引"
                });
            }

            var strictDesc = strictRoute == true ? "strict-route: true" : "未读取到 strict-route";
            return Task.FromResult(new CheckItemResult
            {
                Id = Id,
                Title = Title,
                Category = Category,
                Status = strictRoute == true ? CheckStatus.Ok : CheckStatus.Unknown,
                Summary = $"TUN 已启用 ({tunNames}) · {strictDesc}",
                Detail = EnvParsers.FormatEvidence(
                    tunSource,
                    $"活跃 TUN：{tunNames}；候选网卡数：{physicalNics.Count}；tun.strict-route = {(strictRoute?.ToString().ToLowerInvariant() ?? "未读取到")}",
                    strictRoute == true ? "检测到活跃 TUN 和显式开启的 strict-route。" : "未能核实严格路由，请确认配置路径和设置。")
            });
        }
    }

    public sealed class WindowsSmartDnsCheck : IEnvCheck
    {
        public string Id => "win_smart_dns";
        public string Title => "Windows 多宿主 DNS 防并发策略";
        public CheckCategory Category => CheckCategory.RedLine;

        public Task<CheckItemResult> RunAsync(EnvContext context, CancellationToken cancellationToken)
        {
            int? val = null;
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient");
                var raw = key?.GetValue("DisableSmartNameResolution");
                if (raw is int i) val = i;
            }
            catch { }

            const string regSource = @"Windows 注册表 HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DisableSmartNameResolution";
            if (val == 1)
            {
                return Task.FromResult(new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Ok,
                    Summary = "DisableSmartNameResolution = 1（已禁止多网卡并发 DNS）",
                    Detail = EnvParsers.FormatEvidence(
                        regSource,
                        "DisableSmartNameResolution = 1",
                        "规则：值为 1 表示已通过组策略禁止 Windows Dnscache 同时向多张网卡并发 DNS 查询，判定通过。")
                });
            }

            return Task.FromResult(new CheckItemResult
            {
                Id = Id,
                Title = Title,
                Category = Category,
                Status = CheckStatus.Warn,
                Summary = "未禁用多宿主名称解析（Windows 可能向物理网卡并发 DNS）",
                Detail = EnvParsers.FormatEvidence(
                    regSource,
                    $"DisableSmartNameResolution = {(val.HasValue ? val.Value.ToString() : "未配置")}",
                    "规则：值不为 1 时，Windows 默认开启智能多宿主名称解析，在 TUN 与物理网卡并存时会同时向物理网卡国内 DNS 发包导致泄露，标为提示。"),
                FixAction = FixActionType.DisableSmartDns,
                FixLabel = "一键禁用并刷新"
            });
        }
    }

    public sealed class ProxyConsistencyCheck : IEnvCheck
    {
        public string Id => "proxy_consistency";
        public string Title => "多端出口一致性（系统代理与环境变量）";
        public CheckCategory Category => CheckCategory.IpAndEnv;

        public Task<CheckItemResult> RunAsync(EnvContext context, CancellationToken cancellationToken)
        {
            int proxyEnable = 0;
            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
                if (key?.GetValue("ProxyEnable") is int pe) proxyEnable = pe;
            }
            catch (Exception ex)
            {
                return Task.FromResult(new CheckItemResult
                {
                    Id = Id, Title = Title, Category = Category, Status = CheckStatus.Unknown,
                    Summary = "未能读取系统代理开关",
                    Detail = EnvParsers.FormatEvidence("Windows Internet Settings", ex.GetType().Name, "无法核实系统代理状态。")
                });
            }

            var envVars = new[] { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY" }
                .Where(k => !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(k))).ToList();
            const string proxySource = "Windows Internet Settings 的 ProxyEnable 与当前进程代理环境变量";
            var envSummary = envVars.Count > 0 ? string.Join(", ", envVars) : "(均未设置)";
            if (proxyEnable == 0 && envVars.Count == 0)
            {
                return Task.FromResult(new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Ok,
                    Summary = "未启用系统代理，未设置代理环境变量",
                    Detail = EnvParsers.FormatEvidence(
                        proxySource,
                        "ProxyEnable = 0，代理环境变量未设置",
                        "未发现这些代理覆盖项，实际网络路径需另行核实。")
                });
            }

            var reasons = new List<string>();
            if (proxyEnable == 1) reasons.Add("系统代理已开启");
            if (envVars.Count > 0) reasons.Add("环境变量代理：" + envSummary);

            return Task.FromResult(new CheckItemResult
            {
                Id = Id,
                Title = Title,
                Category = Category,
                Status = CheckStatus.Warn,
                Summary = string.Join(" · ", reasons),
                Detail = EnvParsers.FormatEvidence(
                    proxySource,
                    $"ProxyEnable = {proxyEnable}；代理环境变量：{envSummary}",
                    "系统代理或代理环境变量可能影响浏览器与终端的出口选择，地址已隐藏。"),
                FixAction = proxyEnable == 1 ? FixActionType.DisableSystemProxy : FixActionType.None,
                FixLabel = proxyEnable == 1 ? "关闭系统代理" : ""
            });
        }
    }

    public sealed class CloudflareTraceCheck : IEnvCheck
    {
        public string Id => "cloudflare_trace";
        public string Title => "Claude 接入地区与 Cloudflare 状态";
        public CheckCategory Category => CheckCategory.RedLine;

        public async Task<CheckItemResult> RunAsync(EnvContext context, CancellationToken cancellationToken)
        {
            try
            {
                var content = await SharedHttp.GetStringWithRetryAsync(
                    "https://claude.ai/cdn-cgi/trace",
                    TimeSpan.FromSeconds(8),
                    maxAttempts: 2,
                    cancellationToken).ConfigureAwait(false);
                var trace = EnvParsers.ParseCloudflareTrace(content);
                if (!IPAddress.TryParse(trace.Ip, out _))
                {
                    return new CheckItemResult
                    {
                        Id = Id,
                        Title = Title,
                        Category = Category,
                        Status = CheckStatus.Fail,
                        Summary = "返回数据缺少出口 IP，请检查节点连通性",
                        Detail = EnvParsers.FormatEvidence("claude.ai/cdn-cgi/trace", "响应缺少有效 IP", "无法确认接入地区，停止启动。")
                    };
                }

                context.ExitIp = trace.Ip;
                context.CloudflareLoc = trace.Loc;
                context.CloudflareColo = trace.Colo;
                if (!trace.Ip.Contains(':'))
                {
                    context.ExitIpv4 = trace.Ip;
                }
                else
                {
                    // Dual-stack proxy node connected to claude.ai over IPv6; also capture its IPv4 exit for IPv4 STUN/WebRTC matching
                    try
                    {
                        var ip4Json = await SharedHttp.GetStringWithRetryAsync(
                            "https://api.ipify.org?format=json",
                            TimeSpan.FromSeconds(4),
                            maxAttempts: 1,
                            cancellationToken).ConfigureAwait(false);
                        using var ip4Doc = JsonDocument.Parse(ip4Json);
                        if (ip4Doc.RootElement.TryGetProperty("ip", out var ip4El)
                            && IPAddress.TryParse(ip4El.GetString(), out var v4) && v4.AddressFamily == AddressFamily.InterNetwork)
                            context.ExitIpv4 = v4.ToString();
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
                    catch { }
                }

                const string traceSource = "GET https://claude.ai/cdn-cgi/trace（双栈 IPv6 时辅查 https://api.ipify.org）";
                var traceObserved = $"ip={trace.Ip} · loc={trace.Loc} · colo={trace.Colo}"
                                    + (!string.IsNullOrWhiteSpace(context.ExitIpv4) && !string.Equals(context.ExitIpv4, trace.Ip, StringComparison.OrdinalIgnoreCase)
                                        ? $" · 节点 IPv4={context.ExitIpv4}" : "");

                if (!Regex.IsMatch(trace.Loc, "^[A-Za-z]{2}$"))
                {
                    return new CheckItemResult
                    {
                        Id = Id, Title = Title, Category = Category, Status = CheckStatus.Unknown,
                        Summary = "Cloudflare 未返回有效地区码",
                        Detail = EnvParsers.FormatEvidence(traceSource, "缺少有效 loc", "无法确认接入地区。")
                    };
                }
                if (EnvParsers.IsUnsupportedRegion(trace.Loc))
                {
                    return new CheckItemResult
                    {
                        Id = Id,
                        Title = Title,
                        Category = Category,
                        Status = CheckStatus.Fail,
                        Summary = $"出口 IP={trace.Ip} · 地区 loc={trace.Loc}（不支持地区！）· colo={trace.Colo}",
                        Detail = EnvParsers.FormatEvidence(
                            traceSource,
                            traceObserved,
                            $"红线规则：Cloudflare 边缘节点返回的 loc={trace.Loc} 属于 Claude 不支持地区列表（CN/HK/MO/RU/BY/KP/IR/SY/CU），判定高风险。请切换至美国/日本/英国等受支持地区节点。")
                    };
                }

                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Ok,
                    Summary = $"直通正常 · IP={trace.Ip} · loc={trace.Loc} · 机房={trace.Colo}",
                    Detail = EnvParsers.FormatEvidence(
                        traceSource,
                        traceObserved,
                        "规则：可匿名直连 claude.ai Cloudflare 边缘诊断页且 loc 不属于受限地区，判定通过。")
                };
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                // Independent fallback timeout so a timed-out trace never cancels ipify
                try
                {
                    var ipJson = await SharedHttp.GetStringWithRetryAsync(
                        "https://api.ipify.org?format=json",
                        TimeSpan.FromSeconds(5),
                        maxAttempts: 1,
                        cancellationToken).ConfigureAwait(false);
                    using var doc = JsonDocument.Parse(ipJson);
                    if (doc.RootElement.TryGetProperty("ip", out var ipEl))
                    {
                        var fallbackIp = ipEl.GetString();
                        if (IPAddress.TryParse(fallbackIp, out var addr) && addr.AddressFamily == AddressFamily.InterNetwork)
                            context.ExitIp = context.ExitIpv4 = addr.ToString();
                    }
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
                catch { }

                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Fail,
                    Summary = "无法直连 claude.ai/cdn-cgi/trace（节点超时或被拦截）",
                    Detail = EnvParsers.FormatEvidence(
                        "GET https://claude.ai/cdn-cgi/trace（重试 2 次，超时 8s）",
                        $"请求失败：{ex.GetType().Name}",
                        "红线规则：无法连通 claude.ai Cloudflare 接入点，说明当前代理链路不通或已被拦截，判定高风险。")
                };
            }
        }
    }

    public sealed class Ipv6LeakCheck : IEnvCheck
    {
        private const string Source = "Windows 活跃物理网卡绑定、IPv6 路由及地址 / Clash 配置文件 / GET https://api6.ipify.org（5 秒超时）";
        private readonly HttpClient _client;
        private readonly Func<CancellationToken, Task<WindowsIpv6State?>> _readWindows;

        public Ipv6LeakCheck(HttpClient? client = null) : this(client ?? SharedHttp.Client, WindowsIpv6State.ReadAsync) { }

        internal Ipv6LeakCheck(HttpClient client, Func<CancellationToken, Task<WindowsIpv6State?>> readWindows)
        {
            _client = client;
            _readWindows = readWindows;
        }

        public string Id => "ipv6_leak";
        public string Title => "IPv6 泄露检测";
        public CheckCategory Category => CheckCategory.RedLine;

        public async Task<CheckItemResult> RunAsync(EnvContext context, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var localTask = _readWindows(cancellationToken);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(TimeSpan.FromSeconds(5));

            IPAddress? address = null;
            string observation;
            bool transportFailure = false, unreachable = false;
            try
            {
                var json = await _client.GetStringAsync("https://api6.ipify.org?format=json", cts.Token).ConfigureAwait(false);
                using var doc = JsonDocument.Parse(json);
                if (doc.RootElement.ValueKind != JsonValueKind.Object || !doc.RootElement.TryGetProperty("ip", out var el)
                    || el.ValueKind != JsonValueKind.String || !IPAddress.TryParse(el.GetString(), out var ip6)
                    || ip6.AddressFamily != AddressFamily.InterNetworkV6 || ip6.IsIPv4MappedToIPv6
                    || (ip6.GetAddressBytes()[0] & 0xfe) == 0xfc || ip6.IsIPv6LinkLocal || ip6.IsIPv6Multicast
                    || IPAddress.IsLoopback(ip6) || ip6.Equals(IPAddress.IPv6Any))
                    throw new JsonException("Invalid IPv6 address");

                address = ip6;
                observation = $"返回 IPv6 {ip6}";
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (OperationCanceledException)
            {
                transportFailure = true;
                observation = "探测超时";
            }
            catch (HttpRequestException ex)
            {
                transportFailure = !ex.StatusCode.HasValue;
                unreachable = ex.InnerException is SocketException socket &&
                    (socket.SocketErrorCode == SocketError.NetworkUnreachable || socket.SocketErrorCode == SocketError.AddressFamilyNotSupported);
                observation = DescribeFailure(ex);
            }
            catch (JsonException)
            {
                observation = "响应缺少有效 IPv6 地址";
            }

            var local = await localTask.ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            static string Flag(bool? value) => value switch { true => "true", false => "false", _ => "未知" };
            var windows = local == null ? "Windows 状态读取失败或超时" :
                $"活跃物理网卡={local.Active}，启用 IPv6 绑定={local.Enabled}，IPv6 默认路由={local.DefaultRoutes}，全局单播地址={local.GlobalAddresses}";
            var observed = $"{windows}\nClash 配置：ipv6={Flag(context.ClashIpv6)}，dns.ipv6={Flag(context.ClashDnsIpv6)}\n外部探针：{observation}";

            CheckItemResult Result(CheckStatus status, string summary, string basis, string? adapters = null) => new()
            {
                Id = Id, Title = Title, Category = Category, Status = status, Summary = summary,
                Detail = EnvParsers.FormatEvidence(Source, observed, basis),
                FixAction = string.IsNullOrEmpty(adapters) ? FixActionType.None : FixActionType.DisableIpv6,
                FixLabel = string.IsNullOrEmpty(adapters) ? "" : "关闭物理网卡 IPv6",
                FixPayload = adapters
            };

            if (address != null)
            {
                string? adapters = null;
                if (local?.Enabled > 0)
                {
                    lock (context.ActivePhysicalAdapters)
                        adapters = string.Join(",", context.ActivePhysicalAdapters.Where(name => !name.Contains(',')));
                }
                return Result(CheckStatus.Warn, $"外部探针检测到 IPv6 出口：{address}",
                    "探针实际返回 IPv6 地址，仅凭地址无法区分本机直连和代理出口，请核对。", adapters);
            }

            if (transportFailure && local?.Disabled == true && context.ClashIpv6 == false && context.ClashDnsIpv6 == false)
                return Result(CheckStatus.Ok, "本机活跃物理网卡 IPv6 已禁用，无 IPv6 默认路由（外部探针未连通）",
                    "活跃物理网卡均已关闭 IPv6，无 IPv6 默认路由和全局单播地址，Clash 两项 IPv6 配置均关闭。本项依据本机状态通过，未验证代理端的 IPv6 能力。");

            if (unreachable)
                return Result(CheckStatus.Ok, "当前探测未发现可达的 IPv6 路由",
                    "系统明确报告探测网络不可达或不支持此地址族。");

            return Result(CheckStatus.Unknown, $"IPv6 无法确认（{observation}）",
                transportFailure ? "探针连接失败，本机及 Clash 证据不足以确认 IPv6 已关闭。" : "外部响应异常，不能据此推断 IPv6 路由不可达。");
        }

        private static string DescribeFailure(HttpRequestException error)
        {
            // Preserve failure categories, never raw exception messages or endpoint credentials.
            var parts = new List<string>();
            for (Exception? ex = error; ex != null; ex = ex.InnerException)
            {
                var label = ex.GetType().Name;
                if (ex is SocketException socket) label += $" ({socket.SocketErrorCode})";
                else if (ex is IOException && ex.Message.Contains("EOF", StringComparison.OrdinalIgnoreCase)) label += " (EOF)";
                parts.Add(label);
            }
            if (error.StatusCode.HasValue) parts.Add($"HTTP {(int)error.StatusCode.Value}");
            return string.Join(" → ", parts);
        }
    }

    public sealed class IpReputationCheck : IEnvCheck
    {
        public string Id => "ip_reputation";
        public string Title => "IP 归属、类型与 Proxy 标记";
        public CheckCategory Category => CheckCategory.IpAndEnv;

        public async Task<CheckItemResult> RunAsync(EnvContext context, CancellationToken cancellationToken)
        {
            var (targetIp, usedDualStackV4) = EnvParsers.SelectReputationTargetIp(context.ExitIp, context.ExitIpv4);
            if (string.IsNullOrWhiteSpace(targetIp))
            {
                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Warn,
                    Summary = "未获取到出口 IP，跳过归属检测",
                    Detail = EnvParsers.FormatEvidence("ip-api.com", "未取得出口 IP", "缺少查询地址，跳过归属检测。")
                };
            }

            try
            {
                var url = $"http://ip-api.com/json/{targetIp}?fields=status,country,countryCode,regionName,city,timezone,offset,isp,org,as,mobile,proxy,hosting,query";
                var json = await SharedHttp.GetStringWithRetryAsync(url, TimeSpan.FromSeconds(7), maxAttempts: 2, cancellationToken).ConfigureAwait(false);
                var data = EnvParsers.ParseIpApiJson(json, targetIp);
                if (!data.Success)
                {
                    return new CheckItemResult
                    {
                        Id = Id,
                        Title = Title,
                        Category = Category,
                        Status = CheckStatus.Warn,
                        Summary = "ip-api.com 返回查询失败",
                        Detail = EnvParsers.FormatEvidence("ip-api.com", "未返回有效查询结果", "无法确认 IP 归属和代理标记。")
                    };
                }

                context.CountryCode = data.CountryCode;
                context.CountryName = data.Country;
                context.RegionCity = string.Join(" / ", new[] { data.CountryCode, data.RegionName, data.City }.Where(s => !string.IsNullOrWhiteSpace(s)));
                context.IanaTimezone = data.Timezone;
                context.TargetUtcOffsetSeconds = data.OffsetSeconds;

                static string Flag(bool? value) => value switch { true => "是", false => "否", _ => "未知" };
                var status = data.ReputationStatus;
                var typeStr = data.Hosting == true ? "机房 (Hosting)" : data.Mobile == true ? "移动网络"
                    : data.Hosting == false && data.Mobile == false ? "非机房、非移动" : "未知";
                var proxyStr = Flag(data.Proxy);
                var dualTag = usedDualStackV4 ? $" [双栈核验 IPv4: {targetIp}]" : "";
                var summary = $"{data.Country} · {data.RegionName} · {data.City} | 类型={typeStr} | Proxy={proxyStr}{dualTag}";
                var ipApiObs = (usedDualStackV4 ? $"核验 IPv4={targetIp}（Claude 实际 IPv6={context.ExitIp}）" : $"IP={targetIp}")
                               + $" · 归属={data.Country}/{data.RegionName}/{data.City} · ASN={data.As} · ISP={data.Isp} · 时区={data.Timezone} · Hosting={Flag(data.Hosting)} · Proxy={proxyStr} · Mobile={Flag(data.Mobile)}";
                var ipApiBasis = status switch
                {
                    CheckStatus.Fail => "ip-api.com 返回 proxy=true，判定高风险。",
                    CheckStatus.Unknown => "归属或类型字段不完整，无法判定。",
                    CheckStatus.Info => "未标记代理，机房属性仅作参考。",
                    _ => "代理和机房标记均为否。"
                };
                var detail = EnvParsers.FormatEvidence(url, ipApiObs, ipApiBasis);

                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = status,
                    Summary = summary,
                    Detail = detail
                };
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception ex)
            {
                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Info,
                    Summary = "ip-api.com 暂时不可达（不影响核心防泄露判定）",
                    Detail = EnvParsers.FormatEvidence("ip-api.com", ex.GetType().Name, "未取得有效数据，无法完成核验。")
                };
            }
        }
    }

    public sealed class ScamalyticsCheck : IEnvCheck
    {
        public string Id => "scamalytics";
        public string Title => "Scamalytics IP 欺诈分";
        public CheckCategory Category => CheckCategory.IpAndEnv;

        public async Task<CheckItemResult> RunAsync(EnvContext context, CancellationToken cancellationToken)
        {
            var (targetIp, usedDualStackV4) = EnvParsers.SelectReputationTargetIp(context.ExitIp, context.ExitIpv4);
            if (string.IsNullOrWhiteSpace(targetIp))
            {
                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Info,
                    Summary = "未获取到出口 IP，跳过欺诈分查询",
                    Detail = EnvParsers.FormatEvidence("Scamalytics", "未取得出口 IP", "缺少出口地址，跳过欺诈分查询。")
                };
            }

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(TimeSpan.FromSeconds(10));
            try
            {
                var html = await SharedHttp.Client.GetStringAsync($"https://scamalytics.com/ip/{targetIp}", cts.Token).ConfigureAwait(false);
                var score = EnvParsers.ParseScamalyticsScore(html);
                if (score == null)
                {
                    return new CheckItemResult
                    {
                        Id = Id,
                        Title = Title,
                        Category = Category,
                        Status = CheckStatus.Info,
                        Summary = "未能解析分数（可能触发页面限流，可稍后重试）",
                        Detail = EnvParsers.FormatEvidence("Scamalytics", $"IP={targetIp}，未提取到分数", "没有可供判定的欺诈分。")
                    };
                }

                context.ScamalyticsScore = score.Value;
                var (status, level) = score.Value <= 25
                    ? (CheckStatus.Ok, "低风险，较干净")
                    : score.Value <= 60
                        ? (CheckStatus.Warn, "中等风险")
                        : (CheckStatus.Fail, "高风险，建议换节点");
                var dualTag = usedDualStackV4 ? $" [IPv4: {targetIp}]" : "";
                var scamObs = $"Fraud Score = {score.Value} / 100（核验目标：{targetIp}"
                              + (usedDualStackV4 ? $"，双栈自动复查节点真实 IPv4，Claude 实际 IPv6={context.ExitIp}" : "") + "）";
                var scamBasis = score.Value <= 25
                    ? "规则：Scamalytics 欺诈分 <= 25 为低风险通过区间（0~25 通过，26~60 提示，>60 高风险）。"
                    : score.Value <= 60
                        ? "规则：Scamalytics 欺诈分在 26~60 区间，历史存在一定滥用记录，标为提示。"
                        : "规则：Scamalytics 欺诈分 > 60 属高风险脏 IP，易触发 Cloudflare 死循环验证或账号风控，判定高风险。";

                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = status,
                    Summary = $"{score.Value} / 100（{level}）{dualTag}",
                    Detail = EnvParsers.FormatEvidence($"https://scamalytics.com/ip/{targetIp}", scamObs, scamBasis)
                };
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception ex)
            {
                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Info,
                    Summary = "Scamalytics 查询超时或受限（跳过）",
                    Detail = EnvParsers.FormatEvidence("Scamalytics", ex.GetType().Name, "未取得有效数据，无法完成核验。")
                };
            }
        }
    }

    public sealed class ProxyCheckReputationCheck : IEnvCheck
    {
        public string Id => "proxycheck_reputation";
        public string Title => "多源代理/VPN 标记与共享设备估算（proxycheck.io）";
        public CheckCategory Category => CheckCategory.IpAndEnv;

        public async Task<CheckItemResult> RunAsync(EnvContext context, CancellationToken cancellationToken)
        {
            var (targetIp, usedDualStackV4) = EnvParsers.SelectReputationTargetIp(context.ExitIp, context.ExitIpv4);
            if (string.IsNullOrWhiteSpace(targetIp))
            {
                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Info,
                    Summary = "未获取到出口 IP，跳过 proxycheck.io 交叉检测",
                    Detail = EnvParsers.FormatEvidence("proxycheck.io", "未取得出口 IP", "缺少出口地址，跳过代理信誉查询。")
                };
            }

            try
            {
                var url = $"https://proxycheck.io/v2/{Uri.EscapeDataString(targetIp)}?vpn=3&asn=1&risk=2";
                var json = await SharedHttp.GetStringWithRetryAsync(url, TimeSpan.FromSeconds(8), maxAttempts: 2, cancellationToken).ConfigureAwait(false);
                var parsed = EnvParsers.ParseProxyCheckJson(json, targetIp);
                if (parsed.Success && !string.IsNullOrWhiteSpace(parsed.CountryCode))
                    context.ProxyCheckCountryCode = parsed.CountryCode;
                var (status, summary, detail) = EnvParsers.EvaluateProxyCheck(parsed, targetIp);
                if (usedDualStackV4)
                {
                    summary += $" [IPv4: {targetIp}]";
                    detail += $"\n【双栈说明】Claude 实际走 IPv6（{context.ExitIp}），本项已强制复查节点真实 IPv4（{targetIp}）防止随机 IPv6 掩盖信誉。";
                }

                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = status,
                    Summary = summary,
                    Detail = detail
                };
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception ex)
            {
                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Info,
                    Summary = "proxycheck.io 暂时不可达（不影响核心防泄露判定）",
                    Detail = EnvParsers.FormatEvidence("proxycheck.io", ex.GetType().Name, "未取得有效数据，无法完成核验。")
                };
            }
        }
    }

    public sealed class GeoIpConsistencyCheck : IEnvCheck
    {
        public string Id => "geoip_consistency";
        public string Title => "多库 GeoIP 归属地一致性（防广播/假地区 IP）";
        public CheckCategory Category => CheckCategory.IpAndEnv;

        public Task<CheckItemResult> RunAsync(EnvContext context, CancellationToken cancellationToken)
        {
            var (status, summary, detail) = EnvParsers.EvaluateGeoIpConsistency(
                context.CloudflareLoc,
                context.CountryCode,
                context.ProxyCheckCountryCode,
                EnvParsers.SelectReputationTargetIp(context.ExitIp, context.ExitIpv4).UsedDualStackIpv4);

            return Task.FromResult(new CheckItemResult
            {
                Id = Id,
                Title = Title,
                Category = Category,
                Status = status,
                Summary = summary,
                Detail = detail
            });
        }
    }

    public sealed class EgressDriftHistoryCheck : IEnvCheck
    {
        private readonly EgressHistoryStore _store;

        public EgressDriftHistoryCheck(EgressHistoryStore? store = null)
        {
            _store = store ?? new EgressHistoryStore();
        }

        public string Id => "ip_drift_history";
        public string Title => "出口 IP 历史漂移监测（本机记录）";
        public CheckCategory Category => CheckCategory.IpAndEnv;

        public Task<CheckItemResult> RunAsync(EnvContext context, CancellationToken cancellationToken)
        {
            var (targetIp, useIpv4) = EnvParsers.SelectReputationTargetIp(context.ExitIp, context.ExitIpv4);
            if (string.IsNullOrWhiteSpace(targetIp))
            {
                return Task.FromResult(new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Info,
                    Summary = "未获取到出口 IP，跳过历史漂移比对",
                    Detail = EnvParsers.FormatEvidence("本机出口历史", "未取得出口 IP", "缺少出口地址，跳过历史漂移比对。")
                });
            }

            var country = !string.IsNullOrWhiteSpace(context.CountryCode)
                ? context.CountryCode
                : (useIpv4 ? "" : context.CloudflareLoc ?? "");
            var current = new EgressSnapshot
            {
                ExitIp = targetIp.Trim(),
                CountryCode = country.Trim().ToUpperInvariant(),
                RegionCity = !string.IsNullOrWhiteSpace(context.RegionCity) ? context.RegionCity : country.Trim().ToUpperInvariant(),
                RecordedAtUtc = DateTime.UtcNow
            };

            var previous = _store.LoadLast();
            var (status, summary, detail) = EnvParsers.EvaluateIpDrift(previous, current);
            cancellationToken.ThrowIfCancellationRequested();
            var canSave = IPAddress.TryParse(current.ExitIp, out _) && Regex.IsMatch(current.CountryCode, "^[A-Z]{2}$") &&
                !EnvParsers.IsUnsupportedRegion(current.CountryCode) &&
                new[] { context.CloudflareLoc, context.ProxyCheckCountryCode }
                    .All(c => string.IsNullOrWhiteSpace(c) || !EnvParsers.IsUnsupportedRegion(c));
            var saved = canSave && _store.SaveLast(current);
            var note = !canSave ? "地区受限或未知，未写入基准" : saved ? "已写入基准" : "基准写入失败";
            if (canSave && !saved) status = CheckStatus.Warn;
            summary += $" · {note}";
            detail += $"\n{note}";

            return Task.FromResult(new CheckItemResult
            {
                Id = Id,
                Title = Title,
                Category = Category,
                Status = status,
                Summary = summary,
                Detail = detail
            });
        }
    }

    public sealed class EgressPoolStabilityCheck : IEnvCheck
    {
        public string Id => "egress_pool_stability";
        public string Title => "多连接出口锁定检测（防多 IP 轮询池）";
        public CheckCategory Category => CheckCategory.IpAndEnv;

        public async Task<CheckItemResult> RunAsync(EnvContext context, CancellationToken cancellationToken)
        {
            var observed = new List<string>();
            using var handler = new SocketsHttpHandler
            {
                PooledConnectionLifetime = TimeSpan.Zero,
                AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate
            };
            using var client = new HttpClient(handler);
            client.DefaultRequestHeaders.UserAgent.ParseAdd("ClaudeEnvGuard/1.3");

            for (var i = 0; i < 3; i++)
            {
                if (i > 0)
                    await Task.Delay(180, cancellationToken).ConfigureAwait(false);

                using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                cts.CancelAfter(TimeSpan.FromSeconds(5));
                try
                {
                    using var req = new HttpRequestMessage(HttpMethod.Get, "https://claude.ai/cdn-cgi/trace");
                    req.Headers.ConnectionClose = true;
                    req.Headers.TryAddWithoutValidation("Cache-Control", "no-cache");
                    using var resp = await client.SendAsync(req, cts.Token).ConfigureAwait(false);
                    if (resp.IsSuccessStatusCode)
                    {
                        var body = await resp.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
                        var trace = EnvParsers.ParseCloudflareTrace(body);
                        if (!string.IsNullOrWhiteSpace(trace.Ip))
                            observed.Add(trace.Ip);
                    }
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch
                {
                    // Single probe failure tolerated; evaluator checks sample count
                }
            }

            var (status, summary, detail) = EnvParsers.EvaluateEgressStability(observed);
            return new CheckItemResult
            {
                Id = Id,
                Title = Title,
                Category = Category,
                Status = status,
                Summary = summary,
                Detail = detail
            };
        }
    }

    public sealed class TimezoneAlignmentCheck : IEnvCheck
    {
        public string Id => "timezone";
        public string Title => "系统时区与节点一致性";
        public CheckCategory Category => CheckCategory.IpAndEnv;

        public Task<CheckItemResult> RunAsync(EnvContext context, CancellationToken cancellationToken)
        {
            var localTz = TimeZoneInfo.Local;
            if (context.TargetUtcOffsetSeconds == null || string.IsNullOrWhiteSpace(context.IanaTimezone))
            {
                return Task.FromResult(new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Info,
                    Summary = $"当前系统时区：{localTz.Id}（未取得节点时区）",
                    Detail = EnvParsers.FormatEvidence("Windows 时区与 ip-api.com", $"系统时区={localTz.Id}，节点时区或偏移缺失", "未取得完整时区信息，跳过比对。")
                });
            }

            var sysOffsetSec = (int)localTz.GetUtcOffset(DateTimeOffset.Now).TotalSeconds;
            var diff = EnvParsers.CalculateTimezoneDiffHours(sysOffsetSec, context.TargetUtcOffsetSeconds.Value);
            var winTarget = EnvParsers.MapIanaToWindowsTimezone(context.IanaTimezone);

            var tzSource = "本机 Windows TimeZoneInfo.Local 对比 ip-api.com 返回的节点 timezone / offset";
            var sysOffset = localTz.GetUtcOffset(DateTimeOffset.Now);
            var sysOffsetStr = $"{(sysOffset < TimeSpan.Zero ? "-" : "+")}{sysOffset:hh\\:mm}";
            var nodeOffset = TimeSpan.FromSeconds(context.TargetUtcOffsetSeconds.Value);
            var nodeOffsetStr = $"{(nodeOffset < TimeSpan.Zero ? "-" : "+")}{nodeOffset:hh\\:mm}";

            if (Math.Abs(diff) < 0.01)
            {
                return Task.FromResult(new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Ok,
                    Summary = $"系统 {localTz.Id} 与节点 {context.IanaTimezone} 当前 UTC 偏移一致",
                    Detail = EnvParsers.FormatEvidence(
                        tzSource,
                        $"系统时区={localTz.Id} (UTC{sysOffsetStr})；节点时区={context.IanaTimezone} (UTC{nodeOffsetStr})；差值=0 小时",
                        "规则：系统当前 UTC 偏移（含夏令时）与出口节点时区偏移完全一致（0 小时差），本项只验证当前偏移。")
                });
            }

            return Task.FromResult(new CheckItemResult
            {
                Id = Id,
                Title = Title,
                Category = Category,
                Status = CheckStatus.Warn,
                Summary = $"系统 {localTz.Id} 与节点 {context.IanaTimezone} 相差 {Math.Abs(diff)} 小时",
                Detail = EnvParsers.FormatEvidence(
                    tzSource,
                    $"系统时区={localTz.Id} ({localTz.DisplayName}，UTC{sysOffsetStr})；节点时区={context.IanaTimezone} (UTC{nodeOffsetStr})；偏差={Math.Abs(diff)} 小时"
                    + (winTarget != null ? $"；可映射为 {winTarget}" : "；暂未内置该地区自动映射"),
                    "规则：系统/浏览器时区与出口 IP 所在时区存在偏差时标为提示（两者对齐可减少风控不一致特征；点击右侧按钮可一键同步）。"),
                FixAction = winTarget != null ? FixActionType.SyncTimezone : FixActionType.None,
                FixLabel = winTarget != null ? "同步节点时区" : "",
                FixPayload = winTarget
            });
        }
    }

    public sealed class DnsLeakCheck : IEnvCheck
    {
        public string Id => "dns_leak";
        public string Title => "DNS 泄露与跨区脱节检测";
        public CheckCategory Category => CheckCategory.RedLine;

        public async Task<CheckItemResult> RunAsync(EnvContext context, CancellationToken cancellationToken)
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(TimeSpan.FromSeconds(22));
            try
            {
                var testId = RandomNumberGenerator.GetInt32(1000000, 9999999);
                var probes = Enumerable.Range(1, 5).Select(async i =>
                {
                    using var pCts = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
                    pCts.CancelAfter(TimeSpan.FromSeconds(6));
                    try
                    {
                        using var resp = await SharedHttp.Client.GetAsync($"https://{i}.{testId}.bash.ws", pCts.Token).ConfigureAwait(false);
                    }
                    catch { }
                });
                await Task.WhenAll(probes).ConfigureAwait(false);
                await Task.Delay(1200, cts.Token).ConfigureAwait(false);

                var resultUrl = $"https://bash.ws/dnsleak/test/{testId}?json";
                var json = await SharedHttp.GetStringWithRetryAsync(resultUrl, TimeSpan.FromSeconds(6), maxAttempts: 2, cts.Token).ConfigureAwait(false);
                var entries = EnvParsers.ParseBashWsDnsJson(json);

                // Cold connections sometimes settle slightly later on bash.ws; poll once more if empty
                if (entries.Count == 0)
                {
                    await Task.Delay(1500, cts.Token).ConfigureAwait(false);
                    json = await SharedHttp.GetStringWithRetryAsync(resultUrl, TimeSpan.FromSeconds(6), maxAttempts: 1, cts.Token).ConfigureAwait(false);
                    entries = EnvParsers.ParseBashWsDnsJson(json);
                }

                var expected = !string.IsNullOrWhiteSpace(context.CountryCode) ? context.CountryCode : context.CloudflareLoc;
                var assess = EnvParsers.AssessDnsEntries(entries, expected);

                context.DnsShortSummary = assess.ShortSummary;

                var fixAction = assess.Status == CheckStatus.Fail ? FixActionType.DisableSmartDns : FixActionType.None;
                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = assess.Status,
                    Summary = assess.Summary,
                    Detail = assess.Detail,
                    FixAction = fixAction,
                    FixLabel = fixAction != FixActionType.None ? "刷新多宿主 DNS 策略" : ""
                };
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception ex)
            {
                context.DnsShortSummary = "DNS 无法确认";
                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Unknown,
                    Summary = "bash.ws 探测超时或失败（请重试或跑 WebRTC 深度检测）",
                    Detail = EnvParsers.FormatEvidence("bash.ws", ex.GetType().Name, "未取得有效数据，无法完成核验。")
                };
            }
        }
    }

    public sealed class ChromeConfigCheck : IEnvCheck
    {
        public string Id => "chrome_config";
        public string Title => "Chrome 安全 DNS、语言、定位与代理配置";
        public CheckCategory Category => CheckCategory.IpAndEnv;

        public Task<CheckItemResult> RunAsync(EnvContext context, CancellationToken cancellationToken)
        {
            var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            var localStatePath = Path.Combine(localApp, "Google", "Chrome", "User Data", "Local State");
            var prefsPath = Path.Combine(localApp, "Google", "Chrome", "User Data", "Default", "Preferences");

            string? ls = File.Exists(localStatePath) ? SafeReadText(localStatePath) : null;
            string? pf = File.Exists(prefsPath) ? SafeReadText(prefsPath) : null;

            var summary = EnvParsers.ParseChromeConfigs(ls, pf);
            if (!summary.Found)
            {
                return Task.FromResult(new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Info,
                    Summary = "未检测到 Chrome 默认配置目录（跳过）",
                    Detail = EnvParsers.FormatEvidence("Chrome Local State / Default Preferences", "未取得可读配置", "跳过浏览器设置检查。")
                });
            }

            var isDomDoh = EnvParsers.IsDomesticDohTemplate(summary.DohTemplates);
            var hasProxy = !string.IsNullOrWhiteSpace(summary.ProxyMode) && !string.Equals(summary.ProxyMode, "system", StringComparison.OrdinalIgnoreCase);
            var isEnPrimary = EnvParsers.IsEnglishPrimaryLanguage(summary.AcceptLanguages);

            var warnings = new List<string>();
            if (isDomDoh) warnings.Add("检测到国内 DoH 模板（可能泄露 DNS）");
            if (hasProxy) warnings.Add($"检测到浏览器代理覆盖 ({summary.ProxyMode})");
            if (summary.ClaudeGeolocationAllowed) warnings.Add("已对 claude.ai / anthropic.com 开启地理位置定位授权（建议关闭）");
            if (summary.GlobalGeolocationAllowed) warnings.Add("Chrome 全局默认允许网站获取地理位置（建议改为询问/禁止）");
            if (!isEnPrimary) warnings.Add($"首选语言为 {summary.PrimaryLanguage ?? "未设置"}（建议将 en-US 移至第一位）");

            var geoStatus = summary.ClaudeGeolocationAllowed
                ? "已误授权 claude.ai/anthropic.com（请到 chrome://settings/content/location 移除）"
                : summary.GlobalGeolocationAllowed
                    ? "全局默认允许定位（请到 chrome://settings/content/location 关闭）"
                    : "未对 claude.ai 授权定位（安全）";

            const string chromeSource = "Chrome Local State / Default Preferences";
            var chromeObs = $"DoH 模式={summary.DohMode ?? "automatic(默认)"} · DoH 模板={(string.IsNullOrWhiteSpace(summary.DohTemplates) ? "未自定义" : "已配置")} · Accept-Language={summary.AcceptLanguages ?? "(默认)"}（首选={summary.PrimaryLanguage ?? "无"}） · 地理位置={geoStatus} · 代理模式={summary.ProxyMode ?? "(无覆盖)"}";

            if (warnings.Count > 0)
            {
                var settingsUrl = isDomDoh
                    ? "chrome://settings/security"
                    : (summary.ClaudeGeolocationAllowed || summary.GlobalGeolocationAllowed)
                        ? "chrome://settings/content/location"
                        : "chrome://settings/languages";

                return Task.FromResult(new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Warn,
                    Summary = string.Join(" · ", warnings),
                    Detail = EnvParsers.FormatEvidence(
                        chromeSource,
                        chromeObs,
                        $"规则：存在国内 DoH、非系统代理覆盖、误开定位授权或首选语言非英文时标为提示（命中：{string.Join("；", warnings)}）。点击右侧按钮可直达 {settingsUrl} 修改。"),
                    FixAction = FixActionType.OpenChromeSettings,
                    FixLabel = "打开 Chrome 设置",
                    FixPayload = settingsUrl
                });
            }

            return Task.FromResult(new CheckItemResult
            {
                Id = Id,
                Title = Title,
                Category = Category,
                Status = CheckStatus.Ok,
                Summary = $"无国内 DoH/代理冲突 · 首选语言 {summary.PrimaryLanguage} · 未对 claude.ai 授权定位",
                Detail = EnvParsers.FormatEvidence(
                    chromeSource,
                    chromeObs,
                    "规则：未发现国内 DoH 模板、无额外代理覆盖、首选语言为英文（en-*）且未向 claude.ai/anthropic.com 授权地理位置，判定通过。")
            });
        }

        private static string? SafeReadText(string path)
        {
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using var sr = new StreamReader(fs);
                return sr.ReadToEnd();
            }
            catch
            {
                return null;
            }
        }
    }

    public sealed class InternalHostCheck : IEnvCheck
    {
        private readonly AppSettings _settings;
        public InternalHostCheck(AppSettings settings) => _settings = settings;

        public string Id => "internal_host";
        public string Title => "公司内网域名兼容检查";
        public CheckCategory Category => CheckCategory.Compatibility;

        public async Task<CheckItemResult> RunAsync(EnvContext context, CancellationToken cancellationToken)
        {
            var host = _settings.InternalHost?.Trim() ?? "";
            if (string.IsNullOrWhiteSpace(host))
            {
                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Info,
                    Summary = "未配置内网域名（已跳过）",
                    Detail = EnvParsers.FormatEvidence("appsettings.json 的 InternalHost", "未配置", "可选项目，未执行内网解析。")
                };
            }

            try
            {
                var dnsTask = Dns.GetHostAddressesAsync(host);
                var timeoutTask = Task.Delay(TimeSpan.FromSeconds(4), cancellationToken);
                var completed = await Task.WhenAny(dnsTask, timeoutTask).ConfigureAwait(false);
                if (completed != dnsTask)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    return new CheckItemResult
                    {
                        Id = Id,
                        Title = Title,
                        Category = Category,
                        Status = CheckStatus.Info,
                        Summary = "内网域名解析超时",
                        Detail = EnvParsers.FormatEvidence("系统 DNS", "4 秒内未响应", "解析超时，无法核实内网访问。")
                    };
                }

                var addrs = await dnsTask.ConfigureAwait(false);
                var ipv4 = addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)?.ToString();
                const string hostSource = "InternalHost 的系统 DNS 解析（域名和地址已隐藏）";
                var hostObs = $"共 {addrs.Length} 条记录，首个 IPv4 为{(ipv4 == null ? "空" : EnvParsers.IsPrivateIpv4(ipv4) ? "私网地址" : "非私网地址")}";
                if (EnvParsers.IsPrivateIpv4(ipv4))
                {
                    return new CheckItemResult
                    {
                        Id = Id,
                        Title = Title,
                        Category = Category,
                        Status = CheckStatus.Ok,
                        Summary = "内网域名已解析到私网 IPv4 地址",
                        Detail = EnvParsers.FormatEvidence(
                            hostSource,
                            hostObs,
                            "规则：解析结果属于 RFC1918 私网地址段（10.*/172.16-31.*/192.168.*），本项只验证解析结果。")
                    };
                }

                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Warn,
                    Summary = "内网域名未解析到私网 IPv4 地址",
                    Detail = EnvParsers.FormatEvidence(
                        hostSource,
                        hostObs,
                        "规则：未解析到 RFC1918 私网 IP（可能落入 Clash Fake-IP 或公网 DNS），请检查 nameserver-policy 与 fake-ip-filter 是否包含该内网域名。")
                };
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception ex)
            {
                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Info,
                    Summary = "内网域名当前无法解析",
                    Detail = EnvParsers.FormatEvidence("内网域名解析", ex.GetType().Name, "未取得有效数据，无法完成核验。")
                };
            }
        }
    }

    public sealed class ClaudeCliConfigCheck : IEnvCheck
    {
        public string Id => "claude_cli_config";
        public string Title => "Claude Code CLI 配置洁净度（反代/中转残留）";
        public CheckCategory Category => CheckCategory.IpAndEnv;

        public Task<CheckItemResult> RunAsync(EnvContext context, CancellationToken cancellationToken)
        {
            var envBaseUrl = Environment.GetEnvironmentVariable("ANTHROPIC_BASE_URL")?.Trim();
            var settingsPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".claude", "settings.json");

            string? rawSettings = null;
            if (File.Exists(settingsPath))
            {
                try
                {
                    using var fs = new FileStream(settingsPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                    using var sr = new StreamReader(fs);
                    rawSettings = sr.ReadToEnd();
                }
                catch (Exception ex)
                {
                    return Task.FromResult(new CheckItemResult
                    {
                        Id = Id, Title = Title, Category = Category, Status = CheckStatus.Unknown,
                        Summary = "无法读取 CLI 配置",
                        Detail = EnvParsers.FormatEvidence("Claude settings.json", ex.GetType().Name, "无法确认配置内容。")
                    });
                }
            }

            var parsed = EnvParsers.ParseClaudeSettingsJson(rawSettings);
            var issues = new List<string>();

            if (parsed.Invalid) issues.Add("settings.json 格式无效");
            if (!EnvParsers.IsOfficialAnthropicBaseUrl(envBaseUrl))
                issues.Add($"环境变量 ANTHROPIC_BASE_URL 指向非官方地址 ({DiagnosticText.Endpoint(envBaseUrl)})");

            if (!EnvParsers.IsOfficialAnthropicBaseUrl(parsed.SettingsBaseUrl))
                issues.Add($"settings.json 中 ANTHROPIC_BASE_URL 指向非官方地址 ({DiagnosticText.Endpoint(parsed.SettingsBaseUrl)})");

            if (parsed.SettingsProxyEntries.Count > 0)
                issues.Add($"settings.json 配有独立代理 ({string.Join(", ", parsed.SettingsProxyEntries)})");

            const string cliSource = "环境变量 ANTHROPIC_BASE_URL 与 Claude settings.json（仅显示端点和代理变量名）";
            var cliObs = $"环境变量端点={DiagnosticText.Endpoint(envBaseUrl)} · settings.json 端点={(parsed.Invalid ? "未知" : DiagnosticText.Endpoint(parsed.SettingsBaseUrl))} · 独立代理项={(parsed.Invalid ? "未知" : parsed.SettingsProxyEntries.Count > 0 ? string.Join(", ", parsed.SettingsProxyEntries) : "未设置")}";

            if (issues.Count > 0)
            {
                return Task.FromResult(new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = parsed.Invalid ? CheckStatus.Unknown : CheckStatus.Warn,
                    Summary = string.Join(" · ", issues),
                    Detail = EnvParsers.FormatEvidence(
                        cliSource,
                        cliObs,
                        parsed.Invalid ? "配置解析失败，无法确认端点和代理。" : "非官方端点或独立代理配置可能改变 CLI 的请求路径。")
                });
            }

            return Task.FromResult(new CheckItemResult
            {
                Id = Id,
                Title = Title,
                Category = Category,
                Status = CheckStatus.Ok,
                Summary = "未发现第三方中转 ANTHROPIC_BASE_URL 或冲突代理配置",
                Detail = EnvParsers.FormatEvidence(
                    cliSource,
                    cliObs,
                    "规则：环境变量与 settings.json 均未配置非官方反代地址或冲突代理，本项只验证这些配置。")
            });
        }
    }

    public sealed class UdpRelayHealthCheck : IEnvCheck
    {
        public string Id => "udp_relay";
        public string Title => "UDP STUN 连通性与出口一致性";
        public CheckCategory Category => CheckCategory.OptionalDiagnostic;

        public async Task<CheckItemResult> RunAsync(EnvContext context, CancellationToken cancellationToken)
        {
            var targets = new[]
            {
                (Host: "stun.cloudflare.com", Port: 3478),
                (Host: "stun.l.google.com", Port: 19302)
            };

            string? lastError = null;
            foreach (var (host, port) in targets)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    var (mappedIp, rttMs) = await ProbeStunAsync(host, port, cancellationToken).ConfigureAwait(false);
                    if (string.IsNullOrWhiteSpace(mappedIp))
                    {
                        lastError = $"{host}:{port} 返回无法解析的 STUN 响应";
                        continue;
                    }

                    var expectedIpv4 = !string.IsNullOrWhiteSpace(context.ExitIpv4)
                        ? context.ExitIpv4
                        : (context.ExitIp != null && !context.ExitIp.Contains(':') ? context.ExitIp : null);
                    var stunSource = $"原生 RFC 5389 STUN UDP 探测 {host}:{port}（优先 stun.cloudflare.com:3478，回退 stun.l.google.com:19302）";
                    var stunObs = $"UDP 反射 IP={mappedIp} · 代理 IPv4 出口={expectedIpv4 ?? "(未知)"} · Claude TCP 出口={context.ExitIp ?? "(未知)"} · 往返耗时={rttMs} ms";

                    if (string.IsNullOrWhiteSpace(expectedIpv4))
                    {
                        return new CheckItemResult
                        {
                            Id = Id, Title = Title, Category = Category, Status = CheckStatus.Unknown,
                            Summary = "STUN 有响应，但缺少 IPv4 出口基准",
                            Detail = EnvParsers.FormatEvidence(stunSource, stunObs, "无法验证 UDP 与 TCP 出口是否一致。")
                        };
                    }
                    if (!string.Equals(mappedIp, expectedIpv4, StringComparison.OrdinalIgnoreCase))
                    {
                        return new CheckItemResult
                        {
                            Id = Id,
                            Title = Title,
                            Category = Category,
                            Status = CheckStatus.Warn,
                            Summary = $"UDP 出口 ({mappedIp}) 与本轮 IPv4 出口 ({expectedIpv4}) 不一致",
                            Detail = EnvParsers.FormatEvidence(
                                stunSource,
                                stunObs,
                                "出口差异可能与分流或地址轮换有关，仅凭此项无法确认真实 IP 泄露。")
                        };
                    }

                    return new CheckItemResult
                    {
                        Id = Id,
                        Title = Title,
                        Category = Category,
                        Status = CheckStatus.Ok,
                        Summary = $"UDP 转发畅通 · 反射 IP={mappedIp}（与出口一致）· 耗时 {rttMs} ms",
                        Detail = EnvParsers.FormatEvidence(
                            stunSource,
                            stunObs,
                            "规则：UDP STUN 正常响应且反射 IP 与代理 IPv4 出口完全一致，本次 STUN 出口比对通过，未检测 QUIC。")
                    };
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    lastError = $"{host}:{port} ({ex.GetType().Name})";
                }
            }

            cancellationToken.ThrowIfCancellationRequested();
            return new CheckItemResult
            {
                Id = Id,
                Title = Title,
                Category = Category,
                Status = CheckStatus.Warn,
                Summary = "未取得有效的 STUN 响应，无法核实 UDP 出口",
                Detail = EnvParsers.FormatEvidence("Cloudflare / Google STUN", lastError ?? "未返回有效响应",
                    "本次仅探测 IPv4 STUN，无法据此判断 QUIC 可用性或确认 IP 泄露。")
            };
        }

        private static async Task<(string? MappedIp, long RttMs)> ProbeStunAsync(string host, int port, CancellationToken ct)
        {
            using var udp = new UdpClient(AddressFamily.InterNetwork);
            var req = new byte[20];
            req[0] = 0x00; req[1] = 0x01; // Binding Request
            req[4] = 0x21; req[5] = 0x12; req[6] = 0xA4; req[7] = 0x42; // Magic Cookie
            var txId = new byte[12];
            RandomNumberGenerator.Fill(txId);
            Buffer.BlockCopy(txId, 0, req, 8, 12);

            var sw = Stopwatch.StartNew();
            var sendTask = udp.SendAsync(req, req.Length, host, port);
            var sendTimeout = Task.Delay(TimeSpan.FromSeconds(4), ct);
            if (await Task.WhenAny(sendTask, sendTimeout).ConfigureAwait(false) != sendTask)
                throw new TimeoutException("STUN send timeout");
            await sendTask.ConfigureAwait(false);

            var recvTask = udp.ReceiveAsync();
            var recvTimeout = Task.Delay(TimeSpan.FromSeconds(4), ct);
            if (await Task.WhenAny(recvTask, recvTimeout).ConfigureAwait(false) != recvTask)
                throw new TimeoutException("STUN receive timeout");
            var result = await recvTask.ConfigureAwait(false);
            sw.Stop();

            var ip = EnvParsers.ParseStunMappedIpv4(result.Buffer, txId);
            return (ip, sw.ElapsedMilliseconds);
        }
    }

    public sealed class AnthropicApiReachabilityCheck : IEnvCheck
    {
        public string Id => "anthropic_api";
        public string Title => "Anthropic API 后端直达与 WAF 拦截检测";
        public CheckCategory Category => CheckCategory.RedLine;

        public async Task<CheckItemResult> RunAsync(EnvContext context, CancellationToken cancellationToken)
        {
            Exception? lastEx = null;
            for (int attempt = 1; attempt <= 2; attempt++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                cts.CancelAfter(TimeSpan.FromSeconds(8));
                try
                {
                    var sw = Stopwatch.StartNew();
                    using var req = new HttpRequestMessage(HttpMethod.Get, "https://api.anthropic.com/v1/messages");
                    using var resp = await SharedHttp.Client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
                    sw.Stop();

                    var code = (int)resp.StatusCode;
                    var contentType = resp.Content.Headers.ContentType?.MediaType;
                    var hasCfMitigated = resp.Headers.Contains("cf-mitigated") || resp.Headers.Contains("Cf-Mitigated");
                    string? cfRay = resp.Headers.TryGetValues("CF-RAY", out var rays) ? rays.FirstOrDefault() : null;

                    var (status, summary) = EnvParsers.EvaluateAnthropicApiResponse(code, contentType, hasCfMitigated, cfRay, sw.ElapsedMilliseconds);
                    var apiBasis = status == CheckStatus.Ok
                        ? "规则：无鉴权匿名 GET 返回 application/json（常见 HTTP 405）且无 cf-mitigated 头，证明请求已穿透 Cloudflare WAF 直达 Anthropic 后端，判定通过。"
                        : status == CheckStatus.Fail
                            ? "红线规则：返回 403 或命中 cf-mitigated 质询，说明该出口 IP 已被 Cloudflare WAF 或 Anthropic 地区策略拦截，判定高风险。"
                            : "规则：收到非预期的 HTTP 状态码或内容类型，标为提示建议复核。";
                    var detail = EnvParsers.FormatEvidence(
                        "GET https://api.anthropic.com/v1/messages（不附加账号密钥）",
                        $"HTTP {code} · Content-Type={contentType ?? "(无)"} · CF-RAY={cfRay ?? "(无)"} · cf-mitigated={hasCfMitigated} · 耗时={sw.ElapsedMilliseconds} ms",
                        apiBasis);

                    return new CheckItemResult
                    {
                        Id = Id,
                        Title = Title,
                        Category = Category,
                        Status = status,
                        Summary = summary,
                        Detail = detail
                    };
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    lastEx = ex;
                    if (attempt < 2) await Task.Delay(450, cancellationToken).ConfigureAwait(false);
                }
            }

            return new CheckItemResult
            {
                Id = Id,
                Title = Title,
                Category = Category,
                Status = CheckStatus.Fail,
                Summary = "无法连接 api.anthropic.com（Claude Code CLI 可能不可用）",
                Detail = EnvParsers.FormatEvidence("api.anthropic.com/v1/messages", lastEx?.GetType().Name ?? "连接超时", "无法确认 API 连通性。")
            };
        }
    }

    public sealed class ClashConfigAuditCheck : IEnvCheck
    {
        private readonly AppSettings _settings;
        public ClashConfigAuditCheck(AppSettings settings) => _settings = settings;

        public string Id => "clash_audit";
        public string Title => "Clash DNS 与硬熔断配置深度审计";
        public CheckCategory Category => CheckCategory.RedLine;

        public Task<CheckItemResult> RunAsync(EnvContext context, CancellationToken cancellationToken)
        {
            context.ClashIpv6 = context.ClashDnsIpv6 = null;
            if (!File.Exists(_settings.ClashConfigPath))
            {
                return Task.FromResult(new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Info,
                    Summary = "未找到 clash-verge.yaml（跳过深度配置审计）",
                    Detail = EnvParsers.FormatEvidence("Clash 配置", "文件不存在", "未执行配置审计。")
                });
            }

            string yaml;
            try
            {
                yaml = File.ReadAllText(_settings.ClashConfigPath);
            }
            catch (Exception ex)
            {
                return Task.FromResult(new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Unknown,
                    Summary = "无法读取 clash-verge.yaml",
                    Detail = EnvParsers.FormatEvidence("Clash 配置", ex.GetType().Name, "未取得有效数据，无法完成核验。")
                });
            }

            var audit = EnvParsers.AuditClashConfig(yaml);
            context.ClashIpv6 = audit.GlobalIpv6;
            context.ClashDnsIpv6 = audit.DnsIpv6;
            var fails = new List<string>();
            var warns = new List<string>();

            var incomplete = !audit.Found || !audit.DnsIpv6.HasValue || !audit.RespectRules.HasValue
                || !audit.HasNameserver || audit.UnsupportedList;
            if (incomplete) warns.Add("DNS 关键字段缺失或列表格式无法识别");
            if (audit.DnsIpv6 == true) warns.Add("dns.ipv6 为 true（建议关闭）");
            if (audit.RespectRules == false) warns.Add("dns.respect-rules 为 false（DNS 可能不按分流走代理）");
            if (audit.HasAutoSelectDnsBinding) warns.Add("nameserver 绑定了 #自动选择/#故障转移（易跨区脱节）");
            if (audit.HasDomesticDefaultNameserver) warns.Add("主 nameserver 混入了国内 DNS 或 system");

            if (audit.HasClaudeUsGroup)
            {
                if (!audit.ClaudeUsNodes.Contains("REJECT", StringComparer.OrdinalIgnoreCase)
                    || audit.ClaudeUsNodes.All(n => n.Equals("REJECT", StringComparison.OrdinalIgnoreCase)))
                {
                    incomplete = true;
                    warns.Add("Claude-US 未同时识别到节点和 REJECT");
                }
                if (audit.ClaudeUsPollutedNodes.Count > 0)
                    fails.Add($"Claude-US 中有 {audit.ClaudeUsPollutedNodes.Count} 个不符合名称规则的节点或直连项");
                if (!audit.HasClaudeUsRules)
                    warns.Add("已建 Claude-US 组但缺少 claude.ai/anthropic.com 分流规则");
                if (!audit.HasClaudeUsDnsPolicy)
                    warns.Add("Claude-US 缺少 nameserver-policy 独立 DNS 锁定");
            }

            const string source = "Clash 配置文件（静态审计）";
            var nodes = audit.HasClaudeUsGroup ? $"识别到 {audit.ClaudeUsNodes.Count} 项" : "未识别到该组";
            var observed = $"dns.ipv6={audit.DnsIpv6?.ToString() ?? "未设"} · respect-rules={audit.RespectRules?.ToString() ?? "未设"}"
                + $" · 已识别 nameserver={audit.HasNameserver} · 自动选择={audit.HasAutoSelectDnsBinding} · 国内 DNS={audit.HasDomesticDefaultNameserver}"
                + $" · Claude-US={nodes} · 分流规则={audit.HasClaudeUsRules} · DNS 策略={audit.HasClaudeUsDnsPolicy}";
            var status = fails.Count > 0 ? CheckStatus.Fail : incomplete ? CheckStatus.Unknown :
                warns.Count > 0 ? CheckStatus.Warn : CheckStatus.Ok;
            var summary = status == CheckStatus.Ok
                ? (audit.HasClaudeUsGroup ? "DNS 及 Claude-US 节点名称、REJECT 和关联规则检查通过" : "已检查的 DNS 配置符合要求")
                : string.Join(" · ", fails.Concat(warns));
            return Task.FromResult(new CheckItemResult
            {
                Id = Id, Title = Title, Category = Category, Status = status, Summary = summary,
                Detail = EnvParsers.FormatEvidence(source, observed, summary + "。仅检查静态字段与名称，不验证运行时分流或节点地区。"),
                FixAction = status == CheckStatus.Ok ? FixActionType.None : FixActionType.OpenClashVergeGuide,
                FixLabel = status == CheckStatus.Ok ? "" : "打开 Clash Verge"
            });
        }
    }
}
