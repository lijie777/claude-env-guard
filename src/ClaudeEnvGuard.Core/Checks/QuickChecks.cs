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

            if (tunNics.Count == 0)
            {
                return Task.FromResult(new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Warn,
                    Summary = "未检测到活跃 TUN 网卡（可能未开 TUN 模式）",
                    Detail = $"活跃网卡：{string.Join(", ", upNics.Select(n => n.Name))}\n建议在 Clash Verge 中开启 TUN 模式与严格路由，确保浏览器和 Claude Code CLI 同出口。",
                    FixAction = FixActionType.OpenClashVergeGuide,
                    FixLabel = "去 Clash Verge 设置"
                });
            }

            var tunNames = string.Join(", ", tunNics.Select(n => n.Name));
            if (strictRoute == false)
            {
                return Task.FromResult(new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Warn,
                    Summary = $"TUN 已启用 ({tunNames})，但 strict-route 为 false",
                    Detail = $"配置文件：{_settings.ClashConfigPath}\n未开严格路由时，Chrome 内置异步 DNS 可能绕过 TUN 从物理网卡泄露国内 DNS。",
                    FixAction = FixActionType.OpenClashVergeGuide,
                    FixLabel = "打开设置指引"
                });
            }

            var strictDesc = strictRoute == true ? "strict-route: true" : "未找到 Clash Verge 配置文件（已检测 TUN 活跃）";
            return Task.FromResult(new CheckItemResult
            {
                Id = Id,
                Title = Title,
                Category = Category,
                Status = CheckStatus.Ok,
                Summary = $"TUN 已启用 ({tunNames}) · {strictDesc}",
                Detail = $"活跃 TUN：{tunNames}\n物理网卡：{string.Join(", ", physicalNics.Select(p => p.Name))}\n配置路径：{_settings.ClashConfigPath}"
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

            if (val == 1)
            {
                return Task.FromResult(new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Ok,
                    Summary = "DisableSmartNameResolution = 1（已禁止多网卡并发 DNS）",
                    Detail = @"注册表键：HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DisableSmartNameResolution = 1"
                });
            }

            return Task.FromResult(new CheckItemResult
            {
                Id = Id,
                Title = Title,
                Category = Category,
                Status = CheckStatus.Warn,
                Summary = "未禁用多宿主名称解析（Windows 可能向物理网卡并发 DNS）",
                Detail = "Windows 默认开启 Smart Multi-Homed Name Resolution，在多网卡并存时会同时向物理网卡 DNS 发包导致泄露。",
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
            string proxyServer = "";
            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
                if (key?.GetValue("ProxyEnable") is int pe) proxyEnable = pe;
                proxyServer = key?.GetValue("ProxyServer")?.ToString() ?? "";
            }
            catch { }

            var envVars = new[] { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy" }
                .Select(k => (Key: k, Val: Environment.GetEnvironmentVariable(k)))
                .Where(x => !string.IsNullOrWhiteSpace(x.Val))
                .ToList();

            if (proxyEnable == 0 && envVars.Count == 0)
            {
                return Task.FromResult(new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Ok,
                    Summary = "无系统代理开关与代理环境变量干扰（网页与 CLI 同走 TUN）",
                    Detail = "ProxyEnable = 0，环境变量 HTTP_PROXY / HTTPS_PROXY / ALL_PROXY 均未设置。"
                });
            }

            var reasons = new List<string>();
            if (proxyEnable == 1) reasons.Add($"系统代理已开启 ({proxyServer})");
            if (envVars.Count > 0) reasons.Add("环境变量代理：" + string.Join("; ", envVars.Select(e => $"{e.Key}={e.Val}")));

            return Task.FromResult(new CheckItemResult
            {
                Id = Id,
                Title = Title,
                Category = Category,
                Status = CheckStatus.Warn,
                Summary = string.Join(" · ", reasons),
                Detail = "同时开启 TUN 与额外系统代理/环境变量，可能导致浏览器和终端 CLI 出口不一致。",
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
                context.ExitIp = trace.Ip;
                context.CloudflareLoc = trace.Loc;
                context.CloudflareColo = trace.Colo;

                if (string.IsNullOrWhiteSpace(trace.Ip))
                {
                    return new CheckItemResult
                    {
                        Id = Id,
                        Title = Title,
                        Category = Category,
                        Status = CheckStatus.Fail,
                        Summary = "返回数据缺少出口 IP，请检查节点连通性",
                        Detail = content
                    };
                }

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
                        if (ip4Doc.RootElement.TryGetProperty("ip", out var ip4El))
                            context.ExitIpv4 = ip4El.GetString();
                    }
                    catch { }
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
                        Detail = $"Cloudflare 识别当前出口位于不受 Claude 支持的地区 ({trace.Loc})，请先切换至美国/日本/英国等支持地区节点。"
                    };
                }

                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Ok,
                    Summary = $"直通正常 · IP={trace.Ip} · loc={trace.Loc} · 机房={trace.Colo}",
                    Detail = content.Trim()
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
                        context.ExitIp = fallbackIp;
                        if (!string.IsNullOrWhiteSpace(fallbackIp) && !fallbackIp.Contains(':'))
                            context.ExitIpv4 = fallbackIp;
                    }
                }
                catch { }

                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Fail,
                    Summary = "无法直连 claude.ai/cdn-cgi/trace（节点超时或被拦截）",
                    Detail = ex.Message
                };
            }
        }
    }

    public sealed class Ipv6LeakCheck : IEnvCheck
    {
        public string Id => "ipv6_leak";
        public string Title => "IPv6 泄露检测";
        public CheckCategory Category => CheckCategory.RedLine;

        public async Task<CheckItemResult> RunAsync(EnvContext context, CancellationToken cancellationToken)
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(TimeSpan.FromSeconds(5));
            try
            {
                var json = await SharedHttp.Client.GetStringAsync("https://api6.ipify.org?format=json", cts.Token).ConfigureAwait(false);
                using var doc = JsonDocument.Parse(json);
                var ip6 = doc.RootElement.TryGetProperty("ip", out var el) ? (el.GetString() ?? "") : json;

                string adapters;
                lock (context.ActivePhysicalAdapters)
                {
                    adapters = string.Join(",", context.ActivePhysicalAdapters);
                }

                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Warn,
                    Summary = $"检测到公网 IPv6 出口：{ip6}（需确认未走本地宽带泄露）",
                    Detail = "若代理仅转发 IPv4，直通公网 IPv6 会直接暴露真实运营商归属地。",
                    FixAction = FixActionType.DisableIpv6,
                    FixLabel = "关闭物理网卡 IPv6",
                    FixPayload = adapters
                };
            }
            catch
            {
                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Ok,
                    Summary = "IPv6 不可达（无 IPv6 泄露）",
                    Detail = "访问 api6.ipify.org 无公网 IPv6 路由出口。"
                };
            }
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
                    Detail = "上游 Cloudflare Trace 与 ipify 均未返回有效 IP。"
                };
            }

            try
            {
                var url = $"http://ip-api.com/json/{targetIp}?fields=status,country,countryCode,regionName,city,timezone,offset,isp,org,as,mobile,proxy,hosting,query";
                var json = await SharedHttp.GetStringWithRetryAsync(url, TimeSpan.FromSeconds(7), maxAttempts: 2, cancellationToken).ConfigureAwait(false);
                var data = EnvParsers.ParseIpApiJson(json);
                if (!data.Success)
                {
                    return new CheckItemResult
                    {
                        Id = Id,
                        Title = Title,
                        Category = Category,
                        Status = CheckStatus.Warn,
                        Summary = "ip-api.com 返回查询失败",
                        Detail = json
                    };
                }

                context.CountryCode = data.CountryCode;
                context.CountryName = data.Country;
                context.RegionCity = string.Join(" / ", new[] { data.CountryCode, data.RegionName, data.City }.Where(s => !string.IsNullOrWhiteSpace(s)));
                context.IanaTimezone = data.Timezone;
                context.TargetUtcOffsetSeconds = data.OffsetSeconds;

                var typeStr = data.Hosting ? "机房 (Hosting)" : (data.Mobile ? "移动网络" : "住宅 / ISP");
                var proxyStr = data.Proxy ? "是（高风险）" : "否";
                var dualTag = usedDualStackV4 ? $" [双栈核验 IPv4: {targetIp}]" : "";
                var summary = $"{data.Country} · {data.RegionName} · {data.City} | 类型={typeStr} | Proxy={proxyStr}{dualTag}";
                var detail = (usedDualStackV4 ? $"核验 IPv4：{targetIp}\nClaude 实际 IPv6：{context.ExitIp}\n" : $"IP：{targetIp}\n")
                             + $"ASN：{data.As}\nISP：{data.Isp}\n时区：{data.Timezone}\nHosting：{data.Hosting}，Proxy：{data.Proxy}，Mobile：{data.Mobile}";

                var status = data.Proxy ? CheckStatus.Fail : (data.Hosting ? CheckStatus.Info : CheckStatus.Ok);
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
            catch (Exception ex)
            {
                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Info,
                    Summary = "ip-api.com 暂时不可达（不影响核心防泄露判定）",
                    Detail = ex.Message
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
                    Detail = ""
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
                        Detail = $"URL: https://scamalytics.com/ip/{targetIp}"
                    };
                }

                context.ScamalyticsScore = score.Value;
                var (status, level) = score.Value <= 25
                    ? (CheckStatus.Ok, "低风险，较干净")
                    : score.Value <= 60
                        ? (CheckStatus.Warn, "中等风险")
                        : (CheckStatus.Fail, "高风险，建议换节点");
                var dualTag = usedDualStackV4 ? $" [IPv4: {targetIp}]" : "";

                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = status,
                    Summary = $"{score.Value} / 100（{level}）{dualTag}",
                    Detail = $"查询页面：https://scamalytics.com/ip/{targetIp}\n"
                             + (usedDualStackV4 ? $"说明：当前节点双栈访问 claude.ai 走 IPv6（{context.ExitIp}），已自动复查节点真实 IPv4 防止随机 IPv6 掩盖历史评分。\n" : "")
                             + "参考区间：0~25 低风险，26~60 中等，>60 高风险。"
                };
            }
            catch (Exception ex)
            {
                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Info,
                    Summary = "Scamalytics 查询超时或受限（跳过）",
                    Detail = ex.Message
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
                    Detail = ""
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
                    detail = $"双栈说明：已自动复查节点 IPv4（{targetIp}），避免随机 IPv6（{context.ExitIp}）掩盖真实信誉。\n" + detail;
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
            catch (Exception ex)
            {
                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Info,
                    Summary = "proxycheck.io 暂时不可达（不影响核心防泄露判定）",
                    Detail = ex.Message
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
                context.ProxyCheckCountryCode);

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
            var (targetIp, _) = EnvParsers.SelectReputationTargetIp(context.ExitIp, context.ExitIpv4);
            if (string.IsNullOrWhiteSpace(targetIp))
            {
                return Task.FromResult(new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Info,
                    Summary = "未获取到出口 IP，跳过历史漂移比对",
                    Detail = ""
                });
            }

            var country = !string.IsNullOrWhiteSpace(context.CountryCode)
                ? context.CountryCode
                : (context.CloudflareLoc ?? "");
            var current = new EgressSnapshot
            {
                ExitIp = targetIp.Trim(),
                CountryCode = country.Trim().ToUpperInvariant(),
                RegionCity = !string.IsNullOrWhiteSpace(context.RegionCity) ? context.RegionCity : country.Trim().ToUpperInvariant(),
                RecordedAtUtc = DateTime.UtcNow
            };

            var previous = _store.LoadLast();
            var (status, summary, detail) = EnvParsers.EvaluateIpDrift(previous, current, _store.FilePath);

            // Persist valid supported egress as baseline so an accidental jump to an unsupported region doesn't erase the last good baseline
            if (!EnvParsers.IsUnsupportedRegion(current.CountryCode))
            {
                _store.SaveLast(current);
            }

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
                    Detail = localTz.DisplayName
                });
            }

            var sysOffsetSec = (int)localTz.GetUtcOffset(DateTimeOffset.Now).TotalSeconds;
            var diff = EnvParsers.CalculateTimezoneDiffHours(sysOffsetSec, context.TargetUtcOffsetSeconds.Value);
            var winTarget = EnvParsers.MapIanaToWindowsTimezone(context.IanaTimezone);

            if (Math.Abs(diff) < 0.01)
            {
                return Task.FromResult(new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Ok,
                    Summary = $"系统 {localTz.Id} 与节点 {context.IanaTimezone} 完全一致",
                    Detail = $"系统当前偏移：UTC{localTz.GetUtcOffset(DateTimeOffset.Now):hh\\:mm}，与目标节点时区 0 小时偏差。"
                });
            }

            return Task.FromResult(new CheckItemResult
            {
                Id = Id,
                Title = Title,
                Category = Category,
                Status = CheckStatus.Warn,
                Summary = $"系统 {localTz.Id} 与节点 {context.IanaTimezone} 相差 {Math.Abs(diff)} 小时",
                Detail = $"系统时区：{localTz.DisplayName}\n节点时区：{context.IanaTimezone}" + (winTarget != null ? $"\n可自动同步为：{winTarget}" : "\n当前未内置该地区自动映射，请手工调整。"),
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

                context.DnsShortSummary = assess.CnCount > 0 ? $"DNS 泄露 ({assess.CnCount} CN)" : $"DNS 0 泄露 ({assess.TotalCount}条)";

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
            catch (Exception ex)
            {
                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Warn,
                    Summary = "bash.ws 探测超时或失败（请重试或跑 WebRTC 深度检测）",
                    Detail = ex.Message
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
                    Detail = $"检查路径：{localStatePath}"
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

            var detail = $"DoH 模式：{summary.DohMode ?? "automatic (默认)"}\n"
                       + $"DoH 模板：{summary.DohTemplates ?? "(未自定义)"}\n"
                       + $"Accept-Language：{summary.AcceptLanguages ?? "(默认)"}（首选：{summary.PrimaryLanguage ?? "无"}）\n"
                       + $"地理位置权限：{geoStatus}\n"
                       + $"浏览器代理模式：{summary.ProxyMode ?? "(无覆盖，跟随系统/TUN)"}";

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
                    Detail = detail,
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
                Detail = detail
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
                    Detail = "可在同目录 appsettings.json 设置 InternalHost。"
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
                        Summary = $"{host} 解析超时（若不在公司网络属正常）",
                        Detail = "DNS 查询在 4 秒内未响应。"
                    };
                }

                var addrs = await dnsTask.ConfigureAwait(false);
                var ipv4 = addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)?.ToString();
                if (EnvParsers.IsPrivateIpv4(ipv4))
                {
                    return new CheckItemResult
                    {
                        Id = Id,
                        Title = Title,
                        Category = Category,
                        Status = CheckStatus.Ok,
                        Summary = $"{host} → {ipv4}（内网解析正常）",
                        Detail = $"解析列表：{string.Join(", ", addrs.Select(a => a.ToString()))}"
                    };
                }

                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Warn,
                    Summary = $"{host} 解析到非内网 IP：{ipv4 ?? "(空)"}",
                    Detail = "请检查 Clash nameserver-policy 与 fake-ip-filter 是否包含该内网域名。"
                };
            }
            catch (Exception ex)
            {
                return new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Info,
                    Summary = $"{host} 当前无法解析（若不在公司网络属正常）",
                    Detail = ex.Message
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
                catch { }
            }

            var parsed = EnvParsers.ParseClaudeSettingsJson(rawSettings);
            var issues = new List<string>();

            if (!EnvParsers.IsOfficialAnthropicBaseUrl(envBaseUrl))
                issues.Add($"环境变量 ANTHROPIC_BASE_URL 指向非官方地址 ({envBaseUrl})");

            if (!EnvParsers.IsOfficialAnthropicBaseUrl(parsed.SettingsBaseUrl))
                issues.Add($"settings.json 中 ANTHROPIC_BASE_URL 指向非官方地址 ({parsed.SettingsBaseUrl})");

            if (parsed.SettingsProxyEntries.Count > 0)
                issues.Add($"settings.json 配有独立代理 ({string.Join(", ", parsed.SettingsProxyEntries)})");

            var detail = $"环境变量 ANTHROPIC_BASE_URL：{envBaseUrl ?? "(未设置，走官方默认)"}\n"
                       + $"配置文件：{settingsPath}（{(parsed.SettingsFileFound ? "已存在" : "未找到")}）\n"
                       + $"settings.json ANTHROPIC_BASE_URL：{parsed.SettingsBaseUrl ?? "(未设置)"}\n"
                       + $"settings.json 代理项：{(parsed.SettingsProxyEntries.Count > 0 ? string.Join("; ", parsed.SettingsProxyEntries) : "(无)")}\n"
                       + "注：本检查仅核验端点 URL 与代理字段，不读取任何 API Key 或 Token 密文。";

            if (issues.Count > 0)
            {
                return Task.FromResult(new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Warn,
                    Summary = string.Join(" · ", issues),
                    Detail = detail
                });
            }

            return Task.FromResult(new CheckItemResult
            {
                Id = Id,
                Title = Title,
                Category = Category,
                Status = CheckStatus.Ok,
                Summary = "未发现第三方中转 ANTHROPIC_BASE_URL 或冲突代理配置",
                Detail = detail
            });
        }
    }

    public sealed class UdpRelayHealthCheck : IEnvCheck
    {
        public string Id => "udp_relay";
        public string Title => "代理节点 UDP 转发健康度（QUIC / STUN）";
        public CheckCategory Category => CheckCategory.IpAndEnv;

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
                    var detail = $"探测服务器：{host}:{port}\nUDP 反射出口 IP：{mappedIp}\n代理 IPv4 出口：{expectedIpv4 ?? "(未知)"}\nClaude TCP 出口：{context.ExitIp ?? "(未知)"}\nUDP 往返耗时：{rttMs} ms";

                    if (!string.IsNullOrWhiteSpace(expectedIpv4)
                        && !string.Equals(mappedIp, expectedIpv4, StringComparison.OrdinalIgnoreCase))
                    {
                        return new CheckItemResult
                        {
                            Id = Id,
                            Title = Title,
                            Category = Category,
                            Status = CheckStatus.Fail,
                            Summary = $"UDP 出口 ({mappedIp}) 与代理 IPv4 出口 ({expectedIpv4}) 不一致，存在 UDP 泄露风险！",
                            Detail = detail + "\n提示：请检查代理节点是否开启 UDP 转发，以及 Clash TUN 严格路由是否生效。"
                        };
                    }

                    return new CheckItemResult
                    {
                        Id = Id,
                        Title = Title,
                        Category = Category,
                        Status = CheckStatus.Ok,
                        Summary = $"UDP 转发畅通 · 反射 IP={mappedIp}（与出口一致）· 耗时 {rttMs} ms",
                        Detail = detail
                    };
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    lastError = $"{host}:{port} ({ex.Message})";
                }
            }

            return new CheckItemResult
            {
                Id = Id,
                Title = Title,
                Category = Category,
                Status = CheckStatus.Warn,
                Summary = "UDP STUN 探测超时（节点可能未开启 UDP 转发，可能影响 Chrome QUIC/WebRTC）",
                Detail = $"已依次探测 stun.cloudflare.com:3478 与 stun.l.google.com:19302。\n最后错误：{lastError}"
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
                    var detail = $"探测地址：https://api.anthropic.com/v1/messages (GET)\nHTTP 状态：{code}\nContent-Type：{contentType ?? "(无)"}\nCF-RAY：{cfRay ?? "(无)"}\ncf-mitigated：{hasCfMitigated}\n耗时：{sw.ElapsedMilliseconds} ms\n说明：Claude Code CLI 实际请求 api.anthropic.com；正常未鉴权 GET 返回 405 JSON 表示已穿透 Cloudflare 直达后端。";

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
                Detail = lastEx?.Message ?? "连接超时"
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
            if (!File.Exists(_settings.ClashConfigPath))
            {
                return Task.FromResult(new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Info,
                    Summary = "未找到 clash-verge.yaml（跳过深度配置审计）",
                    Detail = $"检查路径：{_settings.ClashConfigPath}"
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
                    Status = CheckStatus.Info,
                    Summary = "无法读取 clash-verge.yaml",
                    Detail = ex.Message
                });
            }

            var audit = EnvParsers.AuditClashConfig(yaml);
            var fails = new List<string>();
            var warns = new List<string>();

            if (audit.DnsIpv6 == true) warns.Add("dns.ipv6 为 true（建议关闭）");
            if (audit.RespectRules == false) warns.Add("dns.respect-rules 为 false（DNS 可能不按分流走代理）");
            if (audit.HasAutoSelectDnsBinding) warns.Add("nameserver 绑定了 #自动选择/#故障转移（易跨区脱节）");
            if (audit.HasDomesticDefaultNameserver) warns.Add("主 nameserver 混入了国内 DNS 或 system");

            if (audit.HasClaudeUsGroup)
            {
                if (audit.ClaudeUsPollutedNodes.Count > 0)
                    fails.Add($"Claude-US 熔断组混入非美/不安全项：{string.Join(", ", audit.ClaudeUsPollutedNodes)}");
                if (!audit.HasClaudeUsRules)
                    warns.Add("已建 Claude-US 组但缺少 claude.ai/anthropic.com 前置分流规则");
                if (!audit.HasClaudeUsDnsPolicy)
                    warns.Add("Claude-US 缺少 nameserver-policy 独立 DNS 锁定");
            }

            var guardDesc = audit.HasClaudeUsGroup
                ? $"已启用 Claude-US 硬熔断（{audit.ClaudeUsNodes.Count} 项：{string.Join(", ", audit.ClaudeUsNodes)}）"
                : "未配置独立 Claude-US 熔断组（可选）";

            var detail = $"配置文件：{_settings.ClashConfigPath}\n"
                       + $"dns.ipv6：{audit.DnsIpv6?.ToString() ?? "(未显式设置)"}\n"
                       + $"dns.respect-rules：{audit.RespectRules?.ToString() ?? "(未显式设置)"}\n"
                       + $"nameserver 绑定自动选择：{audit.HasAutoSelectDnsBinding}\n"
                       + $"主 nameserver 含国内 DNS：{audit.HasDomesticDefaultNameserver}\n"
                       + $"硬熔断状态：{guardDesc}\n"
                       + $"前置分流规则：{audit.HasClaudeUsRules} · 独立 DNS 锁定：{audit.HasClaudeUsDnsPolicy}";

            if (fails.Count > 0)
            {
                return Task.FromResult(new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Fail,
                    Summary = string.Join("；", fails),
                    Detail = detail,
                    FixAction = FixActionType.OpenClashVergeGuide,
                    FixLabel = "打开 Clash Verge"
                });
            }

            if (warns.Count > 0)
            {
                return Task.FromResult(new CheckItemResult
                {
                    Id = Id,
                    Title = Title,
                    Category = Category,
                    Status = CheckStatus.Warn,
                    Summary = string.Join(" · ", warns),
                    Detail = detail,
                    FixAction = FixActionType.OpenClashVergeGuide,
                    FixLabel = "打开 Clash Verge"
                });
            }

            var okMsg = audit.HasClaudeUsGroup
                ? $"DNS 规则合规 · Claude-US 4 层硬熔断完好（仅美国节点 + REJECT）"
                : "DNS 防泄露配置合规（ipv6=false · respect-rules=true · 无 #自动选择）";

            return Task.FromResult(new CheckItemResult
            {
                Id = Id,
                Title = Title,
                Category = Category,
                Status = CheckStatus.Ok,
                Summary = okMsg,
                Detail = detail
            });
        }
    }
}
