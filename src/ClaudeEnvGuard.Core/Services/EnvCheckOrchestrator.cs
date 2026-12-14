using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using ClaudeEnvGuard.Core.Checks;
using ClaudeEnvGuard.Core.Models;
using ClaudeEnvGuard.Core.Parsers;

namespace ClaudeEnvGuard.Core.Services
{
    public sealed class EnvCheckOrchestrator
    {
        private readonly OfficialChecks _official = new();
        private readonly IReadOnlyList<IEnvCheck> _phase1Checks;
        private readonly ClashConfigAuditCheck _clashAudit;
        private readonly IpReputationCheck _ipReputationCheck;
        private readonly ScamalyticsCheck _scamalyticsCheck;
        private readonly ProxyCheckReputationCheck _proxyCheckReputationCheck;
        private readonly GeoIpConsistencyCheck _geoIpConsistencyCheck;
        private readonly EgressDriftHistoryCheck _egressDriftHistoryCheck;
        private readonly UdpRelayHealthCheck _udpRelayCheck;
        private readonly TimezoneAlignmentCheck _timezoneCheck;
        private readonly DnsLeakCheck _dnsLeakCheck;

        public EnvCheckOrchestrator(AppSettings settings)
        {
            _clashAudit = new ClashConfigAuditCheck(settings);
            _phase1Checks = new IEnvCheck[]
            {
                new ClashTunStrictRouteCheck(settings),
                new WindowsSmartDnsCheck(),
                new ProxyConsistencyCheck(),
                new Ipv6LeakCheck(),
                new ChromeConfigCheck(),
                new ClaudeCliConfigCheck(),
                new InternalHostCheck(settings)
            };
            _ipReputationCheck = new IpReputationCheck();
            _scamalyticsCheck = new ScamalyticsCheck();
            _proxyCheckReputationCheck = new ProxyCheckReputationCheck();
            _geoIpConsistencyCheck = new GeoIpConsistencyCheck();
            _egressDriftHistoryCheck = new EgressDriftHistoryCheck();
            _udpRelayCheck = new UdpRelayHealthCheck();
            _timezoneCheck = new TimezoneAlignmentCheck();
            _dnsLeakCheck = new DnsLeakCheck();
        }

        public IReadOnlyList<CheckItemResult> CreateInitialPlaceholders()
        {
            var all = new List<IEnvCheck>(_phase1Checks);
            all.Insert(1, _clashAudit);
            all.Add(_ipReputationCheck);
            all.Add(_scamalyticsCheck);
            all.Add(_proxyCheckReputationCheck);
            all.Add(_geoIpConsistencyCheck);
            all.Add(_egressDriftHistoryCheck);
            all.Add(_timezoneCheck);
            all.Add(_dnsLeakCheck);

            var list = all.Select(c => new CheckItemResult
            {
                Id = c.Id,
                Title = c.Title,
                Category = c.Category,
                Status = CheckStatus.Pending,
                Summary = "等待检测...",
                Detail = EnvParsers.FormatEvidence(c.Title, "未执行", "等待本轮检测。")
            }).ToList();

            list.AddRange(OfficialChecks.Placeholders());
            list.Add(new CheckItemResult
            {
                Id = "deep_webrtc",
                Title = "浏览器 WebRTC 与 ipleak.net DNS（深度）",
                Category = CheckCategory.RedLine,
                Status = CheckStatus.Info,
                Summary = "按需执行：点击「WebRTC 深度检测」运行",
                Detail = EnvParsers.FormatEvidence("Chrome / Edge 临时配置与 ipleak.net", "本轮未执行", "按需检测，快速体检不包含浏览器实测。")
            });

            list.Add(new CheckItemResult
            {
                Id = _udpRelayCheck.Id,
                Title = _udpRelayCheck.Title,
                Category = _udpRelayCheck.Category,
                Status = CheckStatus.Info,
                Summary = "本轮未执行，按需检测，不影响启动",
                Detail = EnvParsers.FormatEvidence("Cloudflare / Google STUN", "本轮未执行",
                    "手动运行后比对 UDP 与本轮快速体检的 IPv4 出口，仅供诊断。")
            });
            return list;
        }

        public Task<OfficialResults> RunOfficialAsync(CancellationToken cancellationToken) =>
            _official.RunAsync(cancellationToken);

        public Task<CheckItemResult> RunUdpAsync(EnvContext context, CancellationToken cancellationToken) =>
            _udpRelayCheck.RunAsync(context, cancellationToken);

        public async Task<EnvContext> RunQuickChecksAsync(
            Action<CheckItemResult> onItemUpdated,
            CancellationToken cancellationToken)
        {
            var context = new EnvContext();

            async Task RunSingleAsync(IEnvCheck check)
            {
                onItemUpdated(new CheckItemResult
                {
                    Id = check.Id,
                    Title = check.Title,
                    Category = check.Category,
                    Status = CheckStatus.Running,
                    Summary = "检测中...",
                    Detail = EnvParsers.FormatEvidence(check.Title, "检测中", "等待本轮结果。")
                });

                try
                {
                    var res = await check.RunAsync(context, cancellationToken).ConfigureAwait(false);
                    onItemUpdated(res);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    onItemUpdated(new CheckItemResult
                    {
                        Id = check.Id,
                        Title = check.Title,
                        Category = check.Category,
                        Status = CheckStatus.Unknown,
                        Summary = "检测异常，无法确认",
                        Detail = EnvParsers.FormatEvidence(check.Title, ex.GetType().Name, "检测未完成，请重试。")
                    });
                }
            }

            // Reuse this scan's Clash settings when evaluating IPv6. Missing fields stay unknown.
            await RunSingleAsync(_clashAudit).ConfigureAwait(false);
            var baseline = SharedHttp.GetReferenceIpAsync(SharedHttp.Client, cancellationToken);
            await Task.WhenAll(_phase1Checks.Select(RunSingleAsync)).ConfigureAwait(false);
            context.ExitIp = await baseline.ConfigureAwait(false);
            if (context.ExitIp != null && !context.ExitIp.Contains(':')) context.ExitIpv4 = context.ExitIp;
            cancellationToken.ThrowIfCancellationRequested();

            // Phase 2: third-party reputation checks in parallel
            var ipRepTask = RunSingleAsync(_ipReputationCheck);
            var scamTask = RunSingleAsync(_scamalyticsCheck);
            var proxyCheckTask = RunSingleAsync(_proxyCheckReputationCheck);

            await ipRepTask.ConfigureAwait(false);

            // Phase 3a: checks needing ip-api output (timezone, DNS expected country, IP drift history)
            var tzTask = RunSingleAsync(_timezoneCheck);
            var dnsTask = RunSingleAsync(_dnsLeakCheck);

            // Phase 3b: GeoIP cross-database consistency needs both ip-api and proxycheck.io
            await proxyCheckTask.ConfigureAwait(false);
            var geoIpTask = RunSingleAsync(_geoIpConsistencyCheck);
            var driftTask = RunSingleAsync(_egressDriftHistoryCheck);

            await Task.WhenAll(scamTask, tzTask, dnsTask, driftTask, geoIpTask).ConfigureAwait(false);
            return context;
        }

        public static string BuildTextReport(IEnumerable<CheckItemResult> items, EnvContext? ctx, DateTime timestamp)
        {
            var sb = new StringBuilder();
            sb.AppendLine($"=== ClaudeEnvGuard 环境检测报告 ({timestamp:yyyy-MM-dd HH:mm:ss}) ===");
            if (ctx != null && !string.IsNullOrWhiteSpace(ctx.ExitIp))
            {
                var ipv4Extra = !string.IsNullOrWhiteSpace(ctx.ExitIpv4) && !string.Equals(ctx.ExitIpv4, ctx.ExitIp, StringComparison.OrdinalIgnoreCase)
                    ? $" (IPv4: {ctx.ExitIpv4})"
                    : "";
                sb.AppendLine($"第三方检测出口 IP: {ctx.ExitIp}{ipv4Extra} | 地区: {ctx.RegionCity ?? ctx.CountryCode ?? "未知"} | Scamalytics: {(ctx.ScamalyticsScore.HasValue ? $"{ctx.ScamalyticsScore}/100" : "N/A")}");
            }
            sb.AppendLine();
            foreach (var item in items)
            {
                var tag = item.Status switch
                {
                    CheckStatus.Ok => "OK  ",
                    CheckStatus.Warn => "WARN",
                    CheckStatus.Fail => "FAIL",
                    CheckStatus.Info => "INFO",
                    CheckStatus.Unknown => "UNKNOWN",
                    _ => "...."
                };
                var optional = item.Category switch
                {
                    CheckCategory.OptionalDiagnostic => "（可选诊断，不影响启动）",
                    CheckCategory.Official => "（官方手动检测）",
                    _ => ""
                };
                sb.AppendLine($"[{tag}] {item.Title}{optional}: {item.Summary}");
                if (!string.IsNullOrWhiteSpace(item.Detail))
                {
                    foreach (var line in item.Detail.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        sb.AppendLine($"    {line}");
                    }
                }
            }
            return DiagnosticText.Redact(sb.ToString());
        }
    }
}
