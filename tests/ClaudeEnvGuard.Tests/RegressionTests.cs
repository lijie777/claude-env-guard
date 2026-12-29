using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using ClaudeEnvGuard.Core.Checks;
using ClaudeEnvGuard.Core.Models;
using ClaudeEnvGuard.Core.Fixes;
using ClaudeEnvGuard.ViewModels;
using ClaudeEnvGuard.Core.Parsers;
using ClaudeEnvGuard.Core.Services;

namespace ClaudeEnvGuard.Tests
{
    internal static partial class Program
    {
        private static bool HasEvidence(CheckItemResult item) =>
            item.Detail.Contains("【数据来源】") && item.Detail.Contains("【实测数据】") && item.Detail.Contains("【判定依据】");

        private sealed class StubHandler : HttpMessageHandler
        {
            public string Body { get; set; } = "";
            public Exception? Error { get; set; }
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
            {
                ct.ThrowIfCancellationRequested();
                if (Error != null) throw Error;
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(Body) });
            }
        }

        private static async Task TestProbeFailuresAsync()
        {
            var handler = new StubHandler();
            using var client = new HttpClient(handler);
            var check = new Ipv6LeakCheck(client, _ => Task.FromResult<WindowsIpv6State?>(null));
            var context = new EnvContext();
            foreach (var body in new[] { "invalid", "{}", @"{""ip"":""203.0.113.1""}", @"{""ip"":""::1""}" })
            {
                handler.Body = body;
                var invalid = await check.RunAsync(context, CancellationToken.None);
                Assert(invalid.Status == CheckStatus.Unknown && HasEvidence(invalid) && !invalid.Detail.Contains("无公网 IPv6 路由"),
                    "Bad IPv6 response is not evidence of an unreachable network");
            }
            handler.Body = @"{""ip"":""2001:db8::1""}";
            Assert((await check.RunAsync(context, CancellationToken.None)).Status == CheckStatus.Warn, "Valid IPv6 remains a warning");
            handler.Error = new TaskCanceledException();
            Assert((await check.RunAsync(context, CancellationToken.None)).Status == CheckStatus.Unknown, "IPv6 timeout is inconclusive");
            handler.Error = new HttpRequestException("test", new SocketException((int)SocketError.NetworkUnreachable));
            Assert((await check.RunAsync(context, CancellationToken.None)).Status == CheckStatus.Ok, "Network unreachable has an explicit response");
            try
            {
                await check.RunAsync(context, new CancellationToken(true));
                Assert(false, "IPv6 cancellation propagates");
            }
            catch (OperationCanceledException) { Assert(true, "IPv6 cancellation propagates"); }

            var browser = new DeepWebRtcCheck();
            var page = new IpLeakWebRtcReport { BrowserTimezone = "Asia/Tokyo", Ipv6NotReachable = true };
            page.WebRtcPublicIps.Add("203.0.113.8");
            page.DnsLines.Add("198.51.100.1 | Japan | Test");
            Assert(browser.Evaluate(context, page, "test").Status == CheckStatus.Unknown, "No baseline cannot confirm WebRTC");
            context.ExitIp = "203.0.113.8";
            context.IanaTimezone = page.BrowserTimezone;
            Assert(browser.Evaluate(context, page, "test").Status == CheckStatus.Ok, "Complete browser evidence passes");
            context.ExitIp = "2001:db8::1";
            page.WebRtcPublicIps[0] = "2001:0db8:0:0:0:0:0:1";
            Assert(browser.Evaluate(context, page, "test").Status == CheckStatus.Ok, "Equivalent IPv6 spellings are the same address");
            page.DnsLines.Clear();
            Assert(browser.Evaluate(context, page, "test").Status == CheckStatus.Unknown, "A partial browser page cannot pass");
            page.WebRtcPublicIps.Add("203.0.113.10");
            Assert(browser.Evaluate(context, page, "test").Status == CheckStatus.Fail, "A known WebRTC mismatch overrides missing DNS");
        }

        private static async Task TestIpv6EvidenceAsync()
        {
            const string yaml = "ipv6: false # global\ndns:\n  ipv6: false\n  respect-rules: true\n  nameserver: [1.1.1.1]\n";
            var audit = EnvParsers.AuditClashConfig(yaml);
            Assert(audit.GlobalIpv6 == false && audit.DnsIpv6 == false, "Clash global and DNS IPv6 are read separately");
            Assert(EnvParsers.AuditClashConfig(yaml + "ipv6: true\n").GlobalIpv6 == null &&
                EnvParsers.AuditClashConfig("dns:\n  ipv6: false").GlobalIpv6 == null,
                "Duplicate or absent global IPv6 keys are inconclusive");
            Assert(EnvParsers.AuditClashConfig("ipv6: false\ndns:\n  ipv6: false\n  ipv6: true").DnsIpv6 == null,
                "Conflicting DNS IPv6 keys are inconclusive");
            Assert(WindowsIpv6State.Parse("1,0,0,0\r\n")?.Disabled == true && WindowsIpv6State.Parse("2,1,0,0")?.Disabled == false,
                "All active physical IPv6 bindings must be disabled");
            Assert(WindowsIpv6State.Parse("1,0,0") == null && WindowsIpv6State.Parse("1,2,0,0") == null &&
                WindowsIpv6State.Parse("1,0,0,-1") == null, "Invalid Windows IPv6 counters cannot prove local state");

            var handler = new StubHandler { Error = new HttpRequestException("transport", new IOException("Received an unexpected EOF or 0 bytes from the transport stream. PRIVATE_MARKER")) };
            using var client = new HttpClient(handler);
            var ctx = new EnvContext { ClashIpv6 = audit.GlobalIpv6, ClashDnsIpv6 = audit.DnsIpv6 };
            ctx.ActivePhysicalAdapters.Add("test");
            WindowsIpv6State? state = new WindowsIpv6State(1, 0, 0, 0);
            var check = new Ipv6LeakCheck(client, _ => Task.FromResult<WindowsIpv6State?>(state));
            Task<CheckItemResult> Probe() => check.RunAsync(ctx, CancellationToken.None);
            var eof = await Probe();
            Assert(eof.Status == CheckStatus.Ok && !CheckItemResult.IsUnresolved(eof.Category, eof.Status)
                && eof.Summary.Contains("本机") && eof.FixAction == FixActionType.None, "Local IPv6 disabled plus EOF passes without a repair action");
            Assert(HasEvidence(eof) && eof.Detail.Contains("EOF") && eof.Detail.Contains("HttpRequestException")
                && eof.Detail.Contains("IOException") && !eof.Detail.Contains("PRIVATE_MARKER") &&
                eof.Detail.Contains("dns.ipv6=false") && eof.Detail.Contains("默认路由=0"), "IPv6 evidence preserves sanitized exception chain and local facts");

            var placeholders = new EnvCheckOrchestrator(new AppSettings()).CreateInitialPlaceholders();
            var vm = new MainViewModel(async (update, ct) =>
            {
                foreach (var item in placeholders.Where(x => x.Status == CheckStatus.Pending))
                    update(item.Id == check.Id ? await check.RunAsync(ctx, ct) :
                        new CheckItemResult { Id = item.Id, Status = CheckStatus.Ok });
                return ctx;
            }, null, null);
            await vm.RunQuickAsync();
            Assert(vm.LaunchClaudeCliCommand.CanExecute(null) && vm.LaunchClaudeWebCommand.CanExecute(null),
                "Verified local IPv6 shutdown with EOF permits both launch commands");
            state = new WindowsIpv6State(1, 0, 1, 0);
            await vm.RunQuickAsync();
            Assert(!vm.LaunchClaudeCliCommand.CanExecute(null) && !vm.LaunchClaudeWebCommand.CanExecute(null),
                "A new IPv6 default route prevents stale launch approval");
            vm.Cleanup();

            foreach (var incomplete in new WindowsIpv6State?[] { null, new(0, 0, 0, 0), new(2, 1, 0, 0), new(1, 0, 1, 0), new(1, 0, 0, 1) })
            {
                state = incomplete;
                Assert((await Probe()).Status == CheckStatus.Unknown, $"EOF cannot override incomplete or conflicting Windows IPv6 state {state}");
            }
            state = new WindowsIpv6State(1, 0, 0, 0);
            foreach (var value in new bool?[] { null, true })
            {
                ctx.ClashIpv6 = value;
                ctx.ClashDnsIpv6 = false;
                Assert((await Probe()).Status == CheckStatus.Unknown, "Global Clash IPv6 must be explicitly disabled");
                ctx.ClashIpv6 = false;
                ctx.ClashDnsIpv6 = value;
                Assert((await Probe()).Status == CheckStatus.Unknown, "Clash DNS IPv6 must be explicitly disabled");
            }
            ctx.ClashDnsIpv6 = false;
            handler.Error = new TaskCanceledException();
            Assert((await Probe()).Status == CheckStatus.Ok, "IPv6 timeout with independently verified local shutdown");
            handler.Error = new HttpRequestException("unavailable", null, HttpStatusCode.ServiceUnavailable);
            var httpFailure = await Probe();
            Assert(httpFailure.Status == CheckStatus.Unknown && httpFailure.Detail.Contains("HTTP 503"),
                "HTTP service errors are not IPv6 connection failures");
            handler.Error = null;
            handler.Body = "not JSON";
            Assert((await Probe()).Status == CheckStatus.Unknown, "Invalid IPv6 response cannot be interpreted as failed connectivity");
            handler.Body = @"{""ip"":""2001:db8::2""}";
            var reached = await Probe();
            Assert(reached.Status == CheckStatus.Warn && reached.FixAction == FixActionType.None,
                "An observed IPv6 egress wins over disabled settings without offering a redundant repair");
            state = new WindowsIpv6State(1, 1, 1, 1);
            Assert((await Probe()).FixAction == FixActionType.DisableIpv6, "An enabled IPv6 adapter retains the repair action");

            var file = Path.GetTempFileName();
            var auditCheck = new ClashConfigAuditCheck(new AppSettings { ClashConfigPath = file });
            try
            {
                File.WriteAllText(file, yaml);
                await auditCheck.RunAsync(ctx, CancellationToken.None);
                Assert(ctx.ClashIpv6 == false && ctx.ClashDnsIpv6 == false, "Clash audit supplies both IPv6 switches");
            }
            finally { File.Delete(file); }
            await auditCheck.RunAsync(ctx, CancellationToken.None);
            Assert(ctx.ClashIpv6 == null && ctx.ClashDnsIpv6 == null, "Missing Clash file clears previous IPv6 evidence");
        }

        private static async Task TestLaunchGateAsync()
        {
            var placeholders = new EnvCheckOrchestrator(new AppSettings()).CreateInitialPlaceholders();
            Assert(placeholders.Count(i => i.Status == CheckStatus.Pending) == 15 &&
                placeholders.Single(i => i.Id == "udp_relay").Status == CheckStatus.Info,
                "Only 15 quick checks are pending, UDP is opt-in");
            Assert(placeholders.Count == 20 && placeholders.Count(i => i.Status == CheckStatus.Info) == 5 &&
                placeholders.Where(i => i.Id is "cloudflare_trace" or "anthropic_api" or "egress_pool_stability")
                    .All(i => i.Status == CheckStatus.Info && i.Summary.Contains("未检测")),
                "Official probes are not scheduled by startup");
            var deepResult = new TaskCompletionSource<CheckItemResult>();
            var fixResult = new TaskCompletionSource<FixOutcome>();
            var quickReady = new TaskCompletionSource<bool>();
            var dnsStatus = CheckStatus.Ok;
            var round = 0;
            string? comparedIp = null;
            var vm = new MainViewModel(async (update, ct) =>
            {
                round++;
                await quickReady.Task;
                foreach (var item in placeholders.Where(i => i.Status == CheckStatus.Pending))
                    update(new CheckItemResult { Id = item.Id, Status = item.Id == "dns_leak" ? dnsStatus : CheckStatus.Ok });
                return new EnvContext { ExitIp = $"203.0.113.{round}" };
            }, (ctx, ct) => { comparedIp = ctx.ExitIp; return deepResult.Task; }, (action, payload) => fixResult.Task);
            bool Locked() => !vm.LaunchClaudeCliCommand.CanExecute(null) && !vm.LaunchClaudeWebCommand.CanExecute(null);
            var deep = vm.BrowserItem;
            var quick = vm.RunQuickAsync();
            Assert(Locked() && !vm.RunDeepWebRtcCommand.CanExecute(null) && !vm.RestoreBeijingTzCommand.CanExecute(null),
                "Quick scan locks launches, deep scan and fixes");
            quickReady.SetResult(true);
            await quick;
            Assert(vm.IsSafeToLaunchClaude && deep.Status == CheckStatus.Info, "Optional browser check may remain unstarted");
            var pending = vm.RunDeepWebRtcAsync();
            await vm.RunQuickAsync();
            Assert(Locked() && round == 1 && !vm.RunQuickCommand.CanExecute(null) && !vm.CopyReportCommand.CanExecute(null),
                "Deep scan locks launch, copy and overlapping quick scan");
            deepResult.SetResult(new CheckItemResult { Status = CheckStatus.Fail });
            await pending;
            Assert(Locked(), "Failed browser scan locks launch");
            await vm.RunQuickAsync();
            Assert(Locked() && deep.Status == CheckStatus.Unknown, "Quick scan cannot clear a previous browser failure");
            deepResult = new TaskCompletionSource<CheckItemResult>();
            deepResult.SetResult(new CheckItemResult { Status = CheckStatus.Info, Summary = "已跳过" });
            await vm.RunDeepWebRtcAsync();
            Assert(Locked() && deep.Status == CheckStatus.Unknown, "A route skip never clears an earlier WebRTC failure");
            deepResult = new TaskCompletionSource<CheckItemResult>();
            deepResult.SetCanceled();
            await vm.RunDeepWebRtcAsync();
            Assert(Locked() && deep.Status == CheckStatus.Unknown && !vm.IsBusy && comparedIp == "203.0.113.2",
                "Timeout ends browser running state and uses latest context");
            deepResult = new TaskCompletionSource<CheckItemResult>();
            deepResult.SetResult(new CheckItemResult { Status = CheckStatus.Ok });
            await vm.RunDeepWebRtcAsync();
            Assert(vm.IsSafeToLaunchClaude, "A valid browser recheck unlocks launch");
            var fixing = vm.ExecuteFixAsync(FixActionType.DisableSystemProxy, null, "test");
            Assert(Locked() && !vm.RunDeepWebRtcCommand.CanExecute(null) && !vm.RunQuickCommand.CanExecute(null),
                "Fixing cannot overlap launch or scans");
            dnsStatus = CheckStatus.Unknown;
            fixResult.SetResult(new FixOutcome { ShouldRecheck = true, Success = false, Message = "partial" });
            await fixing;
            Assert(round == 3 && Locked() && !vm.IsBusy && vm.ToastMessage == "partial" && deep.Status == CheckStatus.Info,
                "Partial fix rescan retains feedback, discards stale browser pass and locks unknown DNS");
            dnsStatus = CheckStatus.Warn;
            await vm.RunQuickAsync();
            Assert(vm.IsSafeToLaunchClaude, "A known non-blocking warning still permits launch");
            vm.Cleanup();
        }

        private static async Task TestOptionalUdpAsync()
        {
            var placeholders = new EnvCheckOrchestrator(new AppSettings()).CreateInitialPlaceholders();
            var pending = new TaskCompletionSource<CheckItemResult>();
            var dns = CheckStatus.Ok;
            var calls = 0;
            var round = 0;
            CancellationToken probeToken = default;
            string? baseline = null;
            var vm = new MainViewModel((update, ct) =>
            {
                foreach (var item in placeholders.Where(i => i.Status == CheckStatus.Pending))
                    update(new CheckItemResult { Id = item.Id, Status = item.Id == "dns_leak" ? dns : CheckStatus.Ok });
                return Task.FromResult(new EnvContext { ExitIpv4 = $"203.0.113.{++round}", ExitIp = "2001:db8::1" });
            }, (ctx, ct) => Task.FromResult(new CheckItemResult { Status = CheckStatus.Ok }), null,
            (ctx, ct) =>
            {
                calls++;
                baseline = ctx.ExitIpv4;
                probeToken = ct;
                return pending.Task;
            });
            bool Launchable() => vm.LaunchClaudeWebCommand.CanExecute(null) && vm.LaunchClaudeCliCommand.CanExecute(null);
            var udp = vm.OptionalItems.Single();
            Assert(udp.Id == "udp_relay" && !vm.RunUdpCommand.CanExecute(null), "UDP waits for a completed quick scan");
            await vm.RunQuickAsync();
            Assert(Launchable() && calls == 0 && vm.RunUdpCommand.CanExecute(null) && udp.Summary.Contains("未执行"),
                "Quick scan leaves optional UDP idle");
            var hint = vm.LaunchGateHint;
            var run = vm.RunUdpAsync();
            await vm.RunUdpAsync();
            Assert(Launchable() && udp.Status == CheckStatus.Running && calls == 1 && baseline == "203.0.113.1"
                && !vm.RunUdpCommand.CanExecute(null) && vm.RunQuickCommand.CanExecute(null),
                "Running UDP uses current baseline without locking launch or quick scan");
            await vm.RunDeepWebRtcAsync();
            Assert(Launchable() && hint == vm.LaunchGateHint, "WebRTC summary ignores running UDP");
            pending.SetResult(new CheckItemResult { Status = CheckStatus.Fail, Summary = "出口不一致" });
            await run;
            await vm.RunDeepWebRtcAsync();
            Assert(Launchable() && hint == vm.LaunchGateHint && udp.Summary == "出口不一致",
                "Even a failed optional UDP result stays out of the launch gate");
            var report = EnvCheckOrchestrator.BuildTextReport(new[] { udp.ToResult() }, null, DateTime.Now);
            Assert(report.Contains("不影响启动") && report.Contains("出口不一致"), "UDP report labels the diagnostic as optional");
            pending = new TaskCompletionSource<CheckItemResult>();
            run = vm.RunUdpAsync();
            await vm.RunQuickAsync();
            pending.SetResult(new CheckItemResult { Status = CheckStatus.Warn, Summary = "过期结果" });
            await run;
            Assert(probeToken.IsCancellationRequested && calls == 2 && udp.Status == CheckStatus.Info && udp.Summary.Contains("未执行"),
                "New quick scan discards late UDP result without running another probe");
            pending = new TaskCompletionSource<CheckItemResult>();
            pending.SetException(new TimeoutException());
            await vm.RunUdpAsync();
            Assert(Launchable() && udp.Status == CheckStatus.Unknown && baseline == "203.0.113.2" && vm.RunUdpCommand.CanExecute(null),
                "UDP exception remains local and a retry is allowed");
            dns = CheckStatus.Unknown;
            await vm.RunQuickAsync();
            pending = new TaskCompletionSource<CheckItemResult>();
            pending.SetResult(new CheckItemResult { Status = CheckStatus.Ok });
            await vm.RunUdpAsync();
            Assert(udp.Status == CheckStatus.Ok && !vm.LaunchClaudeWebCommand.CanExecute(null) && !vm.LaunchClaudeCliCommand.CanExecute(null),
                "Successful UDP cannot unlock an unresolved red line");
            vm.Cleanup();
        }

        private static void TestFixVerification()
        {
            // Replace every adapter command before running the isolated test. No actual network changes or elevation.
            var script = FixExecutor.BuildIpv6Script(new[] { "A", "B" })
                .Replace("Get-NetAdapterBinding", "Read-TestBinding")
                .Replace("Disable-NetAdapterBinding", "Disable-TestBinding")
                .Replace("Get-NetAdapter", "Read-TestAdapter");
            if (script.Contains("NetAdapter")) throw new InvalidOperationException("Unexpected adapter operation in test");
            const string stubs = @"
function Read-TestAdapter { param([switch]$Physical)
    if(!$Physical){throw 'physical required'}
    foreach($n in 'A','B'){ [pscustomobject]@{Name=$n;Status='Up'} }
}
function Read-TestBinding { param($ComponentID)
    foreach($n in 'A','B'){ [pscustomobject]@{Name=$n;Enabled=$state[$n]} }
}
function Disable-TestBinding { param($InputObject,$Confirm)
    if($mode -eq 'error' -and $InputObject.Name -eq 'A'){Write-Error 'simulated failure'}
    if($mode -ne 'unchanged' -or $InputObject.Name -eq 'B'){$state[$InputObject.Name]=$false}
}
";
            foreach (var mode in new[] { "error", "unchanged", "success" })
            {
                var body = stubs + "$state=@{A=$true;B=$true};$mode='" + mode + "';" + FixExecutor.CheckedScript(script);
                using var process = Process.Start(new ProcessStartInfo
                {
                    FileName = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
                    Arguments = "-NoProfile -NonInteractive -EncodedCommand " + Convert.ToBase64String(Encoding.Unicode.GetBytes(body)),
                    UseShellExecute = false, CreateNoWindow = true
                })!;
                if (!process.WaitForExit(15000)) throw new TimeoutException("PowerShell test timed out");
                Assert(process.ExitCode == (mode == "success" ? 0 : 1), $"Adapter verification: {mode}");
            }
        }

        private static async Task RunRegressionTestsAsync()
        {
            await TestProbeIsolationAsync();
            await TestOfficialChecksAsync();
            await TestProbeFailuresAsync();
            await TestIpv6EvidenceAsync();
            await TestLaunchGateAsync();
            await TestOptionalUdpAsync();
            TestFixVerification();
            var empty = new EnvContext();
            var ct = CancellationToken.None;
            var dns = EnvParsers.AssessDnsEntries(Array.Empty<BashWsDnsEntry>(), "US");
            Assert(dns.Status == CheckStatus.Unknown && !dns.ShortSummary.Contains("0 泄露"), "Empty DNS cannot establish a clean result");
            Assert(EnvParsers.EvaluateGeoIpConsistency("HK", "HK", "HK").Status == CheckStatus.Fail,
                "Restricted country overrides GeoIP agreement");
            Assert(EnvParsers.EvaluateGeoIpConsistency(null, "HK", null).Status == CheckStatus.Fail,
                "A single restricted source still fails");
            var dual = new EnvContext { ExitIp = "2001:db8::7", ExitIpv4 = "203.0.113.7",
                CountryCode = "JP", ProxyCheckCountryCode = "JP" };
            var geo = await new GeoIpConsistencyCheck().RunAsync(dual, ct);
            Assert(geo.Status == CheckStatus.Ok && !geo.Summary.Contains("广播"), "GeoIP compares like addresses on dual stack");

            const string ip = "203.0.113.7";
            var sparse = EnvParsers.ParseIpApiJson(@"{""status"":""success"",""countryCode"":""US""}");
            Assert(sparse.ReputationStatus == CheckStatus.Unknown && sparse.Proxy == null && sparse.OffsetSeconds == null,
                "Missing ip-api flags and timezone offset remain unknown");
            Assert(!EnvParsers.ParseIpApiJson(@"{""status"":""success"",""query"":""203.0.113.1""}", ip).Success,
                "Reject an ip-api response for a different address");
            Assert(EnvParsers.ParseIpApiJson(@"{""status"":""success"",""proxy"":true}").ReputationStatus == CheckStatus.Fail,
                "Positive ip-api signal wins even if other fields are missing");
            var wrong = EnvParsers.ParseProxyCheckJson(@"{""status"":""ok"",""203.0.113.8"":{}}", ip);
            Assert(!wrong.Success, "Reject a different IP in the proxycheck response");
            var missing = EnvParsers.ParseProxyCheckJson(@"{""status"":""ok"",""203.0.113.7"":{}}", ip);
            var verdict = EnvParsers.EvaluateProxyCheck(missing, ip);
            Assert(verdict.Status != CheckStatus.Ok && !verdict.Detail.Contains("VPN=否") && !verdict.Detail.Contains("风险分 < 50"),
                "Missing reputation fields are not negative observations");
            var flagged = EnvParsers.ParseProxyCheckJson(@"{""status"":""ok"",""203.0.113.7"":{""risk"":75}}", ip);
            var high = EnvParsers.EvaluateProxyCheck(flagged, ip);
            Assert(high.Status == CheckStatus.Fail && !high.Summary.Contains("Proxy=否"), "Known high risk takes priority over missing fields");

            var settings = new AppSettings();
            var deferred = new EnvCheckOrchestrator(settings).CreateInitialPlaceholders().Single(x => x.Id == "deep_webrtc");
            Assert(HasEvidence(deferred), "Deep check placeholder documents that it did not run");
            foreach (var check in new IEnvCheck[] { new InternalHostCheck(settings), new TimezoneAlignmentCheck(),
                new IpReputationCheck(), new ScamalyticsCheck(), new ProxyCheckReputationCheck(), new EgressDriftHistoryCheck() })
            {
                var item = await check.RunAsync(empty, ct);
                Assert(HasEvidence(item) && item.Status != CheckStatus.Ok, $"{check.Id} includes evidence without upstream data");
            }

            const string marker = "REVIEW_MARKER";
            var proxy = EnvParsers.ParseClaudeSettingsJson(@"{""env"":{""HTTPS_PROXY"":""http://demo:REVIEW_MARKER@example.invalid:8080/?x=REVIEW_MARKER""}}");
            Assert(proxy.SettingsProxyEntries.Count == 1 && !proxy.SettingsProxyEntries[0].Contains(marker), "Do not retain proxy credentials");
            Assert(EnvParsers.ParseClaudeSettingsJson("invalid").Invalid, "Unreadable CLI JSON is not a clean configuration");
            Assert(DiagnosticText.Endpoint("https://demo:REVIEW_MARKER@example.invalid:8080/REVIEW_MARKER?x=REVIEW_MARKER#extra")
                == "https://example.invalid:8080", "CLI endpoint keeps only scheme, host and port");
            var raw = new CheckItemResult { Status = CheckStatus.Ok, Summary = "http://a:REVIEW_MARKER@example.invalid:8080",
                Detail = EnvParsers.FormatEvidence(@"C:\Users\REVIEW_MARKER\config.json", "https://example.invalid/path?x=REVIEW_MARKER", "ok") };
            var report = EnvCheckOrchestrator.BuildTextReport(new[] { raw }, empty, DateTime.Now);
            Assert(!report.Contains(marker) && report.Contains("example.invalid"), "Report redacts URL credentials, query and user paths");

            var cards = new EnvCheckOrchestrator(settings).CreateInitialPlaceholders();
            var allText = EnvCheckOrchestrator.BuildTextReport(cards, new EnvContext { ExitIp = ip }, DateTime.Now);
            Assert(cards.Count == 20 && cards.All(HasEvidence) && allText.Contains(ip) &&
                allText.Split("【判定依据】").Length == 21, "Report preserves public egress and all 20 evidence sections");
            var privateResult = new CheckItemResult { Summary = "10.1.2.3 172.16.2.1 192.168.12.1", Status = CheckStatus.Unknown };
            var privateReport = EnvCheckOrchestrator.BuildTextReport(new[] { privateResult }, empty, DateTime.Now);
            Assert(privateReport.Contains("UNKNOWN") && !privateReport.Contains("10.1.2.3") && !privateReport.Contains("172.16.2.1")
                && !privateReport.Contains("192.168.12.1"), "Unknown status and private-address redaction survive export");
            var file = Path.Combine(Path.GetTempPath(), $"ceg-regression-{Guid.NewGuid():N}.tmp");
            try
            {
                var history = new EgressDriftHistoryCheck(new EgressHistoryStore(file));
                var result = await history.RunAsync(new EnvContext { ExitIp = ip, CountryCode = "HK" }, ct);
                Assert(!File.Exists(file) && result.Detail.Contains("未写入") && !result.Summary.Contains("首次记录"),
                    "Skipped baseline write is reported as skipped");
                var written = await history.RunAsync(new EnvContext { ExitIp = ip, CountryCode = "US" }, ct);
                Assert(written.Detail.Contains("已写入基准") && new EgressHistoryStore(file).LoadLast()?.ExitIp == ip,
                    "Saved baseline is reported only after a successful write");
                await history.RunAsync(new EnvContext { ExitIp = "203.0.113.9", CountryCode = "US", ProxyCheckCountryCode = "HK" }, ct);
                Assert(new EgressHistoryStore(file).LoadLast()?.ExitIp == ip, "Restricted third source preserves the previous baseline");
                var unavailable = new EgressDriftHistoryCheck(new EgressHistoryStore(Path.GetTempPath()));
                var failed = await unavailable.RunAsync(new EnvContext { ExitIp = ip, CountryCode = "US" }, ct);
                Assert(failed.Status != CheckStatus.Ok && failed.Detail.Contains("写入失败"), "Failed baseline save is visible");

                settings.ClashConfigPath = file;
                var check = new ClashConfigAuditCheck(settings);
                async Task<CheckItemResult> Audit(string yaml)
                {
                    File.WriteAllText(file, yaml);
                    return await check.RunAsync(empty, ct);
                }
                const string prefix = "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-filter-mode: blacklist\n  ipv6: false\n  respect-rules: true\n  nameserver: [https://1.1.1.1/dns-query]\n" +
                    "  nameserver-policy:\n" +
                    "    +.claude.ai: https://1.1.1.1/dns-query#Claude-US\n" +
                    "    +.claudemcpcontent.com: https://1.1.1.1/dns-query#Claude-US\n" +
                    "    +.oaistatsig.com: https://1.1.1.1/dns-query#Claude-US\n" +
                    "    +.openaimerge.com: https://1.1.1.1/dns-query#Claude-US\n" +
                    "sniffer:\n  enable: true\n  parse-pure-ip: true\n" +
                    "proxy-groups:\n- name: Claude-US\n  proxies: ";
                const string suffix = "\nrules:\n" +
                    "- IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n" +
                    "- IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n" +
                    "- DOMAIN-SUFFIX,claude.ai,Claude-US\n" +
                    "- DOMAIN-SUFFIX,claudemcpcontent.com,Claude-US\n" +
                    "- DOMAIN-SUFFIX,oaistatsig.com,Claude-US\n" +
                    "- DOMAIN-SUFFIX,openaimerge.com,Claude-US\n" +
                    "- IP-CIDR,160.79.104.0/23,Claude-US,no-resolve\n" +
                    "- IP-CIDR,153.61.224.0/22,Claude-US,no-resolve\n" +
                    "- IP-CIDR6,2607:6bc0::/48,Claude-US,no-resolve\n" +
                    "- PROCESS-NAME-REGEX,(?i)^claude\\.exe($|\\.),Claude-US";
                Assert((await Audit("")).Status != CheckStatus.Ok && (await Audit("mode: rule")).Status != CheckStatus.Ok,
                    "Missing Clash DNS evidence cannot pass");
                Assert((await Audit(prefix + "[DIRECT, REJECT]" + suffix)).Status == CheckStatus.Fail,
                    "Clash inline DIRECT fails");
                Assert((await Audit(prefix + "['US, West', REJECT] # note" + suffix)).Status == CheckStatus.Ok,
                    "Quoted comma in a valid inline node");
                Assert((await Audit(prefix + "\n  - US 01" + suffix)).Status != CheckStatus.Ok,
                    "Clash group needs explicit REJECT");
                var unsupported = prefix.Replace("- name: Claude-US\n  proxies: ", "- {name: Claude-US, proxies: [DIRECT]}");
                Assert((await Audit(unsupported + suffix)).Status != CheckStatus.Ok, "Unsupported flow mapping cannot claim a clean group");
                var unsafeDns = prefix.Replace("[https://1.1.1.1/dns-query]", "[system]");
                Assert((await Audit(unsafeDns + "[US, REJECT]" + suffix)).Status == CheckStatus.Warn,
                    "Inline DNS list inspects system entries");
                Assert((await Audit(prefix + "[]" + suffix)).Status != CheckStatus.Ok, "Empty group cannot pass");

                // New Clash hardening audit regressions: sniffer, Anthropic IP-CIDR, process regex/order, aux domains, Codex process
                var noSniffer = prefix.Replace("sniffer:\n  enable: true\n  parse-pure-ip: true\n", "");
                var noSnifferRes = await Audit(noSniffer + "[US, REJECT]" + suffix);
                Assert(noSnifferRes.Status == CheckStatus.Warn && noSnifferRes.Summary.Contains("sniffer"),
                    "Clash audit warns when sniffer or parse-pure-ip is missing");

                var noIpCidr = suffix.Replace("- IP-CIDR,153.61.224.0/22,Claude-US,no-resolve\n", "");
                var noIpCidrRes = await Audit(prefix + "[US, REJECT]" + noIpCidr);
                Assert(noIpCidrRes.Status == CheckStatus.Warn && noIpCidrRes.Summary.Contains("153.61.224.0/22"),
                    "Clash audit warns when second Anthropic IPv4 CIDR is missing");

                var legacyOnlyIp = suffix
                    .Replace("- IP-CIDR,160.79.104.0/23,Claude-US,no-resolve\n", "- IP-CIDR,160.79.104.0/21,Claude-US,no-resolve\n")
                    .Replace("- IP-CIDR,153.61.224.0/22,Claude-US,no-resolve\n", "")
                    .Replace("- IP-CIDR6,2607:6bc0::/48,Claude-US,no-resolve\n", "");
                var legacyIpRes = await Audit(prefix + "[US, REJECT]" + legacyOnlyIp);
                Assert(legacyIpRes.Status == CheckStatus.Warn && legacyIpRes.Summary.Contains("160.79.104.0/23") && legacyIpRes.Summary.Contains("153.61.224.0/22"),
                    "Clash audit warns when only legacy /21 CIDR is configured");

                var exactProc = suffix.Replace("PROCESS-NAME-REGEX,(?i)^claude\\.exe($|\\.),Claude-US", "PROCESS-NAME,claude.exe,Claude-US");
                var exactProcRes = await Audit(prefix + "[US, REJECT]" + exactProc);
                Assert(exactProcRes.Status == CheckStatus.Warn && exactProcRes.Summary.Contains("正则"),
                    "Clash audit warns when claude.exe process rule is not regex");

                var badOrder = "\nrules:\n- PROCESS-NAME-REGEX,(?i)^claude\\.exe($|\\.),Claude-US\n- IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n- IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n- DOMAIN-SUFFIX,claude.ai,Claude-US\n- DOMAIN-SUFFIX,claudemcpcontent.com,Claude-US\n- DOMAIN-SUFFIX,oaistatsig.com,Claude-US\n- DOMAIN-SUFFIX,openaimerge.com,Claude-US\n- IP-CIDR,160.79.104.0/23,Claude-US,no-resolve\n- IP-CIDR,153.61.224.0/22,Claude-US,no-resolve\n- IP-CIDR6,2607:6bc0::/48,Claude-US,no-resolve";
                var badOrderRes = await Audit(prefix + "[US, REJECT]" + badOrder);
                Assert(badOrderRes.Status == CheckStatus.Warn && badOrderRes.Summary.Contains("127.0.0.0/8"),
                    "Clash audit warns when loopback/private DIRECT comes after process rule");

                var missingAux = suffix.Replace("- DOMAIN-SUFFIX,oaistatsig.com,Claude-US\n", "");
                var missingAuxRes = await Audit(prefix + "[US, REJECT]" + missingAux);
                Assert(missingAuxRes.Status == CheckStatus.Warn && missingAuxRes.Summary.Contains("oaistatsig.com"),
                    "Clash audit warns when auxiliary AI domain rule is missing");

                var gptNoCodex = suffix + "\n- DOMAIN-SUFFIX,chatgpt.com,Claude-US";
                var gptNoCodexRes = await Audit(prefix + "[US, REJECT]" + gptNoCodex);
                Assert(gptNoCodexRes.Status == CheckStatus.Warn && gptNoCodexRes.Summary.Contains("codex"),
                    "Clash audit warns when ChatGPT rules lack codex/ChatGPT process rule");

                var gptWithCodex = gptNoCodex + "\n- PROCESS-NAME-REGEX,(?i)^(codex|chatgpt)\\.exe($|\\.),Claude-US";
                Assert((await Audit(prefix + "[US, REJECT]" + gptWithCodex)).Status == CheckStatus.Ok,
                    "Clash audit passes complete Claude + ChatGPT hardened config");

                // Aligned US node filter regressions (US01/LAX/洛杉矶 accepted; Non-US/非 US/South America/Baja California/info nodes rejected)
                Assert((await Audit(prefix + "['US01', 'US_01', 'USA2', 'LAX01', '洛杉矶-01', 'Silicon Valley 1', REJECT]" + suffix)).Status == CheckStatus.Ok,
                    "Clash audit accepts aligned US node naming variants");
                foreach (var badNode in new[] { "Non-US 01", "非 US 02", "非美国01", "South America 01", "North America 01", "Baja California 01", "San Jose Costa Rica", "剩余流量 US 100GB" })
                {
                    var pollutedRes = await Audit(prefix + $"['US01', '{badNode}', REJECT]" + suffix);
                    Assert(pollutedRes.Status == CheckStatus.Fail, $"Clash audit fails polluted US candidate: {badNode}");
                }

                // DNS mode, conflicting nameserver-policy subdomains, auto-test groups & provider health-check regressions
                var dnsOffRes = await Audit(prefix.Replace("enable: true", "enable: false") + "[US01, REJECT]" + suffix);
                Assert(dnsOffRes.Status == CheckStatus.Warn && dnsOffRes.Summary.Contains("dns.enable"),
                    "Clash audit warns when dns.enable is false");

                var redirHostRes = await Audit(prefix.Replace("enhanced-mode: fake-ip", "enhanced-mode: redir-host") + "[US01, REJECT]" + suffix);
                Assert(redirHostRes.Status == CheckStatus.Warn && redirHostRes.Summary.Contains("enhanced-mode"),
                    "Clash audit warns when dns.enhanced-mode is not fake-ip");

                var whitelistRes = await Audit(prefix.Replace("fake-ip-filter-mode: blacklist", "fake-ip-filter-mode: whitelist") + "[US01, REJECT]" + suffix);
                Assert(whitelistRes.Status == CheckStatus.Warn && whitelistRes.Summary.Contains("fake-ip-filter-mode"),
                    "Clash audit warns when fake-ip-filter-mode is whitelist");

                var conflictDnsYaml = prefix.Replace("    +.claude.ai: https://1.1.1.1/dns-query#Claude-US\n",
                    "    +.claude.ai: https://1.1.1.1/dns-query#Claude-US\n    api.anthropic.com: 9.9.9.9\n") + "[US01, REJECT]" + suffix;
                var conflictDnsRes = await Audit(conflictDnsYaml);
                Assert(conflictDnsRes.Status == CheckStatus.Warn && conflictDnsRes.Summary.Contains("api.anthropic.com"),
                    "Clash audit warns on conflicting exact AI subdomain in nameserver-policy");

                var commaConflictYaml = prefix.Replace("    +.claude.ai: https://1.1.1.1/dns-query#Claude-US\n",
                    "    +.claude.ai: https://1.1.1.1/dns-query#Claude-US\n    'api.openai.com,example.com': 9.9.9.9\n") + "[US01, REJECT]" + suffix;
                var commaConflictRes = await Audit(commaConflictYaml);
                Assert(commaConflictRes.Status == CheckStatus.Warn && commaConflictRes.Summary.Contains("api.openai.com"),
                    "Clash audit warns on comma-separated conflicting AI domain in nameserver-policy");

                var autoGroupYaml = prefix + "[US01, REJECT]\n- name: Auto\n  type: fallback\n  proxies: [US01]" + suffix;
                var autoGroupRes = await Audit(autoGroupYaml);
                Assert(autoGroupRes.Status == CheckStatus.Warn && autoGroupRes.Summary.Contains("自动测速"),
                    "Clash audit warns on url-test/fallback/load-balance groups");

                var provEnabledYaml = prefix + "[US01, REJECT]\nproxy-providers:\n  p1:\n    type: file\n    health-check:\n      enable: true" + suffix;
                var provEnabledRes = await Audit(provEnabledYaml);
                Assert(provEnabledRes.Status == CheckStatus.Warn && provEnabledRes.Summary.Contains("proxy-provider"),
                    "Clash audit warns on proxy-provider with health-check enabled");

                var provDisabledYaml = prefix + "[US01, REJECT]\nproxy-providers:\n  p1:\n    type: file\n    health-check:\n      enable: false" + suffix;
                Assert((await Audit(provDisabledYaml)).Status == CheckStatus.Ok,
                    "Clash audit passes when proxy-provider health-check is disabled");

                // Proxy-group boundary regressions: exclude-filter before name, proxies before name, flow-mapping boundary, 2-space indent
                var excludeFilterNextYaml = prefix + "\n  - US01\n  - REJECT\n  type: select\n" +
                    "- exclude-filter: 官网|剩余流量\n  name: 念云\n  proxies:\n  - 香港01\n  - DIRECT\n  type: select\n" +
                    "- exclude-filter: 官网|剩余流量\n  name: 自动选择\n  proxies:\n  - 日本01\n  type: select" + suffix;
                var excludeFilterNextAudit = EnvParsers.AuditClashConfig(excludeFilterNextYaml);
                Assert(excludeFilterNextAudit.HasClaudeUsGroup && excludeFilterNextAudit.ClaudeUsNodes.Count == 2
                    && excludeFilterNextAudit.ClaudeUsPollutedNodes.Count == 0
                    && (await Audit(excludeFilterNextYaml)).Status == CheckStatus.Ok,
                    "Clash audit isolates Claude-US when following groups start with - exclude-filter:");

                var excludeFilterSelfYaml = prefix.Replace("- name: Claude-US\n  proxies: ",
                    "- exclude-filter: 官网|剩余流量\n  name: Claude-US\n  proxies:\n  - US01\n  - REJECT\n  type: select\n" +
                    "- exclude-filter: 官网\n  name: Main\n  proxies:\n  - HK01\n  type: select") + suffix;
                Assert((await Audit(excludeFilterSelfYaml)).Status == CheckStatus.Ok,
                    "Clash audit recognizes Claude-US when - exclude-filter: precedes name:");

                var proxiesBeforeNameYaml = prefix.Replace("- name: Claude-US\n  proxies: ",
                    "- proxies:\n  - US01\n  - REJECT\n  name: Claude-US\n  type: select\n" +
                    "- proxies:\n  - HK01\n  - DIRECT\n  name: Main\n  type: select") + suffix;
                var proxiesBeforeNameAudit = EnvParsers.AuditClashConfig(proxiesBeforeNameYaml);
                Assert(proxiesBeforeNameAudit.HasClaudeUsGroup && proxiesBeforeNameAudit.ClaudeUsNodes.Count == 2
                    && proxiesBeforeNameAudit.ClaudeUsPollutedNodes.Count == 0
                    && (await Audit(proxiesBeforeNameYaml)).Status == CheckStatus.Ok,
                    "Clash audit handles proxies: appearing before name: in Claude-US and sibling groups");

                var flowBoundaryYaml = prefix + "\n  - US01\n  - REJECT\n  type: select\n" +
                    "- { name: Other, type: select, proxies: [HK01, DIRECT] }\n" +
                    "- exclude-filter: 官网\n  name: Main\n  proxies:\n  - JP01\n  type: select" + suffix;
                var flowBoundaryAudit = EnvParsers.AuditClashConfig(flowBoundaryYaml);
                Assert(flowBoundaryAudit.HasClaudeUsGroup && flowBoundaryAudit.ClaudeUsNodes.Count == 2
                    && flowBoundaryAudit.ClaudeUsPollutedNodes.Count == 0
                    && (await Audit(flowBoundaryYaml)).Status == CheckStatus.Ok,
                    "Clash audit closes Claude-US cleanly at flow-mapping sibling group boundary");

                var indentedGroupsYaml = prefix.Replace("- name: Claude-US\n  proxies: ",
                    "  - exclude-filter: 官网\n    name: Claude-US\n    proxies:\n      - US01\n      - REJECT\n    type: select\n" +
                    "  - exclude-filter: 官网\n    name: Main\n    include-all: true\n    proxies:\n      - HK01\n    type: select") + suffix;
                var indentedAudit = EnvParsers.AuditClashConfig(indentedGroupsYaml);
                Assert(indentedAudit.HasClaudeUsGroup && indentedAudit.ClaudeUsNodes.Count == 2
                    && !indentedAudit.UnsupportedList && (await Audit(indentedGroupsYaml)).Status == CheckStatus.Ok,
                    "Clash audit supports 2-space indented proxy-groups and ignores sibling include-all");

                // Chrome DoH policy priority & DisableChromeDoh fix regressions
                var p1 = EnvParsers.ResolveEffectiveChromeDoh("secure", "off", "off");
                Assert(p1.EffectiveMode == "secure" && p1.Source == "HKLM 策略" && p1.BlockedByHklm,
                    "HKLM DnsOverHttpsMode overrides HKCU and flags BlockedByHklm");
                var p2 = EnvParsers.ResolveEffectiveChromeDoh(null, "off", "automatic");
                Assert(p2.EffectiveMode == "off" && p2.Source == "HKCU 策略" && !p2.BlockedByHklm,
                    "HKCU DnsOverHttpsMode=off overrides Local State automatic");

                const string enPrefs = "{\"intl\":{\"accept_languages\":\"en-US,zh-CN\"}}";
                var chromeOff = await new ChromeConfigCheck(() => (null, "off", null), () => ("{}", enPrefs))
                    .RunAsync(empty, ct);
                Assert(chromeOff.Status == CheckStatus.Ok && chromeOff.Summary.Contains("HKCU 策略"),
                    "ChromeConfigCheck passes when HKCU DnsOverHttpsMode is off");

                var chromeAuto = await new ChromeConfigCheck(() => (null, "automatic", null), () => ("{}", enPrefs))
                    .RunAsync(empty, ct);
                Assert(chromeAuto.Status == CheckStatus.Warn && chromeAuto.FixAction == FixActionType.DisableChromeDoh,
                    "ChromeConfigCheck warns on automatic DoH and offers DisableChromeDoh");

                var chromeHklmLocked = await new ChromeConfigCheck(() => ("automatic", "off", null), () => ("{}", enPrefs))
                    .RunAsync(empty, ct);
                Assert(chromeHklmLocked.Status == CheckStatus.Warn && chromeHklmLocked.FixAction != FixActionType.DisableChromeDoh
                    && chromeHklmLocked.Summary.Contains("HKLM"),
                    "ChromeConfigCheck does not offer HKCU fix when blocked by HKLM policy");
            }
            finally
            {
                if (File.Exists(file)) File.Delete(file);
            }
        }
    }
}
