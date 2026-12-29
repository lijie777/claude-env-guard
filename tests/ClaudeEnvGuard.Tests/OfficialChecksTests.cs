using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using ClaudeEnvGuard.Core.Checks;
using ClaudeEnvGuard.Core.Fixes;
using ClaudeEnvGuard.Core.Models;
using ClaudeEnvGuard.Core.Parsers;
using ClaudeEnvGuard.Core.Services;
using ClaudeEnvGuard.ViewModels;

namespace ClaudeEnvGuard.Tests
{
    internal static partial class Program
    {
        private sealed class ProbeRecorder : HttpMessageHandler
        {
            internal readonly List<string> Hosts = new();
            internal readonly Queue<string> Samples = new();
            internal HttpStatusCode ApiCode = HttpStatusCode.MethodNotAllowed;
            internal bool Clean = true;
            internal bool Independent = true;

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
            {
                ct.ThrowIfCancellationRequested();
                var uri = request.RequestUri!;
                Hosts.Add(uri.Host);
                Clean &= request.Method == HttpMethod.Get && request.Content == null && uri.UserInfo == ""
                    && !request.Headers.Any(h => new[] { "Cookie", "Authorization", "Proxy-Authorization", "x-api-key" }
                        .Contains(h.Key, StringComparer.OrdinalIgnoreCase));
                if (uri.Host == "claude.ai")
                    Independent &= request.Headers.ConnectionClose == true && uri.AbsolutePath == "/cdn-cgi/trace";
                var api = uri.Host == "api.anthropic.com";
                if (api) Clean &= uri.AbsolutePath == "/v1/messages";
                var content = api ? "{}" : Samples.Dequeue();
                return Task.FromResult(new HttpResponseMessage(api ? ApiCode : HttpStatusCode.OK)
                {
                    Content = new StringContent(content, Encoding.UTF8, api ? "application/json" : "text/plain")
                });
            }
        }

        private static async Task TestProbeRoutesAsync()
        {
            const string tun = "{\"mode\":\"rule\",\"tun\":{\"enable\":true,\"auto-route\":true,\"strict-route\":true,\"dns-hijack\":[\"any:53\"]}}";
            const string group = "{\"name\":\"Claude-US\",\"now\":\"US01\",\"udp\":true}";
            const string rules = @"{""rules"":[
                {""type"":""Domain"",""payload"":""blocked.ipify.org"",""proxy"":""DIRECT""},
                {""type"":""Domain"",""payload"":""off.ipify.org"",""proxy"":""Claude-US"",""extra"":{""disabled"":true}},
                {""type"":""Domain"",""payload"":""off.ipify.org"",""proxy"":""Other""},
                {""type"":""ProcessNameRegex"",""payload"":""(?i)^claude\\.exe($|\\.)"",""proxy"":""Claude-US""},
                {""type"":""DstPort"",""payload"":""3478"",""proxy"":""Claude-US""},
                {""type"":""DomainSuffix"",""payload"":""ipify.org"",""proxy"":""Claude-US""},
                {""type"":""DomainSuffix"",""payload"":""bash.ws"",""proxy"":""Claude-US""},
                {""type"":""Match"",""payload"":"""",""proxy"":""Other""}]}";
            var yaml = new[] { "dns:", "  enable: true", "  enhanced-mode: fake-ip", "  respect-rules: true",
                "  nameserver-policy:", "    +.ipify.org: https://1.1.1.1/dns-query#Claude-US",
                "    +.bash.ws: https://1.1.1.1/dns-query#Claude-US",
                "    +.ipleak.net: https://1.1.1.1/dns-query#Claude-US",
                "    +.ip-api.com: https://1.1.1.1/dns-query#Claude-US",
                "    +.proxycheck.io: https://1.1.1.1/dns-query#Claude-US",
                "    stun.cloudflare.com: https://1.1.1.1/dns-query#Claude-US" };
            var routes = ProbeRoutes.Parse(tun, group, rules, yaml);
            Assert(routes.Allows("api.ipify.org", 443) && routes.Allows("1.1234567.bash.ws", 443),
                "Active Claude-US suffix covers baseline and generated DNS probes");
            Assert(!routes.Allows("ip-api.com", 80) && !routes.Allows("proxycheck.io", 443),
                "Claude CLI process rule does not authorize Guard reputation checks");
            Assert(!routes.Allows("blocked.ipify.org", 443) && !routes.Allows("off.ipify.org", 443)
                && !routes.Allows("badipify.org", 443), "First active rule and whole-label boundaries win");
            Assert(!ProbeRoutes.Parse(tun.Replace("rule", "global"), group, rules, yaml).Allows("api.ipify.org", 443)
                && !ProbeRoutes.Parse(tun.Replace("true", "false"), group, rules, yaml).Allows("api.ipify.org", 443)
                && !ProbeRoutes.Parse(tun, group.Replace("US01", "DIRECT"), rules, yaml).Allows("api.ipify.org", 443),
                "Global mode, disabled TUN and unusable group cannot authorize a probe");
            Assert(!ProbeRoutes.Parse(tun, group, rules.Replace("DomainSuffix", "RuleSet"), yaml).Allows("api.ipify.org", 443),
                "Unsupported earlier rules fail closed");
            Assert(routes.Allows("stun.cloudflare.com", 3478, udp: true)
                && !ProbeRoutes.Parse(tun, group.Replace("true", "false"), rules, yaml).Allows("stun.cloudflare.com", 3478, udp: true),
                "UDP probes require both a route and UDP support");
            Assert(!ProbeRoutes.Parse(tun, group, rules, Array.Empty<string>()).Allows("api.ipify.org", 443)
                && !ProbeRoutes.Parse(tun, group, rules, yaml.Append("    api.ipify.org: https://1.1.1.1/dns-query#Claude-US2").ToArray())
                    .Allows("api.ipify.org", 443), "Missing DNS policy or a conflicting exact override blocks a suffix");
            var recorder = new ProbeRecorder();
            using var client = new HttpClient(new ProbeRouteHandler(recorder, _ => Task.FromResult(routes)));
            foreach (var url in new[] { "http://ip-api.com/json/", "https://proxycheck.io/v2/" })
            {
                bool skipped = false;
                try { await client.GetStringAsync(url); }
                catch (ProbeSkippedException ex) { skipped = ex.Message.Contains("Claude-US") && ex.Message.Contains("跳过"); }
                Assert(skipped && recorder.Hosts.Count == 0, $"Unconfirmed {new Uri(url).Host} skipped before transport");
            }
            recorder.Samples.Enqueue("ok");
            Assert(await client.GetStringAsync("https://api.ipify.org") == "ok" && recorder.Hosts.Count == 1,
                "Confirmed probe reaches transport once");
            var skippedOfficial = await new OfficialChecks(client).RunAsync(CancellationToken.None);
            Assert(recorder.Hosts.Count == 1 && skippedOfficial.Items.All(item =>
                item.Status == CheckStatus.Unknown && item.Summary.Contains("Claude-US")),
                "Blocked official calls are visibly skipped and not treated as service failures");
            Assert(!routes.CoversBrowser("chrome.exe"),
                "An allowed page alone cannot authorize unknown WebRTC subrequests");
            const string browserRule = @"{""rules"":[{""type"":""ProcessName"",""payload"":""chrome.exe"",""proxy"":""Claude-US""}]}";
            var browser = ProbeRoutes.Parse(tun, group, browserRule, yaml);
            Assert(browser.CoversBrowser("chrome.exe") && !browser.CoversBrowser("msedge.exe") && !browser.CoversBrowser(null),
                "A browser process rule cannot authorize an unknown or different browser");
            var routeCancellation = new CancellationTokenSource();
            routeCancellation.Cancel();
            try
            {
                await ProbeRoutes.ReadAsync(routeCancellation.Token);
                Assert(false, "Cancellation must not be swallowed by the route guard");
            }
            catch (OperationCanceledException) { Assert(true, "Controller cancellation is propagated"); }
            routeCancellation.Dispose();
            var ipRule = rules.Replace(@"""type"":""Domain"",""payload"":""blocked.ipify.org""",
                @"""type"":""IPCIDR"",""payload"":""127.0.0.0/8""");
            Assert(!ProbeRoutes.Parse(tun, group, ipRule, yaml).Allows("api.ipify.org", 443) &&
                ProbeRoutes.Parse(tun, group, ipRule, yaml.Concat(new[] { "rules:", "- IP-CIDR,127.0.0.0/8,DIRECT,no-resolve" }).ToArray()).Allows("api.ipify.org", 443),
                "An earlier IP rule must have matching no-resolve evidence");
            const string dnsJson = @"[{""type"":""ip"",""ip"":""203.0.113.10"",""country"":""us""},
                {""type"":""dns"",""ip"":""198.51.100.1"",""country"":""jp""}]";
            Assert(EnvParsers.BashWsExitCountry(dnsJson, "203.0.113.10") == "US" &&
                EnvParsers.BashWsExitCountry(dnsJson, "198.51.100.1") == null &&
                EnvParsers.BashWsExitCountry("invalid", "203.0.113.10") == null,
                "DNS country fallback only accepts the exact baseline client IP, never a DNS resolver");
        }

        private static async Task TestProbeIsolationAsync()
        {
            await TestProbeRoutesAsync();
            using var handler = SharedHttp.CreateHandler();
            Assert(!handler.UseProxy && !handler.UseCookies && !handler.AllowAutoRedirect && handler.Credentials == null &&
                handler.DefaultProxyCredentials == null,
                "Native TUN probes ignore environment/system proxies and never forward cookies or credentials");
            Assert(ProbeIsolation.IsLocalDebugger("ws://127.0.0.1:1234/devtools/page/test", 1234)
                && !ProbeIsolation.IsLocalDebugger("ws://127.0.0.1:1235/devtools/page/test", 1234)
                && !ProbeIsolation.IsLocalDebugger("ws://example.invalid:1234/other", 1234), "CDP remains on its own loopback port");
            var info = new ProcessStartInfo { UseShellExecute = false };
            var keys = new[] { "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN",
                "CLAUDE_CODE_SESSION_ACCESS_TOKEN", "HTTPS_PROXY", "UNKNOWN_TEST_SECRET" };
            foreach (var key in keys) info.Environment[key] = "fixture";
            info.Environment["TEMP"] = "test-temp";
            ProbeIsolation.RestrictChild(info);
            Assert(keys.All(k => !info.Environment.ContainsKey(k)) && info.Environment["TEMP"] == "test-temp",
                "Probe child isolation preserves system fields only");
            var parsed = EnvParsers.ParseClaudeSettingsJson(
                @"{""env"":{""ANTHROPIC_API_KEY"":""fixture"",""ANTHROPIC_BASE_URL"":""https://user:fixture@example.invalid/fixture?q=fixture"",""HTTPS_PROXY"":""fixture""}}");
            Assert(parsed.SettingsBaseUrl == "https://example.invalid" && parsed.SettingsProxyEntries.SequenceEqual(new[] { "HTTPS_PROXY" }),
                "CLI configuration drops credentials, URL path and proxy values");
            var internalHost = new InternalHostCheck(new AppSettings { InternalHost = "api.ANTHROPIC.com." });
            var skipped = await internalHost.RunAsync(new EnvContext(), CancellationToken.None);
            Assert(skipped.Status == CheckStatus.Info && skipped.Summary.Contains("官方"), "Internal hostname cannot schedule official DNS probes");

            // Loopback only: first response tries to set a cookie and redirect. No outside hosts.
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            try
            {
                using var client = SharedHttp.CreateClient(local: true);
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                var url = $"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/";
                var server = Task.Run(async () =>
                {
                    for (int i = 0; i < 2; i++)
                    {
                        using var conn = await listener.AcceptTcpClientAsync();
                        using var stream = conn.GetStream();
                        using var reader = new StreamReader(stream);
                        var line = await reader.ReadLineAsync();
                        Assert(line == $"GET /{i} HTTP/1.1", $"Cookie test receives intended request {i}");
                        while (!string.IsNullOrEmpty(line = await reader.ReadLineAsync()))
                            if (line.StartsWith("Cookie:", StringComparison.OrdinalIgnoreCase))
                                throw new InvalidOperationException("Cookie replayed");
                        var status = i == 0 ? "302 Found\r\nLocation: /redirect\r\nSet-Cookie: test=fixture; Path=/" : "200 OK";
                        var bytes = Encoding.ASCII.GetBytes($"HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        await stream.WriteAsync(bytes);
                    }
                });
                using var first = await client.GetAsync(url + "0", timeout.Token);
                using var second = await client.GetAsync(url + "1", timeout.Token);
                await server;
                Assert(first.StatusCode == HttpStatusCode.Found && second.StatusCode == HttpStatusCode.OK,
                    "Cookie not replayed and redirect not followed on loopback");
            }
            finally { listener.Stop(); }
        }

        private static async Task TestOfficialChecksAsync()
        {
            var recorder = new ProbeRecorder();
            using var client = new HttpClient(recorder);
            var ct = CancellationToken.None;
            recorder.Samples.Enqueue("bad response");
            recorder.Samples.Enqueue(@"{""ip"":""203.0.113.11""}");
            var ip = await SharedHttp.GetReferenceIpAsync(client, ct);
            Assert(ip == "203.0.113.11" && recorder.Hosts.SequenceEqual(new[] { "api.ipify.org", "api64.ipify.org" }),
                "Third-party baseline fallback only contacts ipify");
            recorder.Samples.Enqueue("{}");
            recorder.Samples.Enqueue("invalid");
            Assert(await SharedHttp.GetReferenceIpAsync(client, ct) == null && recorder.Hosts.All(h => h.EndsWith(".ipify.org")),
                "No official fallback when third-party baseline fails");
            recorder.Hosts.Clear();
            const string good = "ip=198.51.100.10\nloc=US\ncolo=LAX\n";
            var probes = new OfficialChecks(client);
            async Task<OfficialResults> Run(string a, string b, string c)
            {
                recorder.Samples.Enqueue(a);
                recorder.Samples.Enqueue(b);
                recorder.Samples.Enqueue(c);
                return await probes.RunAsync(ct);
            }
            var success = await Run(good, good, good);
            Assert(success.Items.Count == 3 && success.Items.All(i => i.Category == CheckCategory.Official &&
                i.Status == CheckStatus.Ok && HasEvidence(i)), "Official three checks succeed independently");
            Assert(recorder.Hosts.Count == 4 && recorder.Hosts.Count(h => h == "claude.ai") == 3 &&
                recorder.Hosts.Count(h => h == "api.anthropic.com") == 1 && recorder.Clean && recorder.Independent,
                "Official checks issue exactly 3 independent Trace GETs and 1 anonymous API GET");
            var fail = await Run(good, good.Replace("US", "HK"), good);
            Assert(fail.Items.Single(i => i.Id == "cloudflare_trace").Status == CheckStatus.Fail,
                "A later restricted official sample cannot be hidden by the first sample");
            var rotate = await Run(good, good, good.Replace(".10", ".11"));
            Assert(rotate.Items.Single(i => i.Id == "egress_pool_stability").Status == CheckStatus.Fail,
                "Official stability uses all three samples");
            var partial = await Run(good, "", good);
            Assert(partial.Items.Single(i => i.Id == "egress_pool_stability").Status == CheckStatus.Unknown,
                "Missing sample cannot pass official stability");
            recorder.ApiCode = HttpStatusCode.Forbidden;
            var unavailable = await Run("", "", "");
            Assert(unavailable.WebIp == null && unavailable.Items.Single(i => i.Id == "anthropic_api").Status == CheckStatus.Fail,
                "Official failure has no substitute third-party address and 403 is retained");
            Assert(recorder.Hosts.Count == 20 && recorder.Hosts.All(ProbeIsolation.IsOfficialHost),
                "Failures do not cause implicit retries or third-party requests");

            var placeholders = new EnvCheckOrchestrator(new AppSettings()).CreateInitialPlaceholders();
            var pending = new TaskCompletionSource<OfficialResults>();
            int calls = 0;
            var dns = CheckStatus.Ok;
            var ctx = new EnvContext { ExitIp = ip, ExitIpv4 = ip, CountryCode = "US" };
            var vm = new MainViewModel((notify, _) =>
            {
                foreach (var item in placeholders.Where(x => x.Status == CheckStatus.Pending))
                    notify(new CheckItemResult { Id = item.Id, Status = item.Id == "dns_leak" ? dns : CheckStatus.Ok });
                return Task.FromResult(ctx);
            }, null, (_, __) => Task.FromResult(new FixOutcome { ShouldRecheck = true }), null,
            _ => { calls++; return pending.Task; });
            bool Launchable() => vm.LaunchClaudeWebCommand.CanExecute(null) && vm.LaunchClaudeCliCommand.CanExecute(null);
            Assert(!vm.RunOfficialCommand.CanExecute(null), "Official button waits for quick scan");
            await vm.RunQuickAsync();
            Assert(calls == 0 && Launchable() && vm.PillOfficial.Contains("未检测") && vm.LaunchGateHint.Contains("尚未验证")
                && vm.OfficialItems.Count == 3, "Unverified official checks are visible and do not block launch");
            var run = vm.RunOfficialAsync();
            await vm.RunOfficialAsync();
            Assert(!Launchable() && !vm.RunQuickCommand.CanExecute(null) && !vm.RunDeepWebRtcCommand.CanExecute(null)
                && !vm.FixItemCommand.CanExecute(null) && !vm.CopyReportCommand.CanExecute(null) && calls == 1,
                "Official checks lock both launches and reject duplicate requests");
            pending.SetResult(fail);
            await run;
            Assert(!Launchable() && vm.PillIp.Contains(ip!) && vm.PillOfficial.Contains("198.51.100.10") && ctx.ExitIp == ip,
                "Official failure blocks launch without overwriting the third-party baseline");
            await vm.ExecuteFixAsync(FixActionType.DisableSystemProxy, null, "mock");
            await vm.RunQuickAsync();
            Assert(!Launchable() && calls == 1 && vm.PillOfficial.Contains("未检测") &&
                vm.OfficialItems.Any(i => i.Status == CheckStatus.Unknown), "Repeated quick scans and repair rescan preserve official recheck requirement");
            pending = new TaskCompletionSource<OfficialResults>();
            pending.SetResult(success);
            await vm.RunOfficialAsync();
            Assert(Launchable() && calls == 2, "Successful manual recheck resolves the previous failure");
            var text = EnvCheckOrchestrator.BuildTextReport(vm.OfficialItems.Select(i => i.ToResult()), ctx, DateTime.Now);
            Assert(text.Contains("第三方检测出口 IP: " + ip) && text.Contains("198.51.100.10") && text.Contains("官方手动检测"),
                "Report separates official samples from third-party baseline");
            dns = CheckStatus.Unknown;
            await vm.RunQuickAsync();
            Assert(vm.OfficialItems.All(i => i.Status == CheckStatus.Info) && !vm.PillOfficial.Contains("198.51.100.10"),
                "Fresh quick scan invalidates a clean official sample");
            await vm.RunOfficialAsync();
            Assert(!Launchable(), "Official success cannot clear other blocking checks");
            pending = new TaskCompletionSource<OfficialResults>();
            pending.SetCanceled();
            await vm.RunOfficialAsync();
            Assert(!vm.IsBusy && vm.OfficialItems.All(i => i.Status == CheckStatus.Unknown),
                "Canceled official run leaves actionable results");
            vm.Cleanup();
        }
    }
}
