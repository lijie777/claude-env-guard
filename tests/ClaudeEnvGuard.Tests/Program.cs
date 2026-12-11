using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using ClaudeEnvGuard.Core.Checks;
using ClaudeEnvGuard.Core.Fixes;
using ClaudeEnvGuard.Core.Models;
using ClaudeEnvGuard.Core.Parsers;
using ClaudeEnvGuard.Core.Services;

namespace ClaudeEnvGuard.Tests
{
    internal static class Program
    {
        private static int _passed;
        private static int _failed;

        private static void Assert(bool condition, string name)
        {
            if (condition)
            {
                _passed++;
                Console.WriteLine($"[PASS] {name}");
            }
            else
            {
                _failed++;
                Console.WriteLine($"[FAIL] {name}");
            }
        }

        private static async Task<int> Main(string[] args)
        {
            if (args.Length > 0 && args[0] == "--live")
            {
                return await RunLiveSmokeTestAsync();
            }

            // 1. Cloudflare trace parsing & region compliance
            var trace = EnvParsers.ParseCloudflareTrace("fl=123\nip=203.0.113.10\ncolo=SEA\nloc=US\n");
            Assert(trace.Ip == "203.0.113.10" && trace.Loc == "US" && trace.Colo == "SEA", "ParseCloudflareTrace extracts ip/loc/colo");
            Assert(!EnvParsers.IsUnsupportedRegion("US") && !EnvParsers.IsUnsupportedRegion("JP"), "IsUnsupportedRegion allows US/JP");
            Assert(EnvParsers.IsUnsupportedRegion("CN") && EnvParsers.IsUnsupportedRegion("HK") && EnvParsers.IsUnsupportedRegion(""), "IsUnsupportedRegion blocks CN/HK/empty");

            // 2. ip-api JSON parsing & timezone delta
            var ipApi = EnvParsers.ParseIpApiJson("{\"status\":\"success\",\"country\":\"United States\",\"countryCode\":\"US\",\"regionName\":\"Oregon\",\"city\":\"Boardman\",\"timezone\":\"America/Los_Angeles\",\"offset\":-28800,\"isp\":\"Example Cloud\",\"as\":\"AS64496\",\"mobile\":false,\"proxy\":false,\"hosting\":true}");
            Assert(ipApi.Success && ipApi.CountryCode == "US" && ipApi.Hosting && !ipApi.Proxy && ipApi.OffsetSeconds == -28800, "ParseIpApiJson parses fields");
            Assert(!EnvParsers.ParseIpApiJson("{\"status\":\"fail\"}").Success, "ParseIpApiJson handles fail status");
            Assert(EnvParsers.MapIanaToWindowsTimezone("America/Los_Angeles") == "Pacific Standard Time", "MapIanaToWindowsTimezone maps Los Angeles");
            Assert(EnvParsers.MapIanaToWindowsTimezone("Asia/Tokyo") == "Tokyo Standard Time", "MapIanaToWindowsTimezone maps Tokyo");
            Assert(EnvParsers.MapIanaToWindowsTimezone("Unknown/Zone") == null, "MapIanaToWindowsTimezone returns null for unknown");
            Assert(EnvParsers.CalculateTimezoneDiffHours(-21600, -28800) == 2.0, "CalculateTimezoneDiffHours detects 2h gap");
            Assert(EnvParsers.CalculateTimezoneDiffHours(-28800, -28800) == 0.0, "CalculateTimezoneDiffHours detects exact match");

            // 3. Scamalytics parsing
            Assert(EnvParsers.ParseScamalyticsScore("<div>Fraud Score: 2</div>") == 2, "ParseScamalyticsScore parses score 2");
            Assert(EnvParsers.ParseScamalyticsScore("<html>rate limited</html>") == null, "ParseScamalyticsScore returns null on missing score");

            // 4. bash.ws DNS leak, malformed JSON & cross-region detection
            var cleanDns = EnvParsers.ParseBashWsDnsJson("[{\"ip\":\"203.0.113.10\",\"type\":\"ip\",\"country\":\"us\"},{\"ip\":\"198.51.100.10\",\"type\":\"dns\",\"country\":\"us\",\"org\":\"CloudFlare Inc\"}]");
            var cleanAssess = EnvParsers.AssessDnsEntries(cleanDns, "US");
            Assert(cleanAssess.Status == CheckStatus.Ok && cleanAssess.CnCount == 0, "AssessDnsEntries marks clean US DNS as Ok");

            var leakedDns = EnvParsers.ParseBashWsDnsJson("[{\"ip\":\"198.51.100.41\",\"type\":\"dns\",\"country\":\"cn\",\"org\":\"CHINATELECOM\"},{\"ip\":\"198.51.100.10\",\"type\":\"dns\",\"country\":\"us\",\"org\":\"CloudFlare\"}]");
            var leakedAssess = EnvParsers.AssessDnsEntries(leakedDns, "US");
            Assert(leakedAssess.Status == CheckStatus.Fail && leakedAssess.CnCount == 1, "AssessDnsEntries marks CN DNS as Fail");

            var mismatchDns = EnvParsers.ParseBashWsDnsJson("[{\"ip\":\"198.51.100.77\",\"type\":\"dns\",\"country\":\"jp\",\"org\":\"JP ISP\"}]");
            var mismatchAssess = EnvParsers.AssessDnsEntries(mismatchDns, "US");
            Assert(mismatchAssess.Status == CheckStatus.Warn && mismatchAssess.CnCount == 0, "AssessDnsEntries warns on cross-region DNS mismatch");

            Assert(EnvParsers.ParseBashWsDnsJson("{\"error\":\"No DNS servers found.\"}").Count == 0, "ParseBashWsDnsJson handles object error payload");
            Assert(EnvParsers.ParseBashWsDnsJson("not valid json").Count == 0, "ParseBashWsDnsJson handles malformed JSON safely");

            // 5. Clash strict-route parsing (including commented lines)
            var clashYaml = "ipv6: false\ntun:\n  # strict-route: false\n  auto-route: true\n  strict-route: true\ndns:\n  enable: true\n";
            Assert(EnvParsers.ParseClashStrictRoute(clashYaml) == true, "ParseClashStrictRoute ignores comments and reads true");
            Assert(EnvParsers.ParseClashStrictRoute("tun:\n  strict-route: false\n") == false, "ParseClashStrictRoute reads false");
            Assert(EnvParsers.ParseClashStrictRoute("dns:\n  enable: true\n") == null, "ParseClashStrictRoute returns null when tun missing");

            // 6. Chrome Local State & Preferences (DoH, primary language, geolocation)
            var chrome = EnvParsers.ParseChromeConfigs("{\"dns_over_https\":{\"templates\":\"https://chrome.cloudflare-dns.com/dns-query\"}}", "{\"intl\":{\"accept_languages\":\"en-US,zh-CN\"}}");
            Assert(chrome.Found && !EnvParsers.IsDomesticDohTemplate(chrome.DohTemplates) && chrome.AcceptLanguages == "en-US,zh-CN" && chrome.PrimaryLanguage == "en-US", "ParseChromeConfigs reads Cloudflare DoH and primary language");
            Assert(EnvParsers.IsEnglishPrimaryLanguage("en-US,zh-CN") && EnvParsers.IsEnglishPrimaryLanguage("en") && !EnvParsers.IsEnglishPrimaryLanguage("zh-CN,en-US") && !EnvParsers.IsEnglishPrimaryLanguage(""), "IsEnglishPrimaryLanguage checks first language slot");
            Assert(EnvParsers.IsDomesticDohTemplate("https://dns.alidns.com/dns-query"), "IsDomesticDohTemplate flags AliDNS");
            Assert(EnvParsers.IsDomesticDohTemplate("https://doh.pub/dns-query"), "IsDomesticDohTemplate flags doh.pub");

            var chromeGeoAllow = EnvParsers.ParseChromeConfigs(null, "{\"profile\":{\"content_settings\":{\"exceptions\":{\"geolocation\":{\"https://claude.ai:443,*\":{\"setting\":1}}}}}}");
            Assert(chromeGeoAllow.ClaudeGeolocationAllowed && !chromeGeoAllow.GlobalGeolocationAllowed, "ParseChromeConfigs detects claude.ai geolocation allow");
            var chromeGeoBlock = EnvParsers.ParseChromeConfigs(null, "{\"profile\":{\"content_settings\":{\"exceptions\":{\"geolocation\":{\"https://claude.ai:443,*\":{\"setting\":2}}}}}}");
            Assert(!chromeGeoBlock.ClaudeGeolocationAllowed, "ParseChromeConfigs ignores claude.ai geolocation block");
            var chromeGlobalGeo = EnvParsers.ParseChromeConfigs(null, "{\"profile\":{\"default_content_setting_values\":{\"geolocation\":1}}}");
            Assert(chromeGlobalGeo.GlobalGeolocationAllowed, "ParseChromeConfigs detects global geolocation allow");

            // 7. Private IPv4 check
            Assert(EnvParsers.IsPrivateIpv4("192.168.1.50") && EnvParsers.IsPrivateIpv4("10.0.0.5") && EnvParsers.IsPrivateIpv4("172.16.5.9"), "IsPrivateIpv4 detects RFC1918 ranges");
            Assert(!EnvParsers.IsPrivateIpv4("203.0.113.10") && !EnvParsers.IsPrivateIpv4("172.32.0.1"), "IsPrivateIpv4 rejects public IPs");

            // 8. ipleak.net WebRTC & DNS page text parsing (IPv4 + IPv6 China DNS)
            var sampleIpLeak = @"Your IP addresses
203.0.113.10
Your IP addresses - WebRTC detection
Local address hidden by the browser (mDNS) (host)
9ff9abc3-367a-45c3-9525-cbec8b674f6b.local
203.0.113.10
United States - Oregon
DNS Addresses - 3 servers detected, 8 tests
198.51.100.10
United States - Oregon
Cloudflare, Inc.
198.51.100.41
China
CHINATELECOM Jiangsu
2001:db8:4002::101
China
Nanjing, Jiangsu Province, P.R.China.
If you are now connected to a VPN
Torrent Address detection";
            var parsedIpLeak = EnvParsers.ParseIpLeakPageText(sampleIpLeak);
            Assert(parsedIpLeak.WebRtcMdnsHosts.Count == 1 && parsedIpLeak.WebRtcPublicIps.Count == 1 && parsedIpLeak.WebRtcPublicIps[0] == "203.0.113.10", "ParseIpLeakPageText extracts WebRTC mDNS and IP");
            Assert(parsedIpLeak.DnsLines.Count == 3 && parsedIpLeak.ChinaDnsLines.Count == 2, "ParseIpLeakPageText flags IPv4 and IPv6 China DNS");

            // 9. FixExecutor input whitelist security checks
            Assert(FixExecutor.IsValidWindowsTimezoneId("Pacific Standard Time"), "IsValidWindowsTimezoneId allows Pacific Standard Time");
            Assert(FixExecutor.IsValidWindowsTimezoneId("China Standard Time"), "IsValidWindowsTimezoneId allows China Standard Time");
            Assert(!FixExecutor.IsValidWindowsTimezoneId("Pacific'; calc.exe; '"), "IsValidWindowsTimezoneId blocks injection payload");
            Assert(FixExecutor.FilterExistingAdapters("FakeAdapter'; calc.exe; '").Count == 0, "FilterExistingAdapters rejects non-existent/injected adapter names");

            // 10. AppSettings loading, ClaudeWorkDir fallback & report formatting
            var tempCfg = Path.Combine(Path.GetTempPath(), "claude_env_guard_test_" + Guid.NewGuid().ToString("N") + ".json");
            try
            {
                File.WriteAllText(tempCfg, "{\"InternalHost\":\"gitlab.internal.example.com\",\"ClaudeWorkDir\":\"%TEMP%\"}");
                var loaded = AppSettings.Load(tempCfg);
                Assert(loaded.InternalHost == "gitlab.internal.example.com", "AppSettings.Load reads custom InternalHost");
                Assert(Directory.Exists(loaded.ClaudeWorkDir), "AppSettings.Load expands ClaudeWorkDir env var");
                Assert(FixExecutor.ResolveSafeWorkDir(loaded.ClaudeWorkDir) == loaded.ClaudeWorkDir, "ResolveSafeWorkDir uses existing configured directory");
                Assert(FixExecutor.ResolveSafeWorkDir(@"Z:\nonexistent_dir_xyz") == Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "ResolveSafeWorkDir falls back to user profile");
            }
            finally
            {
                if (File.Exists(tempCfg)) File.Delete(tempCfg);
            }

            var report = EnvCheckOrchestrator.BuildTextReport(
                new[] { new CheckItemResult { Id = "t1", Title = "测试项", Status = CheckStatus.Ok, Summary = "正常" } },
                new EnvContext { ExitIp = "203.0.113.10", RegionCity = "US / Oregon", ScamalyticsScore = 2 },
                new DateTime(2026, 12, 10, 12, 0, 0));
            Assert(report.Contains("203.0.113.10") && report.Contains("[OK  ] 测试项: 正常"), "BuildTextReport formats summary correctly");

            Console.WriteLine($"\nSummary: {_passed} passed, {_failed} failed.");
            return _failed == 0 ? 0 : 1;
        }

        private static async Task<int> RunLiveSmokeTestAsync()
        {
            var settings = AppSettings.Load();
            var orch = new EnvCheckOrchestrator(settings);
            var results = new ConcurrentDictionary<string, CheckItemResult>();

            var sw = Stopwatch.StartNew();
            var ctx = await orch.RunQuickChecksAsync(r => results[r.Id] = r, CancellationToken.None);
            sw.Stop();
            Console.WriteLine($"=== LIVE QUICK CHECKS ({sw.Elapsed.TotalSeconds:F1}s) ===");
            foreach (var r in results.Values.OrderBy(x => x.Category).ThenBy(x => x.Id))
            {
                Console.WriteLine($"[{r.Status,-4}] {r.Title}: {r.Summary}");
            }

            Console.WriteLine("\n=== LIVE DEEP WEBRTC CHECK (Headless Chrome CDP) ===");
            var deep = new DeepWebRtcCheck();
            var dSw = Stopwatch.StartNew();
            var deepRes = await deep.RunAsync(ctx, CancellationToken.None);
            dSw.Stop();
            Console.WriteLine($"[{deepRes.Status,-4}] {deepRes.Title} ({dSw.Elapsed.TotalSeconds:F1}s): {deepRes.Summary}");
            Console.WriteLine(deepRes.Detail);

            var fails = results.Values.Count(x => x.Status == CheckStatus.Fail) + (deepRes.Status == CheckStatus.Fail ? 1 : 0);
            return fails == 0 ? 0 : 2;
        }
    }
}
