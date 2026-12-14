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
using ClaudeEnvGuard.ViewModels;

namespace ClaudeEnvGuard.Tests
{
    internal static partial class Program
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
            Assert(ipApi.Success && ipApi.CountryCode == "US" && ipApi.Hosting == true && ipApi.Proxy == false && ipApi.OffsetSeconds == -28800, "ParseIpApiJson parses fields");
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

            // 11. Claude CLI settings parsing & official base URL checks
            var cliClean = EnvParsers.ParseClaudeSettingsJson("{\"env\":{\"ANTHROPIC_API_KEY\":\"sk-secret-ignored\"}}");
            Assert(cliClean.SettingsFileFound && cliClean.SettingsBaseUrl == null && cliClean.SettingsProxyEntries.Count == 0, "ParseClaudeSettingsJson ignores secrets and detects clean config");
            var cliCustom = EnvParsers.ParseClaudeSettingsJson("{\"env\":{\"ANTHROPIC_BASE_URL\":\"https://relay.example.com\",\"HTTPS_PROXY\":\"http://127.0.0.1:7890\"}}");
            Assert(cliCustom.SettingsBaseUrl == "https://relay.example.com" && cliCustom.SettingsProxyEntries.Count == 1, "ParseClaudeSettingsJson extracts custom base URL and proxy");
            Assert(EnvParsers.IsOfficialAnthropicBaseUrl(null) && EnvParsers.IsOfficialAnthropicBaseUrl("https://api.anthropic.com") && EnvParsers.IsOfficialAnthropicBaseUrl("https://api.anthropic.com/v1"), "IsOfficialAnthropicBaseUrl accepts empty and official URL");
            Assert(!EnvParsers.IsOfficialAnthropicBaseUrl("https://relay.example.com") && !EnvParsers.IsOfficialAnthropicBaseUrl("http://api.anthropic.com"), "IsOfficialAnthropicBaseUrl rejects relay and non-https URL");

            // 12. RFC 5389 STUN response parsing (XOR-MAPPED-ADDRESS, MAPPED-ADDRESS, bad TxId)
            var txId = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
            // Encode 203.0.113.10 XOR magic cookie (0x21, 0x12, 0xA4, 0x42)
            var stunXor = new byte[32];
            stunXor[0] = 0x01; stunXor[1] = 0x01; // Binding Success
            stunXor[4] = 0x21; stunXor[5] = 0x12; stunXor[6] = 0xA4; stunXor[7] = 0x42;
            Buffer.BlockCopy(txId, 0, stunXor, 8, 12);
            stunXor[20] = 0x00; stunXor[21] = 0x20; // XOR-MAPPED-ADDRESS
            stunXor[22] = 0x00; stunXor[23] = 0x08; // length 8
            stunXor[25] = 0x01; // IPv4
            stunXor[28] = (byte)(203 ^ 0x21);
            stunXor[29] = (byte)(0 ^ 0x12);
            stunXor[30] = (byte)(113 ^ 0xA4);
            stunXor[31] = (byte)(10 ^ 0x42);
            Assert(EnvParsers.ParseStunMappedIpv4(stunXor, txId) == "203.0.113.10", "ParseStunMappedIpv4 decodes XOR-MAPPED-ADDRESS");
            var wrongTx = new byte[] { 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9 };
            Assert(EnvParsers.ParseStunMappedIpv4(stunXor, wrongTx) == null, "ParseStunMappedIpv4 rejects mismatched Transaction ID");

            var stunMapped = new byte[32];
            stunMapped[0] = 0x01; stunMapped[1] = 0x01;
            stunMapped[4] = 0x21; stunMapped[5] = 0x12; stunMapped[6] = 0xA4; stunMapped[7] = 0x42;
            Buffer.BlockCopy(txId, 0, stunMapped, 8, 12);
            stunMapped[20] = 0x00; stunMapped[21] = 0x01; // MAPPED-ADDRESS
            stunMapped[22] = 0x00; stunMapped[23] = 0x08;
            stunMapped[25] = 0x01;
            stunMapped[28] = 198; stunMapped[29] = 51; stunMapped[30] = 100; stunMapped[31] = 22;
            Assert(EnvParsers.ParseStunMappedIpv4(stunMapped, txId) == "198.51.100.22", "ParseStunMappedIpv4 decodes MAPPED-ADDRESS fallback");

            // 13. Clash deep config audit (clean kill switch vs polluted group & #自动选择)
            var cleanClash = @"dns:
  ipv6: false
  respect-rules: true
  nameserver:
  - https://1.1.1.1/dns-query
  nameserver-policy:
    +.claude.ai: https://1.1.1.1/dns-query#Claude-US
proxy-groups:
- name: Claude-US
  type: select
  proxies:
  - '[vless]California1 - C Group'
  - REJECT
rules:
- DOMAIN-SUFFIX,claude.ai,Claude-US
- MATCH,Main";
            var cleanAudit = EnvParsers.AuditClashConfig(cleanClash);
            Assert(cleanAudit.Found && cleanAudit.DnsIpv6 == false && cleanAudit.RespectRules == true && !cleanAudit.HasAutoSelectDnsBinding && !cleanAudit.HasDomesticDefaultNameserver, "AuditClashConfig passes clean DNS config");
            Assert(cleanAudit.HasClaudeUsGroup && cleanAudit.ClaudeUsPollutedNodes.Count == 0 && cleanAudit.HasClaudeUsRules && cleanAudit.HasClaudeUsDnsPolicy, "AuditClashConfig validates intact Claude-US kill switch");

            var pollutedClash = @"dns:
  ipv6: true
  respect-rules: false
  nameserver:
  - https://1.1.1.1/dns-query#自动选择
  - https://223.5.5.5/dns-query
proxy-groups:
- name: Claude-US
  type: select
  proxies:
  - '[vless]California1 - C Group'
  - '[vless]HongKong1 - C Group'
  - DIRECT
rules:
- MATCH,Main";
            var badAudit = EnvParsers.AuditClashConfig(pollutedClash);
            Assert(badAudit.DnsIpv6 == true && badAudit.RespectRules == false && badAudit.HasAutoSelectDnsBinding && badAudit.HasDomesticDefaultNameserver, "AuditClashConfig detects DNS ipv6, auto-select, and domestic nameserver");
            Assert(badAudit.ClaudeUsPollutedNodes.Count == 2 && !badAudit.HasClaudeUsRules && !badAudit.HasClaudeUsDnsPolicy, "AuditClashConfig catches non-US and DIRECT pollution in Claude-US");

            // 14. Anthropic API response evaluation (405 JSON pass vs 403 cf-mitigated block)
            var apiOk = EnvParsers.EvaluateAnthropicApiResponse(405, "application/json", false, "abc-SEA", 320);
            Assert(apiOk.Status == CheckStatus.Ok && apiOk.Summary.Contains("SEA"), "EvaluateAnthropicApiResponse marks 405 JSON as Ok");
            var apiCfBlock = EnvParsers.EvaluateAnthropicApiResponse(403, "text/html", true, "xyz-SEA", 180);
            Assert(apiCfBlock.Status == CheckStatus.Fail && apiCfBlock.Summary.Contains("cf-mitigated"), "EvaluateAnthropicApiResponse marks 403 cf-mitigated as Fail");
            var apiGeoBlock = EnvParsers.EvaluateAnthropicApiResponse(403, "application/json", false, "xyz-HKG", 150);
            Assert(apiGeoBlock.Status == CheckStatus.Fail, "EvaluateAnthropicApiResponse marks 403 JSON as Fail");

            // 15. ipleak.net browser IPv6 detection
            var ipLeakNoV6 = EnvParsers.ParseIpLeakPageText("Your IP addresses\n203.0.113.10\nIPv6 test not reachable. (error)\nYour IP addresses - WebRTC detection\n");
            Assert(ipLeakNoV6.Ipv6NotReachable && ipLeakNoV6.ExposedIpv6 == null, "ParseIpLeakPageText detects IPv6 not reachable");
            var ipLeakWithV6 = EnvParsers.ParseIpLeakPageText("Your IP addresses\n203.0.113.10\n2001:db8::1\nYour IP addresses - WebRTC detection\n");
            Assert(ipLeakWithV6.ExposedIpv6 == "2001:db8::1", "ParseIpLeakPageText captures exposed browser IPv6");

            // 16. CheckItemViewModel CanFix PropertyChanged regression test
            var vm = new CheckItemViewModel(new CheckItemResult { Id = "win_smart_dns", Title = "Test", Status = CheckStatus.Running, Summary = "检测中..." });
            bool? lastObservedCanFix = null;
            vm.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName == nameof(CheckItemViewModel.CanFix))
                    lastObservedCanFix = vm.CanFix;
            };
            vm.Apply(new CheckItemResult
            {
                Id = "win_smart_dns",
                Title = "Test",
                Status = CheckStatus.Warn,
                Summary = "未禁用",
                FixAction = FixActionType.DisableSmartDns,
                FixLabel = "一键禁用并刷新"
            });
            Assert(vm.CanFix && lastObservedCanFix == true, "CheckItemViewModel notifies CanFix=true after Apply sets FixAction & FixLabel");

            vm.Apply(new CheckItemResult
            {
                Id = "win_smart_dns",
                Title = "Test",
                Status = CheckStatus.Ok,
                Summary = "已禁用",
                FixAction = FixActionType.None,
                FixLabel = ""
            });
            Assert(!vm.CanFix && lastObservedCanFix == false, "CheckItemViewModel notifies CanFix=false after Apply clears fix");

            // 17. proxycheck.io JSON parser & evaluator
            var pcClean = EnvParsers.ParseProxyCheckJson(
                @"{""status"":""ok"",""203.0.113.10"":{""asn"":""AS16509"",""range"":""203.0.113.0/24"",""provider"":""Amazon"",""devices"":{""address"":0,""subnet"":0},""risk"":33,""vpn"":""no"",""proxy"":""no"",""type"":""Hosting""}}",
                "203.0.113.10");
            var pcCleanEval = EnvParsers.EvaluateProxyCheck(pcClean, "203.0.113.10");
            Assert(pcClean.Success && pcClean.Risk == 33 && pcClean.DeviceAddress == 0 && pcCleanEval.Status == CheckStatus.Ok,
                "EvaluateProxyCheck marks clean Hosting IP (risk=33, devices=0) as Ok");

            var pcCrowded = EnvParsers.ParseProxyCheckJson(
                @"{""status"":""ok"",""203.0.113.11"":{""devices"":{""address"":35,""subnet"":800},""risk"":33,""vpn"":""no"",""proxy"":""no"",""type"":""Hosting""}}",
                "203.0.113.11");
            var pcCrowdedEval = EnvParsers.EvaluateProxyCheck(pcCrowded, "203.0.113.11");
            Assert(pcCrowded.Success && pcCrowdedEval.Status == CheckStatus.Warn && pcCrowdedEval.Summary.Contains("35"),
                "EvaluateProxyCheck warns on high estimated device count (>=20)");

            var pcVpn = EnvParsers.ParseProxyCheckJson(
                @"{""status"":""ok"",""203.0.113.12"":{""devices"":{""address"":12,""subnet"":90},""risk"":66,""vpn"":""yes"",""proxy"":""yes"",""type"":""VPN"",""operator"":{""name"":""Mullvad""}}}",
                "203.0.113.12");
            var pcVpnEval = EnvParsers.EvaluateProxyCheck(pcVpn, "203.0.113.12");
            Assert(pcVpn.Success && pcVpn.Vpn == true && pcVpn.OperatorName == "Mullvad" && pcVpnEval.Status == CheckStatus.Fail && pcVpnEval.Summary.Contains("Mullvad"),
                "EvaluateProxyCheck fails on confirmed VPN/Proxy and shows operator");

            var pcHighRisk = EnvParsers.ParseProxyCheckJson(
                @"{""status"":""ok"",""203.0.113.13"":{""devices"":{""address"":2,""subnet"":10},""risk"":75,""vpn"":""no"",""proxy"":""no"",""type"":""Hosting""}}",
                "203.0.113.13");
            var pcHighRiskEval = EnvParsers.EvaluateProxyCheck(pcHighRisk, "203.0.113.13");
            Assert(pcHighRiskEval.Status == CheckStatus.Fail, "EvaluateProxyCheck fails on risk >= 67");

            var pcDenied = EnvParsers.ParseProxyCheckJson(
                @"{""status"":""denied"",""message"":""Your daily limit of 100 queries has been exhausted.""}",
                "203.0.113.14");
            var pcDeniedEval = EnvParsers.EvaluateProxyCheck(pcDenied, "203.0.113.14");
            Assert(!pcDenied.Success && pcDeniedEval.Status == CheckStatus.Info && pcDeniedEval.Summary.Contains("限额"),
                "EvaluateProxyCheck downgrades daily quota exhaustion to Info");

            var pcBad = EnvParsers.ParseProxyCheckJson("not-json", "203.0.113.15");
            Assert(!pcBad.Success, "ParseProxyCheckJson handles malformed JSON safely");

            var pcIso = EnvParsers.ParseProxyCheckJson(
                @"{""status"":""ok"",""203.0.113.16"":{""isocode"":""US"",""risk"":33,""vpn"":""no"",""proxy"":""no""}}",
                "203.0.113.16");
            Assert(pcIso.Success && pcIso.CountryCode == "US", "ParseProxyCheckJson extracts isocode as CountryCode");

            // 18. Multi-source GeoIP consistency (broadcast IP detection)
            var geoMatch = EnvParsers.EvaluateGeoIpConsistency("US", "US", "US");
            Assert(geoMatch.Status == CheckStatus.Ok && geoMatch.Summary.Contains("三库完全一致"),
                "EvaluateGeoIpConsistency marks 3-source match as Ok");

            var geoBroadcast = EnvParsers.EvaluateGeoIpConsistency("US", "US", "SG");
            Assert(geoBroadcast.Status == CheckStatus.Warn && geoBroadcast.Summary.Contains("广播"),
                "EvaluateGeoIpConsistency warns on supported cross-country divergence");

            var geoRestricted = EnvParsers.EvaluateGeoIpConsistency("US", "HK", "US");
            Assert(geoRestricted.Status == CheckStatus.Fail && geoRestricted.Summary.Contains("受限"),
                "EvaluateGeoIpConsistency fails when any source flags unsupported region");

            var geoSingle = EnvParsers.EvaluateGeoIpConsistency("US", null, null);
            Assert(geoSingle.Status == CheckStatus.Info, "EvaluateGeoIpConsistency returns Info when <2 sources");

            // 19. Egress IP drift history & local store round-trip
            var nowUtc = new DateTime(2026, 12, 13, 12, 0, 0, DateTimeKind.Utc);
            var currSnap = new EgressSnapshot { ExitIp = "203.0.113.20", CountryCode = "US", RegionCity = "US / Oregon", RecordedAtUtc = nowUtc };
            var driftFirst = EnvParsers.EvaluateIpDrift(null, currSnap);
            Assert(driftFirst.Status == CheckStatus.Info && driftFirst.Summary.Contains("首次"),
                "EvaluateIpDrift reports Info on first baseline record");

            var driftSame = EnvParsers.EvaluateIpDrift(
                new EgressSnapshot { ExitIp = "203.0.113.20", CountryCode = "US", RegionCity = "US / Oregon", RecordedAtUtc = nowUtc.AddHours(-3) },
                currSnap);
            Assert(driftSame.Status == CheckStatus.Ok, "EvaluateIpDrift marks unchanged IP as Ok");

            var driftCrossFast = EnvParsers.EvaluateIpDrift(
                new EgressSnapshot { ExitIp = "198.51.100.5", CountryCode = "JP", RegionCity = "JP / Tokyo", RecordedAtUtc = nowUtc.AddHours(-2) },
                currSnap);
            Assert(driftCrossFast.Status == CheckStatus.Warn && driftCrossFast.Summary.Contains("跨国漂移"),
                "EvaluateIpDrift warns on cross-country drift within 24h");

            var driftCrossOld = EnvParsers.EvaluateIpDrift(
                new EgressSnapshot { ExitIp = "198.51.100.5", CountryCode = "JP", RegionCity = "JP / Tokyo", RecordedAtUtc = nowUtc.AddHours(-48) },
                currSnap);
            Assert(driftCrossOld.Status == CheckStatus.Info, "EvaluateIpDrift reports Info on cross-country change after >=24h");

            var driftSameCountry = EnvParsers.EvaluateIpDrift(
                new EgressSnapshot { ExitIp = "203.0.113.99", CountryCode = "US", RegionCity = "US / California", RecordedAtUtc = nowUtc.AddHours(-1) },
                currSnap);
            Assert(driftSameCountry.Status == CheckStatus.Info && driftSameCountry.Summary.Contains("同国"),
                "EvaluateIpDrift reports Info on same-country IP change");

            var tmpHistPath = Path.Combine(Path.GetTempPath(), $"ceg-hist-test-{Guid.NewGuid():N}.json");
            try
            {
                var store = new EgressHistoryStore(tmpHistPath);
                store.SaveLast(currSnap);
                var loaded = store.LoadLast();
                Assert(loaded != null && loaded.ExitIp == currSnap.ExitIp && loaded.CountryCode == "US",
                    "EgressHistoryStore saves and loads snapshot cleanly");
            }
            finally
            {
                if (File.Exists(tmpHistPath)) File.Delete(tmpHistPath);
            }

            // 20. Multi-connection egress pool stability
            var stabOk = EnvParsers.EvaluateEgressStability(new[] { "203.0.113.10", "203.0.113.10", "203.0.113.10" });
            Assert(stabOk.Status == CheckStatus.Ok && stabOk.Summary.Contains("3 次"),
                "EvaluateEgressStability marks 3 identical egress IPs as Ok");

            var stabRotate = EnvParsers.EvaluateEgressStability(new[] { "203.0.113.10", "203.0.113.11", "203.0.113.10" });
            Assert(stabRotate.Status == CheckStatus.Fail && stabRotate.Summary.Contains("2 个不同 IP"),
                "EvaluateEgressStability fails on rotating multi-IP pool");

            var stabV6Pool = EnvParsers.EvaluateEgressStability(new[]
            {
                "2602:fbf1:a6d1:e299::1",
                "2602:fbf1:a4cb:f760::2",
                "2602:fbf1:ab97:a14f::3"
            });
            Assert(stabV6Pool.Status == CheckStatus.Warn && stabV6Pool.Summary.Contains("2602:fbf1::/32"),
                "EvaluateEgressStability warns on same-/32 IPv6 rotating pool");

            var driftV6Pool = EnvParsers.EvaluateIpDrift(
                new EgressSnapshot { ExitIp = "2602:fbf1:a6d1::1", CountryCode = "US", RegionCity = "US / CA", RecordedAtUtc = nowUtc.AddMinutes(-5) },
                new EgressSnapshot { ExitIp = "2602:fbf1:a4cb::2", CountryCode = "US", RegionCity = "US / CA", RecordedAtUtc = nowUtc });
            Assert(driftV6Pool.Status == CheckStatus.Info && driftV6Pool.Summary.Contains("2602:fbf1::/32"),
                "EvaluateIpDrift recognizes same-/32 IPv6 pool without false drift alarm");

            var stabShort = EnvParsers.EvaluateEgressStability(new[] { "203.0.113.10" });
            Assert(stabShort.Status == CheckStatus.Info, "EvaluateEgressStability returns Info when <2 samples");

            // 21. Dual-stack mandatory IPv4 reputation target selection
            var dsV4 = EnvParsers.SelectReputationTargetIp("2602:fbf1:ac27::1", "141.11.127.92");
            Assert(dsV4.TargetIp == "141.11.127.92" && dsV4.UsedDualStackIpv4,
                "SelectReputationTargetIp prefers ExitIpv4 when ExitIp is IPv6");

            var singleV4 = EnvParsers.SelectReputationTargetIp("203.0.113.10", "203.0.113.10");
            Assert(singleV4.TargetIp == "203.0.113.10" && !singleV4.UsedDualStackIpv4,
                "SelectReputationTargetIp keeps IPv4 directly on IPv4-only egress");

            var v6Only = EnvParsers.SelectReputationTargetIp("2602:fbf1:ac27::1", null);
            Assert(v6Only.TargetIp == "2602:fbf1:ac27::1" && !v6Only.UsedDualStackIpv4,
                "SelectReputationTargetIp falls back to IPv6 when ExitIpv4 is absent");

            // 22. Structured 3-part evidence detail & report export
            Assert(pcCleanEval.Detail.Contains("【数据来源】") && pcCleanEval.Detail.Contains("【实测数据】") && pcCleanEval.Detail.Contains("【判定依据】"),
                "EvaluateProxyCheck emits structured Source/Observed/Basis detail");
            Assert(geoMatch.Detail.Contains("【数据来源】") && driftSame.Detail.Contains("【判定依据】") && stabOk.Detail.Contains("【数据来源】"),
                "GeoIP/Drift/Stability evaluators emit structured 3-part evidence");
            var detailedReport = EnvCheckOrchestrator.BuildTextReport(
                new[] { new CheckItemResult { Id = "test", Title = "Demo", Status = CheckStatus.Ok, Summary = "ok", Detail = EnvParsers.FormatEvidence("https://example.com", "val=1", "rule=1") } },
                new EnvContext { ExitIp = "203.0.113.10", CountryCode = "US" },
                nowUtc);
            Assert(detailedReport.Contains("【数据来源】https://example.com") && detailedReport.Contains("【判定依据】rule=1"),
                "BuildTextReport includes indented structured Detail evidence");

            await RunRegressionTestsAsync();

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

            var blocked = results.Values.Append(deepRes)
                .Any(x => x.Status == CheckStatus.Fail || CheckItemResult.IsUnresolved(x.Category, x.Status));
            return blocked ? 2 : 0;
        }
    }
}
