using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using ClaudeEnvGuard.Core.Models;

namespace ClaudeEnvGuard.Core.Parsers
{
    public static class EnvParsers
    {
        private static readonly HashSet<string> UnsupportedRegions = new(StringComparer.OrdinalIgnoreCase)
        {
            "CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU"
        };

        private static readonly Dictionary<string, string> IanaToWindowsTimezone = new(StringComparer.OrdinalIgnoreCase)
        {
            ["America/Los_Angeles"] = "Pacific Standard Time",
            ["America/Vancouver"] = "Pacific Standard Time",
            ["America/Denver"] = "Mountain Standard Time",
            ["America/Phoenix"] = "US Mountain Standard Time",
            ["America/Chicago"] = "Central Standard Time",
            ["America/New_York"] = "Eastern Standard Time",
            ["America/Toronto"] = "Eastern Standard Time",
            ["America/Anchorage"] = "Alaskan Standard Time",
            ["Pacific/Honolulu"] = "Hawaiian Standard Time",
            ["Europe/London"] = "GMT Standard Time",
            ["Europe/Berlin"] = "W. Europe Standard Time",
            ["Europe/Frankfurt"] = "W. Europe Standard Time",
            ["Europe/Amsterdam"] = "W. Europe Standard Time",
            ["Europe/Paris"] = "Romance Standard Time",
            ["Europe/Zurich"] = "W. Europe Standard Time",
            ["Asia/Tokyo"] = "Tokyo Standard Time",
            ["Asia/Seoul"] = "Korea Standard Time",
            ["Asia/Singapore"] = "Singapore Standard Time",
            ["Asia/Taipei"] = "Taipei Standard Time",
            ["Asia/Shanghai"] = "China Standard Time",
            ["Asia/Hong_Kong"] = "China Standard Time",
            ["Australia/Sydney"] = "AUS Eastern Standard Time"
        };

        private static readonly string[] DomesticDohKeywords =
        {
            "alidns.com", "223.5.5.5", "223.6.6.6", "doh.pub", "dnspod", "1.12.12.12", "119.29.29.29", "360.cn", "114dns"
        };

        public static bool IsUnsupportedRegion(string? countryCode)
        {
            if (string.IsNullOrWhiteSpace(countryCode)) return true;
            return UnsupportedRegions.Contains(countryCode.Trim());
        }

        public static CloudflareTraceData ParseCloudflareTrace(string content)
        {
            string ip = "", loc = "", colo = "";
            foreach (var raw in (content ?? "").Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                var idx = raw.IndexOf('=');
                if (idx <= 0) continue;
                var key = raw.Substring(0, idx).Trim();
                var val = raw.Substring(idx + 1).Trim();
                if (key == "ip") ip = val;
                else if (key == "loc") loc = val;
                else if (key == "colo") colo = val;
            }
            return new CloudflareTraceData { Ip = ip, Loc = loc, Colo = colo };
        }

        public static IpApiData ParseIpApiJson(string json, string? expectedIp = null)
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            var status = root.TryGetProperty("status", out var st) ? st.GetString() : null;
            if (!string.Equals(status, "success", StringComparison.OrdinalIgnoreCase))
                return new IpApiData { Success = false };

            static string Str(JsonElement r, string name) => r.TryGetProperty(name, out var e) && e.ValueKind == JsonValueKind.String ? (e.GetString() ?? "") : "";
            static bool? Bool(JsonElement r, string name) => r.TryGetProperty(name, out var e) &&
                (e.ValueKind == JsonValueKind.True || e.ValueKind == JsonValueKind.False) ? e.GetBoolean() : null;
            static int? Int(JsonElement r, string name) => r.TryGetProperty(name, out var e) && e.ValueKind == JsonValueKind.Number && e.TryGetInt32(out var v) ? v : null;

            if (expectedIp != null && (!IPAddress.TryParse(expectedIp, out var expected)
                || !IPAddress.TryParse(Str(root, "query"), out var actual) || !actual.Equals(expected)))
                return new IpApiData { Success = false };

            return new IpApiData
            {
                Success = true,
                Country = Str(root, "country"),
                CountryCode = Str(root, "countryCode"),
                RegionName = Str(root, "regionName"),
                City = Str(root, "city"),
                Timezone = Str(root, "timezone"),
                OffsetSeconds = Int(root, "offset"),
                Isp = Str(root, "isp"),
                As = Str(root, "as"),
                Mobile = Bool(root, "mobile"),
                Proxy = Bool(root, "proxy"),
                Hosting = Bool(root, "hosting")
            };
        }

        public static int? ParseScamalyticsScore(string html)
        {
            if (string.IsNullOrWhiteSpace(html)) return null;
            var m = Regex.Match(html, @"Fraud Score:\s*(\d+)", RegexOptions.IgnoreCase);
            if (m.Success && int.TryParse(m.Groups[1].Value, out var score))
                return score;
            return null;
        }

        public static string? MapIanaToWindowsTimezone(string? iana)
        {
            if (string.IsNullOrWhiteSpace(iana)) return null;
            return IanaToWindowsTimezone.TryGetValue(iana.Trim(), out var winId) ? winId : null;
        }

        public static double CalculateTimezoneDiffHours(int systemOffsetSeconds, int targetOffsetSeconds)
        {
            return Math.Round((systemOffsetSeconds - targetOffsetSeconds) / 3600.0, 1);
        }

        // Reputation probes can be skipped. Only reuse bash.ws's client row if it identifies the same exit.
        internal static string? BashWsExitCountry(string json, string? exitIp)
        {
            if (!IPAddress.TryParse(exitIp, out var expected)) return null;
            try
            {
                using var doc = JsonDocument.Parse(json);
                string? country = null;
                foreach (var row in doc.RootElement.EnumerateArray())
                {
                    if (!row.TryGetProperty("type", out var type) || type.GetString() != "ip") continue;
                    if (country != null || !row.TryGetProperty("ip", out var ip) ||
                        !IPAddress.TryParse(ip.GetString(), out var actual) || !expected.Equals(actual) ||
                        !row.TryGetProperty("country", out var code)) return null;
                    country = code.GetString()?.ToUpperInvariant();
                }
                return country != null && Regex.IsMatch(country, @"^[A-Z]{2}$") ? country : null;
            }
            catch (Exception ex) when (ex is JsonException || ex is InvalidOperationException) { return null; }
        }

        public static List<BashWsDnsEntry> ParseBashWsDnsJson(string json)
        {
            var list = new List<BashWsDnsEntry>();
            if (string.IsNullOrWhiteSpace(json)) return list;
            try
            {
                using var doc = JsonDocument.Parse(json);
                if (doc.RootElement.ValueKind != JsonValueKind.Array) return list;
                foreach (var item in doc.RootElement.EnumerateArray())
                {
                    if (!item.TryGetProperty("type", out var t) || !string.Equals(t.GetString(), "dns", StringComparison.OrdinalIgnoreCase))
                        continue;
                    list.Add(new BashWsDnsEntry
                    {
                        Ip = item.TryGetProperty("ip", out var ip) ? (ip.GetString() ?? "") : "",
                        Country = item.TryGetProperty("country", out var c) ? (c.GetString() ?? "") : "",
                        Org = item.TryGetProperty("org", out var o) ? (o.GetString() ?? "") : ""
                    });
                }
            }
            catch
            {
                return new List<BashWsDnsEntry>();
            }
            return list;
        }

        public static string FormatEvidence(string source, string observed, string basis)
        {
            return $"【数据来源】{source}\n【实测数据】{observed}\n【判定依据】{basis}";
        }

        public static DnsLeakAssessment AssessDnsEntries(IReadOnlyList<BashWsDnsEntry> entries, string? expectedCountryCode)
        {
            const string source = "https://{1..5}.{testId}.bash.ws 随机子域探测 + https://bash.ws/dnsleak/test/{testId}?json";
            if (entries.Count == 0)
            {
                return new DnsLeakAssessment
                {
                    Status = CheckStatus.Unknown,
                    Summary = "未捕获到 DNS 记录（可重试或运行 WebRTC 深度检测）",
                    Detail = FormatEvidence(
                        source,
                        "返回 0 条 DNS 解析记录",
                        "未捕获到权威 DNS 出口记录，无法确认是否存在 DNS 泄露，建议重试或点击「WebRTC 深度检测」核验。"),
                    TotalCount = 0,
                    CnCount = 0
                };
            }

            var cnEntries = entries.Where(e => string.Equals(e.Country, "cn", StringComparison.OrdinalIgnoreCase)).ToList();
            var countries = entries.Select(e => e.Country.ToUpperInvariant()).Where(c => !string.IsNullOrWhiteSpace(c)).Distinct().OrderBy(c => c).ToList();
            var orgs = entries.Select(e => e.Org).Where(o => !string.IsNullOrWhiteSpace(o)).Distinct().OrderBy(o => o).ToList();
            var rawLines = string.Join("\n  ", entries.Select(e => $"{e.Ip}  [{e.Country.ToUpperInvariant()}]  {e.Org}"));
            var observed = $"共捕获 {entries.Count} 条 DNS（中国 DNS：{cnEntries.Count} 条，国家：[{string.Join(", ", countries)}]）\n  {rawLines}";

            if (cnEntries.Count > 0)
            {
                var cnDesc = string.Join(", ", cnEntries.Take(3).Select(e => $"{e.Ip}({e.Org})"));
                return new DnsLeakAssessment
                {
                    Status = CheckStatus.Fail,
                    Summary = $"发现 {cnEntries.Count} 个中国 DNS 泄露：{cnDesc}",
                    Detail = FormatEvidence(
                        source,
                        observed,
                        "红线规则：检出任意 [CN] 国内 DNS 即判定为高风险 DNS 泄露（出口在海外但域名由国内运营商解析，易触发地区风控）。请确保禁用 Windows 多宿主 DNS 且 Clash 开启 strict-route: true。"),
                    TotalCount = entries.Count,
                    CnCount = cnEntries.Count
                };
            }

            if (string.IsNullOrWhiteSpace(expectedCountryCode) || !Regex.IsMatch(expectedCountryCode.Trim(), "^[a-zA-Z]{2}$")
                || entries.Any(e =>
                !IPAddress.TryParse(e.Ip, out _) || !Regex.IsMatch(e.Country, "^[a-zA-Z]{2}$")))
            {
                return new DnsLeakAssessment
                {
                    Status = CheckStatus.Unknown,
                    Summary = "DNS 记录或出口国家信息不完整，无法确认",
                    Detail = FormatEvidence(source, observed, "需要有效 DNS 地址、国家码及出口国家才能核对。"),
                    TotalCount = entries.Count
                };
            }

            var expected = expectedCountryCode.Trim().ToUpperInvariant();
            if (!countries.Contains(expected) || countries.Count > 1)
            {
                return new DnsLeakAssessment
                {
                    Status = CheckStatus.Warn,
                    Summary = $"0 中国 DNS，但 DNS 地区 [{string.Join(", ", countries)}] 与出口国 [{expected}] 不完全一致",
                    Detail = FormatEvidence(
                        source,
                        observed + $"\n  期望出口国家：[{expected}]",
                        "未检出国内 DNS，但权威 DNS 所在国家与出口 IP 国家不完全一致（可能由 #自动选择 绑死 DNS 或主组与 Claude-US 分流跨区所致），标为提示。"),
                    TotalCount = entries.Count,
                    CnCount = 0
                };
            }

            return new DnsLeakAssessment
            {
                Status = CheckStatus.Ok,
                Summary = $"0 中国 DNS，全部 {entries.Count} 条均在 [{string.Join(", ", countries)}] ({string.Join(", ", orgs)})",
                Detail = FormatEvidence(
                    source,
                    observed,
                    "0 条国内 DNS 且所有 DNS 解析出口均与目标出口地区一致，判定通过。"),
                TotalCount = entries.Count,
                CnCount = 0
            };
        }

        public static bool? ParseClashStrictRoute(string yamlContent)
        {
            if (string.IsNullOrWhiteSpace(yamlContent)) return null;
            bool inTun = false;
            foreach (var raw in yamlContent.Split(new[] { '\r', '\n' }))
            {
                var trimmed = raw.TrimStart();
                if (trimmed.StartsWith("#", StringComparison.Ordinal)) continue;

                if (Regex.IsMatch(raw, @"^[a-zA-Z0-9_-]+:"))
                {
                    inTun = raw.StartsWith("tun:", StringComparison.Ordinal);
                    continue;
                }
                if (inTun)
                {
                    var m = Regex.Match(raw, @"^\s+strict-route:\s*(true|false)\b", RegexOptions.IgnoreCase);
                    if (m.Success)
                        return string.Equals(m.Groups[1].Value, "true", StringComparison.OrdinalIgnoreCase);
                }
            }
            return null;
        }

        public static (string EffectiveMode, string Source, bool BlockedByHklm) ResolveEffectiveChromeDoh(
            string? hklmMode,
            string? hkcuMode,
            string? localStateMode)
        {
            if (!string.IsNullOrWhiteSpace(hklmMode))
            {
                var mode = hklmMode.Trim().ToLowerInvariant();
                return (mode, "HKLM 策略", !string.Equals(mode, "off", StringComparison.Ordinal));
            }
            if (!string.IsNullOrWhiteSpace(hkcuMode))
                return (hkcuMode.Trim().ToLowerInvariant(), "HKCU 策略", false);
            if (!string.IsNullOrWhiteSpace(localStateMode))
                return (localStateMode.Trim().ToLowerInvariant(), "Local State", false);
            return ("automatic", "默认", false);
        }

        public static ChromeConfigSummary ParseChromeConfigs(string? localStateJson, string? prefsJson)
        {
            if (string.IsNullOrWhiteSpace(localStateJson) && string.IsNullOrWhiteSpace(prefsJson))
                return new ChromeConfigSummary { Found = false };

            string? dohMode = null, dohTemplates = null, languages = null, proxyMode = null;
            bool claudeGeoAllowed = false, globalGeoAllowed = false;

            if (!string.IsNullOrWhiteSpace(localStateJson))
            {
                try
                {
                    using var doc = JsonDocument.Parse(localStateJson);
                    if (doc.RootElement.TryGetProperty("dns_over_https", out var doh) && doh.ValueKind == JsonValueKind.Object)
                    {
                        if (doh.TryGetProperty("mode", out var m) && m.ValueKind == JsonValueKind.String) dohMode = m.GetString();
                        if (doh.TryGetProperty("templates", out var t) && t.ValueKind == JsonValueKind.String) dohTemplates = t.GetString();
                    }
                }
                catch { }
            }

            if (!string.IsNullOrWhiteSpace(prefsJson))
            {
                try
                {
                    using var doc = JsonDocument.Parse(prefsJson);
                    var root = doc.RootElement;
                    if (root.TryGetProperty("intl", out var intl) && intl.ValueKind == JsonValueKind.Object)
                    {
                        if (intl.TryGetProperty("accept_languages", out var lang) && lang.ValueKind == JsonValueKind.String)
                            languages = lang.GetString();
                    }
                    if (root.TryGetProperty("proxy", out var proxy) && proxy.ValueKind == JsonValueKind.Object)
                    {
                        if (proxy.TryGetProperty("mode", out var pm) && pm.ValueKind == JsonValueKind.String)
                            proxyMode = pm.GetString();
                    }
                    if (root.TryGetProperty("profile", out var profile) && profile.ValueKind == JsonValueKind.Object)
                    {
                        if (profile.TryGetProperty("default_content_setting_values", out var defaults)
                            && defaults.ValueKind == JsonValueKind.Object
                            && defaults.TryGetProperty("geolocation", out var defaultGeo)
                            && defaultGeo.ValueKind == JsonValueKind.Number
                            && defaultGeo.TryGetInt32(out var defVal)
                            && defVal == 1)
                        {
                            globalGeoAllowed = true;
                        }

                        if (profile.TryGetProperty("content_settings", out var cs)
                            && cs.ValueKind == JsonValueKind.Object
                            && cs.TryGetProperty("exceptions", out var ex)
                            && ex.ValueKind == JsonValueKind.Object
                            && ex.TryGetProperty("geolocation", out var geo)
                            && geo.ValueKind == JsonValueKind.Object)
                        {
                            foreach (var prop in geo.EnumerateObject())
                            {
                                if (prop.Name.Contains("claude.ai", StringComparison.OrdinalIgnoreCase)
                                    || prop.Name.Contains("claude.com", StringComparison.OrdinalIgnoreCase)
                                    || prop.Name.Contains("anthropic.com", StringComparison.OrdinalIgnoreCase))
                                {
                                    if (prop.Value.ValueKind == JsonValueKind.Object
                                        && prop.Value.TryGetProperty("setting", out var settingEl)
                                        && settingEl.ValueKind == JsonValueKind.Number
                                        && settingEl.TryGetInt32(out var sVal)
                                        && sVal == 1)
                                    {
                                        claudeGeoAllowed = true;
                                    }
                                }
                            }
                        }
                    }
                }
                catch { }
            }

            var primaryLang = ExtractPrimaryLanguage(languages);

            return new ChromeConfigSummary
            {
                Found = true,
                DohMode = dohMode,
                DohTemplates = dohTemplates,
                AcceptLanguages = languages,
                PrimaryLanguage = primaryLang,
                ProxyMode = proxyMode,
                ClaudeGeolocationAllowed = claudeGeoAllowed,
                GlobalGeolocationAllowed = globalGeoAllowed
            };
        }

        public static string? ExtractPrimaryLanguage(string? acceptLanguages)
        {
            if (string.IsNullOrWhiteSpace(acceptLanguages)) return null;
            var first = acceptLanguages.Split(',', StringSplitOptions.RemoveEmptyEntries)
                                       .Select(s => s.Trim())
                                       .FirstOrDefault(s => s.Length > 0);
            return first;
        }

        public static bool IsEnglishPrimaryLanguage(string? acceptLanguages)
        {
            var primary = ExtractPrimaryLanguage(acceptLanguages);
            if (string.IsNullOrWhiteSpace(primary)) return false;
            return primary.Equals("en", StringComparison.OrdinalIgnoreCase)
                || primary.StartsWith("en-", StringComparison.OrdinalIgnoreCase);
        }

        public static bool IsDomesticDohTemplate(string? templates)
        {
            if (string.IsNullOrWhiteSpace(templates)) return false;
            return DomesticDohKeywords.Any(k => templates.Contains(k, StringComparison.OrdinalIgnoreCase));
        }

        public static bool IsPrivateIpv4(string? ipStr)
        {
            if (!IPAddress.TryParse(ipStr, out var ip)) return false;
            var b = ip.GetAddressBytes();
            if (b.Length != 4) return false;
            return b[0] == 10
                || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                || (b[0] == 192 && b[1] == 168);
        }

        public static IpLeakWebRtcReport ParseIpLeakPageText(string bodyText)
        {
            var report = new IpLeakWebRtcReport();
            if (string.IsNullOrWhiteSpace(bodyText)) return report;

            var lines = bodyText.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                                .Select(l => l.Trim())
                                .Where(l => l.Length > 0)
                                .ToList();

            int webrtcIdx = lines.FindIndex(l => l.Contains("WebRTC detection", StringComparison.OrdinalIgnoreCase));
            int dnsIdx = lines.FindIndex(l => l.StartsWith("DNS Addresses", StringComparison.OrdinalIgnoreCase));
            int torrentIdx = lines.FindIndex(l => l.StartsWith("Torrent Address detection", StringComparison.OrdinalIgnoreCase));

            // Check browser IPv6 status in the top "Your IP addresses" block
            int topEnd = webrtcIdx > 0 ? webrtcIdx : Math.Min(lines.Count, 15);
            for (int i = 0; i < topEnd; i++)
            {
                var line = lines[i];
                if (line.Contains("IPv6 test not reachable", StringComparison.OrdinalIgnoreCase)
                    || line.Contains("IPv6 address not detected", StringComparison.OrdinalIgnoreCase))
                {
                    report.Ipv6NotReachable = true;
                }
                else if (line.Contains(':') && IPAddress.TryParse(line, out var parsedIp) && parsedIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
                {
                    report.ExposedIpv6 = line;
                }
            }

            if (webrtcIdx >= 0)
            {
                int end = dnsIdx > webrtcIdx ? dnsIdx : Math.Min(lines.Count, webrtcIdx + 15);
                for (int i = webrtcIdx + 1; i < end; i++)
                {
                    var line = lines[i];
                    if (line.EndsWith(".local", StringComparison.OrdinalIgnoreCase))
                        report.WebRtcMdnsHosts.Add(line);
                    else if (IPAddress.TryParse(line, out _) && !report.WebRtcPublicIps.Contains(line))
                        report.WebRtcPublicIps.Add(line);
                }
            }

            if (dnsIdx >= 0)
            {
                int end = torrentIdx > dnsIdx ? torrentIdx : Math.Min(lines.Count, dnsIdx + 120);
                for (int i = dnsIdx + 1; i < end; i++)
                {
                    var line = lines[i];
                    if (line.StartsWith("If you are now connected", StringComparison.OrdinalIgnoreCase)) break;
                    if (IPAddress.TryParse(line, out _))
                    {
                        var country = (i + 1 < end) ? lines[i + 1] : "";
                        var org = (i + 2 < end) ? lines[i + 2] : "";
                        var formatted = $"{line} | {country} | {org}";
                        report.DnsLines.Add(formatted);
                        if (country.Contains("China", StringComparison.OrdinalIgnoreCase)
                            || org.Contains("China", StringComparison.OrdinalIgnoreCase)
                            || org.Contains("CHINATELECOM", StringComparison.OrdinalIgnoreCase))
                        {
                            report.ChinaDnsLines.Add(formatted);
                        }
                    }
                }
            }

            return report;
        }

        public static ClaudeCliConfigSummary ParseClaudeSettingsJson(string? settingsJson)
        {
            if (string.IsNullOrWhiteSpace(settingsJson))
                return new ClaudeCliConfigSummary { SettingsFileFound = false };

            using var stream = new System.IO.MemoryStream(System.Text.Encoding.UTF8.GetBytes(settingsJson));
            return ReadClaudeSettings(stream);
        }

        internal static ClaudeCliConfigSummary ReadClaudeSettings(System.IO.Stream stream)
        {
            string? baseUrl = null;
            var proxies = new List<string>();
            try
            {
                // Parse UTF-8 directly. Never materialize credential fields as managed strings.
                using var doc = JsonDocument.Parse(stream);
                if (doc.RootElement.TryGetProperty("env", out var envEl))
                {
                    foreach (var prop in envEl.EnumerateObject())
                    {
                        if (!prop.Name.Equals("ANTHROPIC_BASE_URL", StringComparison.OrdinalIgnoreCase)
                            && !prop.Name.Equals("HTTP_PROXY", StringComparison.OrdinalIgnoreCase)
                            && !prop.Name.Equals("HTTPS_PROXY", StringComparison.OrdinalIgnoreCase)
                            && !prop.Name.Equals("ALL_PROXY", StringComparison.OrdinalIgnoreCase)) continue;
                        if (prop.Value.ValueKind != JsonValueKind.String || prop.Value.ValueEquals("")) continue;

                        if (prop.Name.Equals("ANTHROPIC_BASE_URL", StringComparison.OrdinalIgnoreCase))
                        {
                            baseUrl = DiagnosticText.Endpoint(prop.Value.GetString());
                        }
                        else
                        {
                            proxies.Add(prop.Name);
                        }
                    }
                }
            }
            catch (Exception ex) when (ex is JsonException || ex is InvalidOperationException)
            {
                return new ClaudeCliConfigSummary { SettingsFileFound = true, Invalid = true };
            }

            return new ClaudeCliConfigSummary
            {
                SettingsFileFound = true,
                SettingsBaseUrl = baseUrl,
                SettingsProxyEntries = proxies
            };
        }

        public static bool IsOfficialAnthropicBaseUrl(string? baseUrl)
        {
            if (string.IsNullOrWhiteSpace(baseUrl)) return true;
            if (!Uri.TryCreate(baseUrl.Trim(), UriKind.Absolute, out var uri)) return false;
            return uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase)
                && uri.Host.Equals("api.anthropic.com", StringComparison.OrdinalIgnoreCase);
        }

        public static string? ParseStunMappedIpv4(byte[]? response, byte[]? expectedTxId)
        {
            if (response == null || response.Length < 20) return null;
            // Binding Success Response (0x0101) + RFC 5389 Magic Cookie (0x2112A442)
            if (response[0] != 0x01 || response[1] != 0x01) return null;
            if (response[4] != 0x21 || response[5] != 0x12 || response[6] != 0xA4 || response[7] != 0x42) return null;

            if (expectedTxId != null && expectedTxId.Length == 12)
            {
                for (int i = 0; i < 12; i++)
                {
                    if (response[8 + i] != expectedTxId[i]) return null;
                }
            }

            string? fallbackMapped = null;
            int pos = 20;
            while (pos + 4 <= response.Length)
            {
                int attrType = (response[pos] << 8) | response[pos + 1];
                int attrLen = (response[pos + 2] << 8) | response[pos + 3];
                if (pos + 4 + attrLen > response.Length) break;

                // XOR-MAPPED-ADDRESS (0x0020), family 0x01 = IPv4
                if (attrType == 0x0020 && attrLen >= 8 && response[pos + 5] == 0x01)
                {
                    byte b1 = (byte)(response[pos + 8] ^ 0x21);
                    byte b2 = (byte)(response[pos + 9] ^ 0x12);
                    byte b3 = (byte)(response[pos + 10] ^ 0xA4);
                    byte b4 = (byte)(response[pos + 11] ^ 0x42);
                    return $"{b1}.{b2}.{b3}.{b4}";
                }
                // MAPPED-ADDRESS (0x0001), family 0x01 = IPv4
                if (attrType == 0x0001 && attrLen >= 8 && response[pos + 5] == 0x01 && fallbackMapped == null)
                {
                    fallbackMapped = $"{response[pos + 8]}.{response[pos + 9]}.{response[pos + 10]}.{response[pos + 11]}";
                }

                int pad = (4 - (attrLen % 4)) % 4;
                pos += 4 + attrLen + pad;
            }
            return fallbackMapped;
        }

        private static readonly Regex InfoNodePattern = new(
            @"剩余流量|距离下次重置|套餐到期|更新订阅|官网|网址",
            RegexOptions.Compiled);

        private static readonly Regex ExcludeUsNodePattern = new(
            @"非[-_\s]*(?:美|US)|(?:Non|Not)[-_\s]*(?:US|United[-_\s]*States)|南美|拉美|(?:South|Latin)[-_\s]*America|Baja[-_\s]*California|Costa[-_\s]*Rica|Mexico|Canada|Canadian|Toronto|Vancouver|加拿大|墨西哥|哥斯达黎加|多伦多|温哥华",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly Regex UsNodePattern = new(
            @"美国|美國|美西|美东|🇺🇸|(?:^|[^a-z])(?:USA?|United[-_\s]*States|California|Oregon|Los[-_\s]*Angeles|Seattle|New[-_\s]*York|Dallas|Chicago|Silicon[-_\s]*Valley|Phoenix|Miami|LAX|SFO|NYC|SEA|DFW|ORD)(?![a-z])|洛杉矶|旧金山|西雅图|纽约|芝加哥|达拉斯|迈阿密",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly string[] ProtectedAiDnsRoots =
        {
            "claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com", "claudemcpcontent.com", "clau.de",
            "chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com", "oaistatsig.com", "openaimerge.com",
            "ai.com", "chat.com", "sora.com",
            "http-intake.logs.us5.datadoghq.com", "browser-intake-us5-datadoghq.com", "rum.browser-intake-datadoghq.com"
        };

        private static bool IsValidUsNodeName(string node) =>
            !InfoNodePattern.IsMatch(node) && !ExcludeUsNodePattern.IsMatch(node) && UsNodePattern.IsMatch(node);

        // Only accept a flat list of scalar node names / endpoints. Reject unsupported YAML shapes.
        private static bool ReadInlineList(string value, Action<string> add)
        {
            if (!value.StartsWith("[") || !value.EndsWith("]")) return false;
            char quote = '\0';
            int start = 1;
            for (int i = 1; i < value.Length; i++)
            {
                char c = value[i];
                if (quote != '\0')
                {
                    if (c == '\\' && quote == '"') i++;
                    else if (c == quote) quote = '\0';
                }
                else if (c == '\'' || c == '"') quote = c;
                else if (c == '[' || c == '{' || c == '}' || (c == ']' && i != value.Length - 1)) return false;
                else if (c == ',' || c == ']')
                {
                    var token = value.Substring(start, i - start).Trim().Trim('\'', '"');
                    if (string.IsNullOrWhiteSpace(token)) return false;
                    add(token);
                    start = i + 1;
                }
            }
            return quote == '\0' && start == value.Length;
        }

        public static ClashConfigAuditSummary AuditClashConfig(string? yamlContent)
        {
            if (string.IsNullOrWhiteSpace(yamlContent))
                return new ClashConfigAuditSummary { Found = false };

            bool? globalIpv6 = null, dnsEnable = null, dnsIpv6 = null, respectRules = null;
            string? dnsEnhancedMode = null, fakeIpFilterMode = null;
            bool? snifferEnable = null, snifferParsePureIp = null;
            int globalIpv6Keys = 0, dnsIpv6Keys = 0;
            bool hasAutoSelectDns = false, hasDomesticNs = false;
            bool hasClaudeUsGroup = false, hasClaudeUsRules = false, hasClaudeUsDnsPolicy = false;
            bool hasAnthropicV4A = false, hasAnthropicV4B = false, hasAnthropicV6 = false;
            bool hasClaudeProcessRule = false, hasClaudeProcessRegex = false;
            bool hasChatGptRules = false, hasCodexProcessRule = false;
            bool hasAuxRuleClaudeMcp = false, hasAuxRuleOaiStatsig = false, hasAuxRuleOpenAiMerge = false;
            bool hasAuxDnsClaudeMcp = false, hasAuxDnsOaiStatsig = false, hasAuxDnsOpenAiMerge = false;
            int ruleIndex = 0;
            int firstLoopbackDirectIdx = -1, firstPrivateDirectIdx = -1, firstClaudeUsProcessIdx = -1;
            int providersWithHealthCheckEnabled = 0;
            var claudeUsNodes = new List<string>();
            var claudeUsPolluted = new List<string>();
            var conflictingDnsSubdomains = new List<string>();
            var autoTestGroups = new List<string>();

            var lines = yamlContent.Split(new[] { '\r', '\n' });
            string section = "";
            string dnsSub = "";
            int? proxyGroupIndent = null;
            bool hasActiveGroup = false;
            string currentGroupName = "";
            string currentGroupType = "";
            var currentGroupProxies = new List<string>();
            bool currentGroupInProxies = false;
            bool currentGroupUnsupported = false;
            bool inProviderHealthCheck = false;
            string? pendingPolicyKey = null;
            int pendingPolicyValues = 0;
            bool pendingPolicyAllClaudeUs = true;

            void FlushPendingPolicy()
            {
                if (pendingPolicyKey == null) return;
                if (pendingPolicyValues == 0 || !pendingPolicyAllClaudeUs)
                {
                    foreach (var part in pendingPolicyKey.Split(',', StringSplitOptions.RemoveEmptyEntries))
                    {
                        var host = part.Trim().Trim('\'', '"').TrimEnd('.').ToLowerInvariant();
                        if (ProtectedAiDnsRoots.Any(root => host == root || host.EndsWith("." + root, StringComparison.Ordinal)))
                        {
                            if (!conflictingDnsSubdomains.Contains(host, StringComparer.OrdinalIgnoreCase))
                                conflictingDnsSubdomains.Add(host);
                        }
                    }
                }
                pendingPolicyKey = null;
                pendingPolicyValues = 0;
                pendingPolicyAllClaudeUs = true;
            }

            bool hasNameserver = false, unsupportedList = false;
            void AddServer(string value)
            {
                hasNameserver |= !string.IsNullOrWhiteSpace(value);
                hasAutoSelectDns |= value.Contains("#自动选择", StringComparison.OrdinalIgnoreCase)
                    || value.Contains("#auto", StringComparison.OrdinalIgnoreCase)
                    || value.Contains("#故障转移", StringComparison.OrdinalIgnoreCase);
                hasDomesticNs |= IsDomesticDohTemplate(value) || value.Equals("system", StringComparison.OrdinalIgnoreCase);
            }

            void AddNode(string node)
            {
                claudeUsNodes.Add(node);
                if (!node.Equals("REJECT", StringComparison.OrdinalIgnoreCase) && !IsValidUsNodeName(node))
                    claudeUsPolluted.Add(node);
            }

            void FlushPendingGroup()
            {
                if (!hasActiveGroup) return;
                if (currentGroupType.Equals("url-test", StringComparison.OrdinalIgnoreCase)
                    || currentGroupType.Equals("fallback", StringComparison.OrdinalIgnoreCase)
                    || currentGroupType.Equals("load-balance", StringComparison.OrdinalIgnoreCase))
                {
                    autoTestGroups.Add(string.IsNullOrWhiteSpace(currentGroupName) ? currentGroupType : currentGroupName);
                }
                if (currentGroupName.Equals("Claude-US", StringComparison.OrdinalIgnoreCase))
                {
                    hasClaudeUsGroup = true;
                    unsupportedList |= currentGroupUnsupported;
                    foreach (var node in currentGroupProxies) AddNode(node);
                }
                hasActiveGroup = false;
                currentGroupName = "";
                currentGroupType = "";
                currentGroupProxies.Clear();
                currentGroupInProxies = false;
                currentGroupUnsupported = false;
            }

            void ApplyGroupField(string fieldLine)
            {
                var trimmedField = fieldLine.Trim();
                if (trimmedField.Length == 0) return;

                var kvMatch = Regex.Match(trimmedField, @"^([a-zA-Z0-9_-]+):\s*(.*)$");
                if (!kvMatch.Success) return;

                var key = kvMatch.Groups[1].Value;
                var val = kvMatch.Groups[2].Value.Trim();

                if (key.Equals("proxies", StringComparison.OrdinalIgnoreCase))
                {
                    currentGroupInProxies = val.Length == 0;
                    if (!currentGroupInProxies) currentGroupUnsupported |= !ReadInlineList(val, currentGroupProxies.Add);
                    return;
                }

                currentGroupInProxies = false;
                if (key.Equals("name", StringComparison.OrdinalIgnoreCase))
                {
                    currentGroupName = val.Trim('\'', '"');
                }
                else if (key.Equals("type", StringComparison.OrdinalIgnoreCase))
                {
                    currentGroupType = val.Trim('\'', '"');
                }
                else if (key.Equals("use", StringComparison.OrdinalIgnoreCase)
                    || (key.Equals("include-all", StringComparison.OrdinalIgnoreCase)
                        && val.Trim('\'', '"').Equals("true", StringComparison.OrdinalIgnoreCase)))
                {
                    currentGroupUnsupported = true;
                }
            }

            foreach (var line in lines)
            {
                var raw = Regex.Replace(line, @"\s+#.*$", "");
                var trimmed = raw.TrimStart();
                if (trimmed.StartsWith("#", StringComparison.Ordinal) || trimmed.Length == 0) continue;

                // Top-level YAML key
                if (Regex.IsMatch(raw, @"^[a-zA-Z0-9_-]+:"))
                {
                    FlushPendingPolicy();
                    FlushPendingGroup();
                    section = raw.Substring(0, raw.IndexOf(':')).Trim();
                    if (section == "ipv6")
                    {
                        globalIpv6Keys++;
                        if (bool.TryParse(raw.Substring(raw.IndexOf(':') + 1).Trim(), out var enabled))
                            globalIpv6 = enabled;
                    }
                    dnsSub = "";
                    proxyGroupIndent = null;
                    inProviderHealthCheck = false;
                    continue;
                }

                if (section == "dns")
                {
                    if (Regex.IsMatch(raw, @"^  [a-zA-Z0-9_-]+:"))
                    {
                        FlushPendingPolicy();
                        var kv = raw.Trim();
                        var colon = kv.IndexOf(':');
                        var key = kv.Substring(0, colon).Trim();
                        var val = kv.Substring(colon + 1).Trim().Trim('\'', '"');
                        dnsSub = key;

                        if (key == "enable" && bool.TryParse(val, out var bEnable)) dnsEnable = bEnable;
                        else if (key == "enhanced-mode" && val.Length > 0) dnsEnhancedMode = val;
                        else if (key == "fake-ip-filter-mode" && val.Length > 0) fakeIpFilterMode = val;
                        else if (key == "ipv6")
                        {
                            dnsIpv6Keys++;
                            if (bool.TryParse(val, out var bIpv6)) dnsIpv6 = bIpv6;
                        }
                        else if (key == "respect-rules" && bool.TryParse(val, out var bResp)) respectRules = bResp;
                        else if (key == "nameserver" && kv.Substring(colon + 1).Trim().Length > 0)
                            unsupportedList |= !ReadInlineList(kv.Substring(colon + 1).Trim(), AddServer);
                    }
                    else if (dnsSub == "nameserver" && trimmed.StartsWith("-", StringComparison.Ordinal))
                    {
                        AddServer(trimmed.Substring(1).Trim().Trim('\'', '"'));
                    }
                    else if (dnsSub == "nameserver-policy")
                    {
                        if (trimmed.Contains("#Claude-US", StringComparison.OrdinalIgnoreCase))
                        {
                            if (trimmed.Contains("claude.ai", StringComparison.OrdinalIgnoreCase)
                                || trimmed.Contains("anthropic.com", StringComparison.OrdinalIgnoreCase))
                                hasClaudeUsDnsPolicy = true;
                            if (trimmed.Contains("claudemcpcontent.com", StringComparison.OrdinalIgnoreCase))
                                hasAuxDnsClaudeMcp = true;
                            if (trimmed.Contains("oaistatsig.com", StringComparison.OrdinalIgnoreCase))
                                hasAuxDnsOaiStatsig = true;
                            if (trimmed.Contains("openaimerge.com", StringComparison.OrdinalIgnoreCase))
                                hasAuxDnsOpenAiMerge = true;
                        }

                        var policyEntry = Regex.Match(raw, @"^    (.+?):(?:\s+|$)(.*)$");
                        if (policyEntry.Success && !trimmed.StartsWith("-", StringComparison.Ordinal))
                        {
                            FlushPendingPolicy();
                            var policyKey = policyEntry.Groups[1].Value.Trim().Trim('\'', '"');
                            var policyVal = policyEntry.Groups[2].Value.Trim().Trim('\'', '"');
                            pendingPolicyKey = policyKey;
                            if (policyVal.Length > 0)
                            {
                                pendingPolicyValues = 1;
                                pendingPolicyAllClaudeUs = policyVal.Contains("#Claude-US", StringComparison.OrdinalIgnoreCase);
                                FlushPendingPolicy();
                            }
                        }
                        else if (pendingPolicyKey != null && trimmed.StartsWith("-", StringComparison.Ordinal))
                        {
                            var itemVal = trimmed.Substring(1).Trim().Trim('\'', '"');
                            if (itemVal.Length > 0)
                            {
                                pendingPolicyValues++;
                                pendingPolicyAllClaudeUs &= itemVal.Contains("#Claude-US", StringComparison.OrdinalIgnoreCase);
                            }
                        }
                    }
                }
                else if (section == "sniffer")
                {
                    if (Regex.IsMatch(raw, @"^  [a-zA-Z0-9_-]+:"))
                    {
                        var kv = raw.Trim();
                        var colon = kv.IndexOf(':');
                        var key = kv.Substring(0, colon).Trim();
                        var val = kv.Substring(colon + 1).Trim();
                        if (key == "enable" && bool.TryParse(val, out var bSniff)) snifferEnable = bSniff;
                        else if (key == "parse-pure-ip" && bool.TryParse(val, out var bPureIp)) snifferParsePureIp = bPureIp;
                    }
                }
                else if (section == "proxy-groups")
                {
                    var indent = raw.Length - trimmed.Length;
                    var isDash = trimmed == "-"
                        || trimmed.StartsWith("- ", StringComparison.Ordinal)
                        || trimmed.StartsWith("-\t", StringComparison.Ordinal);

                    if (isDash && (!proxyGroupIndent.HasValue || indent == proxyGroupIndent.Value))
                    {
                        FlushPendingGroup();
                        proxyGroupIndent = indent;

                        var afterDash = trimmed.Length > 1 ? trimmed.Substring(1).TrimStart() : "";
                        if (afterDash.StartsWith("{", StringComparison.Ordinal))
                        {
                            var inlineType = Regex.Match(afterDash, @"\btype:\s*['""]?(url-test|fallback|load-balance)['""]?\b", RegexOptions.IgnoreCase);
                            if (inlineType.Success)
                            {
                                var inlineName = Regex.Match(afterDash, @"\bname:\s*['""]?([^,'""}]+)['""]?", RegexOptions.IgnoreCase);
                                autoTestGroups.Add(inlineName.Success ? inlineName.Groups[1].Value.Trim() : inlineType.Groups[1].Value);
                            }
                            continue;
                        }

                        hasActiveGroup = true;
                        if (afterDash.Length > 0) ApplyGroupField(afterDash);
                        continue;
                    }

                    if (!hasActiveGroup) continue;

                    if (currentGroupInProxies && isDash)
                    {
                        var item = trimmed.Length > 1 ? trimmed.Substring(1).Trim().Trim('\'', '"') : "";
                        if (item.Length > 0) currentGroupProxies.Add(item);
                    }
                    else if (!isDash)
                    {
                        ApplyGroupField(trimmed);
                    }
                }
                else if (section == "proxy-providers")
                {
                    if (Regex.IsMatch(raw, @"^  \S.*:\s*$"))
                    {
                        inProviderHealthCheck = false;
                    }
                    else if (Regex.IsMatch(raw, @"^    \S"))
                    {
                        if (Regex.IsMatch(raw, @"^    health-check:\s*$"))
                        {
                            inProviderHealthCheck = true;
                        }
                        else
                        {
                            inProviderHealthCheck = false;
                            if (Regex.IsMatch(raw, @"^    health-check:\s*\{.*\benable:\s*true\b", RegexOptions.IgnoreCase))
                                providersWithHealthCheckEnabled++;
                        }
                    }
                    else if (inProviderHealthCheck && Regex.IsMatch(raw, @"^      enable:\s*true\s*$", RegexOptions.IgnoreCase))
                    {
                        providersWithHealthCheckEnabled++;
                        inProviderHealthCheck = false;
                    }
                }
                else if (section == "rules")
                {
                    if (!trimmed.StartsWith("-", StringComparison.Ordinal)) continue;
                    var ruleText = trimmed.Substring(1).Trim().Trim('\'', '"');
                    if (ruleText.Length == 0) continue;

                    if (firstLoopbackDirectIdx < 0
                        && ruleText.Contains("127.0.0.0/8", StringComparison.OrdinalIgnoreCase)
                        && ruleText.Contains(",DIRECT", StringComparison.OrdinalIgnoreCase))
                    {
                        firstLoopbackDirectIdx = ruleIndex;
                    }
                    if (firstPrivateDirectIdx < 0
                        && ruleText.Contains("192.168.0.0/16", StringComparison.OrdinalIgnoreCase)
                        && ruleText.Contains(",DIRECT", StringComparison.OrdinalIgnoreCase))
                    {
                        firstPrivateDirectIdx = ruleIndex;
                    }

                    if (ruleText.Contains(",Claude-US", StringComparison.OrdinalIgnoreCase))
                    {
                        if (ruleText.Contains("claude.ai", StringComparison.OrdinalIgnoreCase)
                            || ruleText.Contains("anthropic.com", StringComparison.OrdinalIgnoreCase))
                            hasClaudeUsRules = true;
                        if (ruleText.Contains("claudemcpcontent.com", StringComparison.OrdinalIgnoreCase))
                            hasAuxRuleClaudeMcp = true;
                        if (ruleText.Contains("oaistatsig.com", StringComparison.OrdinalIgnoreCase))
                            hasAuxRuleOaiStatsig = true;
                        if (ruleText.Contains("openaimerge.com", StringComparison.OrdinalIgnoreCase)
                            || ruleText.StartsWith("DOMAIN-KEYWORD,openai,", StringComparison.OrdinalIgnoreCase))
                            hasAuxRuleOpenAiMerge = true;
                        if (ruleText.Contains("chatgpt.com", StringComparison.OrdinalIgnoreCase)
                            || ruleText.Contains("openai.com", StringComparison.OrdinalIgnoreCase))
                            hasChatGptRules = true;
                        if (ruleText.Contains("160.79.104.0/23", StringComparison.OrdinalIgnoreCase))
                            hasAnthropicV4A = true;
                        if (ruleText.Contains("153.61.224.0/22", StringComparison.OrdinalIgnoreCase))
                            hasAnthropicV4B = true;
                        if (ruleText.Contains("2607:6bc0::/48", StringComparison.OrdinalIgnoreCase))
                            hasAnthropicV6 = true;

                        var isProcRegex = ruleText.StartsWith("PROCESS-NAME-REGEX,", StringComparison.OrdinalIgnoreCase);
                        var isProcExact = ruleText.StartsWith("PROCESS-NAME,", StringComparison.OrdinalIgnoreCase);
                        if (isProcRegex || isProcExact)
                        {
                            if (firstClaudeUsProcessIdx < 0) firstClaudeUsProcessIdx = ruleIndex;
                            if (ruleText.Contains("claude", StringComparison.OrdinalIgnoreCase))
                            {
                                hasClaudeProcessRule = true;
                                if (isProcRegex) hasClaudeProcessRegex = true;
                            }
                            if (ruleText.Contains("codex", StringComparison.OrdinalIgnoreCase)
                                || ruleText.Contains("chatgpt", StringComparison.OrdinalIgnoreCase))
                            {
                                hasCodexProcessRule = true;
                            }
                        }
                    }

                    ruleIndex++;
                }
            }

            FlushPendingPolicy();
            FlushPendingGroup();

            var missingAnthropicCidrs = new List<string>();
            if (!hasAnthropicV4A) missingAnthropicCidrs.Add("160.79.104.0/23");
            if (!hasAnthropicV4B) missingAnthropicCidrs.Add("153.61.224.0/22");
            if (!hasAnthropicV6) missingAnthropicCidrs.Add("2607:6bc0::/48");

            var missingAuxRules = new List<string>();
            if (!hasAuxRuleClaudeMcp) missingAuxRules.Add("claudemcpcontent.com");
            if (!hasAuxRuleOaiStatsig) missingAuxRules.Add("oaistatsig.com");
            if (!hasAuxRuleOpenAiMerge) missingAuxRules.Add("openaimerge.com");

            var missingAuxDns = new List<string>();
            if (!hasAuxDnsClaudeMcp) missingAuxDns.Add("claudemcpcontent.com");
            if (!hasAuxDnsOaiStatsig) missingAuxDns.Add("oaistatsig.com");
            if (!hasAuxDnsOpenAiMerge) missingAuxDns.Add("openaimerge.com");

            var loopbackOk = firstClaudeUsProcessIdx < 0 || (firstLoopbackDirectIdx >= 0 && firstLoopbackDirectIdx < firstClaudeUsProcessIdx);
            var privateOk = firstClaudeUsProcessIdx < 0 || (firstPrivateDirectIdx >= 0 && firstPrivateDirectIdx < firstClaudeUsProcessIdx);

            return new ClashConfigAuditSummary
            {
                Found = true,
                GlobalIpv6 = globalIpv6Keys == 1 ? globalIpv6 : null,
                DnsEnable = dnsEnable,
                DnsEnhancedMode = dnsEnhancedMode,
                FakeIpFilterMode = fakeIpFilterMode,
                DnsIpv6 = dnsIpv6Keys == 1 ? dnsIpv6 : null,
                RespectRules = respectRules,
                HasNameserver = hasNameserver,
                UnsupportedList = unsupportedList || (!hasClaudeUsGroup &&
                    (hasClaudeUsRules || hasClaudeUsDnsPolicy || Regex.IsMatch(yamlContent, @"(?im)^(?!\s*#).*name:\s*['""]?Claude-US\b"))),
                HasAutoSelectDnsBinding = hasAutoSelectDns,
                HasDomesticDefaultNameserver = hasDomesticNs,
                ConflictingDnsSubdomains = conflictingDnsSubdomains,
                HasClaudeUsGroup = hasClaudeUsGroup,
                ClaudeUsNodes = claudeUsNodes,
                ClaudeUsPollutedNodes = claudeUsPolluted,
                AutoTestGroups = autoTestGroups,
                ProvidersWithHealthCheckEnabled = providersWithHealthCheckEnabled,
                HasClaudeUsRules = hasClaudeUsRules,
                HasClaudeUsDnsPolicy = hasClaudeUsDnsPolicy,
                SnifferEnable = snifferEnable,
                SnifferParsePureIp = snifferParsePureIp,
                HasAnthropicIpCidr = missingAnthropicCidrs.Count == 0,
                MissingAnthropicIpCidrs = missingAnthropicCidrs,
                HasClaudeProcessRule = hasClaudeProcessRule,
                HasClaudeProcessRegex = hasClaudeProcessRegex,
                LoopbackDirectBeforeProcessRule = loopbackOk,
                PrivateDirectBeforeProcessRule = privateOk,
                MissingAuxRuleDomains = missingAuxRules,
                MissingAuxDnsDomains = missingAuxDns,
                HasChatGptRules = hasChatGptRules,
                HasCodexProcessRule = hasCodexProcessRule
            };
        }

        public static (CheckStatus Status, string Summary) EvaluateAnthropicApiResponse(
            int statusCode,
            string? contentType,
            bool hasCfMitigated,
            string? cfRay,
            long rttMs)
        {
            var rayPart = !string.IsNullOrWhiteSpace(cfRay) ? $" · CF-RAY={cfRay}" : "";
            var isJson = !string.IsNullOrWhiteSpace(contentType) && contentType.Contains("application/json", StringComparison.OrdinalIgnoreCase);

            if (hasCfMitigated || (statusCode == 403 && !isJson))
            {
                return (CheckStatus.Fail, $"被 Cloudflare WAF 拦截 (HTTP {statusCode}{(hasCfMitigated ? " · cf-mitigated" : "")}){rayPart}");
            }

            if (isJson && (statusCode == 405 || statusCode == 401 || statusCode == 400 || statusCode == 200))
            {
                return (CheckStatus.Ok, $"直达 Anthropic API 后端（无 WAF 拦截）· HTTP {statusCode} · 耗时 {rttMs} ms{rayPart}");
            }

            if (statusCode == 403 && isJson)
            {
                return (CheckStatus.Fail, $"Anthropic API 返回 403 拒绝访问（可能地区受限）· 耗时 {rttMs} ms{rayPart}");
            }

            return (CheckStatus.Warn, $"收到非预期响应 HTTP {statusCode} ({contentType ?? "unknown"}) · 耗时 {rttMs} ms{rayPart}");
        }

        public static ProxyCheckData ParseProxyCheckJson(string json, string ip)
        {
            if (string.IsNullOrWhiteSpace(json))
                return new ProxyCheckData { Success = false, Status = "empty", Message = "响应为空" };

            try
            {
                using var doc = JsonDocument.Parse(json);
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                    return new ProxyCheckData { Success = false, Status = "invalid", Message = "响应格式非 JSON 对象" };

                var status = root.TryGetProperty("status", out var stEl) && stEl.ValueKind == JsonValueKind.String
                    ? (stEl.GetString() ?? "")
                    : "";
                var msg = root.TryGetProperty("message", out var msgEl) && msgEl.ValueKind == JsonValueKind.String
                    ? (msgEl.GetString() ?? "")
                    : "";

                if (!string.Equals(status, "ok", StringComparison.OrdinalIgnoreCase)
                    && !string.Equals(status, "warning", StringComparison.OrdinalIgnoreCase))
                {
                    return new ProxyCheckData { Success = false, Status = status, Message = msg };
                }

                JsonElement ipObj = default;
                var found = false;
                if (!string.IsNullOrWhiteSpace(ip) && root.TryGetProperty(ip, out var directEl) && directEl.ValueKind == JsonValueKind.Object)
                {
                    ipObj = directEl;
                    found = true;
                }
                else
                {
                    foreach (var prop in root.EnumerateObject())
                    {
                        if (prop.Value.ValueKind == JsonValueKind.Object && IPAddress.TryParse(ip, out var expected)
                            && IPAddress.TryParse(prop.Name, out var actual) && expected.Equals(actual))
                        {
                            ipObj = prop.Value;
                            found = true;
                            break;
                        }
                    }
                }

                if (!found)
                    return new ProxyCheckData { Success = false, Status = status, Message = string.IsNullOrWhiteSpace(msg) ? "响应中未包含 IP 记录" : msg };

                static string Str(JsonElement r, string name) => r.TryGetProperty(name, out var e) && e.ValueKind == JsonValueKind.String ? (e.GetString() ?? "") : "";
                static bool? YesNo(JsonElement r, string name) => Str(r, name).ToLowerInvariant() switch
                {
                    "yes" => true,
                    "no" => false,
                    _ => null
                };
                static int? IntOpt(JsonElement r, string name) => r.TryGetProperty(name, out var e) && e.ValueKind == JsonValueKind.Number && e.TryGetInt32(out var v) ? v : (int?)null;

                int? devAddr = null;
                int? devSubnet = null;
                if (ipObj.TryGetProperty("devices", out var devEl) && devEl.ValueKind == JsonValueKind.Object)
                {
                    devAddr = IntOpt(devEl, "address");
                    devSubnet = IntOpt(devEl, "subnet");
                }

                string? opName = null;
                if (ipObj.TryGetProperty("operator", out var opEl) && opEl.ValueKind == JsonValueKind.Object)
                {
                    var n = Str(opEl, "name");
                    if (!string.IsNullOrWhiteSpace(n)) opName = n;
                }

                var risk = IntOpt(ipObj, "risk");
                return new ProxyCheckData
                {
                    Success = true,
                    Status = status,
                    Message = msg,
                    Proxy = YesNo(ipObj, "proxy"),
                    Vpn = YesNo(ipObj, "vpn"),
                    Type = Str(ipObj, "type"),
                    Risk = risk is >= 0 and <= 100 ? risk : null,
                    DeviceAddress = devAddr >= 0 ? devAddr : null,
                    DeviceSubnet = devSubnet,
                    OperatorName = opName,
                    Asn = Str(ipObj, "asn"),
                    Range = Str(ipObj, "range"),
                    Provider = Str(ipObj, "provider"),
                    CountryCode = Str(ipObj, "isocode")
                };
            }
            catch (Exception ex)
            {
                return new ProxyCheckData { Success = false, Status = "parse_error", Message = ex.Message };
            }
        }

        public static (CheckStatus Status, string Summary, string Detail) EvaluateProxyCheck(ProxyCheckData data, string ip)
        {
            var source = $"https://proxycheck.io/v2/{ip}?vpn=3&asn=1&risk=2";
            if (!data.Success)
            {
                var isLimit = string.Equals(data.Status, "denied", StringComparison.OrdinalIgnoreCase)
                              || data.Message.Contains("limit", StringComparison.OrdinalIgnoreCase)
                              || data.Message.Contains("exhausted", StringComparison.OrdinalIgnoreCase);
                var sum = isLimit
                    ? "proxycheck.io 免 Key 每日限额已满（同出口今日查询过多，跳过）"
                    : "proxycheck.io 未返回可用的目标 IP 记录（跳过）";
                var det = FormatEvidence(
                    source,
                    $"IP={ip} · 响应状态={(isLimit ? "受限" : "无有效 IP 记录")}",
                    "免 Key 接口每 IP 每日限 100 次查询，受限或异常时自动降级为信息提示，不误报红线；若刚切节点即限额已满，通常说明该共享出口今日已有大量用户查询过 proxycheck.io。");
                return (CheckStatus.Info, sum, det);
            }

            static string Flag(bool? flag) => flag.HasValue ? (flag.Value ? "是" : "否") : "未知";
            var vpnStr = Flag(data.Vpn);
            var proxyStr = Flag(data.Proxy);
            var riskStr = data.Risk.HasValue ? $"{data.Risk.Value}/100" : "--";
            var devStr = data.DeviceAddress.HasValue
                ? $"单IP {data.DeviceAddress.Value} / 网段 {(data.DeviceSubnet?.ToString() ?? "--")}"
                : "未提供";
            var typePart = !string.IsNullOrWhiteSpace(data.Type) ? $" · 类型={data.Type}" : "";
            var opPart = !string.IsNullOrWhiteSpace(data.OperatorName) ? $" · 服务={data.OperatorName}" : "";

            CheckStatus status;
            string verdict;
            string basis;
            if (data.Vpn == true || data.Proxy == true)
            {
                status = CheckStatus.Fail;
                verdict = $"被标为公开代理/VPN（VPN={vpnStr} · Proxy={proxyStr}{opPart}）· 风险分 {riskStr} · 估算设备：{devStr}";
                basis = "规则：proxycheck.io 返回 vpn=yes 或 proxy=yes 即判定高风险（已进入公开代理/VPN 情报库）。";
            }
            else if (data.Risk.HasValue && data.Risk.Value >= 67)
            {
                status = CheckStatus.Fail;
                verdict = $"风险分偏高 {riskStr} · VPN={vpnStr} · Proxy={proxyStr} · 估算设备：{devStr}{typePart}";
                basis = "规则：风险分 >= 67 判定高风险（普通机房基准通常为 33，50~66 为提示，>= 67 为高风险）。";
            }
            else if ((data.DeviceAddress.HasValue && data.DeviceAddress.Value >= 20)
                     || (data.Risk.HasValue && data.Risk.Value >= 50))
            {
                status = CheckStatus.Warn;
                var reason = data.DeviceAddress.HasValue && data.DeviceAddress.Value >= 20
                    ? $"估算单 IP 共享设备偏多（{data.DeviceAddress.Value} 台）"
                    : $"风险分中等偏高（{riskStr}）";
                verdict = $"{reason} · VPN={vpnStr} · Proxy={proxyStr} · 估算设备：{devStr}{typePart}";
                basis = "规则：单 IP 估算联网设备 >= 20 或风险分 50~66 标为提示（注：设备数为遥测估算值，不等于机场实时在线人数）。";
            }
            else if (!data.Vpn.HasValue || !data.Proxy.HasValue || !data.Risk.HasValue || !data.DeviceAddress.HasValue)
            {
                status = CheckStatus.Info;
                verdict = $"数据不完整，无法确认 · VPN={vpnStr} · Proxy={proxyStr} · 风险分 {riskStr} · 估算设备：{devStr}";
                basis = "代理标记、风险分或单 IP 估算设备数缺失，仅展示已有数据。";
            }
            else
            {
                status = CheckStatus.Ok;
                verdict = $"VPN={vpnStr} · Proxy={proxyStr} · 风险分 {riskStr} · 估算设备：{devStr}{typePart}";
                basis = "规则：vpn=no、proxy=no、风险分 < 50 且单 IP 估算设备 < 20 判定通过（注：设备数为遥测估算值，0 不代表绝对独享）。";
            }

            var obsLines = new List<string>
            {
                $"IP={ip} · VPN={vpnStr} · Proxy={proxyStr} · 类型={(string.IsNullOrWhiteSpace(data.Type) ? "未知" : data.Type)} · 风险分={riskStr}",
                $"估算联网设备数：{devStr}"
            };
            if (!string.IsNullOrWhiteSpace(data.OperatorName))
                obsLines.Add($"识别代理/VPN 品牌：{data.OperatorName}");
            if (!string.IsNullOrWhiteSpace(data.Asn) || !string.IsNullOrWhiteSpace(data.Provider))
                obsLines.Add($"ASN/服务商：{data.Asn} · {data.Provider}（网段 {data.Range}）");

            return (status, verdict, FormatEvidence(source, string.Join("；", obsLines), basis));
        }

        public static (CheckStatus Status, string Summary, string Detail) EvaluateGeoIpConsistency(
            string? cfLoc,
            string? ipApiCountry,
            string? proxyCheckCountry,
            bool separateIpv6 = false)
        {
            var source = string.IsNullOrWhiteSpace(cfLoc)
                ? "第三方检测出口国家码（ip-api.com 与 proxycheck.io）"
                : "三库国家码交叉比对（Cloudflare、ip-api.com 与 proxycheck.io）";
            var sources = new List<(string Name, string Code)>();
            if (!string.IsNullOrWhiteSpace(cfLoc)) sources.Add(("Cloudflare", cfLoc.Trim().ToUpperInvariant()));
            if (!string.IsNullOrWhiteSpace(ipApiCountry)) sources.Add(("ip-api", ipApiCountry.Trim().ToUpperInvariant()));
            if (!string.IsNullOrWhiteSpace(proxyCheckCountry)) sources.Add(("proxycheck", proxyCheckCountry.Trim().ToUpperInvariant()));

            var restricted = sources.Where(s => IsUnsupportedRegion(s.Code)).ToList();
            if (restricted.Count > 0)
            {
                var hits = string.Join("、", restricted.Select(s => $"{s.Name}={s.Code}"));
                return (CheckStatus.Fail, $"GeoIP 命中受限地区（{hits}）",
                    FormatEvidence(source, hits, "任一来源命中受限地区即判定高风险，无需等待跨库比对。"));
            }

            if (separateIpv6)
            {
                sources.RemoveAll(s => s.Name == "Cloudflare");
                source = $"仅比对同一 IPv4 的 ip-api 和 proxycheck，Cloudflare IPv6 地区 {cfLoc} 单独检查";
            }

            sources.RemoveAll(s => !Regex.IsMatch(s.Code, "^[A-Z]{2}$"));
            if (sources.Count < 2)
            {
                var single = sources.Count == 1 ? $"{sources[0].Name}={sources[0].Code}" : "无";
                return (CheckStatus.Info,
                    $"可用 GeoIP 源不足 2 个（当前：{single}），跳过跨库比对",
                    FormatEvidence(source, $"可用源={sources.Count}（{single}）", "至少需要 2 个 GeoIP 数据源返回国家码才执行跨库归属地一致性比对。"));
            }

            var tagList = string.Join(" · ", sources.Select(s => $"{s.Name}={s.Code}"));
            var distinct = sources.Select(s => s.Code).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

            if (distinct.Count == 1)
            {
                var code = distinct[0];
                var label = sources.Count == 3 ? "三库完全一致" : "两库一致";
                return (CheckStatus.Ok,
                    $"{label} [{code}]（{tagList}）",
                    FormatEvidence(source, tagList, "参与比对的各 GeoIP 数据库返回国家码完全一致且为受支持地区，未发现跨国广播 IP 归属分歧，判定通过。"));
            }

            return (CheckStatus.Warn,
                $"多库归属地存在跨国分歧（{tagList}）— 疑似广播 IP",
                FormatEvidence(source, tagList, "规则：各库均为受支持地区但国家码不一致（常见于跨国广播 IP），Anthropic 命中不同库时可能导致地区判定波动，标为提示。"));
        }

        public static (CheckStatus Status, string Summary, string Detail) EvaluateIpDrift(
            EgressSnapshot? previous,
            EgressSnapshot current,
            string? storePath = null)
        {
            const string source = "第三方出口历史 ipify-history.json";
            var currCountry = (current.CountryCode ?? "").Trim().ToUpperInvariant();
            var currRegion = !string.IsNullOrWhiteSpace(current.RegionCity) ? current.RegionCity : (string.IsNullOrWhiteSpace(currCountry) ? "未知地区" : currCountry);

            if (previous == null || string.IsNullOrWhiteSpace(previous.ExitIp))
            {
                return (CheckStatus.Info,
                    $"首次比对，未取得上次出口基准（{currRegion}）",
                    FormatEvidence(source, $"本次 IP={current.ExitIp} · 地区={currRegion}", "未取得可用历史记录，无法判断漂移。"));
            }

            var prevCountry = (previous.CountryCode ?? "").Trim().ToUpperInvariant();
            var prevRegion = !string.IsNullOrWhiteSpace(previous.RegionCity) ? previous.RegionCity : (string.IsNullOrWhiteSpace(prevCountry) ? "未知地区" : prevCountry);
            var elapsed = current.RecordedAtUtc - previous.RecordedAtUtc;
            if (elapsed < TimeSpan.Zero) elapsed = TimeSpan.Zero;
            var elapsedText = FormatElapsedChinese(elapsed);
            var obsBase = $"上次={previous.ExitIp}（{prevRegion}，{previous.RecordedAtUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}）→ 本次={current.ExitIp}（{currRegion}，间隔 {elapsedText}）";

            if (string.Equals(previous.ExitIp.Trim(), current.ExitIp.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                return (CheckStatus.Ok,
                    $"出口 IP 稳定未变：{current.ExitIp}（{currRegion} · 距上次 {elapsedText}）",
                    FormatEvidence(source, obsBase, "本次出口 IP 与上次本机基准完全一致，未发生节点或落地 IP 漂移，判定通过。"));
            }

            var prevPrefix32 = GetIpv6Prefix32(previous.ExitIp);
            var currPrefix32 = GetIpv6Prefix32(current.ExitIp);
            if (!string.IsNullOrWhiteSpace(prevPrefix32)
                && string.Equals(prevPrefix32, currPrefix32, StringComparison.OrdinalIgnoreCase))
            {
                return (CheckStatus.Info,
                    $"出口仍在同一 IPv6 动态池（{currPrefix32} · {currRegion} · 距上次 {elapsedText}）",
                    FormatEvidence(source, obsBase, $"两次均为 IPv6 且同属 {currPrefix32} 网段，属远端服务端同池动态分配，标为信息提示。"));
            }

            if (string.IsNullOrWhiteSpace(prevCountry) || string.IsNullOrWhiteSpace(currCountry))
                return (CheckStatus.Info, "出口 IP 已变化，地区数据不足", FormatEvidence(source, obsBase, "无法核实是否跨国漂移。"));

            if (!string.Equals(prevCountry, currCountry, StringComparison.OrdinalIgnoreCase))
            {
                var status = elapsed.TotalHours < 24 ? CheckStatus.Warn : CheckStatus.Info;
                var prefix = elapsed.TotalHours < 24
                    ? $"24 小时内发生跨国漂移（距上次 {elapsedText}）"
                    : $"出口已跨国变更（距上次 {elapsedText}）";
                var basis = elapsed.TotalHours < 24
                    ? "规则：24 小时内发生跨国出口变更标为提示（短时间高频跨国跳 IP 易触发 Claude 风控/人机验证；若非主动换区请检查 Clash 节点）。"
                    : "规则：距上次已超 24 小时发生跨国变更，记录为信息提示。";
                return (status,
                    $"{prefix}：{prevCountry} ({previous.ExitIp}) → {currCountry} ({current.ExitIp})",
                    FormatEvidence(source, obsBase, basis));
            }

            return (CheckStatus.Info,
                $"同国更换出口 IP（{currCountry} · 距上次 {elapsedText}）：{previous.ExitIp} → {current.ExitIp}",
                FormatEvidence(source, obsBase, "规则：出口仍在同一国家但 IP 变更（可能是机场换了落地机或切换了同国节点），标为信息提示。"));
        }

        private static string FormatElapsedChinese(TimeSpan elapsed)
        {
            if (elapsed.TotalMinutes < 1) return "不足 1 分钟";
            if (elapsed.TotalHours < 1) return $"{(int)elapsed.TotalMinutes} 分钟";
            if (elapsed.TotalDays < 1) return $"{elapsed.TotalHours:F1} 小时";
            return $"{elapsed.TotalDays:F1} 天";
        }

        public static (CheckStatus Status, string Summary, string Detail) EvaluateEgressStability(
            IReadOnlyList<string> observedIps)
        {
            const string source = "https://claude.ai/cdn-cgi/trace（禁用连接复用 Connection: close，连续新建 3 次独立 TCP 连接）";
            var valid = (observedIps ?? Array.Empty<string>())
                .Where(s => !string.IsNullOrWhiteSpace(s))
                .Select(s => s.Trim())
                .ToList();

            if (valid.Count < 2)
            {
                return (CheckStatus.Info,
                    $"有效独立连接样本不足（仅 {valid.Count} 次），跳过出口锁定判定",
                    FormatEvidence(source, $"成功样本数={valid.Count}（{(valid.Count > 0 ? valid[0] : "无")}）", "至少需要 2 次独立连接成功返回 IP 才能判定是否存在多 IP 轮询出口。"));
            }

            var distinct = valid.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var seq = string.Join(" → ", valid);
            if (distinct.Count == 1)
            {
                return (CheckStatus.Ok,
                    $"连续 {valid.Count} 次独立连接均锁定同一出口 IP（{distinct[0]}）",
                    FormatEvidence(source, $"样本序列（{valid.Count} 次）：{seq}", "本次独立连接的出口相同，不代表后续请求或 API 使用该出口。"));
            }

            var v6Prefixes = distinct.Select(GetIpv6Prefix32).ToList();
            if (v6Prefixes.All(p => !string.IsNullOrWhiteSpace(p))
                && v6Prefixes.Distinct(StringComparer.OrdinalIgnoreCase).Count() == 1)
            {
                var prefix = v6Prefixes[0]!;
                return (CheckStatus.Warn,
                    $"检测到服务端 IPv6 池动态轮换（{prefix} · {valid.Count} 次连接出现 {distinct.Count} 个不同 IPv6）",
                    FormatEvidence(source, $"样本序列（{valid.Count} 次）：{seq}（同属 {prefix}）", "规则：远端代理节点对双栈目标（claude.ai）按连接随机分配同 /32 网段 IPv6（常见于机场 IPv6 池），标为提示；高频变动易导致 Cloudflare 验证刷新，建议优先选固定单 IPv4 出口节点。"));
            }

            return (CheckStatus.Fail,
                $"检测到多 IP 轮询/负载均衡出口（{valid.Count} 次连接出现 {distinct.Count} 个不同 IP）",
                FormatEvidence(source, $"样本序列（{valid.Count} 次）：{seq}；不同 IP：{string.Join("、", distinct)}", "规则：多次独立连接出现多个不同 IPv4 或跨网段 IP，属于多出口轮询池，会导致单次对话期间 IP 频繁跳动并触发风控，判定高风险。"));
        }

        public static string? GetIpv6Prefix32(string? ip)
        {
            if (string.IsNullOrWhiteSpace(ip)) return null;
            if (!IPAddress.TryParse(ip.Trim(), out var addr) || addr.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6)
                return null;
            var b = addr.GetAddressBytes();
            return $"{(b[0] << 8) | b[1]:x}:{(b[2] << 8) | b[3]:x}::/32";
        }

        public static (string? TargetIp, bool UsedDualStackIpv4) SelectReputationTargetIp(string? exitIp, string? exitIpv4)
        {
            var main = exitIp?.Trim();
            var v4 = exitIpv4?.Trim();
            if (!string.IsNullOrWhiteSpace(main) && main.Contains(':') && !string.IsNullOrWhiteSpace(v4) && !v4.Contains(':'))
            {
                return (v4, true);
            }

            if (!string.IsNullOrWhiteSpace(main)) return (main, false);
            if (!string.IsNullOrWhiteSpace(v4)) return (v4, false);
            return (null, false);
        }
    }
}
