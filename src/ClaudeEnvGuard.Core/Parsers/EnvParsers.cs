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

        public static IpApiData ParseIpApiJson(string json)
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            var status = root.TryGetProperty("status", out var st) ? st.GetString() : null;
            if (!string.Equals(status, "success", StringComparison.OrdinalIgnoreCase))
                return new IpApiData { Success = false };

            static string Str(JsonElement r, string name) => r.TryGetProperty(name, out var e) && e.ValueKind == JsonValueKind.String ? (e.GetString() ?? "") : "";
            static bool Bool(JsonElement r, string name) => r.TryGetProperty(name, out var e) && (e.ValueKind == JsonValueKind.True || e.ValueKind == JsonValueKind.False) && e.GetBoolean();
            static int Int(JsonElement r, string name) => r.TryGetProperty(name, out var e) && e.ValueKind == JsonValueKind.Number && e.TryGetInt32(out var v) ? v : 0;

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

        public static DnsLeakAssessment AssessDnsEntries(IReadOnlyList<BashWsDnsEntry> entries, string? expectedCountryCode)
        {
            if (entries.Count == 0)
            {
                return new DnsLeakAssessment
                {
                    Status = CheckStatus.Warn,
                    Summary = "未捕获到 DNS 记录（可重试或运行 WebRTC 深度检测）",
                    Detail = "bash.ws 未返回有效 DNS 探测条目。",
                    TotalCount = 0,
                    CnCount = 0
                };
            }

            var cnEntries = entries.Where(e => string.Equals(e.Country, "cn", StringComparison.OrdinalIgnoreCase)).ToList();
            var countries = entries.Select(e => e.Country.ToUpperInvariant()).Where(c => !string.IsNullOrWhiteSpace(c)).Distinct().OrderBy(c => c).ToList();
            var orgs = entries.Select(e => e.Org).Where(o => !string.IsNullOrWhiteSpace(o)).Distinct().OrderBy(o => o).ToList();
            var detail = string.Join(Environment.NewLine, entries.Select(e => $"{e.Ip}  [{e.Country.ToUpperInvariant()}]  {e.Org}"));

            if (cnEntries.Count > 0)
            {
                var cnDesc = string.Join(", ", cnEntries.Take(3).Select(e => $"{e.Ip}({e.Org})"));
                return new DnsLeakAssessment
                {
                    Status = CheckStatus.Fail,
                    Summary = $"发现 {cnEntries.Count} 个中国 DNS 泄露：{cnDesc}",
                    Detail = detail,
                    TotalCount = entries.Count,
                    CnCount = cnEntries.Count
                };
            }

            if (!string.IsNullOrWhiteSpace(expectedCountryCode))
            {
                var expected = expectedCountryCode.Trim().ToUpperInvariant();
                if (!countries.Contains(expected) || countries.Count > 1)
                {
                    return new DnsLeakAssessment
                    {
                        Status = CheckStatus.Warn,
                        Summary = $"0 中国 DNS，但 DNS 地区 [{string.Join(", ", countries)}] 与出口国 [{expected}] 不完全一致",
                        Detail = detail,
                        TotalCount = entries.Count,
                        CnCount = 0
                    };
                }
            }

            return new DnsLeakAssessment
            {
                Status = CheckStatus.Ok,
                Summary = $"0 中国 DNS，全部 {entries.Count} 条均在 [{string.Join(", ", countries)}] ({string.Join(", ", orgs)})",
                Detail = detail,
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

            string? baseUrl = null;
            var proxies = new List<string>();
            try
            {
                using var doc = JsonDocument.Parse(settingsJson);
                if (doc.RootElement.TryGetProperty("env", out var envEl) && envEl.ValueKind == JsonValueKind.Object)
                {
                    foreach (var prop in envEl.EnumerateObject())
                    {
                        if (prop.Value.ValueKind != JsonValueKind.String) continue;
                        var val = prop.Value.GetString()?.Trim();
                        if (string.IsNullOrWhiteSpace(val)) continue;

                        if (prop.Name.Equals("ANTHROPIC_BASE_URL", StringComparison.OrdinalIgnoreCase))
                        {
                            baseUrl = val;
                        }
                        else if (prop.Name.Equals("HTTP_PROXY", StringComparison.OrdinalIgnoreCase)
                            || prop.Name.Equals("HTTPS_PROXY", StringComparison.OrdinalIgnoreCase)
                            || prop.Name.Equals("ALL_PROXY", StringComparison.OrdinalIgnoreCase))
                        {
                            proxies.Add($"{prop.Name}={val}");
                        }
                    }
                }
            }
            catch { }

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

        private static readonly Regex UsNodePattern = new(
            @"美国|美西|美东|🇺🇸|\bUS\b|United\s*States|America|California|Oregon|Los\s*Angeles|San\s*Jose|Seattle|New\s*York|Dallas|Chicago|Silicon|Phoenix|Miami",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        public static ClashConfigAuditSummary AuditClashConfig(string? yamlContent)
        {
            if (string.IsNullOrWhiteSpace(yamlContent))
                return new ClashConfigAuditSummary { Found = false };

            bool? dnsIpv6 = null, respectRules = null;
            bool hasAutoSelectDns = false, hasDomesticNs = false;
            bool hasClaudeUsGroup = false, hasClaudeUsRules = false, hasClaudeUsDnsPolicy = false;
            var claudeUsNodes = new List<string>();
            var claudeUsPolluted = new List<string>();

            var lines = yamlContent.Split(new[] { '\r', '\n' });
            string section = "";
            string dnsSub = "";
            bool inClaudeGroup = false;
            bool inClaudeProxies = false;

            foreach (var raw in lines)
            {
                var trimmed = raw.TrimStart();
                if (trimmed.StartsWith("#", StringComparison.Ordinal) || trimmed.Length == 0) continue;

                // Top-level YAML key
                if (Regex.IsMatch(raw, @"^[a-zA-Z0-9_-]+:"))
                {
                    section = raw.Substring(0, raw.IndexOf(':')).Trim();
                    dnsSub = "";
                    inClaudeGroup = false;
                    inClaudeProxies = false;
                    continue;
                }

                if (section == "dns")
                {
                    if (Regex.IsMatch(raw, @"^  [a-zA-Z0-9_-]+:"))
                    {
                        var kv = raw.Trim();
                        var colon = kv.IndexOf(':');
                        var key = kv.Substring(0, colon).Trim();
                        var val = kv.Substring(colon + 1).Trim();
                        dnsSub = key;

                        if (key == "ipv6" && bool.TryParse(val, out var bIpv6)) dnsIpv6 = bIpv6;
                        else if (key == "respect-rules" && bool.TryParse(val, out var bResp)) respectRules = bResp;
                    }
                    else if (dnsSub == "nameserver" && trimmed.StartsWith("-", StringComparison.Ordinal))
                    {
                        var val = trimmed.TrimStart('-').Trim().Trim('\'', '"');
                        if (val.Contains("#自动选择", StringComparison.OrdinalIgnoreCase)
                            || val.Contains("#auto", StringComparison.OrdinalIgnoreCase)
                            || val.Contains("#故障转移", StringComparison.OrdinalIgnoreCase))
                        {
                            hasAutoSelectDns = true;
                        }
                        if (IsDomesticDohTemplate(val) || val.Equals("system", StringComparison.OrdinalIgnoreCase))
                        {
                            hasDomesticNs = true;
                        }
                    }
                    else if (dnsSub == "nameserver-policy")
                    {
                        if ((trimmed.Contains("claude.ai", StringComparison.OrdinalIgnoreCase)
                             || trimmed.Contains("anthropic.com", StringComparison.OrdinalIgnoreCase))
                            && trimmed.Contains("#Claude-US", StringComparison.OrdinalIgnoreCase))
                        {
                            hasClaudeUsDnsPolicy = true;
                        }
                    }
                }
                else if (section == "proxy-groups")
                {
                    var nameMatch = Regex.Match(raw, @"^\s*-\s*name:\s*(.+)$");
                    if (nameMatch.Success)
                    {
                        var gName = nameMatch.Groups[1].Value.Trim().Trim('\'', '"');
                        inClaudeGroup = gName.Equals("Claude-US", StringComparison.OrdinalIgnoreCase);
                        inClaudeProxies = false;
                        if (inClaudeGroup) hasClaudeUsGroup = true;
                        continue;
                    }
                    if (inClaudeGroup)
                    {
                        if (Regex.IsMatch(raw, @"^\s+proxies:\s*$"))
                        {
                            inClaudeProxies = true;
                            continue;
                        }
                        if (inClaudeProxies && trimmed.StartsWith("-", StringComparison.Ordinal))
                        {
                            var node = trimmed.TrimStart('-').Trim().Trim('\'', '"');
                            claudeUsNodes.Add(node);
                            var isReject = node.Equals("REJECT", StringComparison.OrdinalIgnoreCase);
                            var isUs = UsNodePattern.IsMatch(node);
                            if (!isReject && !isUs)
                                claudeUsPolluted.Add(node);
                        }
                        else if (inClaudeProxies && Regex.IsMatch(raw, @"^\s+[a-zA-Z0-9_-]+:"))
                        {
                            inClaudeProxies = false;
                        }
                    }
                }
                else if (section == "rules")
                {
                    if ((trimmed.Contains("claude.ai", StringComparison.OrdinalIgnoreCase)
                         || trimmed.Contains("anthropic.com", StringComparison.OrdinalIgnoreCase))
                        && trimmed.Contains(",Claude-US", StringComparison.OrdinalIgnoreCase))
                    {
                        hasClaudeUsRules = true;
                    }
                }
            }

            return new ClashConfigAuditSummary
            {
                Found = true,
                DnsIpv6 = dnsIpv6,
                RespectRules = respectRules,
                HasAutoSelectDnsBinding = hasAutoSelectDns,
                HasDomesticDefaultNameserver = hasDomesticNs,
                HasClaudeUsGroup = hasClaudeUsGroup,
                ClaudeUsNodes = claudeUsNodes,
                ClaudeUsPollutedNodes = claudeUsPolluted,
                HasClaudeUsRules = hasClaudeUsRules,
                HasClaudeUsDnsPolicy = hasClaudeUsDnsPolicy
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
    }
}
