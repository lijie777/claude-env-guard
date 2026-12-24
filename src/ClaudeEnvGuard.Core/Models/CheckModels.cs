using System;
using System.Collections.Generic;

namespace ClaudeEnvGuard.Core.Models
{
    public enum CheckStatus
    {
        Pending,
        Running,
        Ok,
        Info,
        Warn,
        Fail,
        Unknown
    }

    public enum CheckCategory
    {
        RedLine,
        IpAndEnv,
        Compatibility,
        OptionalDiagnostic,
        Official
    }

    public enum FixActionType
    {
        None,
        DisableSmartDns,
        SyncTimezone,
        RestoreBeijingTimezone,
        DisableIpv6,
        DisableSystemProxy,
        DisableChromeDoh,
        OpenClashVergeGuide,
        OpenChromeSettings
    }

    public sealed class CheckItemResult
    {
        public string Id { get; init; } = "";
        public string Title { get; init; } = "";
        public CheckCategory Category { get; init; }
        public CheckStatus Status { get; init; } = CheckStatus.Pending;
        private readonly string _summary = "";
        private readonly string _detail = "";
        public string Summary { get => _summary; init => _summary = DiagnosticText.Redact(value); }
        public string Detail { get => _detail; init => _detail = DiagnosticText.Redact(value); }
        public FixActionType FixAction { get; init; } = FixActionType.None;
        public string FixLabel { get; init; } = "";
        public string? FixPayload { get; init; }

        public static bool IsUnresolved(CheckCategory category, CheckStatus status) =>
            status is CheckStatus.Running or CheckStatus.Pending ||
            ((category == CheckCategory.RedLine || category == CheckCategory.Official) && status == CheckStatus.Unknown);
    }

    public sealed class EnvContext
    {
        public string? ExitIp { get; set; }
        public string? ExitIpv4 { get; set; }
        public string? CountryCode { get; set; }
        public string? CountryName { get; set; }
        public string? RegionCity { get; set; }
        public string? IanaTimezone { get; set; }
        public int? TargetUtcOffsetSeconds { get; set; }
        public int? ScamalyticsScore { get; set; }
        public string? ProxyCheckCountryCode { get; set; }
        public string? DnsShortSummary { get; set; }
        public bool? ClashIpv6 { get; set; }
        public bool? ClashDnsIpv6 { get; set; }
        public List<string> ActivePhysicalAdapters { get; } = new();
    }

    public sealed class CloudflareTraceData
    {
        public string Ip { get; init; } = "";
        public string Loc { get; init; } = "";
        public string Colo { get; init; } = "";
    }

    public sealed class IpApiData
    {
        public bool Success { get; init; }
        public string Country { get; init; } = "";
        public string CountryCode { get; init; } = "";
        public string RegionName { get; init; } = "";
        public string City { get; init; } = "";
        public string Timezone { get; init; } = "";
        public int? OffsetSeconds { get; init; }
        public string Isp { get; init; } = "";
        public string As { get; init; } = "";
        public bool? Mobile { get; init; }
        public bool? Proxy { get; init; }
        public bool? Hosting { get; init; }
        public CheckStatus ReputationStatus => Proxy == true ? CheckStatus.Fail
            : !Proxy.HasValue || !Hosting.HasValue || !Mobile.HasValue || CountryCode.Length != 2 ? CheckStatus.Unknown
            : Hosting == true ? CheckStatus.Info : CheckStatus.Ok;
    }

    public sealed class BashWsDnsEntry
    {
        public string Ip { get; init; } = "";
        public string Country { get; init; } = "";
        public string Org { get; init; } = "";
    }

    public sealed class DnsLeakAssessment
    {
        public CheckStatus Status { get; init; }
        public string Summary { get; init; } = "";
        public string Detail { get; init; } = "";
        public int TotalCount { get; init; }
        public int CnCount { get; init; }
        public string ShortSummary => Status switch
        {
            CheckStatus.Fail => $"DNS 泄露 ({CnCount} CN)",
            CheckStatus.Ok => $"DNS 未检出国内解析器 ({TotalCount} 条)",
            CheckStatus.Warn => "DNS 地区不一致",
            _ => "DNS 无法确认"
        };
    }

    public sealed class ChromeConfigSummary
    {
        public bool Found { get; init; }
        public string? DohMode { get; init; }
        public string? DohTemplates { get; init; }
        public string? AcceptLanguages { get; init; }
        public string? PrimaryLanguage { get; init; }
        public string? ProxyMode { get; init; }
        public bool ClaudeGeolocationAllowed { get; init; }
        public bool GlobalGeolocationAllowed { get; init; }
    }

    public sealed class IpLeakWebRtcReport
    {
        public List<string> WebRtcPublicIps { get; init; } = new();
        public List<string> WebRtcMdnsHosts { get; init; } = new();
        public List<string> DnsLines { get; init; } = new();
        public List<string> ChinaDnsLines { get; init; } = new();
        public bool Ipv6NotReachable { get; set; }
        public string? ExposedIpv6 { get; set; }
        public string? BrowserTimezone { get; set; }
        public List<string> BrowserLanguages { get; init; } = new();
    }

    public sealed class ClaudeCliConfigSummary
    {
        public bool SettingsFileFound { get; init; }
        public bool Invalid { get; init; }
        public string? SettingsBaseUrl { get; init; }
        public List<string> SettingsProxyEntries { get; init; } = new();
    }

    public sealed class ClashConfigAuditSummary
    {
        public bool Found { get; init; }
        public bool? GlobalIpv6 { get; init; }
        public bool? DnsEnable { get; init; }
        public string? DnsEnhancedMode { get; init; }
        public string? FakeIpFilterMode { get; init; }
        public bool? DnsIpv6 { get; init; }
        public bool? RespectRules { get; init; }
        public bool HasNameserver { get; init; }
        public bool UnsupportedList { get; init; }
        public bool HasAutoSelectDnsBinding { get; init; }
        public bool HasDomesticDefaultNameserver { get; init; }
        public List<string> ConflictingDnsSubdomains { get; init; } = new();
        public bool HasClaudeUsGroup { get; init; }
        public List<string> ClaudeUsNodes { get; init; } = new();
        public List<string> ClaudeUsPollutedNodes { get; init; } = new();
        public List<string> AutoTestGroups { get; init; } = new();
        public int ProvidersWithHealthCheckEnabled { get; init; }
        public bool HasClaudeUsRules { get; init; }
        public bool HasClaudeUsDnsPolicy { get; init; }
        public bool? SnifferEnable { get; init; }
        public bool? SnifferParsePureIp { get; init; }
        public bool HasAnthropicIpCidr { get; init; }
        public List<string> MissingAnthropicIpCidrs { get; init; } = new();
        public bool HasClaudeProcessRule { get; init; }
        public bool HasClaudeProcessRegex { get; init; }
        public bool LoopbackDirectBeforeProcessRule { get; init; } = true;
        public bool PrivateDirectBeforeProcessRule { get; init; } = true;
        public List<string> MissingAuxRuleDomains { get; init; } = new();
        public List<string> MissingAuxDnsDomains { get; init; } = new();
        public bool HasChatGptRules { get; init; }
        public bool HasCodexProcessRule { get; init; }
    }

    public sealed class ProxyCheckData
    {
        public bool Success { get; init; }
        public string Status { get; init; } = "";
        public string Message { get; init; } = "";
        public bool? Proxy { get; init; }
        public bool? Vpn { get; init; }
        public string Type { get; init; } = "";
        public int? Risk { get; init; }
        public int? DeviceAddress { get; init; }
        public int? DeviceSubnet { get; init; }
        public string? OperatorName { get; init; }
        public string? Asn { get; init; }
        public string? Range { get; init; }
        public string? Provider { get; init; }
        public string? CountryCode { get; init; }
    }

    public sealed class EgressSnapshot
    {
        public string ExitIp { get; set; } = "";
        public string CountryCode { get; set; } = "";
        public string RegionCity { get; set; } = "";
        public DateTime RecordedAtUtc { get; set; }
    }
}
