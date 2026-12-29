using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Security.Principal;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using ClaudeEnvGuard.Core.Models;
using ClaudeEnvGuard.Core.Parsers;

namespace ClaudeEnvGuard.Core.Checks
{
    internal sealed class ProbeSkippedException : Exception
    {
        internal ProbeSkippedException(string host) : base($"无法确认 {host} 走 Claude-US，已跳过检测") { }

        internal CheckItemResult Result(IEnvCheck check) => new()
        {
            Id = check.Id, Title = check.Title, Category = check.Category,
            Status = check.Category == CheckCategory.RedLine ? CheckStatus.Unknown : CheckStatus.Info,
            Summary = Message,
            Detail = EnvParsers.FormatEvidence("Mihomo 运行时分流规则", Message, "未向该目标发送请求，不改用直连或其他组。")
        };
    }

    internal sealed class ProbeRouteHandler : DelegatingHandler
    {
        private readonly Func<CancellationToken, Task<ProbeRoutes>> _read;

        internal ProbeRouteHandler(HttpMessageHandler transport, Func<CancellationToken, Task<ProbeRoutes>> read)
            : base(transport) => _read = read;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            var uri = request.RequestUri!;
            var routes = await _read(token).ConfigureAwait(false);
            if (!routes.Allows(uri.IdnHost, uri.Port)) throw new ProbeSkippedException(uri.IdnHost);
            return await base.SendAsync(request, token).ConfigureAwait(false);
        }
    }

    // Read the running Verge core, never change its mode, selection or configuration.
    internal sealed class ProbeRoutes
    {
        private const string Group = "Claude-US";
        private readonly List<(string Type, string Value, string Target)> _rules = new();
        private readonly List<(string Key, bool Bound)> _dns = new();
        private bool _udp;

        internal static async Task<ProbeRoutes> ReadAsync(CancellationToken token)
        {
            try
            {
                token.ThrowIfCancellationRequested();
                var pipe = Directory.GetFiles(@"\\.\pipe\", "verge-mihomo-production-*").Single();
                using var handler = SharedHttp.CreateHandler();
                handler.ConnectCallback = async (_, ct) =>
                {
                    var stream = new NamedPipeClientStream(".", Path.GetFileName(pipe), PipeDirection.InOut,
                        PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
                    try
                    {
                        await stream.ConnectAsync(1000, ct).ConfigureAwait(false);
                        return stream;
                    }
                    catch { stream.Dispose(); throw; }
                };
                using var api = new HttpClient(handler) { BaseAddress = new Uri("http://localhost/"), Timeout = TimeSpan.FromSeconds(2) };
                var config = await api.GetStringAsync("configs", token).ConfigureAwait(false);
                var group = await api.GetStringAsync("proxies/" + Group, token).ConfigureAwait(false);
                var rules = await api.GetStringAsync("rules", token).ConfigureAwait(false);
                using var doc = JsonDocument.Parse(config);
                var device = doc.RootElement.GetProperty("tun").GetProperty("device").GetString();
                if (!NetworkInterface.GetAllNetworkInterfaces().Any(n => n.Name == device && n.OperationalStatus == OperationalStatus.Up))
                    return new ProbeRoutes();

                // /rules omits no-resolve. Require the corresponding generated rule before skipping an IP test.
                return Parse(config, group, rules, File.ReadAllLines(AppSettings.Load().ClashConfigPath));
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
            catch (Exception) { return new ProbeRoutes(); }
        }

        internal static ProbeRoutes Parse(string config, string group, string rules, string[] yaml)
        {
            var result = new ProbeRoutes();
            using var cfg = JsonDocument.Parse(config);
            using var proxy = JsonDocument.Parse(group);
            using var list = JsonDocument.Parse(rules);
            var tun = cfg.RootElement.GetProperty("tun");
            var selected = proxy.RootElement.GetProperty("now").GetString();
            if (cfg.RootElement.GetProperty("mode").GetString() != "rule" ||
                !tun.GetProperty("enable").GetBoolean() || !tun.GetProperty("auto-route").GetBoolean() ||
                !tun.GetProperty("strict-route").GetBoolean() ||
                !tun.GetProperty("dns-hijack").EnumerateArray().Any(x => x.GetString() == "any:53") ||
                proxy.RootElement.GetProperty("name").GetString() != Group || string.IsNullOrWhiteSpace(selected) ||
                selected is "DIRECT" or "REJECT" or "REJECT-DROP" or "PASS") return result;

            var dns = yaml.SkipWhile(s => s != "dns:").Skip(1)
                .TakeWhile(s => s.StartsWith(" ")).ToArray();
            if (!dns.Contains("  enable: true") || !dns.Contains("  enhanced-mode: fake-ip") ||
                !dns.Contains("  respect-rules: true")) return result;
            foreach (var line in dns.SkipWhile(s => s != "  nameserver-policy:").Skip(1).TakeWhile(s => s.StartsWith("    ")))
            {
                int split = line.IndexOf(": ", StringComparison.Ordinal);
                var key = (split < 0 ? line.TrimEnd(':') : line.Substring(0, split)).Trim().Trim('\'', '"');
                var server = split < 0 ? "" : line.Substring(split + 2).Trim().Trim('\'', '"');
                var bound = Uri.TryCreate(server, UriKind.Absolute, out var uri) && uri.Scheme == "https" && uri.Fragment == "#" + Group;
                foreach (var name in key.Split(',')) result._dns.Add((name.Trim(), bound));
            }
            var yamlRules = yaml.SkipWhile(s => s.TrimEnd() != "rules:").Skip(1)
                .Select(s => s.TrimStart()).TakeWhile(s => s.StartsWith("- "))
                .Select(s => s.Substring(2).Trim().Trim('\'', '"')).ToArray();
            result._udp = proxy.RootElement.GetProperty("udp").GetBoolean();
            int index = -1;
            foreach (var rule in list.RootElement.GetProperty("rules").EnumerateArray())
            {
                index++;
                if (rule.TryGetProperty("extra", out var extra) && extra.TryGetProperty("disabled", out var off) && off.GetBoolean())
                    continue;
                var type = rule.GetProperty("type").GetString()!;
                var value = rule.GetProperty("payload").GetString()!;
                var target = rule.GetProperty("proxy").GetString()!;
                if (type == "IPCIDR" && index < yamlRules.Length &&
                    yamlRules[index] == $"IP-CIDR{(value.Contains(':') ? "6" : "")},{value},{target},no-resolve") continue;
                result._rules.Add((type, value, target));
                if (type == "Match") break;
            }
            return result;
        }

        internal bool AllowsDns(string host)
        {
            bool found = false;
            foreach (var (key, bound) in _dns)
            {
                if (key.Equals(host, StringComparison.OrdinalIgnoreCase) ||
                    (key.StartsWith("+.") && key.Substring(2).Equals(host, StringComparison.OrdinalIgnoreCase)) ||
                    ((key.StartsWith("+.") || key.StartsWith("*.")) &&
                        host.EndsWith(key.Substring(1), StringComparison.OrdinalIgnoreCase)))
                {
                    if (!bound) return false;
                    found = true;
                }
            }
            return found;
        }

        // A browser can contact origins other than the initial page, including arbitrary STUN servers.
        internal bool CoversBrowser(string? process)
        {
            if (!_udp || !AllowsDns("ipleak.net")) return false;
            foreach (var (type, value, target) in _rules)
            {
                if (type == "Match" || (type == "ProcessName" && value.Equals(process, StringComparison.OrdinalIgnoreCase)))
                    return target == Group;
                if (target != Group) return false;
            }
            return false;
        }

        // Only accept a positive domain or port match. Unknown earlier rules may override it.
        internal bool Allows(string host, int port, bool udp = false)
        {
            if (!AllowsDns(host) || (udp && !_udp)) return false;
            using var current = Process.GetCurrentProcess();
            var process = current.ProcessName + ".exe";
            foreach (var (type, value, target) in _rules)
            {
                switch (type)
                {
                    case "Domain":
                        if (!host.Equals(value, StringComparison.OrdinalIgnoreCase)) continue;
                        break;
                    case "DomainSuffix":
                        if (!host.Equals(value, StringComparison.OrdinalIgnoreCase) &&
                            !host.EndsWith("." + value, StringComparison.OrdinalIgnoreCase)) continue;
                        break;
                    case "DomainKeyword":
                        if (!host.Contains(value, StringComparison.OrdinalIgnoreCase)) continue;
                        break;
                    case "DstPort":
                        if (!int.TryParse(value, out var number)) return false;
                        if (number != port) continue;
                        break;
                    case "ProcessName":
                        if (target == Group || !process.Equals(value, StringComparison.OrdinalIgnoreCase)) continue;
                        return false;
                    case "ProcessNameRegex":
                        if (target == Group) continue;
                        try
                        {
                            if (!Regex.IsMatch(process, value, RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(50))) continue;
                        }
                        catch (ArgumentException) { }
                        catch (RegexMatchTimeoutException) { }
                        return false;
                    default: return false;
                }
                return target == Group;
            }
            return false;
        }
    }
}
