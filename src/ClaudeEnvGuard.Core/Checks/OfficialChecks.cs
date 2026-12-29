using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using ClaudeEnvGuard.Core.Models;
using ClaudeEnvGuard.Core.Parsers;

namespace ClaudeEnvGuard.Core.Checks
{
    public sealed record OfficialResults(string? WebIp, IReadOnlyList<CheckItemResult> Items);

    internal sealed class OfficialChecks
    {
        private const string TraceUrl = "https://claude.ai/cdn-cgi/trace";
        private const string ApiUrl = "https://api.anthropic.com/v1/messages";
        private static readonly HttpClient Client = SharedHttp.CreateClient();
        private readonly HttpClient _client;
        public OfficialChecks(HttpClient? client = null) => _client = client ?? Client;

        private static CheckItemResult Item(string id, CheckStatus status, string summary, string observed, string basis) => new()
        {
            Id = id,
            Title = id switch
            {
                "cloudflare_trace" => "Claude 网页出口与接入地区",
                "anthropic_api" => "Anthropic API 连通性",
                _ => "Claude 多连接出口稳定性"
            },
            Category = CheckCategory.Official,
            Status = status,
            Summary = summary,
            Detail = EnvParsers.FormatEvidence(id == "anthropic_api" ? ApiUrl : TraceUrl, observed, basis)
        };

        internal static IEnumerable<CheckItemResult> Placeholders()
        {
            foreach (var id in new[] { "cloudflare_trace", "anthropic_api", "egress_pool_stability" })
                yield return Item(id, CheckStatus.Info, "本轮未检测，点击「Claude 官方检测」运行",
                    "尚未请求官方服务", "仅手动执行，不使用账号认证。");
        }

        public async Task<OfficialResults> RunAsync(CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            var apiTask = CheckApiAsync(token);
            var traces = new List<CloudflareTraceData>();
            var evidence = new List<string>();
            for (var i = 1; i <= 3; i++)
            {
                if (i > 1) await Task.Delay(180, token).ConfigureAwait(false);
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(TimeSpan.FromSeconds(5));
                try
                {
                    using var req = new HttpRequestMessage(HttpMethod.Get, TraceUrl);
                    req.Headers.ConnectionClose = true;
                    req.Headers.TryAddWithoutValidation("Cache-Control", "no-cache");
                    using var resp = await _client.SendAsync(req, timeout.Token).ConfigureAwait(false);
                    if (!resp.IsSuccessStatusCode)
                    {
                        evidence.Add($"第 {i} 次 HTTP {(int)resp.StatusCode}");
                        continue;
                    }
                    var trace = EnvParsers.ParseCloudflareTrace(await resp.Content.ReadAsStringAsync(timeout.Token).ConfigureAwait(false));
                    if (!IPAddress.TryParse(trace.Ip, out var ip) || !Regex.IsMatch(trace.Loc, "^[A-Za-z]{2}$"))
                    {
                        evidence.Add($"第 {i} 次 IP 或地区码无效");
                        continue;
                    }
                    traces.Add(new CloudflareTraceData { Ip = ip.ToString(), Loc = trace.Loc, Colo = trace.Colo });
                    evidence.Add($"第 {i} 次 IP={ip} · loc={trace.Loc} · colo={trace.Colo}");
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
                catch (ProbeSkippedException ex)
                {
                    var apiResult = await apiTask.ConfigureAwait(false);
                    var status = traces.Any(t => EnvParsers.IsUnsupportedRegion(t.Loc)) ? CheckStatus.Fail : CheckStatus.Unknown;
                    return new OfficialResults(null, new[] {
                        Item("cloudflare_trace", status, ex.Message, string.Join("\n", evidence), "未完成全部网页出口采样。"),
                        apiResult,
                        Item("egress_pool_stability", CheckStatus.Unknown, ex.Message, "样本不足", "无法确认出口稳定性。")
                    });
                }
                catch (Exception ex) when (ex is HttpRequestException || ex is OperationCanceledException)
                {
                    evidence.Add($"第 {i} 次 {ex.GetType().Name}");
                }
            }

            var api = await apiTask.ConfigureAwait(false);
            token.ThrowIfCancellationRequested();
            var first = traces.FirstOrDefault();
            var restricted = traces.FirstOrDefault(t => EnvParsers.IsUnsupportedRegion(t.Loc));
            var region = Item("cloudflare_trace", first == null || restricted != null ? CheckStatus.Fail : CheckStatus.Ok,
                first == null ? "未取得有效的 Claude 网页出口" : restricted != null
                    ? $"有样本命中受限地区 {restricted.Loc}" : $"首个有效样本 {first.Ip} · {first.Loc} · {first.Colo}",
                string.Join("\n", evidence), "只反映本次 claude.ai 请求，不能推断 API 出口或账号状态。");
            var stability = EnvParsers.EvaluateEgressStability(traces.Select(t => t.Ip).ToArray());
            var pool = traces.Count < 3 && stability.Status != CheckStatus.Fail
                ? Item("egress_pool_stability", CheckStatus.Unknown, $"有效样本不足（{traces.Count}/3），请重新检测",
                    string.Join("\n", evidence), "需要 3 次有效响应才能确认本次出口稳定。")
                : new CheckItemResult
                {
                    Id = "egress_pool_stability", Title = "Claude 多连接出口稳定性", Category = CheckCategory.Official,
                    Status = stability.Status, Summary = stability.Summary, Detail = stability.Detail
                };
            return new OfficialResults(first?.Ip, new[] { region, api, pool });
        }

        private async Task<CheckItemResult> CheckApiAsync(CancellationToken token)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(8));
            try
            {
                var sw = Stopwatch.StartNew();
                using var req = new HttpRequestMessage(HttpMethod.Get, ApiUrl);
                using var resp = await _client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
                var code = (int)resp.StatusCode;
                var type = resp.Content.Headers.ContentType?.MediaType;
                var mitigated = resp.Headers.Contains("cf-mitigated");
                string? ray = resp.Headers.TryGetValues("CF-RAY", out var rays) ? rays.FirstOrDefault() : null;
                var (status, summary) = EnvParsers.EvaluateAnthropicApiResponse(code, type, mitigated, ray, sw.ElapsedMilliseconds);
                return Item("anthropic_api", status == CheckStatus.Warn ? CheckStatus.Unknown : status, summary,
                    $"HTTP {code} · Content-Type={type ?? "未知"} · cf-mitigated={mitigated} · 耗时 {sw.ElapsedMilliseconds} ms",
                    "未认证 GET 仅检查端点响应。非预期响应需复测，不代表账号状态，也不能确认 API 出口 IP。");
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
            catch (ProbeSkippedException ex)
            {
                return Item("anthropic_api", CheckStatus.Unknown, ex.Message, "未发送 API 请求", "无法确认检测线路。");
            }
            catch (Exception ex) when (ex is HttpRequestException || ex is OperationCanceledException)
            {
                return Item("anthropic_api", CheckStatus.Fail, "无法连接 Anthropic API", ex.GetType().Name, "未收到 API 响应，请复测。");
            }
        }
    }
}
