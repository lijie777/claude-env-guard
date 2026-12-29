using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using ClaudeEnvGuard.Core.Checks;
using ClaudeEnvGuard.Core.Fixes;
using ClaudeEnvGuard.Core.Models;
using ClaudeEnvGuard.Core.Services;
using ClaudeEnvGuard.Core.Parsers;

[assembly: InternalsVisibleTo("ClaudeEnvGuard.Tests")]

namespace ClaudeEnvGuard.ViewModels
{
    public sealed class MainViewModel : INotifyPropertyChanged
    {
        private readonly AppSettings _settings;
        private readonly EnvCheckOrchestrator _orchestrator;
        private readonly DeepWebRtcCheck _deepWebRtcCheck;
        private readonly Func<Action<CheckItemResult>, CancellationToken, Task<EnvContext>> _runQuick;
        private readonly Func<CancellationToken, Task<OfficialResults>> _runOfficial;
        private readonly Func<EnvContext, CancellationToken, Task<CheckItemResult>> _runDeep;
        private readonly Func<EnvContext, CancellationToken, Task<CheckItemResult>> _runUdp;
        private readonly Func<FixActionType, string?, Task<FixOutcome>> _executeFix;
        private readonly Dictionary<string, CheckItemViewModel> _itemMap = new();
        private CancellationTokenSource? _quickCts;
        private CancellationTokenSource? _deepCts;
        private EnvContext? _lastContext;

        private bool _isQuickRunning;
        private bool _isDeepRunning;
        private bool _isOfficialRunning;
        private string _pillOfficial = "Claude 网页出口：未检测";
        private bool _isFixing;
        private bool _hasCompletedQuickCheck;
        private int _lastFailCount;
        private int _lastWarnCount;
        private int _unresolvedRedLines;
        private string _bannerTitle = "准备就绪，正在启动快速体检...";
        private string _bannerSubTitle = "检测 TUN、DNS 泄露、IPv6、第三方出口与时区一致性";
        private Brush _bannerAccent = Freeze("#3B82F6");
        private string _pillIp = "第三方出口：检测中...";
        private string _pillScam = "欺诈分：--";
        private string _pillDns = "DNS：--";
        private string _footerMeta = "尚未完成检测";
        private string _toastMessage = "";

        public ObservableCollection<CheckItemViewModel> RedLineItems { get; } = new();
        public ObservableCollection<CheckItemViewModel> IpAndEnvItems { get; } = new();
        public ObservableCollection<CheckItemViewModel> CompatItems { get; } = new();
        public ObservableCollection<CheckItemViewModel> OfficialItems { get; } = new();
        public CheckItemViewModel BrowserItem => _itemMap["deep_webrtc"];
        public ObservableCollection<CheckItemViewModel> OptionalItems { get; } = new();

        public AsyncRelayCommand RunQuickCommand { get; }
        public AsyncRelayCommand RunOfficialCommand { get; }
        public AsyncRelayCommand RunDeepWebRtcCommand { get; }
        public AsyncRelayCommand RunUdpCommand { get; }
        public AsyncRelayCommand FixItemCommand { get; }
        public AsyncRelayCommand RestoreBeijingTzCommand { get; }
        public RelayCommand CopyReportCommand { get; }
        public RelayCommand OpenClashCommand { get; }
        public AsyncRelayCommand OpenIpLeakCommand { get; }
        public RelayCommand ToggleExpandCommand { get; }
        public RelayCommand LaunchClaudeWebCommand { get; }
        public RelayCommand LaunchClaudeCliCommand { get; }

        public bool IsAdmin { get; } = FixExecutor.IsRunningAsAdministrator();
        public string AdminBadgeText => IsAdmin ? "管理员模式" : "标准权限（修复时按需提权）";

        public MainViewModel() : this(null, null, null) { }

        internal MainViewModel(
            Func<Action<CheckItemResult>, CancellationToken, Task<EnvContext>>? runQuick,
            Func<EnvContext, CancellationToken, Task<CheckItemResult>>? runDeep,
            Func<FixActionType, string?, Task<FixOutcome>>? executeFix,
            Func<EnvContext, CancellationToken, Task<CheckItemResult>>? runUdp = null,
            Func<CancellationToken, Task<OfficialResults>>? runOfficial = null)
        {
            _settings = AppSettings.Load();
            _orchestrator = new EnvCheckOrchestrator(_settings);
            _deepWebRtcCheck = new DeepWebRtcCheck();
            _runQuick = runQuick ?? _orchestrator.RunQuickChecksAsync;
            _runOfficial = runOfficial ?? _orchestrator.RunOfficialAsync;
            _runDeep = runDeep ?? _deepWebRtcCheck.RunAsync;
            _runUdp = runUdp ?? _orchestrator.RunUdpAsync;
            _executeFix = executeFix ?? FixExecutor.ExecuteAsync;

            foreach (var item in _orchestrator.CreateInitialPlaceholders())
            {
                var vm = new CheckItemViewModel(item);
                _itemMap[item.Id] = vm;
                if (item.Id == "deep_webrtc") continue;
                switch (item.Category)
                {
                    case CheckCategory.RedLine: RedLineItems.Add(vm); break;
                    case CheckCategory.IpAndEnv: IpAndEnvItems.Add(vm); break;
                    case CheckCategory.Official: OfficialItems.Add(vm); break;
                    case CheckCategory.OptionalDiagnostic: OptionalItems.Add(vm); break;
                    default: CompatItems.Add(vm); break;
                }
            }

            RunQuickCommand = new AsyncRelayCommand(_ => RunQuickAsync(), _ => !IsBusy, ex => ToastMessage = $"快速体检异常：{ex.Message}");
            RunOfficialCommand = new AsyncRelayCommand(_ => RunOfficialAsync(), _ => CanRunOfficial);
            RunDeepWebRtcCommand = new AsyncRelayCommand(_ => RunDeepWebRtcAsync(), _ => CanRunDeep, ex => ToastMessage = $"深度检测异常：{ex.Message}");
            RunUdpCommand = new AsyncRelayCommand(_ => RunUdpAsync(), _ => CanRunUdp);
            FixItemCommand = new AsyncRelayCommand(p => RunFixAsync(p as CheckItemViewModel), _ => !IsBusy, ex => ToastMessage = $"修复执行异常：{ex.Message}");
            RestoreBeijingTzCommand = new AsyncRelayCommand(_ => RunRestoreBeijingTzAsync(), _ => !IsBusy, ex => ToastMessage = $"恢复时区异常：{ex.Message}");
            CopyReportCommand = new RelayCommand(_ => CopyReport(), _ => !IsBusy && _hasCompletedQuickCheck);
            OpenClashCommand = new RelayCommand(_ =>
            {
                var res = FixExecutor.OpenClashVerge();
                ToastMessage = res.Message;
            });
            OpenIpLeakCommand = new AsyncRelayCommand(async _ =>
            {
                if (await DeepWebRtcCheck.CanOpenDefaultBrowserAsync()) OpenUrl("https://ipleak.net");
                else ToastMessage = "无法确认默认浏览器的检测请求均走 Claude-US，已跳过打开 ipleak.net";
            });
            ToggleExpandCommand = new RelayCommand(p =>
            {
                if (p is CheckItemViewModel vm && vm.HasDetail)
                    vm.IsExpanded = !vm.IsExpanded;
            });
            LaunchClaudeWebCommand = new RelayCommand(_ =>
            {
                var res = FixExecutor.LaunchClaudeWeb();
                ToastMessage = res.Message;
            }, _ => IsSafeToLaunchClaude);
            LaunchClaudeCliCommand = new RelayCommand(_ =>
            {
                var res = FixExecutor.LaunchClaudeCodeCli(_settings.ClaudeWorkDir);
                ToastMessage = res.Message;
            }, _ => IsSafeToLaunchClaude);
        }

        public bool IsQuickRunning
        {
            get => _isQuickRunning;
            private set
            {
                _isQuickRunning = value;
                OnPropertyChanged();
                NotifyBusyChanged();
            }
        }

        public bool IsDeepRunning
        {
            get => _isDeepRunning;
            private set
            {
                _isDeepRunning = value;
                OnPropertyChanged();
                NotifyBusyChanged();
            }
        }

        public bool IsFixing
        {
            get => _isFixing;
            private set
            {
                _isFixing = value;
                OnPropertyChanged();
                NotifyBusyChanged();
            }
        }

        public bool IsBusy => IsQuickRunning || IsDeepRunning || _isOfficialRunning || IsFixing;
        private bool CanRunOfficial => !IsBusy && _hasCompletedQuickCheck && _quickCts != null;
        private bool CanRunUdp => !IsBusy && _hasCompletedQuickCheck && _lastContext != null &&
            _quickCts != null && _itemMap["udp_relay"].Status != CheckStatus.Running;
        private bool CanRunDeep => !IsBusy && _hasCompletedQuickCheck && !string.IsNullOrWhiteSpace(_lastContext?.ExitIp);
        public bool IsSafeToLaunchClaude => _hasCompletedQuickCheck && !IsBusy && _lastFailCount == 0 && _unresolvedRedLines == 0;
        public string LaunchGateHint => IsBusy ? "检测或修复中，暂时锁定启动按钮"
            : !_hasCompletedQuickCheck ? "等待快速体检完成"
            : _lastFailCount > 0 ? $"有 {_lastFailCount} 项高风险，请处理后复测"
            : _unresolvedRedLines > 0 ? $"有 {_unresolvedRedLines} 项红线检测未确认，请复测"
            : OfficialItems.All(i => i.Status == CheckStatus.Info) ? "官方连通性尚未验证，可按需检测或直接启动"
            : _lastWarnCount > 0 ? $"未发现阻断项，仍有 {_lastWarnCount} 项提示或未确认结果"
            : "本轮已执行的检查未发现阻断项";

        private void NotifyBusyChanged()
        {
            OnPropertyChanged(nameof(IsBusy));
            RunQuickCommand.RaiseCanExecuteChanged();
            RunOfficialCommand.RaiseCanExecuteChanged();
            RunDeepWebRtcCommand.RaiseCanExecuteChanged();
            RunUdpCommand.RaiseCanExecuteChanged();
            FixItemCommand.RaiseCanExecuteChanged();
            RestoreBeijingTzCommand.RaiseCanExecuteChanged();
            CopyReportCommand.RaiseCanExecuteChanged();
            NotifyLaunchStateChanged();
        }

        private void NotifyLaunchStateChanged()
        {
            OnPropertyChanged(nameof(IsSafeToLaunchClaude));
            OnPropertyChanged(nameof(LaunchGateHint));
            LaunchClaudeWebCommand.RaiseCanExecuteChanged();
            LaunchClaudeCliCommand.RaiseCanExecuteChanged();
        }

        public string BannerTitle { get => _bannerTitle; private set { _bannerTitle = value; OnPropertyChanged(); } }
        public string BannerSubTitle { get => _bannerSubTitle; private set { _bannerSubTitle = value; OnPropertyChanged(); } }
        public Brush BannerAccent { get => _bannerAccent; private set { _bannerAccent = value; OnPropertyChanged(); } }
        public string PillOfficial { get => _pillOfficial; private set { _pillOfficial = value; OnPropertyChanged(); } }
        public string PillIp { get => _pillIp; private set { _pillIp = value; OnPropertyChanged(); } }
        public string PillScam { get => _pillScam; private set { _pillScam = value; OnPropertyChanged(); } }
        public string PillDns { get => _pillDns; private set { _pillDns = value; OnPropertyChanged(); } }
        public string FooterMeta { get => _footerMeta; private set { _footerMeta = value; OnPropertyChanged(); } }
        public string ToastMessage
        {
            get => _toastMessage;
            set { _toastMessage = value; OnPropertyChanged(); OnPropertyChanged(nameof(HasToast)); }
        }
        public bool HasToast => !string.IsNullOrWhiteSpace(_toastMessage);

        public async Task RunQuickAsync()
        {
            if (IsBusy) return;
            _quickCts?.Cancel();
            _quickCts?.Dispose();
            _quickCts = new CancellationTokenSource();
            var ct = _quickCts.Token;

            IsQuickRunning = true;
            _hasCompletedQuickCheck = false;
            _lastContext = null;
            var previousDeep = _itemMap["deep_webrtc"].Status;
            foreach (var item in _orchestrator.CreateInitialPlaceholders())
            {
                // A quick scan cannot clear an unresolved browser finding.
                var requireDeep = item.Id == "deep_webrtc" && (previousDeep == CheckStatus.Fail || previousDeep == CheckStatus.Unknown);
                var vm = _itemMap[item.Id];
                if (item.Category == CheckCategory.Official && (vm.Status == CheckStatus.Fail || vm.Status == CheckStatus.Unknown))
                    vm.Apply(OfficialUnknown(vm, "上次官方检测异常，请重新运行「Claude 官方检测」"));
                else
                    vm.Apply(requireDeep ? _deepWebRtcCheck.Inconclusive("上次浏览器检测未通过，请重新运行深度检测") : item);
            }
            ToastMessage = "";
            BannerTitle = "正在并发体检当前网络与环境...";
            BannerSubTitle = "各项完成后将实时刷新（预计 5～10 秒）";
            BannerAccent = Freeze("#6366F1");
            PillIp = "第三方出口：检测中...";
            PillOfficial = "Claude 网页出口：未检测";
            PillScam = "欺诈分：--";
            PillDns = "DNS：探测中...";

            var sw = Stopwatch.StartNew();
            try
            {
                var ctx = await _runQuick(result =>
                {
                    var dispatcher = Application.Current?.Dispatcher;
                    void Apply()
                    {
                        if (!ct.IsCancellationRequested && _itemMap.TryGetValue(result.Id, out var vm))
                            vm.Apply(result);
                    }
                    if (dispatcher == null || dispatcher.CheckAccess()) Apply();
                    else if (!dispatcher.HasShutdownStarted) dispatcher.Invoke(Apply);
                }, ct);

                ct.ThrowIfCancellationRequested();
                _lastContext = ctx;
                _hasCompletedQuickCheck = true;
                sw.Stop();
                RefreshSummaryBanner(ctx, sw.Elapsed);
            }
            catch (OperationCanceledException)
            {
                BannerTitle = "快速体检已取消，尚未确认当前环境";
            }
            finally
            {
                IsQuickRunning = false;
            }
        }

        private static CheckItemResult OfficialUnknown(CheckItemViewModel vm, string reason) => new()
        {
            Id = vm.Id, Title = vm.Title, Category = vm.Category, Status = CheckStatus.Unknown,
            Summary = reason, Detail = EnvParsers.FormatEvidence(vm.Title, "本轮未取得有效结果", "请重新执行官方检测，快速体检不能解除该限制。")
        };

        internal async Task RunOfficialAsync()
        {
            if (!CanRunOfficial) return;
            var token = _quickCts!.Token;
            _isOfficialRunning = true;
            NotifyBusyChanged();
            PillOfficial = "Claude 网页出口：检测中…";
            BannerTitle = "正在检测 Claude 官方连通性";
            BannerSubTitle = "3 次网页出口采样和 1 次 API 探测，不附加账号凭据";
            ToastMessage = "";
            foreach (var item in OfficialItems)
                item.Apply(new CheckItemResult { Status = CheckStatus.Running, Summary = "检测中…" });

            try
            {
                var result = await _runOfficial(token);
                token.ThrowIfCancellationRequested();
                foreach (var vm in OfficialItems)
                    vm.Apply(result.Items.Single(x => x.Id == vm.Id));
                PillOfficial = $"Claude 网页出口：{result.WebIp ?? "未获取"}";
            }
            catch (Exception ex)
            {
                foreach (var vm in OfficialItems)
                    vm.Apply(OfficialUnknown(vm, ex is OperationCanceledException ? "官方检测已取消" : "官方检测未完成"));
                PillOfficial = "Claude 网页出口：未获取";
            }
            finally
            {
                _isOfficialRunning = false;
                RefreshSummaryBanner(_lastContext, null);
                NotifyBusyChanged();
            }
        }

        internal async Task RunUdpAsync()
        {
            if (!CanRunUdp) return;

            // The quick scan owns this baseline. Its next run cancels any outstanding UDP probe.
            var token = _quickCts!.Token;
            var item = _itemMap["udp_relay"];
            item.Apply(new CheckItemResult
            {
                Id = item.Id, Title = item.Title, Category = item.Category,
                Status = CheckStatus.Running, Summary = "正在探测 UDP STUN，不影响启动…",
                Detail = EnvParsers.FormatEvidence("Cloudflare / Google STUN", "检测中", "等待 STUN 响应。")
            });
            CheckItemResult result;
            try
            {
                result = await _runUdp(_lastContext!, token);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { return; }
            catch (Exception ex)
            {
                result = new CheckItemResult
                {
                    Id = item.Id, Title = item.Title, Category = item.Category,
                    Status = CheckStatus.Unknown, Summary = "UDP 诊断未完成，可重新检测",
                    Detail = EnvParsers.FormatEvidence("Cloudflare / Google STUN", ex.GetType().Name, "无法核实 UDP 出口。")
                };
            }
            if (!token.IsCancellationRequested) item.Apply(result);
        }

        internal async Task RunDeepWebRtcAsync()
        {
            if (!CanRunDeep) return;
            _deepCts?.Cancel();
            _deepCts?.Dispose();
            _deepCts = new CancellationTokenSource();
            var ct = _deepCts.Token;

            IsDeepRunning = true;
            ToastMessage = "正在核对 Claude-US 分流，确认后再启动浏览器检测...";

            var deepVm = _itemMap["deep_webrtc"];
            var hadBlock = deepVm.Status is CheckStatus.Fail or CheckStatus.Unknown;
            deepVm.Apply(new CheckItemResult
            {
                Id = deepVm.Id, Title = deepVm.Title, Category = deepVm.Category,
                Status = CheckStatus.Running, Summary = "正在探测 WebRTC 与浏览器 DNS...",
                Detail = EnvParsers.FormatEvidence("ipleak.net", "检测中", "等待浏览器结果。")
            });
            BannerTitle = "浏览器深度检测中";
            BannerSubTitle = "等待本轮浏览器检测完成";
            try
            {
                CheckItemResult result;
                try
                {
                    result = await _runDeep(_lastContext!, ct);
                }
                catch (OperationCanceledException)
                {
                    result = _deepWebRtcCheck.Inconclusive("深度检测超时或已取消");
                }
                catch (Exception ex)
                {
                    result = _deepWebRtcCheck.Inconclusive($"深度检测异常（{ex.GetType().Name}）");
                }
                if (hadBlock && result.Status == CheckStatus.Info)
                    result = _deepWebRtcCheck.Inconclusive(result.Summary + "，上次异常仍需复测");
                deepVm.Apply(result);
                RefreshSummaryBanner(_lastContext, null);
                ToastMessage = $"浏览器深度检测：{result.Summary}";
            }
            finally
            {
                IsDeepRunning = false;
            }
        }

        private async Task RunFixAsync(CheckItemViewModel? item)
        {
            if (IsBusy || item == null || !item.CanFix) return;

            if (item.FixAction == FixActionType.DisableIpv6)
            {
                var confirm = MessageBox.Show(
                    "关闭当前匹配的活跃物理网卡 IPv6 绑定将影响 IPv6 连接，但可能影响国内校园网、NAS 远程直连或 PT 下载。\n\n确认现在关闭吗？（随时可在网卡属性重新勾选恢复）",
                    "确认关闭物理网卡 IPv6",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Warning);
                if (confirm != MessageBoxResult.Yes) return;
            }

            await ExecuteFixAsync(item.FixAction, item.FixPayload, item.FixLabel);
        }

        private Task RunRestoreBeijingTzAsync() =>
            ExecuteFixAsync(FixActionType.RestoreBeijingTimezone, null, "恢复北京时间");

        internal async Task ExecuteFixAsync(FixActionType action, string? payload, string label)
        {
            if (IsBusy) return;
            IsFixing = true;
            FixOutcome outcome;
            try
            {
                ToastMessage = $"正在执行：{label}...";
                outcome = await _executeFix(action, payload);
                if (outcome.ShouldRecheck) _hasCompletedQuickCheck = false;
            }
            finally
            {
                IsFixing = false;
            }

            if (outcome.ShouldRecheck) await RunQuickAsync();
            ToastMessage = outcome.Message;
        }

        private void RefreshSummaryBanner(EnvContext? ctx, TimeSpan? elapsed)
        {
            var all = _itemMap.Values.Where(x => x.Category != CheckCategory.OptionalDiagnostic).ToList();
            var fails = all.Count(x => x.Status == CheckStatus.Fail);
            _unresolvedRedLines = all.Count(x => CheckItemResult.IsUnresolved(x.Category, x.Status));
            var warns = all.Count(x => x.Status == CheckStatus.Warn
                || (x.Status == CheckStatus.Unknown && !CheckItemResult.IsUnresolved(x.Category, x.Status)));
            _lastFailCount = fails;
            _lastWarnCount = warns;
            NotifyLaunchStateChanged();

            if (fails > 0)
            {
                BannerTitle = $"发现 {fails} 项高风险红线问题，请先处理后再用 Claude";
                BannerSubTitle = $"另有 {_unresolvedRedLines} 项关键检测未确认、{warns} 项提示，请展开查看详情";
                BannerAccent = Freeze("#EF4444");
            }
            else if (_unresolvedRedLines > 0)
            {
                BannerTitle = $"有 {_unresolvedRedLines} 项关键检测未确认，已锁定启动";
                BannerSubTitle = "请查看未确认的检查项，并重新执行相应检测";
                BannerAccent = Freeze("#F59E0B");
            }
            else if (warns > 0)
            {
                BannerTitle = $"未发现阻断项，有 {warns} 项提示或未确认结果";
                BannerSubTitle = "请查看检测详情，未执行的可选项目不计入通过项";
                BannerAccent = Freeze("#F59E0B");
            }
            else
            {
                BannerTitle = "本轮检测未发现阻断项";
                BannerSubTitle = _itemMap["deep_webrtc"].Status == CheckStatus.Info
                    ? "浏览器深度检测尚未执行，可按需运行" : "请查看各项实测数据和判定依据";
                BannerAccent = Freeze("#10B981");
            }

            if (ctx != null)
            {
                var (repIp, usedDualV4) = ClaudeEnvGuard.Core.Parsers.EnvParsers.SelectReputationTargetIp(ctx.ExitIp, ctx.ExitIpv4);
                var ipDisplay = usedDualV4 ? $"{repIp} + IPv6" : repIp;
                PillIp = !string.IsNullOrWhiteSpace(ipDisplay)
                    ? $"第三方出口：{ipDisplay} ({ctx.RegionCity ?? ctx.CountryCode ?? "?"})"
                    : "第三方出口：未获取";
                PillScam = ctx.ScamalyticsScore.HasValue ? $"欺诈分：{ctx.ScamalyticsScore} / 100" : "欺诈分：--";
                PillDns = !string.IsNullOrWhiteSpace(ctx.DnsShortSummary) ? ctx.DnsShortSummary : "DNS：--";
            }

            if (elapsed.HasValue)
            {
                FooterMeta = $"最近体检：{DateTime.Now:HH:mm:ss}（耗时 {elapsed.Value.TotalSeconds:F1} 秒） · {AdminBadgeText}";
            }
        }

        private void CopyReport()
        {
            var report = EnvCheckOrchestrator.BuildTextReport(_itemMap.Values.Select(v => v.ToResult()), _lastContext, DateTime.Now);
            try
            {
                Clipboard.SetText(report);
                ToastMessage = "诊断报告已复制到剪贴板。";
            }
            catch (Exception ex)
            {
                ToastMessage = $"复制失败：{ex.Message}";
            }
        }

        private void OpenUrl(string url)
        {
            try
            {
                Process.Start(new ProcessStartInfo { FileName = url, UseShellExecute = true });
            }
            catch (Exception ex)
            {
                ToastMessage = $"打开浏览器失败：{ex.Message}";
            }
        }

        public void Cleanup()
        {
            try { _quickCts?.Cancel(); _quickCts?.Dispose(); _quickCts = null; } catch { }
            try { _deepCts?.Cancel(); _deepCts?.Dispose(); _deepCts = null; } catch { }
            _deepWebRtcCheck.ForceCleanup();
        }

        private static SolidColorBrush Freeze(string hex)
        {
            var b = (SolidColorBrush)new BrushConverter().ConvertFromString(hex)!;
            b.Freeze();
            return b;
        }

        public event PropertyChangedEventHandler? PropertyChanged;
        private void OnPropertyChanged([CallerMemberName] string? name = null)
            => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }
}
