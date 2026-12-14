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

namespace ClaudeEnvGuard.ViewModels
{
    public sealed class MainViewModel : INotifyPropertyChanged
    {
        private readonly AppSettings _settings;
        private readonly EnvCheckOrchestrator _orchestrator;
        private readonly DeepWebRtcCheck _deepWebRtcCheck;
        private readonly Dictionary<string, CheckItemViewModel> _itemMap = new();
        private CancellationTokenSource? _quickCts;
        private CancellationTokenSource? _deepCts;
        private EnvContext? _lastContext;

        private bool _isQuickRunning;
        private bool _isDeepRunning;
        private bool _isFixing;
        private bool _hasCompletedQuickCheck;
        private int _lastFailCount;
        private int _lastWarnCount;
        private string _bannerTitle = "准备就绪，正在启动快速体检...";
        private string _bannerSubTitle = "检测 TUN、DNS 泄露、IPv6、Cloudflare 接入与时区一致性";
        private Brush _bannerAccent = Freeze("#3B82F6");
        private string _pillIp = "出口 IP：检测中...";
        private string _pillScam = "欺诈分：--";
        private string _pillDns = "DNS：--";
        private string _footerMeta = "尚未完成检测";
        private string _toastMessage = "";

        public ObservableCollection<CheckItemViewModel> RedLineItems { get; } = new();
        public ObservableCollection<CheckItemViewModel> IpAndEnvItems { get; } = new();
        public ObservableCollection<CheckItemViewModel> CompatItems { get; } = new();

        public AsyncRelayCommand RunQuickCommand { get; }
        public AsyncRelayCommand RunDeepWebRtcCommand { get; }
        public AsyncRelayCommand FixItemCommand { get; }
        public AsyncRelayCommand RestoreBeijingTzCommand { get; }
        public RelayCommand CopyReportCommand { get; }
        public RelayCommand OpenClashCommand { get; }
        public RelayCommand OpenIpLeakCommand { get; }
        public RelayCommand ToggleExpandCommand { get; }
        public RelayCommand LaunchClaudeWebCommand { get; }
        public RelayCommand LaunchClaudeCliCommand { get; }

        public bool IsAdmin { get; } = FixExecutor.IsRunningAsAdministrator();
        public string AdminBadgeText => IsAdmin ? "管理员模式" : "标准权限（修复时按需提权）";

        public MainViewModel()
        {
            _settings = AppSettings.Load();
            _orchestrator = new EnvCheckOrchestrator(_settings);
            _deepWebRtcCheck = new DeepWebRtcCheck();

            foreach (var item in _orchestrator.CreateInitialPlaceholders())
            {
                var vm = new CheckItemViewModel(item);
                _itemMap[item.Id] = vm;
                switch (item.Category)
                {
                    case CheckCategory.RedLine: RedLineItems.Add(vm); break;
                    case CheckCategory.IpAndEnv: IpAndEnvItems.Add(vm); break;
                    default: CompatItems.Add(vm); break;
                }
            }

            RunQuickCommand = new AsyncRelayCommand(_ => RunQuickAsync(), _ => !IsQuickRunning, ex => ToastMessage = $"快速体检异常：{ex.Message}");
            RunDeepWebRtcCommand = new AsyncRelayCommand(_ => RunDeepWebRtcAsync(), _ => !IsDeepRunning, ex => ToastMessage = $"深度检测异常：{ex.Message}");
            FixItemCommand = new AsyncRelayCommand(p => RunFixAsync(p as CheckItemViewModel), _ => !IsFixing && !IsQuickRunning, ex => ToastMessage = $"修复执行异常：{ex.Message}");
            RestoreBeijingTzCommand = new AsyncRelayCommand(_ => RunRestoreBeijingTzAsync(), _ => !IsFixing, ex => ToastMessage = $"恢复时区异常：{ex.Message}");
            CopyReportCommand = new RelayCommand(_ => CopyReport());
            OpenClashCommand = new RelayCommand(_ =>
            {
                var res = FixExecutor.OpenClashVerge();
                ToastMessage = res.Message;
            });
            OpenIpLeakCommand = new RelayCommand(_ => OpenUrl("https://ipleak.net"));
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
                OnPropertyChanged(nameof(IsBusy));
                RunQuickCommand.RaiseCanExecuteChanged();
                FixItemCommand.RaiseCanExecuteChanged();
                NotifyLaunchStateChanged();
            }
        }

        public bool IsDeepRunning
        {
            get => _isDeepRunning;
            private set
            {
                _isDeepRunning = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(IsBusy));
                RunDeepWebRtcCommand.RaiseCanExecuteChanged();
            }
        }

        public bool IsFixing
        {
            get => _isFixing;
            private set
            {
                _isFixing = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(IsBusy));
                FixItemCommand.RaiseCanExecuteChanged();
                RestoreBeijingTzCommand.RaiseCanExecuteChanged();
            }
        }

        public bool IsBusy => IsQuickRunning || IsDeepRunning || IsFixing;
        public bool IsSafeToLaunchClaude => _hasCompletedQuickCheck && !IsQuickRunning && _lastFailCount == 0;
        public string LaunchGateHint => IsQuickRunning
            ? "正在体检中，完成后自动解锁启动按钮..."
            : !_hasCompletedQuickCheck
                ? "等待首次快速体检完成..."
                : _lastFailCount > 0
                    ? $"检测到 {_lastFailCount} 项高风险红线问题，已锁定启动按钮（请先修复）"
                    : _lastWarnCount > 0
                        ? $"核心红线已通过（有 {_lastWarnCount} 项次要提示），可直接启动 Claude"
                        : "环境全绿，可一键启动 Claude 网页版或 Claude Code CLI";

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
            _quickCts?.Cancel();
            _quickCts?.Dispose();
            _quickCts = new CancellationTokenSource();
            var ct = _quickCts.Token;

            IsQuickRunning = true;
            ToastMessage = "";
            BannerTitle = "正在并发体检当前网络与环境...";
            BannerSubTitle = "各项完成后将实时刷新（预计 5～10 秒）";
            BannerAccent = Freeze("#6366F1");
            PillIp = "出口 IP：检测中...";
            PillScam = "欺诈分：--";
            PillDns = "DNS：探测中...";

            var sw = Stopwatch.StartNew();
            try
            {
                var ctx = await _orchestrator.RunQuickChecksAsync(result =>
                {
                    var dispatcher = Application.Current?.Dispatcher;
                    if (dispatcher == null || dispatcher.HasShutdownStarted) return;
                    dispatcher.Invoke(() =>
                    {
                        if (_itemMap.TryGetValue(result.Id, out var vm))
                            vm.Apply(result);
                    });
                }, ct);

                _lastContext = ctx;
                _hasCompletedQuickCheck = true;
                sw.Stop();
                RefreshSummaryBanner(ctx, sw.Elapsed);
            }
            catch (OperationCanceledException)
            {
                // Replaced by newer check run
            }
            finally
            {
                IsQuickRunning = false;
            }
        }

        private async Task RunDeepWebRtcAsync()
        {
            _deepCts?.Cancel();
            _deepCts?.Dispose();
            _deepCts = new CancellationTokenSource();
            var ct = _deepCts.Token;

            IsDeepRunning = true;
            ToastMessage = "正在拉起本机无头浏览器访问 ipleak.net 实测 WebRTC 与浏览器 DNS（约 12 秒）...";

            if (_itemMap.TryGetValue("deep_webrtc", out var deepVm))
            {
                deepVm.Apply(new CheckItemResult
                {
                    Id = deepVm.Id,
                    Title = deepVm.Title,
                    Category = deepVm.Category,
                    Status = CheckStatus.Running,
                    Summary = "正在通过无头 Chrome/Edge 探测 WebRTC 与 DNS..."
                });
            }

            try
            {
                var ctx = _lastContext ?? new EnvContext();
                var res = await _deepWebRtcCheck.RunAsync(ctx, ct);
                if (deepVm != null) deepVm.Apply(res);
                RefreshSummaryBanner(_lastContext, null);
                ToastMessage = res.Status == CheckStatus.Ok
                    ? "浏览器 WebRTC 深度检测完成：无泄露。"
                    : $"浏览器 WebRTC 深度检测完成：{res.Summary}";
            }
            catch (OperationCanceledException)
            {
            }
            finally
            {
                IsDeepRunning = false;
            }
        }

        private async Task RunFixAsync(CheckItemViewModel? item)
        {
            if (item == null || !item.CanFix) return;

            if (item.FixAction == FixActionType.DisableIpv6)
            {
                var confirm = MessageBox.Show(
                    "关闭物理网卡的 IPv6 绑定可彻底防止 IPv6 泄露，但可能影响国内校园网、NAS 远程直连或 PT 下载。\n\n确认现在关闭吗？（随时可在网卡属性重新勾选恢复）",
                    "确认关闭物理网卡 IPv6",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Warning);
                if (confirm != MessageBoxResult.Yes) return;
            }

            IsFixing = true;
            try
            {
                ToastMessage = $"正在执行修复：{item.FixLabel}...";
                var outcome = await FixExecutor.ExecuteAsync(item.FixAction, item.FixPayload);
                ToastMessage = outcome.Message;

                if (outcome.ShouldRecheck)
                {
                    IsFixing = false;
                    await RunQuickAsync();
                }
            }
            finally
            {
                IsFixing = false;
            }
        }

        private async Task RunRestoreBeijingTzAsync()
        {
            IsFixing = true;
            try
            {
                ToastMessage = "正在恢复系统时区为北京时间 (China Standard Time)...";
                var outcome = await FixExecutor.ExecuteAsync(FixActionType.RestoreBeijingTimezone);
                ToastMessage = outcome.Message;
                if (outcome.ShouldRecheck)
                {
                    IsFixing = false;
                    await RunQuickAsync();
                }
            }
            finally
            {
                IsFixing = false;
            }
        }

        private void RefreshSummaryBanner(EnvContext? ctx, TimeSpan? elapsed)
        {
            var all = _itemMap.Values.ToList();
            var fails = all.Count(x => x.Status == CheckStatus.Fail);
            var warns = all.Count(x => x.Status == CheckStatus.Warn);
            _lastFailCount = fails;
            _lastWarnCount = warns;
            NotifyLaunchStateChanged();

            if (fails > 0)
            {
                BannerTitle = $"发现 {fails} 项高风险红线问题，请先处理后再用 Claude";
                BannerSubTitle = $"同时存在 {warns} 项次要提示 · 点击高风险项右侧按钮可一键修复或展开查看详情";
                BannerAccent = Freeze("#EF4444");
            }
            else if (warns > 0)
            {
                BannerTitle = $"无红线泄露，有 {warns} 项可优化提示";
                BannerSubTitle = "核心防泄露已通过；可按需点击右侧按钮修复提示项，或直接开始 Claude 任务";
                BannerAccent = Freeze("#F59E0B");
            }
            else
            {
                BannerTitle = "全部通过，当前环境干净安全，可以放心使用 Claude";
                BannerSubTitle = "IP 归属、DNS、IPv6、时区与多端出口均已达标";
                BannerAccent = Freeze("#10B981");
            }

            if (ctx != null)
            {
                var (repIp, usedDualV4) = ClaudeEnvGuard.Core.Parsers.EnvParsers.SelectReputationTargetIp(ctx.ExitIp, ctx.ExitIpv4);
                var ipDisplay = usedDualV4 ? $"{repIp} + IPv6" : repIp;
                PillIp = !string.IsNullOrWhiteSpace(ipDisplay)
                    ? $"出口：{ipDisplay} ({ctx.RegionCity ?? ctx.CloudflareLoc ?? "?"})"
                    : "出口：未获取";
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
