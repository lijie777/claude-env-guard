using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Media;
using ClaudeEnvGuard.Core.Models;

namespace ClaudeEnvGuard.ViewModels
{
    public sealed class CheckItemViewModel : INotifyPropertyChanged
    {
        private CheckStatus _status;
        private string _summary = "";
        private string _detail = "";
        private FixActionType _fixAction = FixActionType.None;
        private string _fixLabel = "";
        private string? _fixPayload;
        private bool _isExpanded;

        public string Id { get; }
        public string Title { get; }
        public CheckCategory Category { get; }

        public CheckItemViewModel(CheckItemResult initial)
        {
            Id = initial.Id;
            Title = initial.Title;
            Category = initial.Category;
            Apply(initial);
        }

        public CheckStatus Status
        {
            get => _status;
            private set
            {
                if (_status == value) return;
                _status = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(BadgeText));
                OnPropertyChanged(nameof(BadgeBg));
                OnPropertyChanged(nameof(BadgeFg));
                OnPropertyChanged(nameof(BadgeBorder));
            }
        }

        public string Summary
        {
            get => _summary;
            private set { _summary = value; OnPropertyChanged(); }
        }

        public string Detail
        {
            get => _detail;
            private set { _detail = value; OnPropertyChanged(); OnPropertyChanged(nameof(HasDetail)); }
        }

        public FixActionType FixAction
        {
            get => _fixAction;
            private set { _fixAction = value; OnPropertyChanged(); OnPropertyChanged(nameof(CanFix)); }
        }

        public string FixLabel
        {
            get => _fixLabel;
            private set { _fixLabel = value; OnPropertyChanged(); OnPropertyChanged(nameof(CanFix)); }
        }

        public string? FixPayload
        {
            get => _fixPayload;
            private set { _fixPayload = value; OnPropertyChanged(); }
        }

        public bool IsExpanded
        {
            get => _isExpanded;
            set { _isExpanded = value; OnPropertyChanged(); OnPropertyChanged(nameof(ExpandArrow)); }
        }

        public bool CanFix => FixAction != FixActionType.None && !string.IsNullOrWhiteSpace(FixLabel);
        public bool HasDetail => !string.IsNullOrWhiteSpace(Detail);
        public string ExpandArrow => IsExpanded ? "▲" : "▼";

        public string BadgeText => Status switch
        {
            CheckStatus.Ok => "通过",
            CheckStatus.Warn => "提示",
            CheckStatus.Unknown => "未确认",
            CheckStatus.Fail => "高风险",
            CheckStatus.Info => "信息",
            CheckStatus.Running => "检测中",
            _ => "等待"
        };

        public Brush BadgeBg => Status switch
        {
            CheckStatus.Ok => Freeze("#064E3B"),
            CheckStatus.Warn or CheckStatus.Unknown => Freeze("#451A03"),
            CheckStatus.Fail => Freeze("#450A0A"),
            CheckStatus.Info => Freeze("#0C4A6E"),
            CheckStatus.Running => Freeze("#1E1B4B"),
            _ => Freeze("#1E293B")
        };

        public Brush BadgeFg => Status switch
        {
            CheckStatus.Ok => Freeze("#34D399"),
            CheckStatus.Warn or CheckStatus.Unknown => Freeze("#FBBF24"),
            CheckStatus.Fail => Freeze("#F87171"),
            CheckStatus.Info => Freeze("#38BDF8"),
            CheckStatus.Running => Freeze("#A5B4FC"),
            _ => Freeze("#94A3B8")
        };

        public Brush BadgeBorder => Status switch
        {
            CheckStatus.Ok => Freeze("#059669"),
            CheckStatus.Warn or CheckStatus.Unknown => Freeze("#B45309"),
            CheckStatus.Fail => Freeze("#DC2626"),
            CheckStatus.Info => Freeze("#0284C7"),
            CheckStatus.Running => Freeze("#4F46E5"),
            _ => Freeze("#334155")
        };

        public void Apply(CheckItemResult r)
        {
            Status = r.Status;
            Summary = r.Summary;
            Detail = r.Detail;
            FixPayload = r.FixPayload;
            FixLabel = r.FixLabel;
            FixAction = r.FixAction;
            OnPropertyChanged(nameof(CanFix));
        }

        public CheckItemResult ToResult() => new()
        {
            Id = Id,
            Title = Title,
            Category = Category,
            Status = Status,
            Summary = Summary,
            Detail = Detail,
            FixAction = FixAction,
            FixLabel = FixLabel,
            FixPayload = FixPayload
        };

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
