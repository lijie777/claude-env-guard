using System.ComponentModel;
using System.Windows;
using ClaudeEnvGuard.ViewModels;

namespace ClaudeEnvGuard.Views
{
    public partial class MainWindow : Window
    {
        private readonly MainViewModel _viewModel;

        public MainWindow()
        {
            InitializeComponent();
            Title = $"ClaudeEnvGuard v{typeof(MainWindow).Assembly.GetName().Version?.ToString(3)} — {Title}";
            _viewModel = new MainViewModel();
            DataContext = _viewModel;
            Loaded += async (_, _) => await _viewModel.RunQuickAsync();
            Closing += OnWindowClosing;
        }

        private void OnWindowClosing(object? sender, CancelEventArgs e)
        {
            _viewModel.Cleanup();
        }
    }
}
