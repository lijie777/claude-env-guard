using System.Windows;
using System.Windows.Threading;

namespace ClaudeEnvGuard
{
    public partial class App : Application
    {
        protected override void OnStartup(StartupEventArgs e)
        {
            base.OnStartup(e);
            DispatcherUnhandledException += OnDispatcherUnhandledException;
        }

        private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
        {
            MessageBox.Show(
                $"程序遇到未预期异常：{e.Exception.Message}\n\n可尝试点击「重新快速体检」继续使用。",
                "ClaudeEnvGuard 运行提示",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            e.Handled = true;
        }
    }
}
