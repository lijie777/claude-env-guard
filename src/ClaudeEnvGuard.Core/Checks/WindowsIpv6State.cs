using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace ClaudeEnvGuard.Core.Checks
{
    internal sealed record WindowsIpv6State(int Active, int Enabled, int DefaultRoutes, int GlobalAddresses)
    {
        public bool Disabled => Active > 0 && Enabled == 0 && DefaultRoutes == 0 && GlobalAddresses == 0;

        // Only counts leave PowerShell. Include virtual interfaces when checking routes and addresses.
        private const string Query = @"
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$adapters=@(Get-NetAdapter -Physical -IncludeHidden | Where-Object Status -eq 'Up')
$bindings=@(Get-NetAdapterBinding -IncludeHidden -ComponentID ms_tcpip6)
$enabled=0
foreach ($nic in $adapters) {
    $entry=@($bindings | Where-Object Name -eq $nic.Name)
    if ($entry.Count -ne 1 -or $entry[0].Enabled -isnot [bool]) {throw 'Incomplete IPv6 bindings'}
    if ($entry[0].Enabled) {$enabled++}
}
$routes=@(Get-NetRoute -AddressFamily IPv6 -PolicyStore ActiveStore | Where-Object DestinationPrefix -eq '::/0')
$addresses=@(Get-NetIPAddress -AddressFamily IPv6 -Type Unicast -PolicyStore ActiveStore | Where-Object IPAddress -match '^[23][0-9a-fA-F]{3}:')
@($adapters.Count,$enabled,$routes.Count,$addresses.Count) -join ','";

        internal static WindowsIpv6State? Parse(string output)
        {
            var parts = output.Trim().Split(',');
            if (parts.Length != 4 || !int.TryParse(parts[0], out var active) || active < 0 ||
                !int.TryParse(parts[1], out var enabled) || enabled < 0 || enabled > active ||
                !int.TryParse(parts[2], out var routes) || routes < 0 ||
                !int.TryParse(parts[3], out var addresses) || addresses < 0)
                return null;
            return new WindowsIpv6State(active, enabled, routes, addresses);
        }

        public static async Task<WindowsIpv6State?> ReadAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(6));
            try
            {
                var start = new ProcessStartInfo
                {
                    FileName = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
                    Arguments = "-NoProfile -NonInteractive -EncodedCommand " +
                        Convert.ToBase64String(Encoding.Unicode.GetBytes(Query)),
                    UseShellExecute = false, CreateNoWindow = true,
                    RedirectStandardOutput = true, RedirectStandardError = true
                };
                ProbeIsolation.RestrictChild(start);
                using var process = Process.Start(start);
                if (process == null) return null;
                var output = process.StandardOutput.ReadToEndAsync();
                var errors = process.StandardError.ReadToEndAsync();
                try
                {
                    await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    try { if (!process.HasExited) process.Kill(); } catch { }
                    throw;
                }
                await errors.ConfigureAwait(false);
                return process.ExitCode == 0 ? Parse(await output.ConfigureAwait(false)) : null;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception ex) when (ex is OperationCanceledException || ex is IOException ||
                ex is System.ComponentModel.Win32Exception || ex is InvalidOperationException || ex is UnauthorizedAccessException)
            {
                return null;
            }
        }
    }
}
