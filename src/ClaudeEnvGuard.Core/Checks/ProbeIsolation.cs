using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;

namespace ClaudeEnvGuard.Core.Checks
{
    internal static class ProbeIsolation
    {
        // Only the two diagnostic child processes use this list. User-launched applications keep their own environment.
        private static readonly HashSet<string> SystemVariables = new(StringComparer.OrdinalIgnoreCase)
        {
            "SystemRoot", "WINDIR", "SystemDrive", "COMSPEC", "TEMP", "TMP", "PATH", "PATHEXT",
            "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "CommonProgramFiles",
            "CommonProgramFiles(x86)", "CommonProgramW6432", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
            "HOMEDRIVE", "HOMEPATH", "OS", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS"
        };

        internal static void RestrictChild(ProcessStartInfo start)
        {
            foreach (var name in start.Environment.Keys.ToArray())
                if (!SystemVariables.Contains(name)) start.Environment.Remove(name);
        }

        internal static bool IsOfficialHost(string host)
        {
            var name = host.Trim().TrimEnd('.');
            return new[] { "claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com", "claude.app", "claudemcpcontent.com" }
                .Any(domain => name.Equals(domain, StringComparison.OrdinalIgnoreCase)
                    || name.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase));
        }

        internal static bool IsLocalDebugger(string? url, int port) =>
            Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Scheme == "ws"
            && uri.Host == "127.0.0.1" && uri.Port == port && uri.UserInfo.Length == 0;
    }
}
