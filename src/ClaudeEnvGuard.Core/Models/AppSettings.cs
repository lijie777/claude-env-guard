using System;
using System.IO;
using System.Text.Json;

namespace ClaudeEnvGuard.Core.Models
{
    public sealed class AppSettings
    {
        public string InternalHost { get; set; } = "";
        public string ClaudeWorkDir { get; set; } = "";
        public string ClashConfigPath { get; set; } = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "io.github.clash-verge-rev.clash-verge-rev",
            "clash-verge.yaml");

        public static AppSettings Load(string? configFilePath = null)
        {
            var settings = new AppSettings();
            try
            {
                var path = configFilePath ?? Path.Combine(AppContext.BaseDirectory, "appsettings.json");
                if (!File.Exists(path)) return settings;
                var json = File.ReadAllText(path);
                using var doc = JsonDocument.Parse(json);
                if (doc.RootElement.TryGetProperty("InternalHost", out var hostEl) && hostEl.ValueKind == JsonValueKind.String)
                    settings.InternalHost = hostEl.GetString()?.Trim() ?? "";
                if (doc.RootElement.TryGetProperty("ClaudeWorkDir", out var dirEl) && dirEl.ValueKind == JsonValueKind.String)
                    settings.ClaudeWorkDir = Environment.ExpandEnvironmentVariables(dirEl.GetString()?.Trim() ?? "");
                if (doc.RootElement.TryGetProperty("ClashConfigPath", out var clashEl) && clashEl.ValueKind == JsonValueKind.String)
                {
                    var expanded = Environment.ExpandEnvironmentVariables(clashEl.GetString()?.Trim() ?? "");
                    if (!string.IsNullOrWhiteSpace(expanded)) settings.ClashConfigPath = expanded;
                }
            }
            catch
            {
                // Ignore malformed optional settings and use defaults
            }
            return settings;
        }
    }
}
