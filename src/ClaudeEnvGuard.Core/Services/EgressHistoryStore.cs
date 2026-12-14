using System;
using System.IO;
using System.Text.Json;
using ClaudeEnvGuard.Core.Models;

namespace ClaudeEnvGuard.Core.Services
{
    public sealed class EgressHistoryStore
    {
        private readonly string _filePath;

        public EgressHistoryStore(string? filePath = null)
        {
            _filePath = string.IsNullOrWhiteSpace(filePath)
                ? GetDefaultPath()
                : filePath;
        }

        public static string GetDefaultPath()
        {
            var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            // Older releases recorded claude.ai samples. Keep those separate from ipify history.
            return Path.Combine(localApp, "ClaudeEnvGuard", "ipify-history.json");
        }

        public string FilePath => _filePath;

        public EgressSnapshot? LoadLast()
        {
            try
            {
                if (!File.Exists(_filePath)) return null;
                var json = File.ReadAllText(_filePath);
                var snap = JsonSerializer.Deserialize<EgressSnapshot>(json, new JsonSerializerOptions
                {
                    PropertyNameCaseInsensitive = true
                });
                if (snap == null || string.IsNullOrWhiteSpace(snap.ExitIp)) return null;
                return snap;
            }
            catch
            {
                return null;
            }
        }

        public bool SaveLast(EgressSnapshot snapshot)
        {
            if (snapshot == null || string.IsNullOrWhiteSpace(snapshot.ExitIp)) return false;
            try
            {
                var dir = Path.GetDirectoryName(_filePath);
                if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
                var json = JsonSerializer.Serialize(snapshot, new JsonSerializerOptions { WriteIndented = true });
                File.WriteAllText(_filePath, json);
                return true;
            }
            catch
            {
                return false;
            }
        }
    }
}
