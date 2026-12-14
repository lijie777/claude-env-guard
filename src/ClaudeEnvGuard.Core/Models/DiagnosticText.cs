using System;
using System.Text.RegularExpressions;

namespace ClaudeEnvGuard.Core.Models
{
    internal static class DiagnosticText
    {
        // Configuration URLs may include credentials in userinfo, path, query or fragment.
        public static string Endpoint(string? value)
        {
            if (string.IsNullOrWhiteSpace(value)) return "未设置";
            if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || string.IsNullOrEmpty(uri.Host))
                return "已配置（地址已隐藏）";
            return $"{uri.Scheme}://{uri.Authority}";
        }

        public static string Redact(string text)
        {
            if (string.IsNullOrEmpty(text)) return "";
            // Also protect free-form details received by the report builder.
            text = Regex.Replace(text, @"(?i)\b[a-z][a-z0-9+.-]*://[^\s""'，；（）【】]+", m =>
            {
                var url = m.Value;
                var end = url.IndexOfAny(new[] { '?', '#' });
                if (end >= 0) url = url.Substring(0, end);
                var at = url.LastIndexOf('@');
                return at < 0 ? url : url.Substring(0, url.IndexOf("://", StringComparison.Ordinal) + 3) + url.Substring(at + 1);
            });
            text = Regex.Replace(text, @"(?i)\b[a-z]:[\\/]users[\\/][^\\/\r\n]+", "%USERPROFILE%");
            return Regex.Replace(text, @"(?<![\d.])(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.(?:\d{1,3}\.){1,2}\d{1,3}(?![\d.])", "[内网地址]");
        }
    }
}
