using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Text;
using System.Text.RegularExpressions;

namespace ProxyControl.Diagnostics;

public static class SecretSanitizer
{
    private const string Redacted = "***REDACTED***";

    private static readonly Regex ShareUriCredentialsRegex = new Regex(
        @"(?i)\b(?<scheme>vless|vmess|trojan|ss|socks5|socks|http|https)://(?<cred>[^@\s/]+)@",
        RegexOptions.Compiled);

    private static readonly Regex VmessBase64UriRegex = new Regex(
        @"(?i)\bvmess://(?<b64>[A-Za-z0-9+/=_-]{12,})",
        RegexOptions.Compiled);

    private static readonly Regex SsLegacyBase64UriRegex = new Regex(
        @"(?i)\bss://(?<b64>[A-Za-z0-9+/=_-]{12,})(?<tail>#[^\s]*)?",
        RegexOptions.Compiled);

    private static readonly Regex SensitiveQueryParamRegex = new Regex(
        @"(?i)([?&](?:password|pwd|pass|token|key|secret|pbk|sid|spx|auth|uuid|id|sub|subscription)=)([^&\s#]+)",
        RegexOptions.Compiled);

    private static readonly Regex SensitiveJsonFieldRegex = new Regex(
        @"(?i)(""(?:password|pwd|pass|token|secret|uuid|id|publicKey|public_key|privateKey|private_key|shortId|short_id|subscriptionUrl|subscription_url|url|apiKey|api_key|pbk|sid|spx|spiderX|spider_x)""\s*:\s*"")([^""]*)("")",
        RegexOptions.Compiled);

    private static readonly Regex AuthHeaderRegex = new Regex(
        @"(?i)((?:Proxy-)?Authorization\s*:\s*(?:Basic|Bearer)\s+)([^\r\n\s]+)",
        RegexOptions.Compiled);

    private static readonly Regex KeyValueSecretRegex = new Regex(
        @"(?i)\b((?:password|pwd|token|secret|uuid|publicKey|public_key|privateKey|private_key|shortId|short_id|pbk|sid|spx|spiderX|spider_x|apikey|api_key)\s*[=:]\s*)([^\s;,&""']+)",
        RegexOptions.Compiled);

    private static readonly Regex BareUuidRegex = new Regex(
        @"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
        RegexOptions.Compiled);

    private static readonly Regex HappCryptUriRegex = new Regex(
        @"(?i)\bhapp://(?<ver>crypt\d*)/(?<payload>[^\s#]+)",
        RegexOptions.Compiled);

    private static readonly Regex SubscriptionPathTokenRegex = new Regex(
        @"(?i)\b(?<prefix>https?://[^/\s]+/(?:sub|subscribe|subscription)/)(?<token>[^\s?#]+)",
        RegexOptions.Compiled);

    public static string MaskSubscriptionUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            return string.Empty;
        }

        string trimmed = url!.Trim();
        if (Uri.TryCreate(trimmed, UriKind.Absolute, out Uri? uri)
            && (uri.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
                || uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
        {
            string authority = uri.IsDefaultPort ? uri.Host : $"{uri.Host}:{uri.Port}";
            return $"{uri.Scheme.ToLowerInvariant()}://{authority}/{Redacted}";
        }

        return Sanitize(trimmed);
    }

    public static string Sanitize(string? input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        string result = input!;
        result = AuthHeaderRegex.Replace(result, "$1" + Redacted);
        result = ShareUriCredentialsRegex.Replace(result, "${scheme}://" + Redacted + "@");
        result = VmessBase64UriRegex.Replace(result, "vmess://" + Redacted);
        result = SsLegacyBase64UriRegex.Replace(result, "ss://" + Redacted + "${tail}");
        result = SensitiveQueryParamRegex.Replace(result, "$1" + Redacted);
        result = SensitiveJsonFieldRegex.Replace(result, "$1" + Redacted + "$3");
        result = KeyValueSecretRegex.Replace(result, "$1" + Redacted);
        result = BareUuidRegex.Replace(result, Redacted);
        result = HappCryptUriRegex.Replace(result, "happ://${ver}/" + Redacted);
        result = SubscriptionPathTokenRegex.Replace(result, "${prefix}" + Redacted);
        return result;
    }
}

public sealed class DiagnosticLogEntry
{
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public string Level { get; set; } = "Info";
    public string Component { get; set; } = string.Empty;
    public string CorrelationId { get; set; } = string.Empty;
    public string Message { get; set; } = string.Empty;
}

public sealed class InMemoryDiagnosticSink
{
    private readonly int _capacity;
    private readonly ConcurrentQueue<DiagnosticLogEntry> _entries = new ConcurrentQueue<DiagnosticLogEntry>();

    public InMemoryDiagnosticSink(int capacity = 500)
    {
        _capacity = capacity > 0 ? capacity : 500;
    }

    public void Record(string level, string component, string correlationId, string message)
    {
        var entry = new DiagnosticLogEntry
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            Level = string.IsNullOrWhiteSpace(level) ? "Info" : level,
            Component = component ?? string.Empty,
            CorrelationId = correlationId ?? string.Empty,
            Message = SecretSanitizer.Sanitize(message)
        };

        _entries.Enqueue(entry);
        while (_entries.Count > _capacity && _entries.TryDequeue(out _))
        {
        }
    }

    public IReadOnlyList<DiagnosticLogEntry> Snapshot() => _entries.ToArray();

    public string ExportSanitizedText(string correlationId)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"ProxyControl NEXT Sanitized Diagnostics (CorrelationId: {correlationId})");
        foreach (DiagnosticLogEntry entry in _entries.ToArray())
        {
            sb.Append('[')
              .Append(entry.TimestampUtc.ToString("O"))
              .Append("] [")
              .Append(entry.Level)
              .Append("] [")
              .Append(entry.Component)
              .Append("] [")
              .Append(entry.CorrelationId)
              .Append("] ")
              .AppendLine(SecretSanitizer.Sanitize(entry.Message));
        }

        return sb.ToString();
    }
}
