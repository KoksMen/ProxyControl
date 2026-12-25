using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace ProxyControl.Diagnostics;

public static class SecretSanitizer
{
    private const string Redacted = "***REDACTED***";

    private static readonly Regex ShareUriCredentialsRegex = new Regex(
        @"(?i)\b(?<scheme>vless|vmess|trojan|ss|ssr|socks5|socks|http|https|hysteria2?|hy2|tuic|wireguard|wg|anytls|shadowtls|snell|naive)://(?<cred>[^@\s/]+)@",
        RegexOptions.Compiled);

    private static readonly Regex VmessBase64UriRegex = new Regex(
        @"(?i)\bvmess://(?<b64>[A-Za-z0-9+/=_-]{12,})",
        RegexOptions.Compiled);

    private static readonly Regex SsLegacyBase64UriRegex = new Regex(
        @"(?i)\bss://(?<b64>[A-Za-z0-9+/=_-]{12,})(?<tail>#[^\s]*)?",
        RegexOptions.Compiled);

    private static readonly Regex SensitiveQueryParamRegex = new Regex(
        @"(?i)([?&](?:password|pwd|pass|token|key|secret|psk|obfs-password|access_token|refresh_token|api_key|pbk|sid|spx|auth|uuid|id|sub|subscription)=)([^&\s#]+)",
        RegexOptions.Compiled);

    private const string SensitiveArrayFieldNames =
        "password|passwords|pwd|pwds|pass|token|tokens|secret|secrets|uuid|uuids|" +
        "psk|obfs-password|obfs_password|" +
        "publicKey|public_key|publicKeys|public_keys|" +
        "privateKey|private_key|privateKeys|private_keys|" +
        "shortId|short_id|shortIds|short_ids|" +
        "subscriptionUrl|subscription_url|subscriptionUrls|subscription_urls|" +
        "apiKey|api_key|api-key|apiKeys|api_keys|" +
        "authKey|auth_key|authKeys|auth_keys|" +
        "secretKey|secret_key|secretKeys|secret_keys|" +
        "accessToken|access_token|access-token|accessTokens|access_tokens|" +
        "refreshToken|refresh_token|refresh-token|refreshTokens|refresh_tokens|" +
        "pbk|pbks|sid|sids|spx|spxs|spiderX|spider_x|spiderXs|spider_xs";

    private const string SensitiveJsonScalarFieldNames = SensitiveArrayFieldNames + "|id|url";

    private const string ArrayBodyPattern =
        @"(?<body>(?:[^\[\]{}""\\]|\\""(?:[^""\\]|\\\\.)*(?:\\""|$)|""(?:[^""\\]|\\.)*(?:""|$)|\\.)*)(?<suffix>\]?)";

    private static readonly Regex SensitiveJsonFieldRegex = new Regex(
        $@"(?i)(?<prefix>""(?:{SensitiveJsonScalarFieldNames})""\s*:\s*"")(?:[^""\\]|\\.)*(?<suffix>"")|(?<prefix>\\""(?:{SensitiveJsonScalarFieldNames})\\""\s*:\s*\\"")(?:[^""\\]|\\\\.)*(?<suffix>\\"")",
        RegexOptions.Compiled);

    private static readonly Regex SensitiveJsonArrayRegex = new Regex(
        $@"(?is)(?<prefix>(?:\\?"")(?:{SensitiveArrayFieldNames})(?:\\?"")\s*:\s*\[){ArrayBodyPattern}",
        RegexOptions.Compiled);

    private static readonly Regex AuthHeaderRegex = new Regex(
        @"(?i)((?:Proxy-)?Authorization\s*:\s*(?:Basic|Bearer)\s+|(?:Set-)?Cookie\s*:\s*|X-Api-Key\s*:\s*)([^\r\n]+)",
        RegexOptions.Compiled);

    private static readonly Regex KeyValueArraySecretRegex = new Regex(
        $@"(?is)\b(?<prefix>(?:{SensitiveArrayFieldNames})\s*[=:]\s*\[){ArrayBodyPattern}",
        RegexOptions.Compiled);

    private static readonly Regex KeyValueSecretRegex = new Regex(
        $@"(?i)\b((?:{SensitiveArrayFieldNames})\s*[=:]\s*)([^\s;,&""'\[\]]+)",
        RegexOptions.Compiled);

    private static readonly Regex ArrayElementTokenRegex = new Regex(
        @"(?<escapedStr>\\""(?:[^""\\]|\\\\.)*(?<escapedEnd>\\"")?)|(?<quotedStr>""(?:[^""\\]|\\.)*(?<quotedEnd>"")?)|(?<bare>[^\s,\[\]""'\\]+)",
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

    public static string Sanitize(string? input) => Sanitize(input, null);

    public static string Sanitize(string? input, IEnumerable<string?>? sensitiveUrls)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        string result = MaskSensitiveUrls(input!, sensitiveUrls);
        result = AuthHeaderRegex.Replace(result, "$1" + Redacted);
        result = ShareUriCredentialsRegex.Replace(result, "${scheme}://" + Redacted + "@");
        result = VmessBase64UriRegex.Replace(result, "vmess://" + Redacted);
        result = SsLegacyBase64UriRegex.Replace(result, "ss://" + Redacted + "${tail}");
        result = SensitiveQueryParamRegex.Replace(result, "$1" + Redacted);
        result = SensitiveJsonFieldRegex.Replace(result, "${prefix}" + Redacted + "${suffix}");
        result = SensitiveJsonArrayRegex.Replace(result, MaskArrayMatch);
        result = KeyValueArraySecretRegex.Replace(result, MaskArrayMatch);
        result = KeyValueSecretRegex.Replace(result, "$1" + Redacted);
        result = BareUuidRegex.Replace(result, Redacted);
        result = HappCryptUriRegex.Replace(result, "happ://${ver}/" + Redacted);
        result = SubscriptionPathTokenRegex.Replace(result, "${prefix}" + Redacted);
        return result;
    }

    private static string MaskSensitiveUrls(string input, IEnumerable<string?>? sensitiveUrls)
    {
        if (sensitiveUrls == null)
        {
            return input;
        }

        var fullAndHostReplacements = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var pathReplacements = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        foreach (string? rawUrl in sensitiveUrls)
        {
            if (string.IsNullOrWhiteSpace(rawUrl))
            {
                continue;
            }

            string trimmed = rawUrl!.Trim();
            if (!Uri.TryCreate(trimmed, UriKind.Absolute, out Uri? uri)
                || (!uri.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
                    && !uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            string maskedFull = MaskSubscriptionUrl(trimmed);
            string scheme = uri.Scheme.ToLowerInvariant();
            string authority = uri.IsDefaultPort ? uri.Host : $"{uri.Host}:{uri.Port}";
            string authorityWithPort = $"{uri.Host}:{uri.Port}";
            bool hasPathOrQuery = uri.AbsolutePath.Length > 1 || !string.IsNullOrEmpty(uri.Query);

            TryAddCandidate(fullAndHostReplacements, trimmed, maskedFull);
            TryAddCandidate(fullAndHostReplacements, uri.OriginalString.Trim(), maskedFull);
            AddUriFullVariants(uri, maskedFull, hasPathOrQuery, fullAndHostReplacements);

            Uri cleanUri = new UriBuilder(uri) { UserName = string.Empty, Password = string.Empty }.Uri;
            AddUriFullVariants(cleanUri, maskedFull, hasPathOrQuery, fullAndHostReplacements);

            if (hasPathOrQuery)
            {
                AddExplicitPortAndPathVariants(uri, scheme, authority, authorityWithPort, maskedFull, fullAndHostReplacements, pathReplacements);
            }
        }

        if (fullAndHostReplacements.Count == 0 && pathReplacements.Count == 0)
        {
            return input;
        }

        var patternParts = new List<string>(2);
        if (fullAndHostReplacements.Count > 0)
        {
            IEnumerable<string> orderedFull = fullAndHostReplacements.Keys
                .OrderByDescending(k => k.Length)
                .Select(Regex.Escape);
            patternParts.Add($"(?:{string.Join("|", orderedFull)})");
        }

        if (pathReplacements.Count > 0)
        {
            IEnumerable<string> orderedPaths = pathReplacements.Keys
                .OrderByDescending(k => k.Length)
                .Select(Regex.Escape);
            patternParts.Add($@"(?<=^|[\s""'(\[=:])(?:{string.Join("|", orderedPaths)})(?=$|[\s""'),;.\]}}:])");
        }

        string combinedPattern = string.Join("|", patternParts);
        return Regex.Replace(
            input,
            combinedPattern,
            match =>
            {
                if (fullAndHostReplacements.TryGetValue(match.Value, out string? replacement))
                {
                    return replacement;
                }

                if (pathReplacements.TryGetValue(match.Value, out string? pathReplacement))
                {
                    return pathReplacement;
                }

                return match.Value;
            },
            RegexOptions.IgnoreCase);
    }

    private static string MaskArrayMatch(Match match)
    {
        string body = match.Groups["body"].Value;
        string maskedBody = string.IsNullOrWhiteSpace(body)
            ? body
            : ArrayElementTokenRegex.Replace(body, elementMatch =>
            {
                if (elementMatch.Groups["escapedStr"].Success)
                {
                    string endQuote = elementMatch.Groups["escapedEnd"].Success ? "\\\"" : string.Empty;
                    return "\\\"" + Redacted + endQuote;
                }

                if (elementMatch.Groups["quotedStr"].Success)
                {
                    string endQuote = elementMatch.Groups["quotedEnd"].Success ? "\"" : string.Empty;
                    return "\"" + Redacted + endQuote;
                }

                return Redacted;
            });

        return match.Groups["prefix"].Value + maskedBody + match.Groups["suffix"].Value;
    }

    private static void TryAddCandidate(Dictionary<string, string> target, string? candidate, string replacement, int minLength = 1)
    {
        if (!string.IsNullOrWhiteSpace(candidate) && candidate!.Length >= minLength && !target.ContainsKey(candidate))
        {
            target[candidate] = replacement;
        }
    }

    private static void AddUriFullVariants(Uri uri, string maskedFull, bool hasPathOrQuery, Dictionary<string, string> replacements)
    {
        TryAddCandidate(replacements, uri.AbsoluteUri, maskedFull);
        TryAddCandidate(replacements, uri.ToString(), maskedFull);
        TryAddCandidate(replacements, Uri.UnescapeDataString(uri.AbsoluteUri), maskedFull);
        TryAddCandidate(replacements, uri.GetLeftPart(UriPartial.Query), maskedFull);
        if (hasPathOrQuery)
        {
            TryAddCandidate(replacements, uri.GetLeftPart(UriPartial.Path), maskedFull);
        }
    }

    private static void AddExplicitPortAndPathVariants(
        Uri uri,
        string scheme,
        string authority,
        string authorityWithPort,
        string maskedFull,
        Dictionary<string, string> fullAndHostReplacements,
        Dictionary<string, string> pathReplacements)
    {
        string hostMasked = $"{authority}/{Redacted}";
        string hostPortMasked = $"{authorityWithPort}/{Redacted}";

        string[] suffixes = uri.AbsolutePath.Length > 1
            ? new[] { uri.PathAndQuery, uri.AbsolutePath }
            : new[] { uri.PathAndQuery };

        foreach (string suffix in suffixes)
        {
            foreach (string candidateSuffix in new[] { suffix, Uri.UnescapeDataString(suffix) })
            {
                TryAddCandidate(fullAndHostReplacements, $"{scheme}://{authority}{candidateSuffix}", maskedFull);
                TryAddCandidate(fullAndHostReplacements, $"{scheme}://{authorityWithPort}{candidateSuffix}", maskedFull);
                TryAddCandidate(fullAndHostReplacements, $"{authority}{candidateSuffix}", hostMasked);
                TryAddCandidate(fullAndHostReplacements, $"{authorityWithPort}{candidateSuffix}", hostPortMasked);
            }
        }

        if (uri.AbsolutePath.Length > 1)
        {
            string pathMasked = $"/{Redacted}";
            foreach (string suffix in suffixes)
            {
                TryAddCandidate(pathReplacements, suffix, pathMasked, minLength: 2);
                TryAddCandidate(pathReplacements, Uri.UnescapeDataString(suffix), pathMasked, minLength: 2);
            }
        }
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
