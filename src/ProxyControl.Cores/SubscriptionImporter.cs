using System.Text.Json;
using ProxyControl.Domain;
using ProxyControl.Policy;

namespace ProxyControl.Cores;

public sealed record SubscriptionImportResult(
    bool Success,
    string? Error,
    PolicyDocument ResultingPolicy,
    int ImportedCount,
    int PreservedIdCount,
    int RemovedCount,
    IReadOnlyList<PolicyConflict> NewConflicts);

/// <summary>
/// PCN-040 Subscription & Unified Catalog importer.
/// Parses into temporary staging first; never deletes existing profiles on error;
/// preserves stable ProfileIds; turns deleted referenced profiles into explicit PolicyConflicts.
/// </summary>
public static class SubscriptionImporter
{
    public static SubscriptionImportResult ApplySubscriptionPayload(
        PolicyDocument currentPolicy,
        string subscriptionId,
        string rawPayload)
    {
        ArgumentNullException.ThrowIfNull(currentPolicy);
        ArgumentException.ThrowIfNullOrWhiteSpace(subscriptionId);

        if (string.IsNullOrWhiteSpace(rawPayload))
        {
            return new(false, "Subscription payload is empty; existing profiles preserved.", currentPolicy, 0, 0, 0, Array.Empty<PolicyConflict>());
        }

        string trimmed = rawPayload.Trim('\uFEFF', ' ', '\t', '\r', '\n');
        if (trimmed.StartsWith("<!DOCTYPE", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("<html", StringComparison.OrdinalIgnoreCase))
        {
            return new(false, "Subscription returned an HTML page instead of server list; existing profiles preserved.", currentPolicy, 0, 0, 0, Array.Empty<PolicyConflict>());
        }

        // 1. Parse into temporary staging list
        List<ProxyProfile> staged = ParseStaging(trimmed, subscriptionId);
        if (staged.Count == 0)
        {
            return new(false, "No valid supported profiles (VMess/VLESS/Trojan/Shadowsocks) found; existing profiles preserved.", currentPolicy, 0, 0, 0, Array.Empty<PolicyConflict>());
        }

        // 2. Preserve stable ProfileIds from existing subscription profiles
        List<ProxyProfile> existingForSub = currentPolicy.Profiles
            .Where(p => string.Equals(p.SubscriptionId, subscriptionId, StringComparison.OrdinalIgnoreCase))
            .ToList();
        var usedExistingIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        int preservedCount = 0;
        var resolvedProfiles = new List<ProxyProfile>(staged.Count);

        foreach (ProxyProfile candidate in staged)
        {
            ProxyProfile? match = FindStableMatch(existingForSub, usedExistingIds, candidate);
            if (match != null)
            {
                usedExistingIds.Add(match.ProfileId);
                preservedCount++;
                resolvedProfiles.Add(candidate with
                {
                    ProfileId = match.ProfileId,
                    HealthPolicy = match.HealthPolicy,
                    IsEnabled = match.IsEnabled,
                    IsPinned = match.IsPinned
                });
            }
            else
            {
                resolvedProfiles.Add(candidate);
            }
        }

        // 3. Merge with profiles from other subscriptions / manual profiles
        var merged = currentPolicy.Profiles
            .Where(p => !string.Equals(p.SubscriptionId, subscriptionId, StringComparison.OrdinalIgnoreCase))
            .Concat(resolvedProfiles)
            .ToList();

        int removedCount = existingForSub.Count - usedExistingIds.Count;
        PolicyDocument updatedPolicy = currentPolicy with { Profiles = merged };

        // 4. Validate resulting policy (deleted referenced profiles become explicit MissingProxyProfile conflicts -> Block!)
        PolicyValidationResult validation = new PolicyEvaluator(updatedPolicy).Validate();

        return new(
            Success: true,
            Error: null,
            ResultingPolicy: updatedPolicy,
            ImportedCount: resolvedProfiles.Count,
            PreservedIdCount: preservedCount,
            RemovedCount: removedCount,
            NewConflicts: validation.Conflicts);
    }

    private static List<ProxyProfile> ParseStaging(string trimmed, string subscriptionId)
    {
        var list = new List<ProxyProfile>();

        // Try SIP008 JSON first, then Xray JSON array (3x-ui / Happ format)
        if (trimmed.StartsWith('{') || trimmed.StartsWith('['))
        {
            try
            {
                IReadOnlyList<ProxyProfile> sip008 = ShareLinkParser.ParseSip008(trimmed, subscriptionId);
                if (sip008.Count > 0)
                {
                    list.AddRange(sip008);
                    return list;
                }
            }
            catch
            {
            }

            if (trimmed.StartsWith('['))
            {
                try
                {
                    IReadOnlyList<ProxyProfile> xrayProfiles = ParseXrayJsonArray(trimmed, subscriptionId);
                    if (xrayProfiles.Count > 0)
                    {
                        list.AddRange(xrayProfiles);
                        return list;
                    }
                }
                catch
                {
                }
            }
        }

        // Try Base64 decode if payload does not contain URI schemes directly
        string textToSplit = trimmed;
        if (!trimmed.Contains("://", StringComparison.Ordinal))
        {
            string? decoded = ShareLinkParser.TryBase64Decode(trimmed);
            if (!string.IsNullOrWhiteSpace(decoded))
            {
                textToSplit = decoded!;
            }
        }

        string[] lines = textToSplit.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (string line in lines)
        {
            ShareLinkParseResult parsed = ShareLinkParser.Parse(line, subscriptionId);
            if (parsed.Success && parsed.Profile != null)
            {
                list.Add(parsed.Profile);
            }
        }

        return list;
    }

    private static ProxyProfile? FindStableMatch(
        IReadOnlyList<ProxyProfile> existing,
        HashSet<string> usedIds,
        ProxyProfile candidate)
    {
        // Priority 1: Exact StableSourceKey
        ProxyProfile? m = existing.FirstOrDefault(e =>
            !usedIds.Contains(e.ProfileId)
            && !string.IsNullOrWhiteSpace(e.StableSourceKey)
            && string.Equals(e.StableSourceKey, candidate.StableSourceKey, StringComparison.OrdinalIgnoreCase));
        if (m != null) return m;

        // Priority 2: Protocol + Host + Port + Name
        m = existing.FirstOrDefault(e =>
            !usedIds.Contains(e.ProfileId)
            && e.Protocol == candidate.Protocol
            && string.Equals(e.Host, candidate.Host, StringComparison.OrdinalIgnoreCase)
            && e.Port == candidate.Port
            && string.Equals(e.Name, candidate.Name, StringComparison.OrdinalIgnoreCase));
        if (m != null) return m;

        // Priority 3: Protocol + Host + Port (handles server rename without breaking rules)
        return existing.FirstOrDefault(e =>
            !usedIds.Contains(e.ProfileId)
            && e.Protocol == candidate.Protocol
            && string.Equals(e.Host, candidate.Host, StringComparison.OrdinalIgnoreCase)
            && e.Port == candidate.Port);
    }

    private static IReadOnlyList<ProxyProfile> ParseXrayJsonArray(string json, string subscriptionId)
    {
        var result = new List<ProxyProfile>();
        using JsonDocument doc = JsonDocument.Parse(json);
        if (doc.RootElement.ValueKind != JsonValueKind.Array)
        {
            return result;
        }

        foreach (JsonElement item in doc.RootElement.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object) continue;
            string? remarks = item.TryGetProperty("remarks", out JsonElement remEl) && remEl.ValueKind == JsonValueKind.String
                ? remEl.GetString()
                : null;

            if (!item.TryGetProperty("outbounds", out JsonElement outboundsEl) || outboundsEl.ValueKind != JsonValueKind.Array)
            {
                continue;
            }

            foreach (JsonElement ob in outboundsEl.EnumerateArray())
            {
                if (ob.ValueKind != JsonValueKind.Object) continue;
                string? protoStr = ob.TryGetProperty("protocol", out JsonElement pEl) && pEl.ValueKind == JsonValueKind.String
                    ? pEl.GetString()
                    : null;

                ProfileProtocol? protocol = protoStr?.ToLowerInvariant() switch
                {
                    "vless" => ProfileProtocol.VLess,
                    "vmess" => ProfileProtocol.VMess,
                    "trojan" => ProfileProtocol.Trojan,
                    "shadowsocks" => ProfileProtocol.Shadowsocks,
                    _ => null
                };
                if (protocol == null) continue;

                if (!ob.TryGetProperty("settings", out JsonElement settingsEl) || settingsEl.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                string? host = settingsEl.TryGetProperty("address", out JsonElement addrEl) && addrEl.ValueKind == JsonValueKind.String
                    ? addrEl.GetString()
                    : null;
                int port = settingsEl.TryGetProperty("port", out JsonElement portEl) && portEl.ValueKind == JsonValueKind.Number
                    ? portEl.GetInt32()
                    : 0;

                if (string.IsNullOrWhiteSpace(host) || port <= 0 || port > 65535) continue;

                string? password = GetJsonString(settingsEl, "id") ?? GetJsonString(settingsEl, "password");
                string? encryption = GetJsonString(settingsEl, "encryption") ?? GetJsonString(settingsEl, "method");
                string? flow = GetJsonString(settingsEl, "flow");

                StreamTransportSettings? transport = null;
                StreamSecuritySettings? security = null;
                if (ob.TryGetProperty("streamSettings", out JsonElement streamEl) && streamEl.ValueKind == JsonValueKind.Object)
                {
                    transport = ParseXrayStreamTransport(streamEl);
                    security = ParseXrayStreamSecurity(streamEl, host!);
                }

                string name = !string.IsNullOrWhiteSpace(remarks) ? remarks!.Trim() : $"{host}:{port}";
                string stableKey = $"{subscriptionId}:{protocol}:{host}:{port}:{name}";
                string profileId = $"sub-{Guid.NewGuid().ToString("N")[..8]}";

                result.Add(new ProxyProfile(
                    ProfileId: profileId,
                    Name: name,
                    Protocol: protocol.Value,
                    Host: host!.Trim(),
                    Port: port,
                    IsEnabled: true,
                    Password: password,
                    Encryption: encryption,
                    Flow: flow,
                    UseTls: security?.Kind is StreamSecurityKind.Tls or StreamSecurityKind.Reality,
                    Transport: transport,
                    Security: security,
                    SubscriptionId: subscriptionId,
                    StableSourceKey: stableKey));
                break; // One primary profile per Xray config entry
            }
        }

        return result;
    }

    private static string? GetJsonString(JsonElement obj, string propertyName)
    {
        return obj.TryGetProperty(propertyName, out JsonElement el) && el.ValueKind == JsonValueKind.String
            ? el.GetString()
            : null;
    }

    private static StreamTransportSettings? ParseXrayStreamTransport(JsonElement streamEl)
    {
        string network = (GetJsonString(streamEl, "network") ?? "raw").Trim().ToLowerInvariant();
        StreamTransportKind kind = network switch
        {
            "ws" => StreamTransportKind.Ws,
            "grpc" => StreamTransportKind.Grpc,
            "httpupgrade" => StreamTransportKind.HttpUpgrade,
            "xhttp" or "splithttp" => StreamTransportKind.XHttp,
            "kcp" => StreamTransportKind.Kcp,
            _ => StreamTransportKind.Raw
        };

        string? path = null;
        string? host = null;
        string? mode = null;
        string? serviceName = null;
        string? headerType = null;

        if (kind == StreamTransportKind.XHttp && streamEl.TryGetProperty("xhttpSettings", out JsonElement xh) && xh.ValueKind == JsonValueKind.Object)
        {
            path = GetJsonString(xh, "path");
            host = GetJsonString(xh, "host");
            mode = GetJsonString(xh, "mode");
        }
        else if (kind == StreamTransportKind.Ws && streamEl.TryGetProperty("wsSettings", out JsonElement ws) && ws.ValueKind == JsonValueKind.Object)
        {
            path = GetJsonString(ws, "path");
            host = GetJsonString(ws, "host");
        }
        else if (kind == StreamTransportKind.HttpUpgrade && streamEl.TryGetProperty("httpupgradeSettings", out JsonElement hu) && hu.ValueKind == JsonValueKind.Object)
        {
            path = GetJsonString(hu, "path");
            host = GetJsonString(hu, "host");
        }
        else if (kind == StreamTransportKind.Grpc && streamEl.TryGetProperty("grpcSettings", out JsonElement gr) && gr.ValueKind == JsonValueKind.Object)
        {
            serviceName = GetJsonString(gr, "serviceName");
            if (gr.TryGetProperty("multiMode", out JsonElement mm) && mm.ValueKind == JsonValueKind.True)
            {
                mode = "multi";
            }
        }
        else if (kind == StreamTransportKind.Raw && streamEl.TryGetProperty("tcpSettings", out JsonElement tcp) && tcp.ValueKind == JsonValueKind.Object
            && tcp.TryGetProperty("header", out JsonElement hdr) && hdr.ValueKind == JsonValueKind.Object)
        {
            headerType = GetJsonString(hdr, "type");
        }

        return new StreamTransportSettings(
            Kind: kind,
            Host: string.IsNullOrWhiteSpace(host) ? null : host,
            Path: string.IsNullOrWhiteSpace(path) ? null : path,
            ServiceName: string.IsNullOrWhiteSpace(serviceName) ? null : serviceName,
            Mode: string.IsNullOrWhiteSpace(mode) ? null : mode,
            HeaderType: string.IsNullOrWhiteSpace(headerType) ? null : headerType);
    }

    private static StreamSecuritySettings? ParseXrayStreamSecurity(JsonElement streamEl, string fallbackHost)
    {
        string secStr = (GetJsonString(streamEl, "security") ?? "none").Trim().ToLowerInvariant();
        if (secStr == "reality" && streamEl.TryGetProperty("realitySettings", out JsonElement real) && real.ValueKind == JsonValueKind.Object)
        {
            return new StreamSecuritySettings(
                Kind: StreamSecurityKind.Reality,
                ServerName: GetJsonString(real, "serverName") ?? fallbackHost,
                Fingerprint: GetJsonString(real, "fingerprint"),
                PublicKey: GetJsonString(real, "publicKey"),
                ShortId: GetJsonString(real, "shortId"),
                SpiderX: GetJsonString(real, "spiderX"));
        }

        if (secStr == "tls")
        {
            string? sni = fallbackHost;
            string? fp = null;
            string? alpn = null;
            bool allowInsecure = false;

            if (streamEl.TryGetProperty("tlsSettings", out JsonElement tls) && tls.ValueKind == JsonValueKind.Object)
            {
                sni = GetJsonString(tls, "serverName") ?? fallbackHost;
                fp = GetJsonString(tls, "fingerprint");
                if (tls.TryGetProperty("allowInsecure", out JsonElement ins) && ins.ValueKind == JsonValueKind.True)
                {
                    allowInsecure = true;
                }
                if (tls.TryGetProperty("alpn", out JsonElement alpnEl) && alpnEl.ValueKind == JsonValueKind.Array)
                {
                    alpn = string.Join(",", alpnEl.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()));
                }
            }

            return new StreamSecuritySettings(
                Kind: StreamSecurityKind.Tls,
                ServerName: sni,
                AllowInsecure: allowInsecure,
                Fingerprint: fp,
                Alpn: string.IsNullOrWhiteSpace(alpn) ? null : alpn);
        }

        return null;
    }
}
