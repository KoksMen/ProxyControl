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
            return new(false, "No valid supported profiles (VMess/VLESS/Trojan/Shadowsocks/HTTP/SOCKS) found; existing profiles preserved.", currentPolicy, 0, 0, 0, Array.Empty<PolicyConflict>());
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

        // Try SIP008 JSON first, then Xray JSON object/array (3x-ui / Happ / standard Xray format)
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
            catch (JsonException)
            {
                // Fall through to Xray JSON or share-link parsing.
            }

            try
            {
                IReadOnlyList<ProxyProfile> xrayProfiles = ParseXrayJson(trimmed, subscriptionId);
                if (xrayProfiles.Count > 0)
                {
                    list.AddRange(xrayProfiles);
                    return list;
                }
            }
            catch (JsonException)
            {
                // Fall through to line-based share-link parsing.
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

    private static IReadOnlyList<ProxyProfile> ParseXrayJson(string json, string subscriptionId)
    {
        var result = new List<ProxyProfile>();
        using JsonDocument doc = JsonDocument.Parse(json);

        if (doc.RootElement.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement item in doc.RootElement.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.Object)
                {
                    ParseXrayConfigObject(item, subscriptionId, result);
                }
            }
        }
        else if (doc.RootElement.ValueKind == JsonValueKind.Object)
        {
            ParseXrayConfigObject(doc.RootElement, subscriptionId, result);
        }

        return result;
    }

    private static void ParseXrayConfigObject(JsonElement item, string subscriptionId, List<ProxyProfile> result)
    {
        string? rootRemarks = GetJsonString(item, "remarks");

        if (!item.TryGetProperty("outbounds", out JsonElement outboundsEl) || outboundsEl.ValueKind != JsonValueKind.Array)
        {
            return;
        }

        foreach (JsonElement ob in outboundsEl.EnumerateArray())
        {
            if (ob.ValueKind != JsonValueKind.Object) continue;

            string? protoStr = GetJsonString(ob, "protocol");
            ProfileProtocol? protocol = protoStr?.Trim().ToLowerInvariant() switch
            {
                "vless" => ProfileProtocol.VLess,
                "vmess" => ProfileProtocol.VMess,
                "trojan" => ProfileProtocol.Trojan,
                "shadowsocks" => ProfileProtocol.Shadowsocks,
                "http" => ProfileProtocol.Http,
                "https" => ProfileProtocol.Https,
                "socks" or "socks5" => ProfileProtocol.Socks5,
                _ => null
            };
            if (protocol == null) continue;

            if (!ob.TryGetProperty("settings", out JsonElement settingsEl) || settingsEl.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            string? obRemarks = GetJsonString(ob, "remarks");
            string? obTag = GetJsonString(ob, "tag");
            string? baseName = !string.IsNullOrWhiteSpace(obRemarks)
                ? obRemarks!.Trim()
                : (!string.IsNullOrWhiteSpace(rootRemarks)
                    ? rootRemarks!.Trim()
                    : (!string.IsNullOrWhiteSpace(obTag) && !obTag!.Equals("proxy", StringComparison.OrdinalIgnoreCase)
                        ? obTag.Trim()
                        : null));

            StreamTransportSettings? transport = null;
            JsonElement? streamElement = ob.TryGetProperty("streamSettings", out JsonElement streamEl) && streamEl.ValueKind == JsonValueKind.Object
                ? streamEl
                : null;
            if (streamElement.HasValue)
            {
                transport = ParseXrayStreamTransport(streamElement.Value);
            }

            var endpoints = ExtractXrayEndpoints(protocol.Value, settingsEl);
            foreach (XrayOutboundEndpoint ep in endpoints)
            {
                if (string.IsNullOrWhiteSpace(ep.Host) || ep.Port <= 0 || ep.Port > 65535) continue;

                StreamSecuritySettings? security = streamElement.HasValue
                    ? ParseXrayStreamSecurity(streamElement.Value, ep.Host)
                    : null;

                ProfileProtocol effectiveProtocol = protocol.Value == ProfileProtocol.Http
                    && security?.Kind is StreamSecurityKind.Tls
                    ? ProfileProtocol.Https
                    : protocol.Value;

                string name = baseName ?? $"{ep.Host}:{ep.Port}";
                string stableKey = ShareLinkParser.BuildStableKey(subscriptionId, effectiveProtocol, ep.Host, ep.Port, name);

                result.Add(new ProxyProfile(
                    ProfileId: $"sub-{Guid.NewGuid().ToString("N")[..8]}",
                    Name: name,
                    Protocol: effectiveProtocol,
                    Host: ep.Host,
                    Port: ep.Port,
                    IsEnabled: true,
                    Username: ep.Username,
                    Password: ep.Password,
                    Encryption: ep.Encryption,
                    Flow: ep.Flow,
                    AlterId: ep.AlterId,
                    UdpOverTcp: ep.UdpOverTcp,
                    UseTls: effectiveProtocol == ProfileProtocol.Https || security?.Kind is StreamSecurityKind.Tls or StreamSecurityKind.Reality,
                    Transport: transport,
                    Security: security,
                    SubscriptionId: subscriptionId,
                    StableSourceKey: stableKey));
            }
        }
    }

    private sealed record XrayOutboundEndpoint(
        string Host,
        int Port,
        string? Username,
        string? Password,
        string? Encryption,
        string? Flow,
        int AlterId,
        bool UdpOverTcp);

    private static List<XrayOutboundEndpoint> ExtractXrayEndpoints(ProfileProtocol protocol, JsonElement settingsEl)
    {
        var endpoints = new List<XrayOutboundEndpoint>();

        if (settingsEl.TryGetProperty("vnext", out JsonElement vnextEl) && vnextEl.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement node in vnextEl.EnumerateArray())
            {
                if (node.ValueKind != JsonValueKind.Object) continue;
                string host = (GetJsonString(node, "address") ?? string.Empty).Trim();
                int port = GetJsonInt(node, "port");

                JsonElement? userEl = null;
                if (node.TryGetProperty("users", out JsonElement usersEl) && usersEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement u in usersEl.EnumerateArray())
                    {
                        if (u.ValueKind == JsonValueKind.Object)
                        {
                            userEl = u;
                            break;
                        }
                    }
                }

                string? password = userEl.HasValue
                    ? (GetJsonString(userEl.Value, "id") ?? GetJsonString(userEl.Value, "password"))
                    : (GetJsonString(node, "id") ?? GetJsonString(node, "password"));
                string? encryption = userEl.HasValue
                    ? (GetJsonString(userEl.Value, "encryption") ?? GetJsonString(userEl.Value, "security"))
                    : GetJsonString(node, "encryption");
                string? flow = userEl.HasValue ? GetJsonString(userEl.Value, "flow") : GetJsonString(node, "flow");
                int alterId = userEl.HasValue ? GetJsonInt(userEl.Value, "alterId") : GetJsonInt(node, "alterId");

                endpoints.Add(new XrayOutboundEndpoint(host, port, null, password, encryption, flow, alterId, false));
            }

            return endpoints;
        }

        if (settingsEl.TryGetProperty("servers", out JsonElement serversEl) && serversEl.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement srv in serversEl.EnumerateArray())
            {
                if (srv.ValueKind != JsonValueKind.Object) continue;
                string host = (GetJsonString(srv, "address") ?? string.Empty).Trim();
                int port = GetJsonInt(srv, "port");

                string? username = GetJsonString(srv, "user") ?? GetJsonString(srv, "username");
                string? password = GetJsonString(srv, "password") ?? GetJsonString(srv, "pass");
                if (srv.TryGetProperty("users", out JsonElement usersEl) && usersEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement u in usersEl.EnumerateArray())
                    {
                        if (u.ValueKind != JsonValueKind.Object) continue;
                        username ??= GetJsonString(u, "user") ?? GetJsonString(u, "username");
                        password ??= GetJsonString(u, "pass") ?? GetJsonString(u, "password");
                        break;
                    }
                }

                string? method = GetJsonString(srv, "method") ?? GetJsonString(srv, "encryption");
                string? flow = GetJsonString(srv, "flow");
                bool uot = GetJsonBool(srv, "uot");

                endpoints.Add(new XrayOutboundEndpoint(host, port, username, password, method, flow, 0, uot));
            }

            return endpoints;
        }

        // Flat settings schema fallback (custom 3x-ui / Happ compact JSON)
        string flatHost = (GetJsonString(settingsEl, "address") ?? string.Empty).Trim();
        int flatPort = GetJsonInt(settingsEl, "port");
        if (!string.IsNullOrWhiteSpace(flatHost) && flatPort > 0)
        {
            string? username = GetJsonString(settingsEl, "user") ?? GetJsonString(settingsEl, "username");
            string? password = GetJsonString(settingsEl, "id") ?? GetJsonString(settingsEl, "password") ?? GetJsonString(settingsEl, "pass");
            string? encryption = GetJsonString(settingsEl, "encryption") ?? GetJsonString(settingsEl, "method");
            string? flow = GetJsonString(settingsEl, "flow");
            int alterId = GetJsonInt(settingsEl, "alterId");
            bool uot = GetJsonBool(settingsEl, "uot");
            endpoints.Add(new XrayOutboundEndpoint(flatHost, flatPort, username, password, encryption, flow, alterId, uot));
        }

        return endpoints;
    }

    private static string? GetJsonString(JsonElement obj, string propertyName)
    {
        return obj.TryGetProperty(propertyName, out JsonElement el) && el.ValueKind == JsonValueKind.String
            ? el.GetString()
            : null;
    }

    private static int GetJsonInt(JsonElement obj, string propertyName)
    {
        if (!obj.TryGetProperty(propertyName, out JsonElement el)) return 0;
        if (el.ValueKind == JsonValueKind.Number && el.TryGetInt32(out int val)) return val;
        if (el.ValueKind == JsonValueKind.String && int.TryParse(el.GetString(), out int parsed)) return parsed;
        return 0;
    }

    private static bool GetJsonBool(JsonElement obj, string propertyName)
    {
        if (!obj.TryGetProperty(propertyName, out JsonElement el)) return false;
        if (el.ValueKind == JsonValueKind.True) return true;
        if (el.ValueKind == JsonValueKind.String && bool.TryParse(el.GetString(), out bool b)) return b;
        return false;
    }

    private static string? GetFirstJsonArrayString(JsonElement obj, string propertyName)
    {
        if (!obj.TryGetProperty(propertyName, out JsonElement el) || el.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        foreach (JsonElement item in el.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.String)
            {
                string? s = item.GetString();
                if (!string.IsNullOrWhiteSpace(s)) return s;
            }
        }
        return null;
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
                ServerName: GetJsonString(real, "serverName") ?? GetFirstJsonArrayString(real, "serverNames") ?? fallbackHost,
                Fingerprint: GetJsonString(real, "fingerprint"),
                PublicKey: GetJsonString(real, "publicKey"),
                ShortId: GetJsonString(real, "shortId") ?? GetFirstJsonArrayString(real, "shortIds"),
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
