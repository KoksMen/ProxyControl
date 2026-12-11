using System.Collections.Specialized;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Web;
using ProxyControl.Domain;

namespace ProxyControl.Cores;

public sealed record ShareLinkParseResult(
    bool Success,
    ProxyProfile? Profile,
    string? Error);

/// <summary>
/// Adapted from v2rayN (SHA 19d16763ac30fed73aa18338a92a9bc53c773996):
/// VmessFmt.cs, VLESSFmt.cs, TrojanFmt.cs, ShadowsocksFmt.cs, BaseFmt.cs.
/// </summary>
public static class ShareLinkParser
{
    private static readonly HashSet<string> ValidVmessEncryptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "aes-128-gcm", "chacha20-poly1305", "auto", "none", "zero"
    };

    public static ShareLinkParseResult Parse(string? rawUri, string? subscriptionId = null)
    {
        if (string.IsNullOrWhiteSpace(rawUri))
        {
            return new(false, null, "Share URI is empty.");
        }

        string trimmed = rawUri.Trim();
        if (trimmed.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase))
        {
            return ParseVmess(trimmed, subscriptionId);
        }

        if (trimmed.StartsWith("vless://", StringComparison.OrdinalIgnoreCase))
        {
            return ParseVless(trimmed, subscriptionId);
        }

        if (trimmed.StartsWith("trojan://", StringComparison.OrdinalIgnoreCase))
        {
            return ParseTrojan(trimmed, subscriptionId);
        }

        if (trimmed.StartsWith("ss://", StringComparison.OrdinalIgnoreCase))
        {
            return ParseShadowsocks(trimmed, subscriptionId);
        }

        if (trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
        {
            return ParseHttpOrSocks(trimmed, ProfileProtocol.Http, "http://", subscriptionId);
        }

        if (trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            return ParseHttpOrSocks(trimmed, ProfileProtocol.Https, "https://", subscriptionId);
        }

        if (trimmed.StartsWith("socks5://", StringComparison.OrdinalIgnoreCase))
        {
            return ParseHttpOrSocks(trimmed, ProfileProtocol.Socks5, "socks5://", subscriptionId);
        }

        if (trimmed.StartsWith("socks://", StringComparison.OrdinalIgnoreCase))
        {
            return ParseHttpOrSocks(trimmed, ProfileProtocol.Socks5, "socks://", subscriptionId);
        }

        return new(false, null, "Unsupported URI scheme. Supported: vmess://, vless://, trojan://, ss://, http://, https://, socks://, socks5://.");
    }

    public static IReadOnlyList<ProxyProfile> ParseSip008(string json, string? subscriptionId = null)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return Array.Empty<ProxyProfile>();
        }

        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement serversElement;
        if (doc.RootElement.ValueKind == JsonValueKind.Array)
        {
            serversElement = doc.RootElement;
        }
        else if (doc.RootElement.ValueKind == JsonValueKind.Object
            && doc.RootElement.TryGetProperty("servers", out JsonElement inner)
            && inner.ValueKind == JsonValueKind.Array)
        {
            serversElement = inner;
        }
        else
        {
            return Array.Empty<ProxyProfile>();
        }

        var result = new List<ProxyProfile>();
        foreach (JsonElement item in serversElement.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object) continue;

            string host = GetString(item, "server");
            int port = GetInt(item, "server_port");
            string method = GetString(item, "method");
            string password = GetString(item, "password");
            string remarks = GetString(item, "remarks");
            string plugin = GetString(item, "plugin");
            string pluginOpts = GetString(item, "plugin_opts");

            if (string.IsNullOrWhiteSpace(host) || port <= 0 || port > 65535 || string.IsNullOrWhiteSpace(method))
            {
                continue;
            }

            string name = string.IsNullOrWhiteSpace(remarks) ? $"{host}:{port}" : remarks;
            string stableKey = BuildStableKey(subscriptionId, ProfileProtocol.Shadowsocks, host, port, name);
            result.Add(new ProxyProfile(
                ProfileId: Guid.NewGuid().ToString("N"),
                Name: name,
                Protocol: ProfileProtocol.Shadowsocks,
                Host: host,
                Port: port,
                Password: password,
                Encryption: method,
                Plugin: string.IsNullOrWhiteSpace(plugin) ? null : plugin,
                PluginOptions: string.IsNullOrWhiteSpace(pluginOpts) ? null : pluginOpts,
                SubscriptionId: subscriptionId,
                Transport: new StreamTransportSettings(StreamTransportKind.Raw),
                Security: new StreamSecuritySettings(StreamSecurityKind.None),
                StableSourceKey: stableKey));
        }

        return result;
    }

    private static ShareLinkParseResult ParseVmess(string uri, string? subscriptionId)
    {
        string body = uri["vmess://".Length..];
        if (body.Contains('@'))
        {
            return ParseStandardVmess(uri, subscriptionId);
        }

        string? decoded = TryBase64Decode(body);
        if (string.IsNullOrWhiteSpace(decoded))
        {
            return new(false, null, "Invalid base64 VMess payload.");
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(decoded!);
            JsonElement root = doc.RootElement;
            string host = GetString(root, "add");
            int port = GetInt(root, "port");
            string id = GetString(root, "id");
            int alterId = GetInt(root, "aid");
            string scy = GetString(root, "scy");
            string encryption = ValidVmessEncryptions.Contains(scy) ? scy : "auto";
            string ps = GetString(root, "ps");
            string net = GetString(root, "net");
            string type = GetString(root, "type");
            string reqHost = GetString(root, "host");
            string path = GetString(root, "path");
            string tls = GetString(root, "tls");
            string sni = GetString(root, "sni");
            string alpn = GetString(root, "alpn");
            string fp = GetString(root, "fp");
            bool insecure = IsTruthy(GetString(root, "insecure")) || IsTruthy(GetString(root, "allowInsecure"));

            if (string.IsNullOrWhiteSpace(host) || port <= 0 || port > 65535 || string.IsNullOrWhiteSpace(id))
            {
                return new(false, null, "VMess JSON is missing required host, port, or id.");
            }

            StreamTransportKind transportKind = ParseTransportKind(net);
            StreamSecurityKind secKind = tls.Equals("tls", StringComparison.OrdinalIgnoreCase)
                ? StreamSecurityKind.Tls
                : tls.Equals("reality", StringComparison.OrdinalIgnoreCase) ? StreamSecurityKind.Reality : StreamSecurityKind.None;

            string name = string.IsNullOrWhiteSpace(ps) ? $"{host}:{port}" : ps;
            var transport = BuildTransport(transportKind, reqHost, path, type, serviceName: path, mode: type);
            var security = new StreamSecuritySettings(
                Kind: secKind,
                ServerName: string.IsNullOrWhiteSpace(sni) ? (string.IsNullOrWhiteSpace(reqHost) ? host : reqHost) : sni,
                Fingerprint: NullIfEmpty(fp),
                Alpn: NullIfEmpty(alpn),
                AllowInsecure: insecure);

            return new(true, new ProxyProfile(
                ProfileId: Guid.NewGuid().ToString("N"),
                Name: name,
                Protocol: ProfileProtocol.VMess,
                Host: host,
                Port: port,
                Password: id,
                UseTls: secKind != StreamSecurityKind.None,
                SubscriptionId: subscriptionId,
                Encryption: encryption,
                AlterId: alterId,
                Transport: transport,
                Security: security,
                StableSourceKey: BuildStableKey(subscriptionId, ProfileProtocol.VMess, host, port, name)), null);
        }
        catch (JsonException ex)
        {
            return new(false, null, $"Malformed VMess JSON: {ex.Message}");
        }
    }

    private static ShareLinkParseResult ParseStandardVmess(string uriText, string? subscriptionId)
    {
        if (!Uri.TryCreate(uriText, UriKind.Absolute, out Uri? uri) || uri.Port <= 0)
        {
            return new(false, null, "Invalid standard VMess URI.");
        }

        string uuid = Uri.UnescapeDataString(uri.UserInfo);
        if (string.IsNullOrWhiteSpace(uuid))
        {
            return new(false, null, "VMess URI is missing UUID.");
        }

        NameValueCollection query = ParseQueryPreservePlus(uri.Query);
        string rawEnc = query["encryption"] ?? "auto";
        string encryption = ValidVmessEncryptions.Contains(rawEnc) ? rawEnc : "auto";
        string name = ExtractRemarks(uri);

        (StreamTransportSettings transport, StreamSecuritySettings security) = ParseQueryTransportAndSecurity(query, uri.Host);

        return new(true, new ProxyProfile(
            ProfileId: Guid.NewGuid().ToString("N"),
            Name: name,
            Protocol: ProfileProtocol.VMess,
            Host: uri.Host,
            Port: uri.Port,
            Password: uuid,
            UseTls: security.Kind != StreamSecurityKind.None,
            SubscriptionId: subscriptionId,
            Encryption: encryption,
            Transport: transport,
            Security: security,
            StableSourceKey: BuildStableKey(subscriptionId, ProfileProtocol.VMess, uri.Host, uri.Port, name)), null);
    }

    private static ShareLinkParseResult ParseVless(string uriText, string? subscriptionId)
    {
        if (!Uri.TryCreate(uriText, UriKind.Absolute, out Uri? uri) || uri.Port <= 0)
        {
            return new(false, null, "Invalid VLESS URI.");
        }

        string id = Uri.UnescapeDataString(uri.UserInfo);
        if (string.IsNullOrWhiteSpace(id))
        {
            return new(false, null, "VLESS URI is missing UUID/id.");
        }

        NameValueCollection query = ParseQueryPreservePlus(uri.Query);
        string encryption = string.IsNullOrWhiteSpace(query["encryption"]) ? "none" : query["encryption"]!;
        string? flow = NullIfEmpty(query["flow"]);
        string name = ExtractRemarks(uri);

        (StreamTransportSettings transport, StreamSecuritySettings security) = ParseQueryTransportAndSecurity(query, uri.Host);

        return new(true, new ProxyProfile(
            ProfileId: Guid.NewGuid().ToString("N"),
            Name: name,
            Protocol: ProfileProtocol.VLess,
            Host: uri.Host,
            Port: uri.Port,
            Password: id,
            UseTls: security.Kind != StreamSecurityKind.None,
            SubscriptionId: subscriptionId,
            Encryption: encryption,
            Flow: flow,
            Transport: transport,
            Security: security,
            StableSourceKey: BuildStableKey(subscriptionId, ProfileProtocol.VLess, uri.Host, uri.Port, name)), null);
    }

    private static ShareLinkParseResult ParseTrojan(string uriText, string? subscriptionId)
    {
        if (!Uri.TryCreate(uriText, UriKind.Absolute, out Uri? uri) || uri.Port <= 0)
        {
            return new(false, null, "Invalid Trojan URI.");
        }

        string password = Uri.UnescapeDataString(uri.UserInfo);
        if (string.IsNullOrWhiteSpace(password))
        {
            return new(false, null, "Trojan URI is missing password.");
        }

        NameValueCollection query = ParseQueryPreservePlus(uri.Query);
        string name = ExtractRemarks(uri);
        (StreamTransportSettings transport, StreamSecuritySettings security) = ParseQueryTransportAndSecurity(query, uri.Host, defaultSecurity: StreamSecurityKind.Tls);

        return new(true, new ProxyProfile(
            ProfileId: Guid.NewGuid().ToString("N"),
            Name: name,
            Protocol: ProfileProtocol.Trojan,
            Host: uri.Host,
            Port: uri.Port,
            Password: password,
            UseTls: security.Kind != StreamSecurityKind.None,
            SubscriptionId: subscriptionId,
            Transport: transport,
            Security: security,
            StableSourceKey: BuildStableKey(subscriptionId, ProfileProtocol.Trojan, uri.Host, uri.Port, name)), null);
    }

    private static ShareLinkParseResult ParseShadowsocks(string uriText, string? subscriptionId)
    {
        string body = uriText["ss://".Length..];
        string remarks = string.Empty;
        int hashIdx = body.IndexOf('#');
        if (hashIdx >= 0)
        {
            remarks = Uri.UnescapeDataString(body[(hashIdx + 1)..]);
            body = body[..hashIdx];
        }

        // Try legacy ss://base64(method:password@host:port) when no '@' present
        if (!body.Contains('@'))
        {
            string? decoded = TryBase64Decode(body);
            if (string.IsNullOrWhiteSpace(decoded) || !decoded!.Contains('@'))
            {
                return new(false, null, "Invalid legacy Shadowsocks URI.");
            }

            body = decoded;
        }

        string queryPart = string.Empty;
        int qIdx = body.IndexOf('?');
        if (qIdx >= 0)
        {
            queryPart = body[(qIdx + 1)..];
            body = body[..qIdx];
        }

        int atIdx = body.LastIndexOf('@');
        if (atIdx <= 0 || atIdx >= body.Length - 1)
        {
            return new(false, null, "Invalid Shadowsocks host/userinfo separator.");
        }

        string userInfoRaw = body[..atIdx];
        string hostPort = body[(atIdx + 1)..].TrimEnd('/');

        if (!TrySplitHostPort(hostPort, out string host, out int port))
        {
            return new(false, null, "Invalid Shadowsocks host:port.");
        }

        string method;
        string password;
        string decodedPercentUser = Uri.UnescapeDataString(userInfoRaw);
        if (userInfoRaw.Contains(':') || decodedPercentUser.Contains(':'))
        {
            // SS-2022 plain userinfo (handles both literal ':' and percent-encoded '%3A')
            string src = userInfoRaw.Contains(':') ? userInfoRaw : decodedPercentUser;
            int colon = src.IndexOf(':');
            method = Uri.UnescapeDataString(src[..colon]);
            password = Uri.UnescapeDataString(src[(colon + 1)..]);
        }
        else
        {
            string? decodedUser = TryBase64Decode(userInfoRaw);
            if (string.IsNullOrWhiteSpace(decodedUser) || !decodedUser!.Contains(':'))
            {
                return new(false, null, "Invalid base64 Shadowsocks userinfo.");
            }

            int colon = decodedUser.IndexOf(':');
            method = decodedUser[..colon];
            password = decodedUser[(colon + 1)..];
        }

        if (string.IsNullOrWhiteSpace(method))
        {
            return new(false, null, "Shadowsocks encryption method is required.");
        }

        string? plugin = null;
        string? pluginOpts = null;
        var transport = new StreamTransportSettings(StreamTransportKind.Raw);
        var security = new StreamSecuritySettings(StreamSecurityKind.None);

        if (!string.IsNullOrWhiteSpace(queryPart))
        {
            NameValueCollection query = ParseQueryPreservePlus(queryPart);
            string? pluginRaw = query["plugin"];
            if (!string.IsNullOrWhiteSpace(pluginRaw))
            {
                string[] pluginParts = pluginRaw!.Split(';', 2);
                plugin = pluginParts[0].Trim();
                pluginOpts = pluginParts.Length > 1 ? pluginParts[1].Trim() : string.Empty;

                if (plugin.Contains("v2ray-plugin", StringComparison.OrdinalIgnoreCase))
                {
                    Dictionary<string, string> opts = ParseSemicolonOptions(pluginOpts);
                    if (opts.TryGetValue("mux", out string? muxVal) && int.TryParse(muxVal, out int muxInt) && muxInt > 0)
                    {
                        return new(false, null, "Shadowsocks v2ray-plugin with mux > 0 is unsupported.");
                    }

                    bool isTls = opts.ContainsKey("tls");
                    transport = new StreamTransportSettings(
                        StreamTransportKind.Ws,
                        Host: opts.TryGetValue("host", out string? h) ? h : null,
                        Path: opts.TryGetValue("path", out string? p) ? p : "/");
                    security = new StreamSecuritySettings(isTls ? StreamSecurityKind.Tls : StreamSecurityKind.None, ServerName: opts.TryGetValue("host", out string? sni) ? sni : host);
                }
                else if (plugin.Contains("obfs", StringComparison.OrdinalIgnoreCase))
                {
                    Dictionary<string, string> opts = ParseSemicolonOptions(pluginOpts);
                    if (opts.TryGetValue("obfs", out string? obfs) && obfs.Equals("http", StringComparison.OrdinalIgnoreCase))
                    {
                        transport = new StreamTransportSettings(
                            StreamTransportKind.Raw,
                            Host: opts.TryGetValue("obfs-host", out string? oh) ? oh : null,
                            Path: opts.TryGetValue("obfs-uri", out string? ou) ? ou : "/",
                            HeaderType: "http");
                    }
                }
            }
        }

        string name = string.IsNullOrWhiteSpace(remarks) ? $"{host}:{port}" : remarks;
        return new(true, new ProxyProfile(
            ProfileId: Guid.NewGuid().ToString("N"),
            Name: name,
            Protocol: ProfileProtocol.Shadowsocks,
            Host: host,
            Port: port,
            Password: password,
            UseTls: security.Kind != StreamSecurityKind.None,
            SubscriptionId: subscriptionId,
            Encryption: method,
            Plugin: plugin,
            PluginOptions: pluginOpts,
            Transport: transport,
            Security: security,
            StableSourceKey: BuildStableKey(subscriptionId, ProfileProtocol.Shadowsocks, host, port, name)), null);
    }

    private static (StreamTransportSettings Transport, StreamSecuritySettings Security) ParseQueryTransportAndSecurity(
        NameValueCollection query,
        string fallbackHost,
        StreamSecurityKind defaultSecurity = StreamSecurityKind.None)
    {
        StreamTransportKind transportKind = ParseTransportKind(query["type"]);
        string? host = NullIfEmpty(query["host"]);
        string? path = NullIfEmpty(query["path"]);
        string? headerType = NullIfEmpty(query["headerType"]);
        string? serviceName = NullIfEmpty(query["serviceName"]);
        string? mode = NullIfEmpty(query["mode"]);

        StreamTransportSettings transport = BuildTransport(transportKind, host, path, headerType, serviceName, mode);

        string? secStr = query["security"];
        StreamSecurityKind secKind = string.IsNullOrWhiteSpace(secStr)
            ? defaultSecurity
            : secStr!.ToLowerInvariant() switch
            {
                "tls" => StreamSecurityKind.Tls,
                "reality" => StreamSecurityKind.Reality,
                _ => StreamSecurityKind.None
            };

        bool allowInsecure = IsTruthy(query["allowInsecure"]) || IsTruthy(query["insecure"]);
        var security = new StreamSecuritySettings(
            Kind: secKind,
            ServerName: NullIfEmpty(query["sni"]) ?? host ?? fallbackHost,
            Fingerprint: NullIfEmpty(query["fp"]),
            Alpn: NullIfEmpty(query["alpn"]),
            AllowInsecure: allowInsecure,
            PublicKey: NullIfEmpty(query["pbk"]),
            ShortId: NullIfEmpty(query["sid"]),
            SpiderX: NullIfEmpty(query["spx"]));

        return (transport, security);
    }

    private static ShareLinkParseResult ParseHttpOrSocks(
        string uriText,
        ProfileProtocol protocol,
        string schemePrefix,
        string? subscriptionId)
    {
        string normalizedUri = uriText;
        if (protocol == ProfileProtocol.Socks5)
        {
            string body = uriText[schemePrefix.Length..];
            string fragment = string.Empty;
            int hashIdx = body.IndexOf('#');
            if (hashIdx >= 0)
            {
                fragment = body[hashIdx..];
                body = body[..hashIdx];
            }

            if (!body.Contains('@'))
            {
                string? decoded = TryBase64Decode(body);
                if (!string.IsNullOrWhiteSpace(decoded) && (decoded!.Contains('@') || decoded.Contains(':')))
                {
                    normalizedUri = $"{schemePrefix}{decoded}{fragment}";
                }
            }
            else
            {
                int atIdx = body.LastIndexOf('@');
                string userInfo = body[..atIdx];
                if (!userInfo.Contains(':') && !Uri.UnescapeDataString(userInfo).Contains(':'))
                {
                    string? decodedUser = TryBase64Decode(userInfo);
                    if (!string.IsNullOrWhiteSpace(decodedUser) && decodedUser!.Contains(':'))
                    {
                        int colon = decodedUser.IndexOf(':');
                        string u = Uri.EscapeDataString(decodedUser[..colon]);
                        string p = Uri.EscapeDataString(decodedUser[(colon + 1)..]);
                        normalizedUri = $"{schemePrefix}{u}:{p}@{body[(atIdx + 1)..]}{fragment}";
                    }
                }
            }
        }

        if (!Uri.TryCreate(normalizedUri, UriKind.Absolute, out Uri? uri)
            || string.IsNullOrWhiteSpace(uri.Host)
            || uri.Port <= 0
            || uri.Port > 65535)
        {
            return new(false, null, $"Invalid {protocol} proxy URI.");
        }

        string? username = null;
        string? password = null;
        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            int colon = uri.UserInfo.IndexOf(':');
            if (colon >= 0)
            {
                username = Uri.UnescapeDataString(uri.UserInfo[..colon]);
                password = Uri.UnescapeDataString(uri.UserInfo[(colon + 1)..]);
            }
            else
            {
                username = Uri.UnescapeDataString(uri.UserInfo);
            }
        }

        NameValueCollection query = ParseQueryPreservePlus(uri.Query);
        StreamSecurityKind defaultSec = protocol == ProfileProtocol.Https ? StreamSecurityKind.Tls : StreamSecurityKind.None;
        (_, StreamSecuritySettings security) = ParseQueryTransportAndSecurity(query, uri.Host, defaultSecurity: defaultSec);

        string name = ExtractRemarks(uri);
        return new(true, new ProxyProfile(
            ProfileId: Guid.NewGuid().ToString("N"),
            Name: name,
            Protocol: protocol,
            Host: uri.Host,
            Port: uri.Port,
            Username: NullIfEmpty(username),
            Password: password,
            UseTls: protocol == ProfileProtocol.Https || security.Kind != StreamSecurityKind.None,
            SubscriptionId: subscriptionId,
            Transport: new StreamTransportSettings(StreamTransportKind.Raw),
            Security: security,
            StableSourceKey: BuildStableKey(subscriptionId, protocol, uri.Host, uri.Port, name)), null);
    }

    private static StreamTransportSettings BuildTransport(
        StreamTransportKind kind,
        string? host,
        string? path,
        string? headerType,
        string? serviceName,
        string? mode)
    {
        int maxEarlyData = 0;
        string? earlyDataHeader = null;
        string? cleanPath = path;

        // Extract ?ed=2048&eh=... for WebSocket early data (sing-box compatibility)
        if (kind == StreamTransportKind.Ws && !string.IsNullOrWhiteSpace(path))
        {
            int qIdx = path!.IndexOf('?');
            if (qIdx >= 0)
            {
                NameValueCollection pQuery = ParseQueryPreservePlus(path[(qIdx + 1)..]);
                if (int.TryParse(pQuery["ed"], out int ed) && ed > 0)
                {
                    maxEarlyData = ed;
                    earlyDataHeader = NullIfEmpty(pQuery["eh"]) ?? "Sec-WebSocket-Protocol";
                    cleanPath = path[..qIdx];
                }
            }
        }

        return new StreamTransportSettings(
            Kind: kind,
            Host: NullIfEmpty(host),
            Path: NullIfEmpty(cleanPath),
            HeaderType: NullIfEmpty(headerType),
            ServiceName: NullIfEmpty(serviceName),
            Mode: NullIfEmpty(mode),
            MaxEarlyData: maxEarlyData,
            EarlyDataHeaderName: earlyDataHeader);
    }

    private static StreamTransportKind ParseTransportKind(string? net) =>
        (net ?? "raw").Trim().ToLowerInvariant() switch
        {
            "ws" => StreamTransportKind.Ws,
            "grpc" => StreamTransportKind.Grpc,
            "httpupgrade" => StreamTransportKind.HttpUpgrade,
            "xhttp" or "splithttp" => StreamTransportKind.XHttp,
            "kcp" => StreamTransportKind.Kcp,
            "quic" => StreamTransportKind.Quic,
            "xdrive" => StreamTransportKind.XDrive,
            _ => StreamTransportKind.Raw
        };

    public static string BuildStableKey(string? subscriptionId, ProfileProtocol protocol, string host, int port, string name) =>
        $"{subscriptionId ?? "manual"}|{protocol}|{host.Trim().ToLowerInvariant()}|{port}|{name.Trim()}";

    private static string ExtractRemarks(Uri uri)
    {
        string frag = uri.Fragment.TrimStart('#');
        string decoded = string.IsNullOrWhiteSpace(frag) ? string.Empty : Uri.UnescapeDataString(frag);
        return string.IsNullOrWhiteSpace(decoded) ? $"{uri.Host}:{uri.Port}" : decoded;
    }

    private static bool TrySplitHostPort(string hostPort, out string host, out int port)
    {
        host = string.Empty;
        port = 0;
        if (hostPort.StartsWith('['))
        {
            int closeBracket = hostPort.IndexOf(']');
            if (closeBracket <= 1 || closeBracket + 2 >= hostPort.Length || hostPort[closeBracket + 1] != ':')
            {
                return false;
            }

            host = hostPort[1..closeBracket];
            return int.TryParse(hostPort[(closeBracket + 2)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out port) && port is > 0 and <= 65535;
        }

        int colon = hostPort.LastIndexOf(':');
        if (colon <= 0 || colon >= hostPort.Length - 1) return false;

        host = hostPort[..colon];
        return int.TryParse(hostPort[(colon + 1)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out port) && port is > 0 and <= 65535;
    }

    private static Dictionary<string, string> ParseSemicolonOptions(string opts)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string part in opts.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = part.IndexOf('=');
            if (eq > 0)
            {
                dict[part[..eq].Trim()] = part[(eq + 1)..].Trim();
            }
            else
            {
                dict[part.Trim()] = "1";
            }
        }
        return dict;
    }

    private static NameValueCollection ParseQueryPreservePlus(string query)
    {
        var col = new NameValueCollection(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(query)) return col;
        string trimmed = query.StartsWith('?') ? query[1..] : query;
        foreach (string part in trimmed.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = part.IndexOf('=');
            if (eq > 0)
            {
                string key = Uri.UnescapeDataString(part[..eq]);
                string val = Uri.UnescapeDataString(part[(eq + 1)..]);
                col[key] = val;
            }
            else
            {
                col[Uri.UnescapeDataString(part)] = string.Empty;
            }
        }
        return col;
    }

    public static string? TryBase64Decode(string input)
    {
        try
        {
            // Strip embedded newlines/whitespace BEFORE computing Base64 mod-4 padding (handles 76-char wrapped subscriptions)
            var sb = new StringBuilder(input.Length);
            foreach (char c in input)
            {
                if (!char.IsWhiteSpace(c)) sb.Append(c == '-' ? '+' : c == '_' ? '/' : c);
            }
            string s = sb.ToString();
            int mod = s.Length % 4;
            if (mod > 0) s = s.PadRight(s.Length + (4 - mod), '=');
            return Encoding.UTF8.GetString(Convert.FromBase64String(s));
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            System.Diagnostics.Trace.WriteLine($"[ShareLinkParser] Base64 decode failed: {ex.Message}");
            return null;
        }
    }

    private static string GetString(JsonElement obj, string prop)
    {
        if (!obj.TryGetProperty(prop, out JsonElement el)) return string.Empty;
        return el.ValueKind switch
        {
            JsonValueKind.String => el.GetString() ?? string.Empty,
            JsonValueKind.Number => el.GetRawText(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            _ => string.Empty
        };
    }

    private static int GetInt(JsonElement obj, string prop)
    {
        if (!obj.TryGetProperty(prop, out JsonElement el)) return 0;
        if (el.ValueKind == JsonValueKind.Number && el.TryGetInt32(out int n)) return n;
        if (el.ValueKind == JsonValueKind.String && int.TryParse(el.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int s)) return s;
        return 0;
    }

    private static bool IsTruthy(string? value) =>
        value != null && (value == "1" || value.Equals("true", StringComparison.OrdinalIgnoreCase));

    private static string? NullIfEmpty(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
