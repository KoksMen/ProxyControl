using System.Text.Json;
using System.Text.Json.Nodes;
using ProxyControl.Domain;

namespace ProxyControl.Cores;

public sealed record ProxyOnlyConfigOptions(
    string ListenAddress = "127.0.0.1",
    int LocalSocksPort = 10808,
    int LocalHttpPort = 10809,
    bool EnableUdp = true);

/// <summary>
/// Generates Xray-core JSON configs for ProxyOnly mode.
/// Adapted from v2rayN V2rayOutboundService.cs (SHA 19d16763ac30fed73aa18338a92a9bc53c773996).
/// Per ADR 0001, Xray never owns TUN.
/// </summary>
public static class XrayConfigGenerator
{
    private static readonly JsonSerializerOptions PrettyOptions = new() { WriteIndented = true };

    public static string GenerateProxyOnlyConfig(ProxyProfile profile, ProxyOnlyConfigOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(profile);
        options ??= new ProxyOnlyConfigOptions();

        CoreValidationResult validation = ProfileCoreValidator.Validate(profile, CoreEngineKind.Xray);
        if (!validation.IsValid)
        {
            throw new InvalidOperationException($"Xray profile validation failed: {string.Join("; ", validation.Errors)}");
        }

        var root = new JsonObject
        {
            ["log"] = new JsonObject { ["loglevel"] = "warning" },
            ["inbounds"] = new JsonArray
            {
                new JsonObject
                {
                    ["tag"] = "socks-in",
                    ["listen"] = options.ListenAddress,
                    ["port"] = options.LocalSocksPort,
                    ["protocol"] = "socks",
                    ["settings"] = new JsonObject { ["auth"] = "noauth", ["udp"] = options.EnableUdp }
                },
                new JsonObject
                {
                    ["tag"] = "http-in",
                    ["listen"] = options.ListenAddress,
                    ["port"] = options.LocalHttpPort,
                    ["protocol"] = "http"
                }
            },
            ["outbounds"] = new JsonArray
            {
                BuildOutbound(profile, "proxy"),
                new JsonObject { ["tag"] = "direct", ["protocol"] = "freedom" },
                new JsonObject { ["tag"] = "block", ["protocol"] = "blackhole" }
            },
            ["routing"] = new JsonObject
            {
                ["domainStrategy"] = "AsIs",
                ["rules"] = new JsonArray
                {
                    new JsonObject
                    {
                        ["type"] = "field",
                        ["network"] = "tcp,udp",
                        ["outboundTag"] = "proxy"
                    }
                }
            }
        };

        return root.ToJsonString(PrettyOptions);
    }

    public static JsonObject BuildOutbound(ProxyProfile profile, string tag)
    {
        JsonObject outbound = profile.Protocol switch
        {
            ProfileProtocol.VMess => new JsonObject
            {
                ["tag"] = tag,
                ["protocol"] = "vmess",
                ["settings"] = new JsonObject
                {
                    ["vnext"] = new JsonArray
                    {
                        new JsonObject
                        {
                            ["address"] = profile.Host,
                            ["port"] = profile.Port,
                            ["users"] = new JsonArray
                            {
                                new JsonObject
                                {
                                    ["id"] = profile.Password ?? string.Empty,
                                    ["alterId"] = profile.AlterId,
                                    ["security"] = string.IsNullOrWhiteSpace(profile.Encryption) ? "auto" : profile.Encryption
                                }
                            }
                        }
                    }
                },
                ["streamSettings"] = BuildStreamSettings(profile)
            },
            ProfileProtocol.VLess => new JsonObject
            {
                ["tag"] = tag,
                ["protocol"] = "vless",
                ["settings"] = new JsonObject
                {
                    ["vnext"] = new JsonArray
                    {
                        new JsonObject
                        {
                            ["address"] = profile.Host,
                            ["port"] = profile.Port,
                            ["users"] = new JsonArray
                            {
                                new JsonObject
                                {
                                    ["id"] = profile.Password ?? string.Empty,
                                    ["encryption"] = string.IsNullOrWhiteSpace(profile.Encryption) ? "none" : profile.Encryption,
                                    ["flow"] = profile.Flow ?? string.Empty
                                }
                            }
                        }
                    }
                },
                ["streamSettings"] = BuildStreamSettings(profile)
            },
            ProfileProtocol.Trojan => new JsonObject
            {
                ["tag"] = tag,
                ["protocol"] = "trojan",
                ["settings"] = new JsonObject
                {
                    ["servers"] = new JsonArray
                    {
                        new JsonObject
                        {
                            ["address"] = profile.Host,
                            ["port"] = profile.Port,
                            ["password"] = profile.Password ?? string.Empty,
                            ["ota"] = false,
                            ["level"] = 1
                        }
                    }
                },
                ["streamSettings"] = BuildStreamSettings(profile)
            },
            ProfileProtocol.Shadowsocks => new JsonObject
            {
                ["tag"] = tag,
                ["protocol"] = "shadowsocks",
                ["settings"] = new JsonObject
                {
                    ["servers"] = new JsonArray
                    {
                        new JsonObject
                        {
                            ["address"] = profile.Host,
                            ["port"] = profile.Port,
                            ["method"] = profile.Encryption ?? "aes-256-gcm",
                            ["password"] = profile.Password ?? string.Empty,
                            ["uot"] = profile.UdpOverTcp,
                            ["ota"] = false,
                            ["level"] = 1
                        }
                    }
                },
                ["streamSettings"] = BuildStreamSettings(profile)
            },
            ProfileProtocol.Socks5 => BuildSocksOrHttpOutbound(profile, tag, "socks"),
            ProfileProtocol.Http or ProfileProtocol.Https => BuildSocksOrHttpOutbound(profile, tag, "http"),
            _ => throw new NotSupportedException($"Unsupported protocol '{profile.Protocol}'.")
        };

        return outbound;
    }

    private static JsonObject BuildSocksOrHttpOutbound(ProxyProfile profile, string tag, string protocol)
    {
        var server = new JsonObject
        {
            ["address"] = profile.Host,
            ["port"] = profile.Port
        };

        if (!string.IsNullOrWhiteSpace(profile.Username))
        {
            server["users"] = new JsonArray
            {
                new JsonObject
                {
                    ["user"] = profile.Username,
                    ["pass"] = profile.Password ?? string.Empty
                }
            };
        }

        return new JsonObject
        {
            ["tag"] = tag,
            ["protocol"] = protocol,
            ["settings"] = new JsonObject { ["servers"] = new JsonArray { server } }
        };
    }

    private static JsonObject BuildStreamSettings(ProxyProfile profile)
    {
        StreamTransportSettings transport = profile.Transport ?? new StreamTransportSettings();
        StreamSecuritySettings security = profile.Security ?? new StreamSecuritySettings(profile.UseTls ? StreamSecurityKind.Tls : StreamSecurityKind.None);

        string network = transport.Kind switch
        {
            StreamTransportKind.Ws => "ws",
            StreamTransportKind.Grpc => "grpc",
            StreamTransportKind.HttpUpgrade => "httpupgrade",
            StreamTransportKind.XHttp => "xhttp",
            StreamTransportKind.Kcp => "kcp",
            StreamTransportKind.XDrive => "xdrive",
            _ => "raw"
        };

        var stream = new JsonObject
        {
            ["network"] = network,
            ["security"] = security.Kind switch
            {
                StreamSecurityKind.Tls => "tls",
                StreamSecurityKind.Reality => "reality",
                _ => "none"
            }
        };

        if (security.Kind == StreamSecurityKind.Tls)
        {
            var tls = new JsonObject
            {
                ["serverName"] = security.ServerName ?? profile.Host,
                ["allowInsecure"] = security.AllowInsecure
            };
            if (!string.IsNullOrWhiteSpace(security.Fingerprint)) tls["fingerprint"] = security.Fingerprint;
            if (!string.IsNullOrWhiteSpace(security.Alpn))
            {
                var alpnArr = new JsonArray();
                foreach (string a in security.Alpn.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    alpnArr.Add(a);
                }
                tls["alpn"] = alpnArr;
            }
            stream["tlsSettings"] = tls;
        }
        else if (security.Kind == StreamSecurityKind.Reality)
        {
            var reality = new JsonObject
            {
                ["serverName"] = security.ServerName ?? profile.Host,
                ["fingerprint"] = string.IsNullOrWhiteSpace(security.Fingerprint) ? "chrome" : security.Fingerprint,
                ["publicKey"] = security.PublicKey ?? string.Empty,
                ["shortId"] = security.ShortId ?? string.Empty,
                ["spiderX"] = security.SpiderX ?? "/"
            };
            stream["realitySettings"] = reality;
        }

        switch (transport.Kind)
        {
            case StreamTransportKind.Ws:
                var ws = new JsonObject { ["path"] = transport.Path ?? "/" };
                if (!string.IsNullOrWhiteSpace(transport.Host)) ws["host"] = transport.Host;
                stream["wsSettings"] = ws;
                break;

            case StreamTransportKind.Grpc:
                stream["grpcSettings"] = new JsonObject
                {
                    ["serviceName"] = transport.ServiceName ?? transport.Path ?? string.Empty,
                    ["multiMode"] = string.Equals(transport.Mode, "multi", StringComparison.OrdinalIgnoreCase)
                };
                break;

            case StreamTransportKind.HttpUpgrade:
                var hu = new JsonObject { ["path"] = transport.Path ?? "/" };
                if (!string.IsNullOrWhiteSpace(transport.Host)) hu["host"] = transport.Host;
                stream["httpupgradeSettings"] = hu;
                break;

            case StreamTransportKind.XHttp:
                var xh = new JsonObject
                {
                    ["path"] = transport.Path ?? "/",
                    ["mode"] = string.IsNullOrWhiteSpace(transport.Mode) ? "auto" : transport.Mode
                };
                if (!string.IsNullOrWhiteSpace(transport.Host)) xh["host"] = transport.Host;
                stream["xhttpSettings"] = xh;
                break;
        }

        return stream;
    }
}
