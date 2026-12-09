using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using ProxyControl.Contracts;
using ProxyControl.Domain;

namespace ProxyControl.Cores;

public sealed record ProxyOnlyConfigOptions(
    string ListenAddress = "127.0.0.1",
    int LocalSocksPort = 10808,
    int LocalHttpPort = 10809,
    bool EnableUdp = true);

public sealed record XrayRuntimeOptions(
    TransportMode TransportMode = TransportMode.ProxyOnly,
    string ListenAddress = "127.0.0.1",
    int LocalSocksPort = 10808,
    int LocalHttpPort = 10809,
    bool EnableUdp = true,
    string TunInterfaceName = "ProxyControlNextTUN",
    int TunMtu = 1400,
    string? InternalAuthPassword = null);

/// <summary>
/// Generates Xray-core JSON configs for ProxyOnly, TunOnly, and Mixed modes.
/// Adapted from v2rayN V2rayOutboundService.cs (SHA 19d16763ac30fed73aa18338a92a9bc53c773996).
/// </summary>
public static class XrayConfigGenerator
{
    private static readonly JsonSerializerOptions PrettyOptions = new() { WriteIndented = true };

    public static string GenerateProxyOnlyConfig(ProxyProfile profile, ProxyOnlyConfigOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(profile);
        options ??= new ProxyOnlyConfigOptions();
        return GenerateTransportConfig(
            profile,
            new XrayRuntimeOptions(
                TransportMode: TransportMode.ProxyOnly,
                ListenAddress: options.ListenAddress,
                LocalSocksPort: options.LocalSocksPort,
                LocalHttpPort: options.LocalHttpPort,
                EnableUdp: options.EnableUdp));
    }

    public static string GenerateTransportConfig(
        ProxyProfile profile,
        XrayRuntimeOptions? options = null,
        PolicyDocument? policy = null)
    {
        ArgumentNullException.ThrowIfNull(profile);
        return GenerateMultiProfileTransportConfig(new[] { profile }, options, policy, profile.ProfileId);
    }

    public static string GenerateMultiProfileTransportConfig(
        IReadOnlyList<ProxyProfile> profiles,
        XrayRuntimeOptions? options = null,
        PolicyDocument? policy = null,
        string? defaultProfileId = null)
    {
        ArgumentNullException.ThrowIfNull(profiles);
        options ??= new XrayRuntimeOptions();

        List<ProxyProfile> enabledProfiles = profiles.Where(p => p.IsEnabled).ToList();
        if (enabledProfiles.Count == 0)
        {
            throw new InvalidOperationException("At least one enabled profile is required to generate Xray config.");
        }

        var validProfiles = new List<ProxyProfile>();
        var validationErrors = new List<string>();
        foreach (ProxyProfile p in enabledProfiles)
        {
            CoreValidationResult validation = ProfileCoreValidator.Validate(p, CoreEngineKind.Xray);
            if (validation.IsValid)
            {
                validProfiles.Add(p);
            }
            else
            {
                validationErrors.Add($"{p.Name}: {string.Join(", ", validation.Errors)}");
            }
        }

        if (validProfiles.Count == 0)
        {
            throw new InvalidOperationException($"Xray profile validation failed: {string.Join("; ", validationErrors)}");
        }

        ProxyProfile? defaultProfile = !string.IsNullOrWhiteSpace(defaultProfileId)
            ? validProfiles.FirstOrDefault(p => string.Equals(p.ProfileId, defaultProfileId, StringComparison.OrdinalIgnoreCase))
            : validProfiles[0];

        if (defaultProfile == null)
        {
            string? specificError = validationErrors.FirstOrDefault(e =>
                enabledProfiles.Any(ep => string.Equals(ep.ProfileId, defaultProfileId, StringComparison.OrdinalIgnoreCase) && e.StartsWith(ep.Name + ":", StringComparison.Ordinal)));
            throw new InvalidOperationException(specificError != null
                ? $"Selected server is not supported by Xray ({specificError})."
                : $"Selected default profile '{defaultProfileId}' is not available in enabled Xray profiles.");
        }

        var profileTagMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var outbounds = new JsonArray();

        profileTagMap[defaultProfile.ProfileId] = "proxy";
        outbounds.Add(BuildOutbound(defaultProfile, "proxy"));

        foreach (ProxyProfile p in validProfiles)
        {
            if (profileTagMap.ContainsKey(p.ProfileId)) continue;
            string tag = $"proxy-{p.ProfileId}";
            profileTagMap[p.ProfileId] = tag;
            outbounds.Add(BuildOutbound(p, tag));
        }

        outbounds.Add(new JsonObject { ["tag"] = "direct", ["protocol"] = "freedom" });
        outbounds.Add(new JsonObject { ["tag"] = "block", ["protocol"] = "blackhole" });

        var inbounds = new JsonArray();
        string internalAuthPassword = !string.IsNullOrWhiteSpace(options.InternalAuthPassword)
            ? options.InternalAuthPassword!
            : Convert.ToHexString(RandomNumberGenerator.GetBytes(16));

        if (options.TransportMode is TransportMode.ProxyOnly or TransportMode.Mixed)
        {
            var socksAccounts = new JsonArray();
            var httpAccounts = new JsonArray();
            foreach (ProxyProfile p in validProfiles)
            {
                socksAccounts.Add(new JsonObject
                {
                    ["user"] = p.ProfileId,
                    ["pass"] = internalAuthPassword
                });
                httpAccounts.Add(new JsonObject
                {
                    ["user"] = p.ProfileId,
                    ["pass"] = internalAuthPassword
                });
            }

            var socksSettings = new JsonObject
            {
                ["auth"] = "password",
                ["udp"] = options.EnableUdp,
                ["accounts"] = socksAccounts
            };
            var httpSettings = new JsonObject
            {
                ["accounts"] = httpAccounts
            };

            inbounds.Add(new JsonObject
            {
                ["tag"] = "socks-in",
                ["listen"] = options.ListenAddress,
                ["port"] = options.LocalSocksPort,
                ["protocol"] = "socks",
                ["settings"] = socksSettings
            });
            inbounds.Add(new JsonObject
            {
                ["tag"] = "http-in",
                ["listen"] = options.ListenAddress,
                ["port"] = options.LocalHttpPort,
                ["protocol"] = "http",
                ["settings"] = httpSettings
            });
        }

        if (options.TransportMode is TransportMode.TunOnly or TransportMode.Mixed)
        {
            inbounds.Add(new JsonObject
            {
                ["tag"] = "tun-in",
                ["port"] = 0,
                ["protocol"] = "tun",
                ["settings"] = new JsonObject
                {
                    ["name"] = options.TunInterfaceName,
                    ["MTU"] = options.TunMtu,
                    ["userLevel"] = 0
                }
            });
        }

        var routingRules = new JsonArray();
        bool isBlockAll = policy?.ProtectionMode == FirewallProtectionMode.BlockAll;

        if (policy != null)
        {
            foreach (BlockOverlayEntry overlay in policy.BlockOverlays)
            {
                if (overlay.Direction == TrafficDirection.Inbound)
                {
                    continue;
                }
                JsonObject? rule = BuildXrayRouteRule(overlay.ScopeKind, overlay.MatchKind, overlay.DestinationPattern, "block", lanOnly: false);
                if (rule != null) routingRules.Add(rule);
            }

            AppendXrayPolicyRules(routingRules, policy, profileTagMap, isBlockAll, lanOnlyOnly: true);
        }

        if (!isBlockAll && validProfiles.Count >= 1 && options.TransportMode is TransportMode.ProxyOnly or TransportMode.Mixed)
        {
            foreach (KeyValuePair<string, string> kv in profileTagMap)
            {
                routingRules.Add(new JsonObject
                {
                    ["type"] = "field",
                    ["inboundTag"] = new JsonArray { "socks-in", "http-in" },
                    ["user"] = new JsonArray { kv.Key },
                    ["outboundTag"] = kv.Value
                });
            }
        }

        if (policy != null)
        {
            AppendXrayPolicyRules(routingRules, policy, profileTagMap, isBlockAll, lanOnlyOnly: false);
        }

        string finalOutbound = policy == null
            ? "proxy"
            : policy.ProtectionMode is FirewallProtectionMode.Normal or FirewallProtectionMode.BlockAll
                ? "block"
                : ResolveOutboundTag(policy.GlobalDefaultRoute, profileTagMap, "block");

        routingRules.Add(new JsonObject
        {
            ["type"] = "field",
            ["network"] = "tcp,udp",
            ["outboundTag"] = finalOutbound
        });

        bool hasLanOnlyDomainRule = !isBlockAll
            && policy != null
            && policy.Rules.Any(r =>
                r.IsEnabled
                && r.ScopeKind == RuleScopeKind.Global
                && r.Decision.LanOnly
                && r.MatchKind is DestinationMatchKind.ExactDomain or DestinationMatchKind.WildcardDomain);

        var root = new JsonObject
        {
            ["log"] = new JsonObject { ["loglevel"] = "warning" },
            ["inbounds"] = inbounds,
            ["outbounds"] = outbounds,
            ["routing"] = new JsonObject
            {
                ["domainStrategy"] = hasLanOnlyDomainRule ? "IPOnDemand" : "AsIs",
                ["rules"] = routingRules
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

    private static void AppendXrayPolicyRules(
        JsonArray routingRules,
        PolicyDocument policy,
        IReadOnlyDictionary<string, string> profileTagMap,
        bool isBlockAll,
        bool lanOnlyOnly)
    {
        foreach (PolicyRule pRule in policy.Rules
            .Where(r => r.IsEnabled && r.Decision.LanOnly == lanOnlyOnly)
            .OrderBy(GetRulePriorityRank))
        {
            if (pRule.Direction == TrafficDirection.Inbound)
            {
                continue;
            }
            if (isBlockAll && pRule.Decision.Action is RouteAction.Direct or RouteAction.Proxy)
            {
                continue;
            }

            string outboundTag = ResolveOutboundTag(pRule.Decision, profileTagMap, "block");
            JsonObject? rule = BuildXrayRouteRule(pRule.ScopeKind, pRule.MatchKind, pRule.DestinationPattern, outboundTag, pRule.Decision.LanOnly);
            if (rule != null) routingRules.Add(rule);
        }
    }

    private static string ResolveOutboundTag(
        RouteDecision? decision,
        IReadOnlyDictionary<string, string> profileTagMap,
        string fallbackOutbound)
    {
        if (decision == null) return fallbackOutbound;
        if (decision.LanOnly && decision.Action != RouteAction.Block) return "direct";
        return decision.Action switch
        {
            RouteAction.Direct => "direct",
            RouteAction.Proxy => !string.IsNullOrWhiteSpace(decision.ProfileId)
                && profileTagMap.TryGetValue(decision.ProfileId!, out string? mappedTag)
                    ? mappedTag
                    : "proxy",
            _ => fallbackOutbound
        };
    }

    private static JsonObject? BuildXrayRouteRule(
        RuleScopeKind scopeKind,
        DestinationMatchKind matchKind,
        string pattern,
        string outboundTag,
        bool lanOnly)
    {
        // Xray routing rules on Windows do not filter by process_name; app/group rules are enforced by TcpProxyService/WFP.
        // Never widen an App or Group rule into a Global Xray rule.
        if (scopeKind != RuleScopeKind.Global)
        {
            return null;
        }

        var rule = new JsonObject
        {
            ["type"] = "field",
            ["outboundTag"] = outboundTag
        };

        switch (matchKind)
        {
            case DestinationMatchKind.ExactDomain:
                rule["domain"] = new JsonArray { $"full:{pattern.Trim().ToLowerInvariant()}" };
                break;
            case DestinationMatchKind.WildcardDomain:
                string suffix = pattern.Trim().TrimStart('*').TrimStart('.').ToLowerInvariant();
                rule["domain"] = new JsonArray { $"domain:{suffix}" };
                break;
            case DestinationMatchKind.ExactIp:
                if (lanOnly && !string.Equals(outboundTag, "block", StringComparison.Ordinal) && !IsLanOrLoopbackPattern(pattern))
                {
                    return null;
                }
                rule["ip"] = new JsonArray { pattern.Contains(':') ? pattern.Trim() + "/128" : pattern.Trim() + "/32" };
                break;
            case DestinationMatchKind.Cidr:
                if (lanOnly && !string.Equals(outboundTag, "block", StringComparison.Ordinal) && !IsLanOrLoopbackPattern(pattern))
                {
                    return null;
                }
                rule["ip"] = new JsonArray { pattern.Trim() };
                break;
            case DestinationMatchKind.Any:
                if (!lanOnly) return null;
                break;
        }

        if (lanOnly && matchKind is DestinationMatchKind.Any or DestinationMatchKind.ExactDomain or DestinationMatchKind.WildcardDomain)
        {
            rule["ip"] = CreateLanIpArray();
        }

        return rule;
    }

    private static JsonArray CreateLanIpArray() => new()
    {
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10"
    };

    private static bool IsLanOrLoopbackPattern(string pattern)
    {
        string trimmed = pattern.Trim();
        int slash = trimmed.IndexOf('/');
        string ipPart = slash > 0 ? trimmed.Substring(0, slash) : trimmed;
        if (!IPAddress.TryParse(ipPart, out IPAddress? ip))
        {
            return false;
        }

        int maxPrefix = ip.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32;
        int prefix = maxPrefix;
        if (slash > 0)
        {
            if (!int.TryParse(trimmed.Substring(slash + 1), out prefix) || prefix < 0 || prefix > maxPrefix)
            {
                return false;
            }
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            if (prefix < 96)
            {
                return false;
            }
            ip = ip.MapToIPv4();
            prefix -= 96;
        }

        byte[] bytes = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork && bytes.Length == 4)
        {
            if (bytes[0] == 127) return prefix >= 8;
            if (bytes[0] == 10) return prefix >= 8;
            if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) return prefix >= 12;
            if (bytes[0] == 192 && bytes[1] == 168) return prefix >= 16;
            if (bytes[0] == 169 && bytes[1] == 254) return prefix >= 16;
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6 && bytes.Length == 16)
        {
            if (IPAddress.IsLoopback(ip)) return prefix == 128;
            bool isLinkLocal = bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80;
            if (isLinkLocal) return prefix >= 10;
            bool isUla = (bytes[0] & 0xFE) == 0xFC;
            if (isUla) return prefix >= 7;
            return false;
        }

        return false;
    }

    private static int GetRulePriorityRank(PolicyRule rule)
    {
        int actionTie = rule.Decision.Action == RouteAction.Block ? 0 : 1;
        int level = (rule.ScopeKind, rule.MatchKind, rule.Decision.Action) switch
        {
            (RuleScopeKind.Global, DestinationMatchKind.ExactDomain or DestinationMatchKind.ExactIp, RouteAction.Block) => 40,
            (RuleScopeKind.Global, DestinationMatchKind.WildcardDomain or DestinationMatchKind.Cidr, RouteAction.Block) => 42,
            (RuleScopeKind.Global, DestinationMatchKind.Any, RouteAction.Block) => 44,
            (RuleScopeKind.Global, DestinationMatchKind.ExactDomain or DestinationMatchKind.ExactIp, _) => 80,
            (RuleScopeKind.Global, DestinationMatchKind.WildcardDomain or DestinationMatchKind.Cidr, _) => 82,
            (RuleScopeKind.Global, DestinationMatchKind.Any, _) => 84,
            _ => 90
        };
        return level * 10 + actionTie;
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

        var outbound = new JsonObject
        {
            ["tag"] = tag,
            ["protocol"] = protocol,
            ["settings"] = new JsonObject { ["servers"] = new JsonArray { server } }
        };

        if (profile.Protocol == ProfileProtocol.Https || profile.UseTls)
        {
            outbound["streamSettings"] = BuildStreamSettings(profile with
            {
                Security = profile.Security ?? new StreamSecuritySettings(StreamSecurityKind.Tls, ServerName: profile.Host)
            });
        }

        return outbound;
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

            case StreamTransportKind.Kcp:
                var kcp = new JsonObject
                {
                    ["mtu"] = 1350,
                    ["tti"] = 50,
                    ["uplinkCapacity"] = 5,
                    ["downlinkCapacity"] = 20,
                    ["congestion"] = false,
                    ["readBufferSize"] = 2,
                    ["writeBufferSize"] = 2,
                    ["header"] = new JsonObject
                    {
                        ["type"] = string.IsNullOrWhiteSpace(transport.HeaderType) ? "none" : transport.HeaderType
                    }
                };
                stream["kcpSettings"] = kcp;
                break;
        }

        return stream;
    }
}
