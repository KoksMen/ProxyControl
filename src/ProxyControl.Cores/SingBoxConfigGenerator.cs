using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using ProxyControl.Contracts;
using ProxyControl.Domain;

namespace ProxyControl.Cores;

public sealed record SingBoxRuntimeOptions(
    TransportMode TransportMode = TransportMode.ProxyOnly,
    string ListenAddress = "127.0.0.1",
    int LocalMixedPort = 10808,
    string TunInterfaceName = "ProxyControlNextTUN",
    string TunAddressCidr = "172.19.0.1/30",
    int TunMtu = 1400,
    bool StrictRoute = true,
    bool Ipv4OnlyDns = true,
    string BootstrapDnsServer = "1.1.1.1",
    IReadOnlyList<string>? CoreBypassProcessNames = null,
    string? InternalAuthPassword = null);

/// <summary>
/// Generates sing-box JSON configs for ProxyOnly, TunOnly, and Mixed modes (PCN-030 / PCN-050).
/// Adapted from v2rayN SingboxOutboundService.cs, SingboxInboundService.cs, SingboxRoutingService.cs (SHA 19d16763ac30fed73aa18338a92a9bc53c773996).
/// Per ADR 0001, sing-box is the sole owner of TUN.
/// </summary>
public static class SingBoxConfigGenerator
{
    private static readonly JsonSerializerOptions PrettyOptions = new() { WriteIndented = true };

    private static readonly string[] DefaultCoreBypassProcesses =
    {
        "ProxyControl.exe",
        "ProxyControl.Network.Service.exe",
        "sing-box.exe",
        "xray.exe"
    };

    public static string GenerateProxyOnlyConfig(ProxyProfile profile, ProxyOnlyConfigOptions? options = null)
    {
        options ??= new ProxyOnlyConfigOptions();
        return GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(
                TransportMode: TransportMode.ProxyOnly,
                ListenAddress: options.ListenAddress,
                LocalMixedPort: options.LocalSocksPort));
    }

    public static string GenerateTransportConfig(
        ProxyProfile profile,
        SingBoxRuntimeOptions? options = null,
        PolicyDocument? policy = null)
    {
        ArgumentNullException.ThrowIfNull(profile);
        return GenerateMultiProfileTransportConfig(new[] { profile }, options, policy, profile.ProfileId);
    }

    public static string GenerateMultiProfileTransportConfig(
        IReadOnlyList<ProxyProfile> profiles,
        SingBoxRuntimeOptions? options = null,
        PolicyDocument? policy = null,
        string? defaultProfileId = null)
    {
        ArgumentNullException.ThrowIfNull(profiles);
        options ??= new SingBoxRuntimeOptions();

        List<ProxyProfile> enabledProfiles = profiles.Where(p => p.IsEnabled).ToList();
        if (enabledProfiles.Count == 0)
        {
            throw new InvalidOperationException("At least one enabled profile is required to generate sing-box config.");
        }

        var validProfiles = new List<ProxyProfile>();
        var validationErrors = new List<string>();
        foreach (ProxyProfile p in enabledProfiles)
        {
            CoreValidationResult validation = ProfileCoreValidator.Validate(p, CoreEngineKind.SingBox);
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
            throw new InvalidOperationException($"sing-box profile validation failed: {string.Join("; ", validationErrors)}");
        }

        ProxyProfile? defaultProfile = !string.IsNullOrWhiteSpace(defaultProfileId)
            ? validProfiles.FirstOrDefault(p => string.Equals(p.ProfileId, defaultProfileId, StringComparison.OrdinalIgnoreCase))
            : validProfiles[0];

        if (defaultProfile == null)
        {
            string? specificError = validationErrors.FirstOrDefault(e =>
                enabledProfiles.Any(ep => string.Equals(ep.ProfileId, defaultProfileId, StringComparison.OrdinalIgnoreCase) && e.StartsWith(ep.Name + ":", StringComparison.Ordinal)));
            throw new InvalidOperationException(specificError != null
                ? $"Selected server is not supported by sing-box ({specificError})."
                : $"Selected default profile '{defaultProfileId}' is not available in enabled sing-box profiles.");
        }

        var profileTagMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var outbounds = new JsonArray();

        // Default profile always uses tag "proxy"; additional profiles get deterministic "proxy-<profileId>" tags
        profileTagMap[defaultProfile.ProfileId] = "proxy";
        outbounds.Add(BuildOutbound(defaultProfile, "proxy"));

        foreach (ProxyProfile p in validProfiles)
        {
            if (profileTagMap.ContainsKey(p.ProfileId)) continue;
            string tag = $"proxy-{p.ProfileId}";
            profileTagMap[p.ProfileId] = tag;
            outbounds.Add(BuildOutbound(p, tag));
        }

        outbounds.Add(new JsonObject { ["type"] = "direct", ["tag"] = "direct" });
        outbounds.Add(new JsonObject { ["type"] = "block", ["tag"] = "block" });

        var inbounds = new JsonArray();
        string internalAuthPassword = !string.IsNullOrWhiteSpace(options.InternalAuthPassword)
            ? options.InternalAuthPassword!
            : Convert.ToHexString(RandomNumberGenerator.GetBytes(16));

        if (options.TransportMode is TransportMode.ProxyOnly or TransportMode.Mixed)
        {
            var users = new JsonArray();
            foreach (ProxyProfile p in validProfiles)
            {
                users.Add(new JsonObject
                {
                    ["username"] = p.ProfileId,
                    ["password"] = internalAuthPassword
                });
            }

            var mixedInbound = new JsonObject
            {
                ["type"] = "mixed",
                ["tag"] = "mixed-in",
                ["listen"] = options.ListenAddress,
                ["listen_port"] = options.LocalMixedPort,
                ["users"] = users
            };

            inbounds.Add(mixedInbound);
        }

        if (options.TransportMode is TransportMode.TunOnly or TransportMode.Mixed)
        {
            inbounds.Add(new JsonObject
            {
                ["type"] = "tun",
                ["tag"] = "tun-in",
                ["interface_name"] = options.TunInterfaceName,
                ["address"] = new JsonArray { options.TunAddressCidr },
                ["mtu"] = options.TunMtu,
                ["auto_route"] = true,
                ["strict_route"] = options.StrictRoute,
                ["stack"] = "mixed"
            });
        }

        var rules = new JsonArray
        {
            new JsonObject { ["action"] = "sniff" },
            new JsonObject { ["protocol"] = "dns", ["action"] = "hijack-dns" }
        };

        // Explicit narrow self-bypass for own cores to prevent self-proxying loops (Section 10.6)
        if (options.TransportMode is TransportMode.TunOnly or TransportMode.Mixed)
        {
            var bypassProcesses = new JsonArray();
            foreach (string pName in options.CoreBypassProcessNames ?? DefaultCoreBypassProcesses)
            {
                bypassProcesses.Add(pName);
            }

            rules.Add(new JsonObject
            {
                ["inbound"] = new JsonArray { "tun-in" },
                ["process_name"] = bypassProcesses,
                ["outbound"] = "direct"
            });
        }

        bool isBlockAll = policy?.ProtectionMode == FirewallProtectionMode.BlockAll;

        // Compile explicit policy rules in priority order so App/Group rules keep precedence over Global rules,
        // and BlockOverlays + LanOnly blocking precede mixed-in auth_user forwarding rules.
        if (policy != null)
        {
            foreach (BlockOverlayEntry overlay in policy.BlockOverlays)
            {
                if (overlay.Direction == TrafficDirection.Inbound)
                {
                    continue;
                }
                foreach (JsonObject rule in BuildRouteRules(overlay.ScopeKind, overlay.ScopeId, overlay.MatchKind, overlay.DestinationPattern, "block", lanOnly: false, policy))
                {
                    rules.Add(rule);
                }
            }

            AppendScopedAndBlockRules(rules, policy, profileTagMap, isBlockAll);
            AppendPolicyRules(rules, policy, profileTagMap, isBlockAll, r => r.ScopeKind == RuleScopeKind.Global && r.Decision.LanOnly && r.Decision.Action != RouteAction.Block);
        }

        // Per-profile auth_user routing for LocalPolicyProxyServer / TcpProxyService -> sing-box forwarding
        // Always emitted for >= 1 profile (unless BlockAll) so Normal (Default Deny) per-app Proxy traffic doesn't fall into final="block".
        if (!isBlockAll && validProfiles.Count >= 1 && options.TransportMode is TransportMode.ProxyOnly or TransportMode.Mixed)
        {
            foreach (KeyValuePair<string, string> kv in profileTagMap)
            {
                rules.Add(new JsonObject
                {
                    ["inbound"] = new JsonArray { "mixed-in" },
                    ["auth_user"] = new JsonArray { kv.Key },
                    ["outbound"] = kv.Value
                });
            }
        }

        if (policy != null)
        {
            AppendPolicyRules(rules, policy, profileTagMap, isBlockAll, r => r.ScopeKind == RuleScopeKind.Global && !r.Decision.LanOnly && r.Decision.Action != RouteAction.Block);
        }

        string finalOutbound = policy == null
            ? "proxy"
            : policy.ProtectionMode is FirewallProtectionMode.Normal or FirewallProtectionMode.BlockAll
                ? "block"
                : policy.GlobalDefaultRoute?.Action switch
                {
                    RouteAction.Direct => "direct",
                    RouteAction.Proxy => !string.IsNullOrWhiteSpace(policy.GlobalDefaultRoute.ProfileId)
                        && profileTagMap.TryGetValue(policy.GlobalDefaultRoute.ProfileId!, out string? defTag)
                            ? defTag
                            : "proxy",
                    _ => "block" // Default deny — never hidden Direct fallback
                };

        var root = new JsonObject
        {
            ["log"] = new JsonObject { ["level"] = "warn" },
            ["dns"] = new JsonObject
            {
                ["servers"] = new JsonArray
                {
                    new JsonObject
                    {
                        ["type"] = "udp",
                        ["tag"] = "bootstrap-dns",
                        ["server"] = options.BootstrapDnsServer
                    }
                },
                ["strategy"] = options.Ipv4OnlyDns ? "ipv4_only" : "prefer_ipv4"
            },
            ["inbounds"] = inbounds,
            ["outbounds"] = outbounds,
            ["route"] = new JsonObject
            {
                ["auto_detect_interface"] = true,
                ["default_domain_resolver"] = "bootstrap-dns",
                ["rules"] = rules,
                ["final"] = finalOutbound
            }
        };

        return root.ToJsonString(PrettyOptions);
    }

    private static void AppendScopedAndBlockRules(
        JsonArray rules,
        PolicyDocument policy,
        IReadOnlyDictionary<string, string> profileTagMap,
        bool isBlockAll)
    {
        var items = new List<(int Rank, Func<IEnumerable<JsonObject>> Build)>();

        foreach (PolicyRule pRule in policy.Rules.Where(r => r.IsEnabled))
        {
            if (pRule.Direction == TrafficDirection.Inbound) continue;
            if (pRule.ScopeKind == RuleScopeKind.Global && pRule.Decision.Action != RouteAction.Block) continue;
            if (isBlockAll && pRule.Decision.Action is RouteAction.Direct or RouteAction.Proxy) continue;

            PolicyRule captured = pRule;
            string outboundTag = ResolveOutboundTag(captured, profileTagMap);
            items.Add((
                GetRulePriorityRank(captured),
                () => BuildRouteRules(captured.ScopeKind, captured.ScopeId, captured.MatchKind, captured.DestinationPattern, outboundTag, captured.Decision.LanOnly, policy)));
        }

        if (!isBlockAll)
        {
            Dictionary<string, PolicyGroup> groupsById = policy.Groups
                .GroupBy(g => g.GroupId, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

            foreach (AppPolicyEntry app in policy.Apps)
            {
                RouteDecision? defaultRoute = ResolveEffectiveDefaultRoute(app, groupsById);
                if (defaultRoute is not { LanOnly: true }) continue;

                string appId = app.AppId;
                string outboundTag = defaultRoute.Action == RouteAction.Block ? "block" : "direct";
                items.Add((
                    550,
                    () => BuildRouteRules(RuleScopeKind.App, appId, DestinationMatchKind.Any, "*", outboundTag, lanOnly: true, policy)));
            }
        }

        foreach (var item in items.OrderBy(i => i.Rank))
        {
            foreach (JsonObject rule in item.Build())
            {
                rules.Add(rule);
            }
        }
    }

    private static RouteDecision? ResolveEffectiveDefaultRoute(
        AppPolicyEntry app,
        IReadOnlyDictionary<string, PolicyGroup> groupsById)
    {
        if (app.PoliticalParentGroupIds.Count > 1) return null;
        if (app.DefaultRoute != null) return app.DefaultRoute;
        if (app.PoliticalParentGroupIds.Count == 0) return null;

        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string? currentGroupId = app.PoliticalParentGroupIds[0];
        while (!string.IsNullOrWhiteSpace(currentGroupId)
            && visited.Add(currentGroupId!)
            && groupsById.TryGetValue(currentGroupId!, out PolicyGroup? group))
        {
            if (group.DefaultRoute != null) return group.DefaultRoute;
            currentGroupId = group.ParentGroupId;
        }

        return null;
    }

    private static string ResolveOutboundTag(PolicyRule pRule, IReadOnlyDictionary<string, string> profileTagMap) =>
        pRule.Decision.Action == RouteAction.Block
            ? "block"
            : pRule.Decision.LanOnly || pRule.Decision.Action == RouteAction.Direct
                ? "direct"
                : !string.IsNullOrWhiteSpace(pRule.Decision.ProfileId)
                    && profileTagMap.TryGetValue(pRule.Decision.ProfileId!, out string? mappedTag)
                        ? mappedTag
                        : "proxy";

    private static void AppendPolicyRules(
        JsonArray rules,
        PolicyDocument policy,
        IReadOnlyDictionary<string, string> profileTagMap,
        bool isBlockAll,
        Func<PolicyRule, bool> predicate)
    {
        foreach (PolicyRule pRule in policy.Rules
            .Where(r => r.IsEnabled && predicate(r))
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

            string outboundTag = ResolveOutboundTag(pRule, profileTagMap);
            foreach (JsonObject rule in BuildRouteRules(pRule.ScopeKind, pRule.ScopeId, pRule.MatchKind, pRule.DestinationPattern, outboundTag, pRule.Decision.LanOnly, policy))
            {
                rules.Add(rule);
            }
        }
    }

    private static IEnumerable<JsonObject> BuildRouteRules(
        RuleScopeKind scopeKind,
        string? scopeId,
        DestinationMatchKind matchKind,
        string pattern,
        string outboundTag,
        bool lanOnly,
        PolicyDocument? policy)
    {
        var rule = new JsonObject();
        if (scopeKind == RuleScopeKind.App)
        {
            if (string.IsNullOrWhiteSpace(scopeId)) yield break;
            string exe = Path.GetFileName(scopeId!);
            if (!exe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) exe += ".exe";
            rule["process_name"] = new JsonArray { exe };
        }
        else if (scopeKind == RuleScopeKind.Group)
        {
            if (policy == null || string.IsNullOrWhiteSpace(scopeId)) yield break;
            List<string> groupApps = policy.Apps
                .Where(a => a.PoliticalParentGroupIds.Any(gid => string.Equals(gid, scopeId, StringComparison.OrdinalIgnoreCase)))
                .Select(a =>
                {
                    string exe = Path.GetFileName(a.AppId);
                    return exe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? exe : exe + ".exe";
                })
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            if (groupApps.Count == 0) yield break; // Never widen an empty Group rule into a Global rule!
            var arr = new JsonArray();
            foreach (string exe in groupApps) arr.Add(exe);
            rule["process_name"] = arr;
        }

        switch (matchKind)
        {
            case DestinationMatchKind.ExactDomain:
                rule["domain"] = new JsonArray { pattern.Trim().ToLowerInvariant() };
                break;
            case DestinationMatchKind.WildcardDomain:
                string suffix = pattern.Trim().TrimStart('*').TrimStart('.').ToLowerInvariant();
                rule["domain_suffix"] = new JsonArray { suffix };
                break;
            case DestinationMatchKind.ExactIp:
                rule["ip_cidr"] = new JsonArray { pattern.Contains(':') ? pattern + "/128" : pattern + "/32" };
                break;
            case DestinationMatchKind.Cidr:
                rule["ip_cidr"] = new JsonArray { pattern.Trim() };
                break;
            case DestinationMatchKind.Any:
                if (scopeKind == RuleScopeKind.Global && !lanOnly) yield break;
                break;
        }

        if (lanOnly)
        {
            JsonObject nonPrivateBlock = rule.DeepClone().AsObject();
            rule["ip_is_private"] = true;
            rule["outbound"] = outboundTag;
            yield return rule;

            if (!string.Equals(outboundTag, "block", StringComparison.Ordinal))
            {
                if (scopeKind == RuleScopeKind.Global && matchKind == DestinationMatchKind.Any)
                {
                    nonPrivateBlock["ip_is_private"] = true;
                    nonPrivateBlock["invert"] = true;
                }
                else
                {
                    nonPrivateBlock["ip_is_private"] = false;
                }
                nonPrivateBlock["outbound"] = "block";
                yield return nonPrivateBlock;
            }
            yield break;
        }

        rule["outbound"] = outboundTag;
        yield return rule;
    }

    private static int GetRulePriorityRank(PolicyRule rule)
    {
        int actionTie = rule.Decision.Action == RouteAction.Block ? 0 : 1;
        int level = (rule.ScopeKind, rule.MatchKind, rule.Decision.Action) switch
        {
            (RuleScopeKind.App, DestinationMatchKind.ExactDomain or DestinationMatchKind.ExactIp, _) => 20,
            (RuleScopeKind.App, DestinationMatchKind.WildcardDomain or DestinationMatchKind.Cidr, _) => 30,
            (RuleScopeKind.Global, _, RouteAction.Block) => 40,
            (RuleScopeKind.App, DestinationMatchKind.Any, _) => 50,
            (RuleScopeKind.Group, not DestinationMatchKind.Any, _) => 60,
            (RuleScopeKind.Group, DestinationMatchKind.Any, _) => 70,
            (RuleScopeKind.Global, DestinationMatchKind.ExactDomain or DestinationMatchKind.ExactIp, _) => 80,
            (RuleScopeKind.Global, DestinationMatchKind.WildcardDomain or DestinationMatchKind.Cidr, _) => 82,
            (RuleScopeKind.Global, DestinationMatchKind.Any, _) => 84,
            _ => 90
        };
        return level * 10 + actionTie;
    }

    public static JsonObject BuildOutbound(ProxyProfile profile, string tag)
    {
        JsonObject outbound = profile.Protocol switch
        {
            ProfileProtocol.VMess => new JsonObject
            {
                ["type"] = "vmess",
                ["tag"] = tag,
                ["server"] = profile.Host,
                ["server_port"] = profile.Port,
                ["uuid"] = profile.Password ?? string.Empty,
                ["alter_id"] = profile.AlterId,
                ["security"] = string.IsNullOrWhiteSpace(profile.Encryption) ? "auto" : profile.Encryption
            },
            ProfileProtocol.VLess => BuildVlessOutbound(profile, tag),
            ProfileProtocol.Trojan => new JsonObject
            {
                ["type"] = "trojan",
                ["tag"] = tag,
                ["server"] = profile.Host,
                ["server_port"] = profile.Port,
                ["password"] = profile.Password ?? string.Empty
            },
            ProfileProtocol.Shadowsocks => BuildShadowsocksOutbound(profile, tag),
            ProfileProtocol.Socks5 => BuildSocksOrHttpOutbound(profile, tag, "socks"),
            ProfileProtocol.Http or ProfileProtocol.Https => BuildSocksOrHttpOutbound(profile, tag, "http"),
            _ => throw new NotSupportedException($"Unsupported protocol '{profile.Protocol}'.")
        };

        if (profile.Protocol is ProfileProtocol.VMess or ProfileProtocol.VLess or ProfileProtocol.Trojan or ProfileProtocol.Https)
        {
            JsonObject? tls = BuildTlsObject(profile);
            if (tls != null) outbound["tls"] = tls;

            if (profile.Protocol != ProfileProtocol.Https)
            {
                JsonObject? transport = BuildTransportObject(profile);
                if (transport != null) outbound["transport"] = transport;
            }
        }

        return outbound;
    }

    private static JsonObject BuildVlessOutbound(ProxyProfile profile, string tag)
    {
        string flow = profile.Flow ?? string.Empty;
        if (flow.Equals("xtls-rprx-vision-udp443", StringComparison.OrdinalIgnoreCase))
        {
            flow = "xtls-rprx-vision";
        }

        var obj = new JsonObject
        {
            ["type"] = "vless",
            ["tag"] = tag,
            ["server"] = profile.Host,
            ["server_port"] = profile.Port,
            ["uuid"] = profile.Password ?? string.Empty,
            ["packet_encoding"] = "xudp"
        };

        if (!string.IsNullOrWhiteSpace(flow))
        {
            obj["flow"] = flow;
        }

        return obj;
    }

    private static JsonObject BuildShadowsocksOutbound(ProxyProfile profile, string tag)
    {
        var obj = new JsonObject
        {
            ["type"] = "shadowsocks",
            ["tag"] = tag,
            ["server"] = profile.Host,
            ["server_port"] = profile.Port,
            ["method"] = profile.Encryption ?? "aes-256-gcm",
            ["password"] = profile.Password ?? string.Empty
        };

        if (profile.UdpOverTcp)
        {
            obj["udp_over_tcp"] = true;
        }

        if (!string.IsNullOrWhiteSpace(profile.Plugin))
        {
            obj["plugin"] = profile.Plugin;
            if (!string.IsNullOrWhiteSpace(profile.PluginOptions))
            {
                obj["plugin_opts"] = profile.PluginOptions;
            }
        }

        return obj;
    }

    private static JsonObject BuildSocksOrHttpOutbound(ProxyProfile profile, string tag, string type)
    {
        var obj = new JsonObject
        {
            ["type"] = type,
            ["tag"] = tag,
            ["server"] = profile.Host,
            ["server_port"] = profile.Port
        };

        if (!string.IsNullOrWhiteSpace(profile.Username))
        {
            obj["username"] = profile.Username;
            obj["password"] = profile.Password ?? string.Empty;
        }

        return obj;
    }

    private static JsonObject? BuildTlsObject(ProxyProfile profile)
    {
        StreamSecuritySettings? sec = profile.Security;
        StreamSecurityKind kind = sec?.Kind ?? ((profile.UseTls || profile.Protocol == ProfileProtocol.Https) ? StreamSecurityKind.Tls : StreamSecurityKind.None);
        if (kind == StreamSecurityKind.None) return null;

        var tls = new JsonObject
        {
            ["enabled"] = true,
            ["server_name"] = sec?.ServerName ?? profile.Host,
            ["insecure"] = kind == StreamSecurityKind.Reality ? false : (sec?.AllowInsecure ?? false)
        };

        string? fingerprint = !string.IsNullOrWhiteSpace(sec?.Fingerprint)
            ? sec!.Fingerprint
            : (kind == StreamSecurityKind.Reality ? "chrome" : null);
        if (!string.IsNullOrWhiteSpace(fingerprint))
        {
            tls["utls"] = new JsonObject
            {
                ["enabled"] = true,
                ["fingerprint"] = fingerprint
            };
        }

        if (!string.IsNullOrWhiteSpace(sec?.Alpn))
        {
            var alpnArr = new JsonArray();
            foreach (string a in sec.Alpn.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                alpnArr.Add(a);
            }
            tls["alpn"] = alpnArr;
        }

        if (kind == StreamSecurityKind.Reality)
        {
            tls["reality"] = new JsonObject
            {
                ["enabled"] = true,
                ["public_key"] = sec?.PublicKey ?? string.Empty,
                ["short_id"] = sec?.ShortId ?? string.Empty
            };
        }

        return tls;
    }

    private static JsonObject? BuildTransportObject(ProxyProfile profile)
    {
        StreamTransportSettings? tr = profile.Transport;
        if (tr == null) return null;

        switch (tr.Kind)
        {
            case StreamTransportKind.Ws:
                var ws = new JsonObject
                {
                    ["type"] = "ws",
                    ["path"] = tr.Path ?? "/"
                };
                if (!string.IsNullOrWhiteSpace(tr.Host))
                {
                    ws["headers"] = new JsonObject { ["Host"] = tr.Host };
                }
                if (tr.MaxEarlyData > 0)
                {
                    ws["max_early_data"] = tr.MaxEarlyData;
                    ws["early_data_header_name"] = tr.EarlyDataHeaderName ?? "Sec-WebSocket-Protocol";
                }
                return ws;

            case StreamTransportKind.Grpc:
                return new JsonObject
                {
                    ["type"] = "grpc",
                    ["service_name"] = tr.ServiceName ?? tr.Path ?? string.Empty
                };

            case StreamTransportKind.HttpUpgrade:
                var hu = new JsonObject
                {
                    ["type"] = "httpupgrade",
                    ["path"] = tr.Path ?? "/"
                };
                if (!string.IsNullOrWhiteSpace(tr.Host)) hu["host"] = tr.Host;
                return hu;

            case StreamTransportKind.Raw when string.Equals(tr.HeaderType, "http", StringComparison.OrdinalIgnoreCase):
                var http = new JsonObject
                {
                    ["type"] = "http",
                    ["path"] = tr.Path ?? "/"
                };
                if (!string.IsNullOrWhiteSpace(tr.Host))
                {
                    http["host"] = new JsonArray { tr.Host };
                }
                return http;

            default:
                return null;
        }
    }
}
