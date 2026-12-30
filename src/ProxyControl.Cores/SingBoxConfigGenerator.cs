using System.Net;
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
    string? InternalAuthPassword = null,
    bool EnableLocalDnsProxy = false,
    int LocalDnsPort = 53,
    bool EnableDoh = false,
    string? DohEndpoint = null,
    int LocalProxyPort = 8000,
    DateTimeOffset? EvaluationTime = null,
    DnsManagementMode? DnsManagementMode = null);

/// <summary>
/// Generates sing-box JSON configs for ProxyOnly, TunOnly, and Mixed modes (PCN-030 / PCN-050).
/// Adapted from v2rayN SingboxOutboundService.cs, SingboxInboundService.cs, SingboxRoutingService.cs (SHA 19d16763ac30fed73aa18338a92a9bc53c773996).
/// </summary>
public static class SingBoxConfigGenerator
{
    private static readonly JsonSerializerOptions PrettyOptions = new() { WriteIndented = true };
    private static readonly string[] LanMulticastAndBroadcastCidrs =
    {
        "224.0.0.0/4",
        "255.255.255.255/32",
        "ff02::/16"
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

        ProxyProfile? defaultProfile = CorePolicyCompilationHelper.ResolveDefaultProfile(
            validProfiles, enabledProfiles, validationErrors, "sing-box", policy, defaultProfileId);

        var profileTagMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var outbounds = new JsonArray();

        (string bootstrapServer, bool bootstrapIsIp) = NormalizeBootstrapDns(options);
        DnsManagementMode dnsMode = CorePolicyCompilationHelper.ResolveDnsManagementMode(options.DnsManagementMode, options.EnableLocalDnsProxy);
        bool isSystemDns = dnsMode == DnsManagementMode.System;
        string defaultResolverTag = isSystemDns ? "local-resolver" : "bootstrap-dns";

        // Explicit default profile uses tag "proxy"; additional (or policy-without-default) profiles get deterministic "proxy-<profileId>" tags
        if (defaultProfile != null)
        {
            profileTagMap[defaultProfile.ProfileId] = "proxy";
            JsonObject defaultOutbound = BuildOutbound(defaultProfile, "proxy");
            defaultOutbound["domain_resolver"] = defaultResolverTag;
            outbounds.Add(defaultOutbound);
        }

        foreach (ProxyProfile p in validProfiles)
        {
            if (profileTagMap.ContainsKey(p.ProfileId)) continue;
            string tag = $"proxy-{p.ProfileId}";
            profileTagMap[p.ProfileId] = tag;
            JsonObject extraOutbound = BuildOutbound(p, tag);
            extraOutbound["domain_resolver"] = defaultResolverTag;
            outbounds.Add(extraOutbound);
        }

        // Explicit domain_resolver keeps "direct" non-empty for sing-box 1.14+ so DNS detour="direct" works for both IP and hostname bootstrap DNS
        var directOutbound = new JsonObject
        {
            ["type"] = "direct",
            ["tag"] = "direct",
            ["domain_resolver"] = isSystemDns ? "local-resolver" : (bootstrapIsIp ? "bootstrap-dns" : "local-resolver")
        };
        outbounds.Add(directOutbound);
        outbounds.Add(new JsonObject { ["type"] = "block", ["tag"] = "block" });

        var inbounds = new JsonArray();
        string internalAuthPassword = !string.IsNullOrWhiteSpace(options.InternalAuthPassword)
            ? options.InternalAuthPassword!
            : Convert.ToHexString(RandomNumberGenerator.GetBytes(16));

        int effectiveMixedPort = CorePolicyCompilationHelper.ResolveNonCollidingCorePorts(
            options.LocalMixedPort,
            options.LocalMixedPort + 1,
            options.LocalProxyPort,
            options.LocalDnsPort).SocksPort;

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
                ["listen_port"] = effectiveMixedPort,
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
            new JsonObject { ["action"] = "sniff" }
        };

        bool isBlockAll = policy?.ProtectionMode == FirewallProtectionMode.BlockAll;

        // Explicit narrow self-bypass for own cores BEFORE hijack-dns so ProxyControl's own DNS/DoH queries on tun-in never loop!
        if (!isBlockAll && options.TransportMode is TransportMode.TunOnly or TransportMode.Mixed)
        {
            IReadOnlyList<string> bypassList = options.CoreBypassProcessNames ?? CorePolicyCompilationHelper.DefaultCoreBypassProcesses;
            var bypassNames = new JsonArray();
            var bypassPaths = new JsonArray();
            foreach (string rawEntry in bypassList.Where(s => !string.IsNullOrWhiteSpace(s)))
            {
                if (AppPathMatcher.IsRootedPath(rawEntry))
                {
                    bypassPaths.Add(AppPathMatcher.NormalizeFullPathWithDiskCase(rawEntry));
                }
                else
                {
                    bypassNames.Add(CorePolicyCompilationHelper.EnsureExeSuffix(rawEntry));
                }
            }

            if (bypassNames.Count > 0)
            {
                rules.Add(new JsonObject
                {
                    ["inbound"] = new JsonArray { "tun-in" },
                    ["process_name"] = bypassNames,
                    ["outbound"] = "direct"
                });
            }
            if (bypassPaths.Count > 0)
            {
                rules.Add(new JsonObject
                {
                    ["inbound"] = new JsonArray { "tun-in" },
                    ["process_path"] = bypassPaths,
                    ["outbound"] = "direct"
                });
            }
        }

        if (!isSystemDns && options.TransportMode is TransportMode.TunOnly or TransportMode.Mixed)
        {
            rules.Add(new JsonObject
            {
                ["inbound"] = new JsonArray { "tun-in" },
                ["protocol"] = "dns",
                ["action"] = "hijack-dns"
            });
        }

        // Prevent loopback self-proxying loops targeting ProxyControl / core internal ports
        if (options.TransportMode is TransportMode.ProxyOnly or TransportMode.Mixed)
        {
            var loopPorts = new JsonArray { effectiveMixedPort };
            if (options.LocalProxyPort is >= 1 and <= 65535 && options.LocalProxyPort != effectiveMixedPort)
            {
                loopPorts.Add(options.LocalProxyPort);
            }
            rules.Add(new JsonObject
            {
                ["inbound"] = new JsonArray { "mixed-in" },
                ["ip_cidr"] = new JsonArray { "127.0.0.0/8", "::1/128" },
                ["port"] = loopPorts,
                ["outbound"] = "block"
            });
        }

        if (options.Ipv4OnlyDns)
        {
            var externalV6Arr = new JsonArray();
            foreach (string cidr in CorePolicyCompilationHelper.ExternalIpv6Cidrs)
            {
                externalV6Arr.Add(cidr);
            }
            rules.Add(new JsonObject
            {
                ["ip_cidr"] = externalV6Arr,
                ["outbound"] = "block"
            });
        }

        DateTimeOffset effectiveNow = options.EvaluationTime ?? DateTimeOffset.Now;

        IReadOnlyList<CompiledCoreRuleSpec> preAuthRules = Array.Empty<CompiledCoreRuleSpec>();
        IReadOnlyList<CompiledCoreRuleSpec> postAuthGlobalRules = Array.Empty<CompiledCoreRuleSpec>();
        bool allowLocalEmitted = false;
        if (policy != null)
        {
            (preAuthRules, postAuthGlobalRules) = CorePolicyCompilationHelper.CompilePolicyRules(policy, profileTagMap, effectiveNow);
            foreach (CompiledCoreRuleSpec spec in preAuthRules)
            {
                if (!allowLocalEmitted
                    && policy.AllowLocalTraffic
                    && !isBlockAll
                    && spec.MatchKind == DestinationMatchKind.Any
                    && !string.Equals(spec.OutboundTag, "block", StringComparison.OrdinalIgnoreCase))
                {
                    rules.Add(new JsonObject
                    {
                        ["ip_is_private"] = true,
                        ["outbound"] = "direct"
                    });
                    allowLocalEmitted = true;
                }

                foreach (JsonObject rule in BuildSingBoxRules(spec))
                {
                    rules.Add(rule);
                }
            }
        }

        if (!allowLocalEmitted && policy != null && policy.AllowLocalTraffic && !isBlockAll)
        {
            rules.Add(new JsonObject
            {
                ["ip_is_private"] = true,
                ["outbound"] = "direct"
            });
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
            foreach (CompiledCoreRuleSpec spec in postAuthGlobalRules)
            {
                foreach (JsonObject rule in BuildSingBoxRules(spec))
                {
                    rules.Add(rule);
                }
            }
        }

        string finalOutbound = CorePolicyCompilationHelper.ResolveFinalOutboundTag(policy, profileTagMap);

        string? proxyDetourTag = !isBlockAll
            ? (profileTagMap.Values.Contains("proxy", StringComparer.Ordinal)
                ? "proxy"
                : profileTagMap.Values.FirstOrDefault())
            : null;

        var root = new JsonObject
        {
            ["log"] = new JsonObject { ["level"] = "info" },
            ["dns"] = BuildDnsConfig(options, bootstrapServer, bootstrapIsIp, dnsMode, proxyDetourTag),
            ["inbounds"] = inbounds,
            ["outbounds"] = outbounds,
            ["route"] = new JsonObject
            {
                ["auto_detect_interface"] = options.TransportMode is TransportMode.TunOnly or TransportMode.Mixed,
                ["default_domain_resolver"] = defaultResolverTag,
                ["rules"] = rules,
                ["final"] = finalOutbound
            }
        };

        return root.ToJsonString(PrettyOptions);
    }

    private static (string Server, bool IsIp) NormalizeBootstrapDns(SingBoxRuntimeOptions options)
    {
        string server = string.IsNullOrWhiteSpace(options.BootstrapDnsServer)
            ? "1.1.1.1"
            : options.BootstrapDnsServer.Trim();
        return (server, IPAddress.TryParse(server, out _));
    }

    private static JsonObject BuildDnsConfig(
        SingBoxRuntimeOptions options,
        string bootstrapServer,
        bool bootstrapIsIp,
        DnsManagementMode dnsMode,
        string? proxyDetourTag = null)
    {
        if (dnsMode == DnsManagementMode.System)
        {
            return new JsonObject
            {
                ["servers"] = new JsonArray
                {
                    new JsonObject
                    {
                        ["type"] = "local",
                        ["tag"] = "local-resolver"
                    }
                },
                ["final"] = "local-resolver"
            };
        }

        var servers = new JsonArray();

        if (!bootstrapIsIp)
        {
            servers.Add(new JsonObject
            {
                ["type"] = "local",
                ["tag"] = "local-resolver"
            });
        }

        var bootstrapObj = new JsonObject
        {
            ["type"] = "udp",
            ["tag"] = "bootstrap-dns",
            ["server"] = bootstrapServer,
            ["detour"] = "direct"
        };
        if (!bootstrapIsIp)
        {
            bootstrapObj["domain_resolver"] = "local-resolver";
        }
        servers.Add(bootstrapObj);

        string finalDnsTag = "bootstrap-dns";

        if (dnsMode == DnsManagementMode.ProxyControl && options.LocalDnsPort is >= 1 and <= 65535)
        {
            servers.Add(new JsonObject
            {
                ["type"] = "udp",
                ["tag"] = "local-dns-proxy",
                ["server"] = "127.0.0.1",
                ["server_port"] = options.LocalDnsPort,
                ["detour"] = "direct"
            });
            finalDnsTag = "local-dns-proxy";
        }
        else if (dnsMode == DnsManagementMode.ActiveEngine && options.EnableDoh && WfpPathAndEndpointHelper.TryParseDohEndpoint(options.DohEndpoint, out string dohHost, out int dohPort, out string dohPath))
        {
            var dohObj = new JsonObject
            {
                ["type"] = "https",
                ["tag"] = "doh-dns",
                ["server"] = dohHost,
                ["server_port"] = dohPort,
                ["path"] = dohPath,
                ["detour"] = !string.IsNullOrWhiteSpace(proxyDetourTag) ? proxyDetourTag : "direct"
            };
            if (!IPAddress.TryParse(dohHost, out _))
            {
                dohObj["domain_resolver"] = "bootstrap-dns";
            }
            servers.Add(dohObj);
            finalDnsTag = "doh-dns";
        }
        else if (dnsMode == DnsManagementMode.ActiveEngine && !string.IsNullOrWhiteSpace(proxyDetourTag))
        {
            var remoteDnsObj = new JsonObject
            {
                ["type"] = "udp",
                ["tag"] = "remote-dns",
                ["server"] = bootstrapServer,
                ["detour"] = proxyDetourTag
            };
            if (!bootstrapIsIp)
            {
                remoteDnsObj["domain_resolver"] = "bootstrap-dns";
            }
            servers.Add(remoteDnsObj);
            finalDnsTag = "remote-dns";
        }

        var dnsObj = new JsonObject
        {
            ["servers"] = servers,
            ["final"] = finalDnsTag,
            ["strategy"] = options.Ipv4OnlyDns ? "ipv4_only" : "prefer_ipv4"
        };

        if (options.Ipv4OnlyDns)
        {
            dnsObj["rules"] = new JsonArray
            {
                new JsonObject
                {
                    ["query_type"] = new JsonArray { "AAAA" },
                    ["action"] = "predefined",
                    ["rcode"] = "NOERROR"
                }
            };
        }

        return dnsObj;
    }

    private static IEnumerable<JsonObject> BuildSingBoxRules(CompiledCoreRuleSpec spec)
    {
        if (spec.ScopeKind == RuleScopeKind.Global)
        {
            foreach (JsonObject rule in BuildSingBoxRulesForCondition(null, spec))
            {
                yield return rule;
            }
            yield break;
        }

        var rootedPaths = new List<string>();
        var legacyNames = new List<string>();

        foreach (string rawApp in spec.AppTargets.Where(a => !string.IsNullOrWhiteSpace(a)))
        {
            if (AppPathMatcher.IsRootedPath(rawApp))
            {
                string norm = AppPathMatcher.NormalizeFullPathWithDiskCase(rawApp);
                if (!string.IsNullOrWhiteSpace(norm) && !rootedPaths.Contains(norm, StringComparer.OrdinalIgnoreCase))
                {
                    rootedPaths.Add(norm);
                }
            }
            else
            {
                string exe = CorePolicyCompilationHelper.EnsureExeSuffix(rawApp);
                if (!string.IsNullOrWhiteSpace(exe) && !legacyNames.Contains(exe, StringComparer.OrdinalIgnoreCase))
                {
                    legacyNames.Add(exe);
                }
            }
        }

        if (rootedPaths.Count > 0)
        {
            var pathArr = new JsonArray();
            foreach (string p in rootedPaths) pathArr.Add(p);
            foreach (JsonObject rule in BuildSingBoxRulesForCondition(("process_path", pathArr), spec))
            {
                yield return rule;
            }
        }

        if (legacyNames.Count > 0)
        {
            var nameArr = new JsonArray();
            foreach (string n in legacyNames) nameArr.Add(n);
            foreach (JsonObject rule in BuildSingBoxRulesForCondition(("process_name", nameArr), spec))
            {
                yield return rule;
            }
        }
    }

    private static IEnumerable<JsonObject> BuildSingBoxRulesForCondition(
        (string Key, JsonArray Value)? appFilter,
        CompiledCoreRuleSpec spec)
    {
        var rule = new JsonObject();
        if (appFilter.HasValue)
        {
            rule[appFilter.Value.Key] = appFilter.Value.Value.DeepClone();
        }

        switch (spec.MatchKind)
        {
            case DestinationMatchKind.ExactDomain:
                rule["domain"] = new JsonArray { spec.DestinationPattern.Trim().ToLowerInvariant() };
                break;
            case DestinationMatchKind.WildcardDomain:
                string suffix = spec.DestinationPattern.Trim().TrimStart('*').TrimStart('.').ToLowerInvariant();
                rule["domain_suffix"] = new JsonArray { suffix };
                break;
            case DestinationMatchKind.ExactIp:
                string trimmedIp = spec.DestinationPattern.Trim();
                rule["ip_cidr"] = new JsonArray { trimmedIp.Contains(':') ? trimmedIp + "/128" : trimmedIp + "/32" };
                break;
            case DestinationMatchKind.Cidr:
                rule["ip_cidr"] = new JsonArray { spec.DestinationPattern.Trim() };
                break;
            case DestinationMatchKind.Any:
                if (spec.ScopeKind == RuleScopeKind.Global && !spec.LanOnly) yield break;
                break;
        }

        if (spec.LanOnly)
        {
            if (spec.MatchKind is DestinationMatchKind.ExactIp or DestinationMatchKind.Cidr)
            {
                bool isValidLan = CorePolicyCompilationHelper.IsLanOrMulticastPattern(spec.DestinationPattern);
                rule["outbound"] = isValidLan ? spec.OutboundTag : "block";
                yield return rule;
                yield break;
            }

            JsonObject multicastRule = rule.DeepClone().AsObject();
            JsonObject nonPrivateBlock = rule.DeepClone().AsObject();

            rule["ip_is_private"] = true;
            rule["outbound"] = spec.OutboundTag;
            yield return rule;

            if (!string.Equals(spec.OutboundTag, "block", StringComparison.Ordinal))
            {
                var mcCidrs = new JsonArray();
                foreach (string cidr in LanMulticastAndBroadcastCidrs) mcCidrs.Add(cidr);
                multicastRule["ip_cidr"] = mcCidrs;
                multicastRule["outbound"] = spec.OutboundTag;
                yield return multicastRule;

                if (spec.ScopeKind == RuleScopeKind.Global && spec.MatchKind == DestinationMatchKind.Any)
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

        rule["outbound"] = spec.OutboundTag;
        yield return rule;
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
