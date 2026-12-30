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
    string? InternalAuthPassword = null,
    string TunAddressCidr = "172.19.0.1/30",
    bool Ipv4OnlyDns = true,
    IReadOnlyList<string>? CoreBypassProcessNames = null,
    int LocalProxyPort = 8000,
    DateTimeOffset? EvaluationTime = null,
    string BootstrapDnsServer = "1.1.1.1",
    bool EnableLocalDnsProxy = false,
    int LocalDnsPort = 53,
    bool EnableDoh = false,
    string? DohEndpoint = null,
    DnsManagementMode? DnsManagementMode = null);

/// <summary>
/// Generates Xray-core JSON configs for ProxyOnly, TunOnly, and Mixed modes.
/// Adapted from v2rayN V2rayOutboundService.cs (SHA 19d16763ac30fed73aa18338a92a9bc53c773996).
/// </summary>
public static class XrayConfigGenerator
{
    private static readonly JsonSerializerOptions PrettyOptions = new() { WriteIndented = true };

    public static (int SocksPort, int HttpPort) ResolveRuntimePorts(
        int desiredSocksPort,
        int desiredHttpPort,
        int localProxyPort,
        int localDnsPort = 53) =>
        CorePolicyCompilationHelper.ResolveNonCollidingCorePorts(desiredSocksPort, desiredHttpPort, localProxyPort, localDnsPort);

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

        ProxyProfile? defaultProfile = CorePolicyCompilationHelper.ResolveDefaultProfile(
            validProfiles, enabledProfiles, validationErrors, "Xray", policy, defaultProfileId);

        var profileTagMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var outbounds = new JsonArray();

        if (defaultProfile != null)
        {
            profileTagMap[defaultProfile.ProfileId] = "proxy";
            outbounds.Add(BuildOutbound(defaultProfile, "proxy"));
        }

        foreach (ProxyProfile p in validProfiles)
        {
            if (profileTagMap.ContainsKey(p.ProfileId)) continue;
            string tag = $"proxy-{p.ProfileId}";
            profileTagMap[p.ProfileId] = tag;
            outbounds.Add(BuildOutbound(p, tag));
        }

        DnsManagementMode dnsMode = CorePolicyCompilationHelper.ResolveDnsManagementMode(options.DnsManagementMode, options.EnableLocalDnsProxy);
        bool enableTunDnsOutbound = options.TransportMode is TransportMode.TunOnly or TransportMode.Mixed
            && dnsMode != DnsManagementMode.System;

        outbounds.Add(new JsonObject
        {
            ["tag"] = "direct",
            ["protocol"] = "freedom",
            ["settings"] = new JsonObject
            {
                ["domainStrategy"] = options.Ipv4OnlyDns ? "UseIPv4" : "AsIs"
            }
        });
        outbounds.Add(new JsonObject { ["tag"] = "block", ["protocol"] = "blackhole" });
        if (enableTunDnsOutbound)
        {
            outbounds.Add(new JsonObject
            {
                ["tag"] = "dns-out",
                ["protocol"] = "dns"
            });
        }

        var inbounds = new JsonArray();
        string internalAuthPassword = !string.IsNullOrWhiteSpace(options.InternalAuthPassword)
            ? options.InternalAuthPassword!
            : Convert.ToHexString(RandomNumberGenerator.GetBytes(16));

        var (effectiveSocksPort, effectiveHttpPort) = ResolveRuntimePorts(
            options.LocalSocksPort,
            options.LocalHttpPort,
            options.LocalProxyPort);

        var activeInboundTags = new List<string>();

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
                ["port"] = effectiveSocksPort,
                ["protocol"] = "socks",
                ["settings"] = socksSettings
            });
            inbounds.Add(new JsonObject
            {
                ["tag"] = "http-in",
                ["listen"] = options.ListenAddress,
                ["port"] = effectiveHttpPort,
                ["protocol"] = "http",
                ["settings"] = httpSettings
            });
            activeInboundTags.Add("socks-in");
            activeInboundTags.Add("http-in");
        }

        if (options.TransportMode is TransportMode.TunOnly or TransportMode.Mixed)
        {
            var gatewayArr = new JsonArray { options.TunAddressCidr };
            var routingTableArr = new JsonArray { "0.0.0.0/0" };
            if (!options.Ipv4OnlyDns)
            {
                gatewayArr.Add("fdfe:dcba:9876::1/126");
                routingTableArr.Add("::/0");
            }

            inbounds.Add(new JsonObject
            {
                ["tag"] = "tun-in",
                ["port"] = 0,
                ["protocol"] = "tun",
                ["settings"] = new JsonObject
                {
                    ["name"] = options.TunInterfaceName,
                    ["MTU"] = options.TunMtu,
                    ["gateway"] = gatewayArr,
                    ["autoSystemRoutingTable"] = routingTableArr,
                    ["autoOutboundsInterface"] = "auto",
                    ["userLevel"] = 0
                },
                ["sniffing"] = new JsonObject
                {
                    ["enabled"] = true,
                    ["destOverride"] = new JsonArray { "http", "tls", "quic" }
                }
            });
            activeInboundTags.Add("tun-in");
        }

        var routingRules = new JsonArray();
        bool isBlockAll = policy?.ProtectionMode == FirewallProtectionMode.BlockAll;
        DateTimeOffset effectiveNow = options.EvaluationTime ?? DateTimeOffset.Now;

        // Explicit TUN self-bypass for ProxyControl and core processes to prevent self-proxying loops (skipped in BlockAll)
        if (!isBlockAll && options.TransportMode is TransportMode.TunOnly or TransportMode.Mixed)
        {
            var bypassProcesses = new JsonArray();
            foreach (string rawEntry in (options.CoreBypassProcessNames ?? CorePolicyCompilationHelper.DefaultCoreBypassProcesses)
                .Where(s => !string.IsNullOrWhiteSpace(s)))
            {
                bypassProcesses.Add(FormatXrayProcessEntry(rawEntry));
            }

            if (bypassProcesses.Count > 0)
            {
                routingRules.Add(new JsonObject
                {
                    ["type"] = "field",
                    ["inboundTag"] = new JsonArray { "tun-in" },
                    ["process"] = bypassProcesses,
                    ["outboundTag"] = "direct"
                });
            }
        }

        if (enableTunDnsOutbound)
        {
            routingRules.Add(new JsonObject
            {
                ["type"] = "field",
                ["inboundTag"] = new JsonArray { "tun-in" },
                ["port"] = "53,853",
                ["outboundTag"] = "dns-out"
            });
        }

        // Protect internal SOCKS/HTTP ports and user's LocalProxyPort from loopback self-proxying loops
        if (activeInboundTags.Count > 0)
        {
            var protectedPorts = new List<int>();
            if (options.TransportMode is TransportMode.ProxyOnly or TransportMode.Mixed)
            {
                protectedPorts.Add(effectiveSocksPort);
                if (!protectedPorts.Contains(effectiveHttpPort)) protectedPorts.Add(effectiveHttpPort);
            }
            if (options.LocalProxyPort is >= 1 and <= 65535 && !protectedPorts.Contains(options.LocalProxyPort))
            {
                protectedPorts.Add(options.LocalProxyPort);
            }

            if (protectedPorts.Count > 0)
            {
                var inboundTagArr = new JsonArray();
                foreach (string tag in activeInboundTags) inboundTagArr.Add(tag);
                routingRules.Add(new JsonObject
                {
                    ["type"] = "field",
                    ["inboundTag"] = inboundTagArr,
                    ["ip"] = new JsonArray { "127.0.0.0/8", "::1/128" },
                    ["port"] = string.Join(",", protectedPorts),
                    ["outboundTag"] = "block"
                });
            }
        }

        if (options.Ipv4OnlyDns)
        {
            var externalV6Arr = new JsonArray();
            foreach (string cidr in CorePolicyCompilationHelper.ExternalIpv6Cidrs)
            {
                externalV6Arr.Add(cidr);
            }
            routingRules.Add(new JsonObject
            {
                ["type"] = "field",
                ["ip"] = externalV6Arr,
                ["outboundTag"] = "block"
            });
        }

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
                    routingRules.Add(new JsonObject
                    {
                        ["type"] = "field",
                        ["ip"] = CreateLanIpArray(),
                        ["outboundTag"] = "direct"
                    });
                    allowLocalEmitted = true;
                }

                foreach (JsonObject rule in BuildXrayRouteRules(spec))
                {
                    routingRules.Add(rule);
                }
            }
        }

        if (!allowLocalEmitted && policy != null && policy.AllowLocalTraffic && !isBlockAll)
        {
            routingRules.Add(new JsonObject
            {
                ["type"] = "field",
                ["ip"] = CreateLanIpArray(),
                ["outboundTag"] = "direct"
            });
        }

        // Per-profile inbound user routing MUST follow policy Block/Scoped/LanOnly rules so policy.Rules are never shadowed!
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
            foreach (CompiledCoreRuleSpec spec in postAuthGlobalRules)
            {
                foreach (JsonObject rule in BuildXrayRouteRules(spec))
                {
                    routingRules.Add(rule);
                }
            }
        }

        string finalOutbound = CorePolicyCompilationHelper.ResolveFinalOutboundTag(policy, profileTagMap);

        routingRules.Add(new JsonObject
        {
            ["type"] = "field",
            ["network"] = "tcp,udp",
            ["outboundTag"] = finalOutbound
        });

        bool hasLanOnlyDomainRule = !isBlockAll
            && preAuthRules.Any(r =>
                r.LanOnly
                && !string.Equals(r.OutboundTag, "block", StringComparison.Ordinal)
                && r.MatchKind is DestinationMatchKind.ExactDomain or DestinationMatchKind.WildcardDomain);

        var root = new JsonObject
        {
            ["log"] = new JsonObject { ["loglevel"] = "info" },
            ["inbounds"] = inbounds,
            ["outbounds"] = outbounds,
            ["routing"] = new JsonObject
            {
                ["domainStrategy"] = hasLanOnlyDomainRule ? "IPOnDemand" : "AsIs",
                ["rules"] = routingRules
            }
        };

        if (dnsMode != DnsManagementMode.System)
        {
            root["dns"] = BuildDnsConfig(options, dnsMode);
        }

        return root.ToJsonString(PrettyOptions);
    }

    private static JsonObject BuildDnsConfig(XrayRuntimeOptions options, DnsManagementMode dnsMode)
    {
        string bootstrapServer = string.IsNullOrWhiteSpace(options.BootstrapDnsServer)
            ? "1.1.1.1"
            : options.BootstrapDnsServer.Trim();

        var servers = new JsonArray();
        if (dnsMode == DnsManagementMode.ProxyControl && options.LocalDnsPort is >= 1 and <= 65535)
        {
            servers.Add(new JsonObject
            {
                ["address"] = "127.0.0.1",
                ["port"] = options.LocalDnsPort
            });
        }
        else if (dnsMode == DnsManagementMode.ActiveEngine && options.EnableDoh && WfpPathAndEndpointHelper.TryParseDohEndpoint(options.DohEndpoint, out string dohHost, out int dohPort, out string dohPath))
        {
            string formattedHost = IPAddress.TryParse(dohHost, out IPAddress? parsedIp) && parsedIp.AddressFamily == AddressFamily.InterNetworkV6
                ? $"[{dohHost}]"
                : dohHost;
            string portPart = dohPort == 443 ? string.Empty : $":{dohPort}";
            servers.Add($"https+local://{formattedHost}{portPart}{dohPath}");
        }
        else
        {
            servers.Add(bootstrapServer);
        }

        return new JsonObject
        {
            ["servers"] = servers,
            ["queryStrategy"] = options.Ipv4OnlyDns ? "UseIPv4" : "UseIPv4v6"
        };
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

    private static string FormatXrayProcessEntry(string rawApp)
    {
        if (AppPathMatcher.IsRootedPath(rawApp))
        {
            string norm = AppPathMatcher.NormalizeFullPathWithDiskCase(rawApp).Replace('\\', '/');
            return norm.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? norm : norm + ".exe";
        }
        return CorePolicyCompilationHelper.EnsureExeSuffix(rawApp);
    }

    private static IEnumerable<JsonObject> BuildXrayRouteRules(CompiledCoreRuleSpec spec)
    {
        var rule = new JsonObject
        {
            ["type"] = "field"
        };

        if (spec.ScopeKind != RuleScopeKind.Global)
        {
            var processArr = new JsonArray();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string rawApp in spec.AppTargets.Where(a => !string.IsNullOrWhiteSpace(a)))
            {
                string entry = FormatXrayProcessEntry(rawApp);
                if (seen.Add(entry))
                {
                    processArr.Add(entry);
                }
            }
            if (processArr.Count == 0) yield break;
            rule["process"] = processArr;
        }

        switch (spec.MatchKind)
        {
            case DestinationMatchKind.ExactDomain:
                rule["domain"] = new JsonArray { $"full:{spec.DestinationPattern.Trim().ToLowerInvariant()}" };
                break;
            case DestinationMatchKind.WildcardDomain:
                string suffix = spec.DestinationPattern.Trim().TrimStart('*').TrimStart('.').ToLowerInvariant();
                rule["domain"] = new JsonArray { $"domain:{suffix}" };
                break;
            case DestinationMatchKind.ExactIp:
                string trimmedIp = spec.DestinationPattern.Trim();
                rule["ip"] = new JsonArray { trimmedIp.Contains(':') ? trimmedIp + "/128" : trimmedIp + "/32" };
                if (spec.LanOnly && !string.Equals(spec.OutboundTag, "block", StringComparison.Ordinal) && !CorePolicyCompilationHelper.IsLanOrMulticastPattern(trimmedIp))
                {
                    rule["outboundTag"] = "block";
                    yield return rule;
                    yield break;
                }
                break;
            case DestinationMatchKind.Cidr:
                string trimmedCidr = spec.DestinationPattern.Trim();
                rule["ip"] = new JsonArray { trimmedCidr };
                if (spec.LanOnly && !string.Equals(spec.OutboundTag, "block", StringComparison.Ordinal) && !CorePolicyCompilationHelper.IsLanOrMulticastPattern(trimmedCidr))
                {
                    rule["outboundTag"] = "block";
                    yield return rule;
                    yield break;
                }
                break;
            case DestinationMatchKind.Any:
                if (spec.ScopeKind == RuleScopeKind.Global && !spec.LanOnly) yield break;
                break;
        }

        if (spec.LanOnly && spec.MatchKind is DestinationMatchKind.Any or DestinationMatchKind.ExactDomain or DestinationMatchKind.WildcardDomain)
        {
            JsonObject pairedBlock = rule.DeepClone().AsObject();
            rule["ip"] = CreateLanIpArray();
            rule["outboundTag"] = spec.OutboundTag;
            yield return rule;

            if (!string.Equals(spec.OutboundTag, "block", StringComparison.Ordinal))
            {
                if (!pairedBlock.ContainsKey("domain") && !pairedBlock.ContainsKey("ip") && !pairedBlock.ContainsKey("process"))
                {
                    pairedBlock["network"] = "tcp,udp";
                }
                pairedBlock["outboundTag"] = "block";
                yield return pairedBlock;
            }
            yield break;
        }

        rule["outboundTag"] = spec.OutboundTag;
        yield return rule;
    }

    private static JsonArray CreateLanIpArray() => new()
    {
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "255.255.255.255/32",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff02::/16"
    };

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
