using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;

namespace ProxyControl.Contracts;

public sealed class WfpFilterSpec
{
    public WfpLayerKind Layer { get; set; }
    public string Name { get; set; } = string.Empty;
    public string Reason { get; set; } = string.Empty;
    public FirewallRuleAction Action { get; set; }
    public ulong Weight { get; set; }
    public bool IsOverlay { get; set; }
    public bool Persistent { get; set; } = true;
    public bool BootTime { get; set; }
    public string? AppPath { get; set; }
    public string? ServiceName { get; set; }
    public string? RemoteAddress { get; set; }
    public byte? RemotePrefixLength { get; set; }
    public ushort? RemotePort { get; set; }
    public ushort? LocalPort { get; set; }
    public WfpIpProtocol? Protocol { get; set; }
    public ushort? IcmpType { get; set; }
    public bool RequireRawEndpoint { get; set; }
    public bool ExcludeLoopback { get; set; }
    public bool UseSilentDropCallout { get; set; }
}

public sealed class WfpRuleDiagnostic
{
    public string RuleId { get; set; } = string.Empty;
    public string Code { get; set; } = string.Empty;
    public string Message { get; set; } = string.Empty;
    public bool IsError { get; set; }
}

public sealed class WfpCompiledPlan
{
    public List<WfpFilterSpec> Filters { get; } = new List<WfpFilterSpec>();
    public List<WfpRuleDiagnostic> Diagnostics { get; } = new List<WfpRuleDiagnostic>();

    public int RejectedCoreRuleCount
    {
        get
        {
            int count = 0;
            foreach (WfpRuleDiagnostic d in Diagnostics)
            {
                if (d.IsError) count++;
            }
            return count;
        }
    }
}

/// <summary>
/// Pure, deterministic compiler from FirewallPlanDto into explicit WFP filter specifications.
/// Shared by RealWfpEnforcer (net48) and FirewallRuleEngine so all WFP filter invariants
/// (IPv6 LAN-only, narrow core allow rules, no hidden DHCP allow in Normal mode) are directly testable
/// without mutating host BFE/WFP state.
/// </summary>
public static class WfpFilterPlanCompiler
{
    public const ulong WeightDefaultDeny = 3000000;
    public const ulong WeightSystemException = 4500000;
    public const ulong WeightAllowRule = 5000000;
    public const ulong WeightLanOnlyNonLanBlock = 5100000;
    public const ulong WeightProxyOnlyBypassBlock = 5100000;
    public const ulong WeightLanOnlyAllowOverride = 5500000;
    public const ulong WeightLoopbackProxyAllow = 5500000;
    public const ulong WeightExternalIpv6Block = 5800000;
    public const ulong WeightBlockRule = 6000000;
    public const ulong WeightRawSocketBlock = 7000000;
    public const ulong WeightRawSocketException = 7500000;
    public const ulong WeightCoreLoopbackAllow = 7000000;
    public const ulong WeightBlockOverlay = 9000000;

    private static readonly WfpLayerKind[] CoreLayers =
    {
        WfpLayerKind.AleAuthConnectV4,
        WfpLayerKind.AleAuthConnectV6,
        WfpLayerKind.AleAuthRecvAcceptV4,
        WfpLayerKind.AleAuthRecvAcceptV6
    };

    private static readonly WfpLayerKind[] OutboundCoreLayers =
    {
        WfpLayerKind.AleAuthConnectV4,
        WfpLayerKind.AleAuthConnectV6
    };

    private static readonly WfpLayerKind[] InboundCoreLayers =
    {
        WfpLayerKind.AleAuthRecvAcceptV4,
        WfpLayerKind.AleAuthRecvAcceptV6
    };

    private static readonly WfpLayerKind[] OverlayLayers =
    {
        WfpLayerKind.BlockOverlayV4,
        WfpLayerKind.BlockOverlayV6,
        WfpLayerKind.BlockOverlayInboundV4,
        WfpLayerKind.BlockOverlayInboundV6
    };

    private static readonly WfpLayerKind[] OutboundOverlayLayers =
    {
        WfpLayerKind.BlockOverlayV4,
        WfpLayerKind.BlockOverlayV6
    };

    private static readonly WfpLayerKind[] InboundOverlayLayers =
    {
        WfpLayerKind.BlockOverlayInboundV4,
        WfpLayerKind.BlockOverlayInboundV6
    };

    private static readonly WfpLayerKind[] IcmpErrorLayers =
    {
        WfpLayerKind.OutboundIcmpErrorV4,
        WfpLayerKind.OutboundIcmpErrorV6,
        WfpLayerKind.InboundIcmpErrorV4,
        WfpLayerKind.InboundIcmpErrorV6
    };

    private static readonly WfpLayerKind[] OutboundIcmpErrorLayers =
    {
        WfpLayerKind.OutboundIcmpErrorV4,
        WfpLayerKind.OutboundIcmpErrorV6
    };

    private static readonly WfpLayerKind[] ResourceAssignmentLayers =
    {
        WfpLayerKind.AleResourceAssignmentV4,
        WfpLayerKind.AleResourceAssignmentV6
    };

    private static readonly WfpLayerKind[] InboundDiscardLayers =
    {
        WfpLayerKind.InboundTransportDiscardV4,
        WfpLayerKind.InboundTransportDiscardV6
    };

    private static readonly (string Address, byte Prefix)[] LanV4Subnets =
    {
        ("10.0.0.0", 8),
        ("172.16.0.0", 12),
        ("192.168.0.0", 16),
        ("169.254.0.0", 16),
        ("127.0.0.0", 8),
        ("224.0.0.0", 24),
        ("239.0.0.0", 8),
        ("255.255.255.255", 32)
    };

    private static readonly (string Address, byte Prefix)[] LanV6Subnets =
    {
        ("fe80::", 10),
        ("fc00::", 7),
        ("::1", 128),
        ("ff02::", 16)
    };

    private static readonly (string Address, byte Prefix)[] DhcpV4Subnets =
    {
        ("10.0.0.0", 8),
        ("172.16.0.0", 12),
        ("192.168.0.0", 16),
        ("169.254.0.0", 16),
        ("255.255.255.255", 32)
    };

    private static readonly (string Address, byte Prefix)[] DhcpV6Subnets =
    {
        ("fe80::", 10),
        ("fc00::", 7),
        ("ff02::", 16)
    };

    public static readonly (string Address, byte Prefix)[] ExternalIpv6Subnets =
    {
        ("2000::", 3),
        ("64:ff9b::", 96),
        ("ff0e::", 16)
    };

    public delegate FirewallRuleHashStatus ExecutableHashVerifier(string? filePath, string? expectedHash, out string? actualHash);

    public static WfpCompiledPlan Compile(
        FirewallPlanDto plan,
        IReadOnlyList<FirewallRuleEntryDto>? overlays = null,
        Func<string, bool>? fileExists = null,
        ExecutableHashVerifier? hashVerifier = null)
    {
        if (plan == null) throw new ArgumentNullException(nameof(plan));

        Func<string, bool> existsCheck = fileExists ?? File.Exists;
        ExecutableHashVerifier verifyHash = hashVerifier ?? ExecutableHashHelper.VerifyFileHash;
        var compiled = new WfpCompiledPlan();

        if (plan.ProtectionMode == FirewallMode.Normal || plan.ProtectionMode == FirewallMode.BlockAll)
        {
            AddDefaultLayerFilters(compiled, CoreLayers, "PCN Default Deny", "DefaultDeny", FirewallRuleAction.Block, WeightDefaultDeny);
            AddDefaultLayerFilters(compiled, IcmpErrorLayers, "PCN Default Deny", "DefaultDeny", FirewallRuleAction.Block, WeightDefaultDeny);
        }
        else if (plan.ProtectionMode == FirewallMode.AllowOutgoing)
        {
            AddDefaultLayerFilters(compiled, CoreLayers, "PCN Default Deny Inbound", "DefaultDenyInbound", FirewallRuleAction.Block, WeightDefaultDeny);
            AddDefaultLayerFilters(compiled, IcmpErrorLayers, "PCN Default Deny Inbound", "DefaultDenyInbound", FirewallRuleAction.Block, WeightDefaultDeny);
            AddDefaultLayerFilters(compiled, OutboundCoreLayers, "PCN Allow Outgoing", "AllowOutgoing", FirewallRuleAction.Allow, WeightAllowRule);
            AddDefaultLayerFilters(compiled, OutboundIcmpErrorLayers, "PCN Allow Outgoing", "AllowOutgoing", FirewallRuleAction.Allow, WeightAllowRule);
        }
        else if (plan.ProtectionMode == FirewallMode.Minimal)
        {
            // Minimal mode: allow all unmatched traffic; only explicit Block rules and BlockOverlayRules block.
        }

        if (plan.AllowLocalTraffic
            && plan.ProtectionMode != FirewallMode.Disabled
            && plan.ProtectionMode != FirewallMode.BlockAll)
        {
            foreach (WfpLayerKind layer in new[] { WfpLayerKind.AleAuthConnectV4, WfpLayerKind.AleAuthRecvAcceptV4 })
            {
                foreach ((string addr, byte prefix) in LanV4Subnets)
                {
                    compiled.Filters.Add(new WfpFilterSpec
                    {
                        Layer = layer,
                        Name = $"PCN Allow Local Traffic {addr}/{prefix} ({layer})",
                        Reason = "AllowLocalTraffic",
                        Action = FirewallRuleAction.Allow,
                        Weight = WeightAllowRule,
                        Persistent = true,
                        BootTime = false,
                        RemoteAddress = addr,
                        RemotePrefixLength = prefix
                    });
                }
            }

            foreach (WfpLayerKind layer in new[] { WfpLayerKind.AleAuthConnectV6, WfpLayerKind.AleAuthRecvAcceptV6 })
            {
                foreach ((string addr, byte prefix) in LanV6Subnets)
                {
                    compiled.Filters.Add(new WfpFilterSpec
                    {
                        Layer = layer,
                        Name = $"PCN Allow Local Traffic {addr}/{prefix} ({layer})",
                        Reason = "AllowLocalTraffic",
                        Action = FirewallRuleAction.Allow,
                        Weight = WeightAllowRule,
                        Persistent = true,
                        BootTime = false,
                        RemoteAddress = addr,
                        RemotePrefixLength = prefix
                    });
                }
            }
        }

        if (plan.ProtectionMode != FirewallMode.Disabled)
        {
            foreach (WfpLayerKind layer in ResourceAssignmentLayers)
            {
                compiled.Filters.Add(new WfpFilterSpec
                {
                    Layer = layer,
                    Name = $"PCN Raw Socket Block ({layer})",
                    Reason = "RawSocketBlock",
                    Action = FirewallRuleAction.Block,
                    Weight = WeightRawSocketBlock,
                    Persistent = true,
                    BootTime = true,
                    RequireRawEndpoint = true
                });
            }

            foreach (WfpLayerKind layer in InboundDiscardLayers)
            {
                compiled.Filters.Add(new WfpFilterSpec
                {
                    Layer = layer,
                    Name = $"PCN Inbound Silent Drop ({layer})",
                    Reason = "InboundSilentDrop",
                    Action = FirewallRuleAction.Block,
                    Weight = WeightDefaultDeny,
                    Persistent = true,
                    BootTime = true,
                    ExcludeLoopback = true,
                    UseSilentDropCallout = true
                });
            }

            foreach (WfpLayerKind layer in new[] { WfpLayerKind.AleAuthConnectV6, WfpLayerKind.OutboundIcmpErrorV6 })
            {
                foreach ((string addr, byte prefix) in ExternalIpv6Subnets)
                {
                    compiled.Filters.Add(new WfpFilterSpec
                    {
                        Layer = layer,
                        Name = $"PCN External IPv6 Block {addr}/{prefix} ({layer})",
                        Reason = "ExternalIpv6Block",
                        Action = FirewallRuleAction.Block,
                        Weight = WeightExternalIpv6Block,
                        Persistent = true,
                        BootTime = true,
                        RemoteAddress = addr,
                        RemotePrefixLength = prefix
                    });
                }
            }
        }

        if (plan.ProtectionMode == FirewallMode.Normal)
        {
            CompileNormalAutoEssentials(plan, existsCheck, compiled);
        }

        if (plan.ProtectionMode != FirewallMode.BlockAll
            && plan.ProtectionMode != FirewallMode.Disabled
            && plan.EnabledSystemExceptions != null
            && plan.EnabledSystemExceptions.Count > 0)
        {
            IEnumerable<SystemExceptionKind> remainingExceptions = plan.ProtectionMode == FirewallMode.Normal
                ? FilterOutAutoEssentials(plan.EnabledSystemExceptions)
                : plan.EnabledSystemExceptions;
            CompileSystemExceptions(remainingExceptions, plan, existsCheck, compiled);
        }

        if (plan.ProtectionMode != FirewallMode.BlockAll
            && plan.ProtectionMode != FirewallMode.Disabled
            && plan.Rules != null)
        {
            var emittedLanOnlyNonLanBlocks = new HashSet<(string AppKey, WfpLayerKind Layer)>();
            foreach (FirewallRuleEntryDto rule in plan.Rules)
            {
                CompileRuleEntry(rule, isOverlay: false, existsCheck, verifyHash, compiled, plan.ProtectionMode, emittedLanOnlyNonLanBlocks, plan.DnsAllowedAppPaths);
            }
        }

        IReadOnlyList<FirewallRuleEntryDto>? effectiveOverlays = overlays ?? plan.BlockOverlayRules;
        if (plan.ProtectionMode != FirewallMode.Disabled
            && plan.ProtectionMode != FirewallMode.BlockAll
            && effectiveOverlays != null)
        {
            foreach (FirewallRuleEntryDto overlay in effectiveOverlays)
            {
                CompileRuleEntry(overlay, isOverlay: true, existsCheck, verifyHash, compiled, plan.ProtectionMode, emittedLanOnlyNonLanBlocks: null, trustedAppPaths: null);
            }
        }

        return compiled;
    }

    public static WfpCompiledPlan CompileOverlaysOnly(
        IReadOnlyList<FirewallRuleEntryDto> overlays,
        Func<string, bool>? fileExists = null)
    {
        Func<string, bool> existsCheck = fileExists ?? File.Exists;
        var compiled = new WfpCompiledPlan();
        if (overlays != null)
        {
            foreach (FirewallRuleEntryDto overlay in overlays)
            {
                CompileRuleEntry(overlay, isOverlay: true, existsCheck, ExecutableHashHelper.VerifyFileHash, compiled, FirewallMode.Normal, emittedLanOnlyNonLanBlocks: null, trustedAppPaths: null);
            }
        }
        return compiled;
    }

    private static IEnumerable<SystemExceptionKind> FilterOutAutoEssentials(IReadOnlyList<SystemExceptionKind> exceptions)
    {
        foreach (SystemExceptionKind kind in exceptions)
        {
            if (kind == SystemExceptionKind.Dns || kind == SystemExceptionKind.Dhcp)
            {
                continue;
            }
            yield return kind;
        }
    }

    private static void CompileNormalAutoEssentials(
        FirewallPlanDto plan,
        Func<string, bool> fileExists,
        WfpCompiledPlan compiled)
    {
        // 15f: No global 127.0.0.0/8 or ::1/128 loopback allow in Normal (Default Deny) mode;
        // loopback access is granted only via narrow app-scoped rules for local proxy, local DNS, and core ports.
        CompileSystemExceptions(new[] { SystemExceptionKind.Dns, SystemExceptionKind.Dhcp }, plan, fileExists, compiled);
    }

    private static readonly (WfpIpProtocol Protocol, ushort Port)[] ClassicDnsEndpointSpecs =
    {
        (WfpIpProtocol.Udp, 53),
        (WfpIpProtocol.Tcp, 53),
        (WfpIpProtocol.Tcp, 853)
    };

    private static void CompileSystemExceptions(
        IEnumerable<SystemExceptionKind> exceptions,
        FirewallPlanDto plan,
        Func<string, bool> fileExists,
        WfpCompiledPlan compiled)
    {
        var seen = new HashSet<SystemExceptionKind>();
        foreach (SystemExceptionKind kind in exceptions)
        {
            if (!seen.Add(kind)) continue;

            if (kind == SystemExceptionKind.Dhcp)
            {
                CompileNarrowDhcpExceptions(plan, fileExists, compiled);
            }
            else if (kind == SystemExceptionKind.Dns)
            {
                CompileNarrowDnsExceptions(plan, fileExists, compiled);
            }
            else if (kind == SystemExceptionKind.Icmp)
            {
                CompileNarrowIcmpExceptions(plan, fileExists, compiled);
            }
            else if (kind == SystemExceptionKind.Ncsi)
            {
                CompileNarrowNcsiExceptions(plan, fileExists, compiled);
            }
        }
    }

    private readonly struct DohEndpointSpec
    {
        public IPAddress Ip { get; }
        public byte Prefix { get; }
        public ushort Port { get; }

        public DohEndpointSpec(IPAddress ip, byte prefix, ushort port)
        {
            Ip = ip;
            Prefix = prefix;
            Port = port;
        }
    }

    private static void CompileNarrowDhcpExceptions(
        FirewallPlanDto plan,
        Func<string, bool> fileExists,
        WfpCompiledPlan compiled)
    {
        string svchostPath = !string.IsNullOrWhiteSpace(plan.SvchostExePath)
            ? plan.SvchostExePath!.Trim()
            : ResolveSystem32SvchostPath();

        if (!Path.IsPathRooted(svchostPath) || !fileExists(svchostPath))
        {
            compiled.Diagnostics.Add(new WfpRuleDiagnostic
            {
                RuleId = "system-dhcp-service",
                Code = "DhcpServiceSkippedInvalidPath",
                Message = $"System DHCP svchost path '{svchostPath}' is not rooted or does not exist; skipped dhcp service filter.",
                IsError = false
            });
            return;
        }

        EmitDhcpSubnetFilters(
            compiled,
            svchostPath,
            DhcpV4Subnets,
            "DHCP",
            WfpLayerKind.AleAuthConnectV4,
            67,
            WfpLayerKind.AleAuthRecvAcceptV4,
            68);

        EmitDhcpSubnetFilters(
            compiled,
            svchostPath,
            DhcpV6Subnets,
            "DHCPv6",
            WfpLayerKind.AleAuthConnectV6,
            547,
            WfpLayerKind.AleAuthRecvAcceptV6,
            546);
    }

    private static void EmitDhcpSubnetFilters(
        WfpCompiledPlan compiled,
        string svchostPath,
        (string Address, byte Prefix)[] subnets,
        string label,
        WfpLayerKind outboundLayer,
        ushort serverPort,
        WfpLayerKind inboundLayer,
        ushort clientPort)
    {
        foreach (var (addr, prefix) in subnets)
        {
            compiled.Filters.Add(new WfpFilterSpec
            {
                Layer = outboundLayer,
                Name = $"PCN SystemException {label} Out dhcp UDP:{serverPort} ({addr}/{prefix})",
                Reason = "SystemExceptionDhcp",
                Action = FirewallRuleAction.Allow,
                Weight = WeightSystemException,
                Persistent = true,
                BootTime = false,
                AppPath = svchostPath,
                ServiceName = "dhcp",
                RemoteAddress = addr,
                RemotePrefixLength = prefix,
                Protocol = WfpIpProtocol.Udp,
                RemotePort = serverPort
            });

            compiled.Filters.Add(new WfpFilterSpec
            {
                Layer = inboundLayer,
                Name = $"PCN SystemException {label} In dhcp UDP:{clientPort} ({addr}/{prefix})",
                Reason = "SystemExceptionDhcp",
                Action = FirewallRuleAction.Allow,
                Weight = WeightSystemException,
                Persistent = true,
                BootTime = false,
                AppPath = svchostPath,
                ServiceName = "dhcp",
                RemoteAddress = addr,
                RemotePrefixLength = prefix,
                Protocol = WfpIpProtocol.Udp,
                LocalPort = clientPort
            });
        }
    }

    private static void CompileNarrowDnsExceptions(
        FirewallPlanDto plan,
        Func<string, bool> fileExists,
        WfpCompiledPlan compiled)
    {
        List<DohEndpointSpec> dohEndpoints = ParseAllowedDohEndpoints(plan.AllowedDohEndpoints, compiled);

        string svchostPath = !string.IsNullOrWhiteSpace(plan.SvchostExePath)
            ? plan.SvchostExePath!.Trim()
            : ResolveSystem32SvchostPath();

        if (Path.IsPathRooted(svchostPath) && fileExists(svchostPath))
        {
            EmitDnsFiltersForTarget("dnscache", svchostPath, "dnscache", dohEndpoints, compiled);
        }
        else
        {
            compiled.Diagnostics.Add(new WfpRuleDiagnostic
            {
                RuleId = "system-dns-dnscache",
                Code = "DnsClientAppSkippedInvalidPath",
                Message = $"System DNS client path '{svchostPath}' is not rooted or does not exist; skipped dnscache DNS filter.",
                IsError = false
            });
        }

        var seenApps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (plan.DnsAllowedAppPaths != null)
        {
            foreach (string rawPath in plan.DnsAllowedAppPaths)
            {
                if (string.IsNullOrWhiteSpace(rawPath)) continue;
                string trimmed = rawPath.Trim();
                if (!seenApps.Add(trimmed)) continue;

                if (Path.IsPathRooted(trimmed) && fileExists(trimmed))
                {
                    EmitDnsFiltersForTarget(Path.GetFileName(trimmed), trimmed, serviceName: null, dohEndpoints, compiled);
                }
                else
                {
                    compiled.Diagnostics.Add(new WfpRuleDiagnostic
                    {
                        RuleId = $"system-dns-{Path.GetFileName(trimmed)}",
                        Code = "DnsClientAppSkippedInvalidPath",
                        Message = $"DNS allowed app '{trimmed}' is not rooted or does not exist; skipped narrow DNS filter.",
                        IsError = false
                    });
                }
            }
        }

        if (plan.Rules != null)
        {
            foreach (FirewallRuleEntryDto rule in plan.Rules)
            {
                if (rule == null
                    || rule.Action != FirewallRuleAction.Allow
                    || rule.ScopeKind != FirewallRuleScopeKind.App
                    || !rule.IsCoreBootstrapRule
                    || string.IsNullOrWhiteSpace(rule.AppPathOrId))
                {
                    continue;
                }

                string appPath = rule.AppPathOrId!.Trim();
                string fileName = Path.GetFileName(appPath);
                if (!seenApps.Add(appPath)) continue;
                if (Path.IsPathRooted(appPath) && fileExists(appPath))
                {
                    EmitDnsFiltersForTarget(fileName, appPath, serviceName: null, dohEndpoints, compiled);
                }
            }
        }
    }

    private static List<DohEndpointSpec> ParseAllowedDohEndpoints(
        IReadOnlyList<string>? rawEndpoints,
        WfpCompiledPlan compiled)
    {
        var result = new List<DohEndpointSpec>();
        if (rawEndpoints == null || rawEndpoints.Count == 0)
        {
            return result;
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string raw in rawEndpoints)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            string trimmed = raw.Trim();
            if (!TryParseEndpointOrCidr(trimmed, out IPAddress? ip, out byte? parsedPrefix, out ushort? parsedPort)
                || ip == null)
            {
                compiled.Diagnostics.Add(new WfpRuleDiagnostic
                {
                    RuleId = "system-dns-doh",
                    Code = "DohEndpointSkippedInvalidDestination",
                    Message = $"DoH endpoint '{trimmed}' is not a valid IP/CIDR destination; skipped narrow DoH filter.",
                    IsError = false
                });
                continue;
            }

            byte maxPrefix = (byte)(ip.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32);
            byte prefix = parsedPrefix.HasValue && parsedPrefix.Value <= maxPrefix ? parsedPrefix.Value : maxPrefix;
            ushort port = parsedPort ?? 443;
            string dedupeKey = $"{ip}/{prefix}:{port}";
            if (seen.Add(dedupeKey))
            {
                result.Add(new DohEndpointSpec(ip, prefix, port));
            }
        }

        return result;
    }

    private static void CompileNarrowIcmpExceptions(
        FirewallPlanDto plan,
        Func<string, bool> fileExists,
        WfpCompiledPlan compiled)
    {
        string pingPath = !string.IsNullOrWhiteSpace(plan.PingExePath)
            ? plan.PingExePath!.Trim()
            : ResolveSystem32PingPath();

        if (!Path.IsPathRooted(pingPath) || !fileExists(pingPath))
        {
            compiled.Diagnostics.Add(new WfpRuleDiagnostic
            {
                RuleId = "system-icmp-ping",
                Code = "IcmpPingAppSkippedInvalidPath",
                Message = $"System ping path '{pingPath}' is not rooted or does not exist; skipped ICMP ping filter.",
                IsError = false
            });
            return;
        }

        var icmpSpecs = new (WfpLayerKind Layer, WfpIpProtocol Protocol, ushort IcmpType, string Label)[]
        {
            (WfpLayerKind.AleAuthConnectV4, WfpIpProtocol.IcmpV4, 8, "EchoRequestV4"),
            (WfpLayerKind.AleAuthRecvAcceptV4, WfpIpProtocol.IcmpV4, 0, "EchoReplyV4"),
            (WfpLayerKind.AleAuthConnectV6, WfpIpProtocol.IcmpV6, 128, "EchoRequestV6"),
            (WfpLayerKind.AleAuthRecvAcceptV6, WfpIpProtocol.IcmpV6, 129, "EchoReplyV6")
        };

        foreach (var (layer, proto, icmpType, label) in icmpSpecs)
        {
            compiled.Filters.Add(new WfpFilterSpec
            {
                Layer = layer,
                Name = $"PCN SystemException ICMP {label} PING.EXE ({layer})",
                Reason = "SystemExceptionIcmp",
                Action = FirewallRuleAction.Allow,
                Weight = WeightSystemException,
                Persistent = true,
                BootTime = false,
                AppPath = pingPath,
                Protocol = proto,
                IcmpType = icmpType
            });

            // Windows IcmpSendEcho2/Icmp6SendEcho2 sends Echo packets from the kernel ("System"),
            // so ALE_AUTH_CONNECT/RECV_ACCEPT classify them under AppId="System" rather than PING.EXE.
            compiled.Filters.Add(new WfpFilterSpec
            {
                Layer = layer,
                Name = $"PCN SystemException ICMP {label} System ({layer})",
                Reason = "SystemExceptionIcmpKernel",
                Action = FirewallRuleAction.Allow,
                Weight = WeightSystemException,
                Persistent = true,
                BootTime = false,
                AppPath = "System",
                Protocol = proto,
                IcmpType = icmpType
            });
        }

        // Windows ping.exe (IcmpCreateFile / IcmpSendEcho2) opens an ICMP raw endpoint that hits
        // ALE_RESOURCE_ASSIGNMENT_V4/V6; permit it strictly for PING.EXE + ICMPv4/ICMPv6 above RawSocketBlock.
        foreach (var (layer, proto) in new[]
        {
            (WfpLayerKind.AleResourceAssignmentV4, WfpIpProtocol.IcmpV4),
            (WfpLayerKind.AleResourceAssignmentV6, WfpIpProtocol.IcmpV6)
        })
        {
            compiled.Filters.Add(new WfpFilterSpec
            {
                Layer = layer,
                Name = $"PCN SystemException ICMP RawEndpoint PING.EXE ({layer})",
                Reason = "SystemExceptionIcmp",
                Action = FirewallRuleAction.Allow,
                Weight = WeightRawSocketException,
                Persistent = true,
                BootTime = false,
                AppPath = pingPath,
                Protocol = proto
            });

            compiled.Filters.Add(new WfpFilterSpec
            {
                Layer = layer,
                Name = $"PCN SystemException ICMP RawEndpoint System ({layer})",
                Reason = "SystemExceptionIcmpKernel",
                Action = FirewallRuleAction.Allow,
                Weight = WeightRawSocketException,
                Persistent = true,
                BootTime = false,
                AppPath = "System",
                Protocol = proto
            });
        }

        // BFE rejects FWPM_CONDITION_ALE_APP_ID and FWPM_CONDITION_IP_PROTOCOL on ICMP_ERROR layers;
        // allow essential inbound ICMP errors (Dest Unreachable, Time Exceeded, Packet Too Big for PMTUD)
        // globally at SystemException weight using only FWPM_CONDITION_ICMP_TYPE.
        var icmpErrorSpecs = new (WfpLayerKind Layer, ushort IcmpType, string Label)[]
        {
            (WfpLayerKind.InboundIcmpErrorV4, 3, "DestUnreachableV4"),
            (WfpLayerKind.InboundIcmpErrorV4, 11, "TimeExceededV4"),
            (WfpLayerKind.InboundIcmpErrorV6, 1, "DestUnreachableV6"),
            (WfpLayerKind.InboundIcmpErrorV6, 2, "PacketTooBigV6"),
            (WfpLayerKind.InboundIcmpErrorV6, 3, "TimeExceededV6")
        };

        foreach (var (layer, icmpType, label) in icmpErrorSpecs)
        {
            compiled.Filters.Add(new WfpFilterSpec
            {
                Layer = layer,
                Name = $"PCN SystemException ICMP Error {label} ({layer})",
                Reason = "SystemExceptionIcmpError",
                Action = FirewallRuleAction.Allow,
                Weight = WeightSystemException,
                Persistent = true,
                BootTime = false,
                IcmpType = icmpType
            });
        }
    }

    private static void CompileNarrowNcsiExceptions(
        FirewallPlanDto plan,
        Func<string, bool> fileExists,
        WfpCompiledPlan compiled)
    {
        string svchostPath = !string.IsNullOrWhiteSpace(plan.SvchostExePath)
            ? plan.SvchostExePath!.Trim()
            : ResolveSystem32SvchostPath();

        if (!Path.IsPathRooted(svchostPath) || !fileExists(svchostPath))
        {
            compiled.Diagnostics.Add(new WfpRuleDiagnostic
            {
                RuleId = "system-ncsi-nlasvc",
                Code = "NcsiServiceSkippedInvalidPath",
                Message = $"System NCSI svchost path '{svchostPath}' is not rooted or does not exist; skipped nlasvc NCSI filter.",
                IsError = false
            });
            return;
        }

        foreach (WfpLayerKind layer in OutboundCoreLayers)
        {
            foreach (ushort port in new ushort[] { 80, 443 })
            {
                compiled.Filters.Add(new WfpFilterSpec
                {
                    Layer = layer,
                    Name = $"PCN SystemException NCSI nlasvc TCP:{port} ({layer})",
                    Reason = "SystemExceptionNcsi",
                    Action = FirewallRuleAction.Allow,
                    Weight = WeightSystemException,
                    Persistent = true,
                    BootTime = false,
                    AppPath = svchostPath,
                    ServiceName = "nlasvc",
                    Protocol = WfpIpProtocol.Tcp,
                    RemotePort = port
                });
            }
        }
    }

    public static string ResolveSystem32SvchostPath() => ResolveSystem32BinaryPath("svchost.exe");

    public static string ResolveSystem32PingPath() => ResolveSystem32BinaryPath("PING.EXE");

    private static string ResolveSystem32BinaryPath(string fileName)
    {
        // Under 32-bit WOW64 (e.g. AnyCPU net48 with Prefer32Bit), SpecialFolder.System returns SysWOW64;
        // native Windows system services and tools live in System32.
        string windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!string.IsNullOrWhiteSpace(windowsDir))
        {
            return Path.Combine(windowsDir, "System32", fileName);
        }
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), fileName);
    }

    private static void EmitDnsFiltersForTarget(
        string targetLabel,
        string appPath,
        string? serviceName,
        IReadOnlyList<DohEndpointSpec> dohEndpoints,
        WfpCompiledPlan compiled)
    {
        foreach (WfpLayerKind layer in OutboundCoreLayers)
        {
            foreach (var (proto, port) in ClassicDnsEndpointSpecs)
            {
                compiled.Filters.Add(new WfpFilterSpec
                {
                    Layer = layer,
                    Name = $"PCN SystemException DNS Out {targetLabel} {proto}:{port} ({layer})",
                    Reason = "SystemExceptionDns",
                    Action = FirewallRuleAction.Allow,
                    Weight = WeightSystemException,
                    Persistent = true,
                    BootTime = false,
                    AppPath = appPath,
                    ServiceName = serviceName,
                    Protocol = proto,
                    RemotePort = port
                });
            }
        }

        foreach (DohEndpointSpec endpoint in dohEndpoints)
        {
            WfpLayerKind layer = endpoint.Ip.AddressFamily == AddressFamily.InterNetworkV6
                ? WfpLayerKind.AleAuthConnectV6
                : WfpLayerKind.AleAuthConnectV4;
            string addrText = endpoint.Ip.ToString();

            foreach (WfpIpProtocol proto in new[] { WfpIpProtocol.Tcp, WfpIpProtocol.Udp })
            {
                compiled.Filters.Add(new WfpFilterSpec
                {
                    Layer = layer,
                    Name = $"PCN SystemException DoH Out {targetLabel} {addrText}/{endpoint.Prefix} {proto}:{endpoint.Port} ({layer})",
                    Reason = "SystemExceptionDns",
                    Action = FirewallRuleAction.Allow,
                    Weight = WeightSystemException,
                    Persistent = true,
                    BootTime = false,
                    AppPath = appPath,
                    ServiceName = serviceName,
                    RemoteAddress = addrText,
                    RemotePrefixLength = endpoint.Prefix,
                    Protocol = proto,
                    RemotePort = endpoint.Port
                });
            }
        }
    }

    private static bool IsTrustedCanonicalAppPath(string appPath, IReadOnlyList<string>? trustedAppPaths)
    {
        if (string.IsNullOrWhiteSpace(appPath) || trustedAppPaths == null || trustedAppPaths.Count == 0)
        {
            return false;
        }

        string candidateFull;
        try
        {
            candidateFull = Path.GetFullPath(appPath);
        }
        catch
        {
            return false;
        }

        for (int i = 0; i < trustedAppPaths.Count; i++)
        {
            string trusted = trustedAppPaths[i];
            if (string.IsNullOrWhiteSpace(trusted)) continue;
            try
            {
                if (string.Equals(Path.GetFullPath(trusted), candidateFull, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            catch
            {
                // Ignore malformed entry.
            }
        }

        return false;
    }

    private static void CompileRuleEntry(
        FirewallRuleEntryDto rule,
        bool isOverlay,
        Func<string, bool> fileExists,
        ExecutableHashVerifier hashVerifier,
        WfpCompiledPlan compiled,
        FirewallMode protectionMode,
        HashSet<(string AppKey, WfpLayerKind Layer)>? emittedLanOnlyNonLanBlocks,
        IReadOnlyList<string>? trustedAppPaths = null)
    {
        if (rule == null) return;

        FirewallRuleAction action = rule.Action == FirewallRuleAction.Allow && !isOverlay
            ? FirewallRuleAction.Allow
            : FirewallRuleAction.Block;
        ulong weight = isOverlay
            ? WeightBlockOverlay
            : (action == FirewallRuleAction.Block
                ? (rule.IsProxyOnlyBypassBlock ? WeightProxyOnlyBypassBlock : WeightBlockRule)
                : (rule.IsCoreLoopbackRule
                    ? WeightCoreLoopbackAllow
                    : (rule.IsLoopbackProxyRule
                        ? WeightLoopbackProxyAllow
                        : WeightAllowRule)));

        if (rule.ScopeKind == FirewallRuleScopeKind.Group)
        {
            // Group rules must be expanded to App rules by PolicyCoordinator; never widen to Global.
            return;
        }

        bool isAppScoped = rule.ScopeKind == FirewallRuleScopeKind.App;
        string? validatedAppPath = null;
        if (isAppScoped)
        {
            bool isKernelDevicePath = !string.IsNullOrWhiteSpace(rule.AppPathOrId)
                && rule.AppPathOrId!.Trim().StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase);
            bool isAutoEssential = !string.IsNullOrWhiteSpace(rule.RuleId)
                && rule.RuleId.StartsWith("auto-essential-", StringComparison.OrdinalIgnoreCase);
            bool isRootedPath = !string.IsNullOrWhiteSpace(rule.AppPathOrId)
                && Path.IsPathRooted(rule.AppPathOrId);
            bool existsOnDisk = isKernelDevicePath || (isRootedPath && fileExists(rule.AppPathOrId!));
            bool isTrustedFullPath = isRootedPath && IsTrustedCanonicalAppPath(rule.AppPathOrId!, trustedAppPaths);
            bool isSelfOrEssential = rule.IsCoreBootstrapRule || isAutoEssential || isTrustedFullPath;
            bool shouldVerifyHash = action == FirewallRuleAction.Allow
                && !isOverlay
                && !isSelfOrEssential
                && !string.IsNullOrWhiteSpace(rule.ExpectedFileHashSha256);

            if (string.IsNullOrWhiteSpace(rule.AppPathOrId)
                || (!isKernelDevicePath && !isRootedPath)
                || (!existsOnDisk && !shouldVerifyHash))
            {
                compiled.Diagnostics.Add(new WfpRuleDiagnostic
                {
                    RuleId = rule.RuleId,
                    Code = rule.IsCoreBootstrapRule ? "CoreRuleInvalidAppPath" : "UserAppRuleSkippedInvalidPath",
                    Message = rule.IsCoreBootstrapRule
                        ? $"Core bootstrap rule '{rule.RuleId}' requires an existing rooted executable path, got '{rule.AppPathOrId ?? string.Empty}'."
                        : $"App rule '{rule.RuleId}' skipped in WFP because path '{rule.AppPathOrId ?? string.Empty}' is not rooted or does not exist.",
                    IsError = rule.IsCoreBootstrapRule
                });
                return;
            }

            validatedAppPath = rule.AppPathOrId;

            if (shouldVerifyHash)
            {
                string? actualHash = null;
                FirewallRuleHashStatus hashStatus = !existsOnDisk
                    ? FirewallRuleHashStatus.MissingFile
                    : hashVerifier(validatedAppPath, rule.ExpectedFileHashSha256, out actualHash);
                if (hashStatus == FirewallRuleHashStatus.Mismatch || hashStatus == FirewallRuleHashStatus.MissingFile)
                {
                    compiled.Diagnostics.Add(new WfpRuleDiagnostic
                    {
                        RuleId = rule.RuleId,
                        Code = "ExecutableHashMismatch",
                        Message = hashStatus == FirewallRuleHashStatus.MissingFile
                            ? $"App Allow rule '{rule.RuleId}' replaced with fail-closed Block in WFP because executable '{validatedAppPath}' is missing or unreadable for SHA-256 verification."
                            : $"App Allow rule '{rule.RuleId}' replaced with fail-closed Block in WFP because SHA-256 mismatch for '{validatedAppPath}' (expected '{rule.ExpectedFileHashSha256}', actual '{actualHash}').",
                        IsError = false
                    });

                    // Fail-closed: emit an explicit Block filter for this executable so it cannot
                    // bypass protection in AllowOutgoing/Normal mode when its SHA-256 no longer matches.
                    string blockReason = WfpPathAndEndpointHelper.AppendDirectionToReason("ExecutableHashMismatch", rule.Direction);
                    string appLabel = Path.GetFileName(validatedAppPath);
                    foreach (WfpLayerKind blockLayer in GetTargetLayers(rule.Direction, isOverlay: false))
                    {
                        compiled.Filters.Add(new WfpFilterSpec
                        {
                            Layer = blockLayer,
                            Name = $"PCN Hash Mismatch Block ({appLabel} {blockLayer})",
                            Reason = blockReason,
                            Action = FirewallRuleAction.Block,
                            Weight = WeightBlockRule,
                            IsOverlay = false,
                            Persistent = true,
                            BootTime = false,
                            AppPath = validatedAppPath
                        });
                    }
                    return;
                }
            }
        }

        string dest = (rule.DestinationPattern ?? "*").Trim();
        bool isWildcardDest = dest == "*";
        IPAddress? parsedIp = null;
        byte? cidrPrefix = null;
        ushort? port = null;

        if (isWildcardDest)
        {
            if (rule.IsCoreBootstrapRule)
            {
                compiled.Diagnostics.Add(new WfpRuleDiagnostic
                {
                    RuleId = rule.RuleId,
                    Code = "CoreRuleWildcardDestinationForbidden",
                    Message = $"Core bootstrap rule '{rule.RuleId}' must specify a narrow upstream IP/CIDR destination, not '*'.",
                    IsError = true
                });
                return;
            }
        }
        else if (!TryParseEndpointOrCidr(dest, out parsedIp, out cidrPrefix, out port))
        {
            compiled.Diagnostics.Add(new WfpRuleDiagnostic
            {
                RuleId = rule.RuleId,
                Code = rule.IsCoreBootstrapRule ? "CoreRuleInvalidDestination" : "UserRuleDomainOnlySkippedInWfp",
                Message = rule.IsCoreBootstrapRule
                    ? $"Core bootstrap rule '{rule.RuleId}' has non-IP/CIDR destination '{dest}' and cannot be compiled into a narrow WFP rule."
                    : $"Rule '{rule.RuleId}' targets domain/non-IP '{dest}' which cannot be enforced directly in WFP IP layers.",
                IsError = rule.IsCoreBootstrapRule
            });
            return;
        }

        bool isLanZone = rule.NetworkZone == FirewallNetworkZone.Lan;
        bool isAllowOutgoingLanOnly = !isOverlay
            && (protectionMode == FirewallMode.AllowOutgoing || protectionMode == FirewallMode.Minimal)
            && isLanZone
            && action == FirewallRuleAction.Allow;
        ulong effectiveAllowWeight = isAllowOutgoingLanOnly ? WeightLanOnlyAllowOverride : weight;
        TrafficDirection effectiveDirection = rule.IsCoreBootstrapRule ? TrafficDirection.Outbound : rule.Direction;
        string effectiveReason = isOverlay
            ? WfpPathAndEndpointHelper.AppendDirectionToReason(
                string.IsNullOrWhiteSpace(rule.Reason) ? "ImmediateBlockOverlay" : rule.Reason,
                effectiveDirection)
            : WfpPathAndEndpointHelper.AppendDirectionToReason(
                string.IsNullOrWhiteSpace(rule.Reason) ? $"Rule {rule.RuleId}" : rule.Reason,
                effectiveDirection);
        WfpLayerKind[] targetLayers = GetTargetLayers(effectiveDirection, isOverlay);

        foreach (WfpLayerKind layer in targetLayers)
        {
            bool isV6Layer = IsV6Layer(layer);

            if (isAllowOutgoingLanOnly
                && (layer == WfpLayerKind.AleAuthConnectV4 || layer == WfpLayerKind.AleAuthConnectV6)
                && emittedLanOnlyNonLanBlocks != null)
            {
                string appKey = validatedAppPath ?? "*";
                if (emittedLanOnlyNonLanBlocks.Add((appKey, layer)))
                {
                    string targetLabel = validatedAppPath != null ? Path.GetFileName(validatedAppPath) : "Global";
                    compiled.Filters.Add(new WfpFilterSpec
                    {
                        Layer = layer,
                        Name = $"PCN LanOnly Non-LAN Block ({targetLabel} {layer})",
                        Reason = "LanOnlyNonLanBlock (Outbound)",
                        Action = FirewallRuleAction.Block,
                        Weight = WeightLanOnlyNonLanBlock,
                        IsOverlay = false,
                        Persistent = true,
                        BootTime = validatedAppPath == null,
                        AppPath = validatedAppPath
                    });
                }
            }

            if (parsedIp != null && (parsedIp.AddressFamily == AddressFamily.InterNetworkV6) != isV6Layer)
            {
                continue;
            }

            if (isLanZone && parsedIp == null)
            {
                // CRITICAL SECURITY INVARIANT:
                // Both IPv4 and IPv6 LAN-only rules MUST emit explicit local-subnet filters ONLY.
                // Never fall through to an unconditional PERMIT without an IP filter!
                var subnets = isV6Layer ? LanV6Subnets : LanV4Subnets;
                foreach (var subnet in subnets)
                {
                    AddPortAwareFilterSpecs(
                        compiled.Filters,
                        layer,
                        $"PCN {rule.RuleId} ({layer} {subnet.Address}/{subnet.Prefix})",
                        effectiveReason,
                        action,
                        effectiveAllowWeight,
                        isOverlay,
                        validatedAppPath,
                        subnet.Address,
                        subnet.Prefix,
                        port);
                }
                continue;
            }

            if (isLanZone && parsedIp != null && action == FirewallRuleAction.Allow && !IsLanRange(parsedIp, cidrPrefix))
            {
                compiled.Diagnostics.Add(new WfpRuleDiagnostic
                {
                    RuleId = rule.RuleId,
                    Code = "LanOnlyNonLanDestinationRejected",
                    Message = $"LAN-only allow rule '{rule.RuleId}' targeted non-LAN address '{parsedIp}' and was rejected.",
                    IsError = false
                });
                continue;
            }

            byte? effectivePrefix = null;
            if (parsedIp != null)
            {
                byte maxPrefix = (byte)(isV6Layer ? 128 : 32);
                effectivePrefix = cidrPrefix.HasValue && cidrPrefix.Value <= maxPrefix
                    ? cidrPrefix.Value
                    : maxPrefix;
            }

            AddPortAwareFilterSpecs(
                compiled.Filters,
                layer,
                $"PCN {rule.RuleId} ({layer})",
                effectiveReason,
                action,
                effectiveAllowWeight,
                isOverlay,
                validatedAppPath,
                parsedIp?.ToString(),
                effectivePrefix,
                port);
        }
    }

    private static void AddPortAwareFilterSpecs(
        List<WfpFilterSpec> target,
        WfpLayerKind layer,
        string baseName,
        string reason,
        FirewallRuleAction action,
        ulong weight,
        bool isOverlay,
        string? appPath,
        string? remoteAddress,
        byte? remotePrefixLength,
        ushort? port)
    {
        bool isInbound = IsInboundLayer(layer);
        if (!port.HasValue)
        {
            target.Add(new WfpFilterSpec
            {
                Layer = layer,
                Name = baseName,
                Reason = reason,
                Action = action,
                Weight = weight,
                IsOverlay = isOverlay,
                Persistent = true,
                BootTime = appPath == null,
                AppPath = appPath,
                RemoteAddress = remoteAddress,
                RemotePrefixLength = remotePrefixLength
            });
            return;
        }

        // Windows BFE requires an explicit IP protocol (TCP/UDP) whenever a port condition is present;
        // inbound rules must bind the destination port to LocalPort rather than RemotePort.
        foreach (WfpIpProtocol proto in new[] { WfpIpProtocol.Tcp, WfpIpProtocol.Udp })
        {
            target.Add(new WfpFilterSpec
            {
                Layer = layer,
                Name = $"{baseName} [{proto.ToString().ToUpperInvariant()}]",
                Reason = reason,
                Action = action,
                Weight = weight,
                IsOverlay = isOverlay,
                Persistent = true,
                BootTime = appPath == null,
                AppPath = appPath,
                RemoteAddress = remoteAddress,
                RemotePrefixLength = remotePrefixLength,
                Protocol = proto,
                RemotePort = isInbound ? null : port,
                LocalPort = isInbound ? port : null
            });
        }
    }

    private static void AddDefaultLayerFilters(
        WfpCompiledPlan compiled,
        IEnumerable<WfpLayerKind> layers,
        string namePrefix,
        string reason,
        FirewallRuleAction action,
        ulong weight)
    {
        foreach (WfpLayerKind layer in layers)
        {
            compiled.Filters.Add(new WfpFilterSpec
            {
                Layer = layer,
                Name = $"{namePrefix} ({layer})",
                Reason = reason,
                Action = action,
                Weight = weight,
                Persistent = true,
                BootTime = true
            });
        }
    }

    private static bool IsInboundLayer(WfpLayerKind layer) =>
        WfpPathAndEndpointHelper.ResolveLayerDirection(layer) == TrafficDirection.Inbound;

    private static WfpLayerKind[] GetTargetLayers(TrafficDirection direction, bool isOverlay) =>
        (direction, isOverlay) switch
        {
            (TrafficDirection.Outbound, true) => OutboundOverlayLayers,
            (TrafficDirection.Inbound, true) => InboundOverlayLayers,
            (_, true) => OverlayLayers,
            (TrafficDirection.Outbound, false) => OutboundCoreLayers,
            (TrafficDirection.Inbound, false) => InboundCoreLayers,
            _ => CoreLayers
        };

    private static bool IsV6Layer(WfpLayerKind layer) => layer is
        WfpLayerKind.AleAuthConnectV6 or
        WfpLayerKind.AleAuthRecvAcceptV6 or
        WfpLayerKind.BlockOverlayV6 or
        WfpLayerKind.BlockOverlayInboundV6 or
        WfpLayerKind.AleResourceAssignmentV6 or
        WfpLayerKind.OutboundIcmpErrorV6 or
        WfpLayerKind.InboundIcmpErrorV6 or
        WfpLayerKind.InboundTransportDiscardV6;

    public static bool TryParseEndpointOrCidr(string dest, out IPAddress? ip, out byte? prefix, out ushort? port)
    {
        ip = null;
        prefix = null;
        port = null;

        if (string.IsNullOrWhiteSpace(dest)) return false;
        dest = dest.Trim();

        // Bracketed IPv6 with optional CIDR and/or port: [2001:db8::1]:443, [2001:db8::/32]:443, [2001:db8::1]
        if (dest.StartsWith("[", StringComparison.Ordinal))
        {
            int close = dest.IndexOf(']');
            if (close <= 1) return false;

            string inner = dest.Substring(1, close - 1);
            int innerSlash = inner.IndexOf('/');
            if (innerSlash > 0)
            {
                if (!byte.TryParse(inner.Substring(innerSlash + 1), out byte p6Prefix) || p6Prefix > 128) return false;
                if (!IPAddress.TryParse(inner.Substring(0, innerSlash), out IPAddress? v6Cidr) || v6Cidr.AddressFamily != AddressFamily.InterNetworkV6) return false;
                ip = v6Cidr;
                prefix = p6Prefix;
            }
            else
            {
                if (!IPAddress.TryParse(inner, out IPAddress? v6) || v6.AddressFamily != AddressFamily.InterNetworkV6) return false;
                ip = v6;
            }

            if (close + 1 == dest.Length)
            {
                return true;
            }

            if (close + 2 <= dest.Length && dest[close + 1] == ':' && ushort.TryParse(dest.Substring(close + 2), out ushort p6Port))
            {
                port = p6Port;
                return true;
            }

            return false;
        }

        // CIDR with optional port: 198.51.100.0/24 or 198.51.100.0/24:443 or 2001:db8::/32
        int slash = dest.IndexOf('/');
        if (slash > 0)
        {
            string ipPart = dest.Substring(0, slash);
            string afterSlash = dest.Substring(slash + 1);
            string prefixPart = afterSlash;
            ushort? parsedPort = null;

            int portColon = afterSlash.IndexOf(':');
            if (portColon > 0)
            {
                prefixPart = afterSlash.Substring(0, portColon);
                if (!ushort.TryParse(afterSlash.Substring(portColon + 1), out ushort cidrPort))
                {
                    return false;
                }
                parsedPort = cidrPort;
            }

            if (!byte.TryParse(prefixPart, out byte parsedPrefix)) return false;
            if (!IPAddress.TryParse(ipPart, out IPAddress? cidrIp)) return false;

            byte maxPrefix = (byte)(cidrIp.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32);
            if (parsedPrefix > maxPrefix) return false;

            ip = cidrIp;
            prefix = parsedPrefix;
            port = parsedPort;
            return true;
        }

        // Bare IP (IPv4 or IPv6 without port)
        if (IPAddress.TryParse(dest, out IPAddress? bareIp))
        {
            ip = bareIp;
            return true;
        }

        // IPv4:port (single colon)
        int colon = dest.IndexOf(':');
        if (colon > 0 && colon == dest.LastIndexOf(':') && ushort.TryParse(dest.Substring(colon + 1), out ushort p4))
        {
            if (IPAddress.TryParse(dest.Substring(0, colon), out IPAddress? v4) && v4.AddressFamily == AddressFamily.InterNetwork)
            {
                ip = v4;
                port = p4;
                return true;
            }
        }

        return false;
    }

    public static bool IsLanAddress(IPAddress ip) => IsLanRange(ip, null);

    public static bool IsLanRange(IPAddress ip, byte? prefixLength)
    {
        if (ip == null) return false;

        if (ip.IsIPv4MappedToIPv6)
        {
            if (prefixLength.HasValue)
            {
                if (prefixLength.Value < 96) return false;
                prefixLength = (byte)(prefixLength.Value - 96);
            }
            ip = ip.MapToIPv4();
        }

        byte[] bytes = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork && bytes.Length == 4)
        {
            byte prefix = prefixLength ?? 32;
            if (prefix > 32) return false;

            if (bytes[0] == 10) return prefix >= 8;
            if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) return prefix >= 12;
            if (bytes[0] == 192 && bytes[1] == 168) return prefix >= 16;
            if (bytes[0] == 169 && bytes[1] == 254) return prefix >= 16;
            if (bytes[0] == 127) return prefix >= 8;
            if ((bytes[0] & 0xF0) == 0xE0) return prefix >= 4;
            if (bytes[0] == 255 && bytes[1] == 255 && bytes[2] == 255 && bytes[3] == 255) return prefix == 32;
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6 && bytes.Length == 16)
        {
            byte prefix = prefixLength ?? 128;
            if (prefix > 128) return false;

            if (IPAddress.IsLoopback(ip)) return prefix == 128;
            bool isLinkLocal = bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80;
            if (isLinkLocal) return prefix >= 10;
            bool isUla = (bytes[0] & 0xFE) == 0xFC;
            if (isUla) return prefix >= 7;
            bool isLinkLocalMulticast = bytes[0] == 0xFF && bytes[1] == 0x02;
            if (isLinkLocalMulticast) return prefix >= 16;
            return false;
        }

        return false;
    }
}
