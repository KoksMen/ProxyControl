using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Threading.Tasks;
using ProxyControl.Contracts;
using ProxyControl.Domain;
using ProxyControl.Network.Service;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket15fNarrowExceptionsTests
{
    private const string SvchostExe = @"C:\Windows\System32\svchost.exe";
    private const string ProxyControlExe = @"C:\Apps\ProxyControl.exe";
    private const string SingBoxExe = @"C:\Apps\cores\sing-box.exe";
    private const string XrayExe = @"C:\Apps\cores\xray.exe";
    private const string AllowedBrowserExe = @"C:\Apps\browser.exe";
    private const string UnauthorizedAppExe = @"C:\Apps\unauthorized.exe";

    [Fact]
    public void WfpFilterPlanCompiler_NormalMode_DhcpScopedToDhcpServiceAndLocalBroadcastSubnetsOnly()
    {
        var plan = new FirewallPlanDto
        {
            Generation = 1,
            PolicyId = "p-15f-dhcp",
            ProtectionMode = FirewallMode.Normal,
            SvchostExePath = SvchostExe,
            EnabledSystemExceptions = new List<SystemExceptionKind> { SystemExceptionKind.Dhcp }
        };

        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);

        List<WfpFilterSpec> dhcpFilters = compiled.Filters
            .Where(f => f.Action == FirewallRuleAction.Allow && f.Reason == "SystemExceptionDhcp")
            .ToList();

        Assert.NotEmpty(dhcpFilters);

        // Invariant: EVERY DHCP allow filter MUST be scoped to svchost.exe + dhcp service SID + explicit local/broadcast RemoteAddress
        Assert.All(dhcpFilters, f =>
        {
            Assert.Equal(SvchostExe, f.AppPath, StringComparer.OrdinalIgnoreCase);
            Assert.Equal("dhcp", f.ServiceName, StringComparer.OrdinalIgnoreCase);
            Assert.Equal(WfpIpProtocol.Udp, f.Protocol);
            Assert.False(f.BootTime);
            Assert.False(string.IsNullOrWhiteSpace(f.RemoteAddress));
            Assert.True(f.RemotePrefixLength.HasValue);
            Assert.True(IPAddress.TryParse(f.RemoteAddress, out IPAddress? ip));
            Assert.True(
                WfpFilterPlanCompiler.IsLanRange(ip!, f.RemotePrefixLength),
                $"DHCP remote '{f.RemoteAddress}/{f.RemotePrefixLength}' must be a local/broadcast subnet.");
        });

        // IPv4 DHCP: outbound to server port 67 (broadcast + RFC1918/APIPA), inbound on client port 68
        foreach (var (addr, prefix) in new (string, byte)[]
        {
            ("10.0.0.0", 8),
            ("172.16.0.0", 12),
            ("192.168.0.0", 16),
            ("169.254.0.0", 16),
            ("255.255.255.255", 32)
        })
        {
            Assert.Contains(dhcpFilters, f =>
                f.Layer == WfpLayerKind.AleAuthConnectV4
                && f.RemotePort == 67
                && f.RemoteAddress == addr
                && f.RemotePrefixLength == prefix);
            Assert.Contains(dhcpFilters, f =>
                f.Layer == WfpLayerKind.AleAuthRecvAcceptV4
                && f.LocalPort == 68
                && f.RemoteAddress == addr
                && f.RemotePrefixLength == prefix);
        }

        // IPv6 DHCPv6: outbound to server port 547 (link-local/ULA/multicast), inbound on client port 546
        foreach (var (addr, prefix) in new (string, byte)[]
        {
            ("fe80::", 10),
            ("fc00::", 7),
            ("ff02::", 16)
        })
        {
            Assert.Contains(dhcpFilters, f =>
                f.Layer == WfpLayerKind.AleAuthConnectV6
                && f.RemotePort == 547
                && f.RemoteAddress == addr
                && f.RemotePrefixLength == prefix);
            Assert.Contains(dhcpFilters, f =>
                f.Layer == WfpLayerKind.AleAuthRecvAcceptV6
                && f.LocalPort == 546
                && f.RemoteAddress == addr
                && f.RemotePrefixLength == prefix);
        }

        // Missing svchost binary fails closed with non-error diagnostic instead of emitting wide DHCP
        WfpCompiledPlan missingSvchost = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => false);
        Assert.DoesNotContain(missingSvchost.Filters, f => f.Reason == "SystemExceptionDhcp");
        Assert.Contains(missingSvchost.Diagnostics, d => !d.IsError && d.Code == "DhcpServiceSkippedInvalidPath");
    }

    [Fact]
    public void WfpFilterPlanCompiler_NormalMode_NeverEmitsWildcardDns443_AndScopesDohToConfiguredEndpointsOnly()
    {
        // 1. Without AllowedDohEndpoints, SystemExceptionDns emits ONLY 53/853 and ZERO 443 filters
        var planNoDoh = new FirewallPlanDto
        {
            Generation = 1,
            PolicyId = "p-15f-dns-no-doh",
            ProtectionMode = FirewallMode.Normal,
            SvchostExePath = SvchostExe,
            DnsAllowedAppPaths = new List<string> { ProxyControlExe, SingBoxExe },
            EnabledSystemExceptions = new List<SystemExceptionKind> { SystemExceptionKind.Dns }
        };

        WfpCompiledPlan compiledNoDoh = WfpFilterPlanCompiler.Compile(planNoDoh, fileExists: _ => true);
        Assert.DoesNotContain(compiledNoDoh.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && f.Reason == "SystemExceptionDns"
            && f.RemotePort == 443);

        // Classic DNS 53 + DoT 853 still present for dnscache and explicitly DNS-allowed apps
        Assert.Contains(compiledNoDoh.Filters, f =>
            f.Reason == "SystemExceptionDns"
            && string.Equals(f.ServiceName, "dnscache", StringComparison.OrdinalIgnoreCase)
            && f.Protocol == WfpIpProtocol.Udp
            && f.RemotePort == 53);
        Assert.Contains(compiledNoDoh.Filters, f =>
            f.Reason == "SystemExceptionDns"
            && string.Equals(f.AppPath, SingBoxExe, StringComparison.OrdinalIgnoreCase)
            && f.Protocol == WfpIpProtocol.Tcp
            && f.RemotePort == 853);

        // 2. With AllowedDohEndpoints, DoH (443 or custom port) is strictly scoped to configured IPs + allowed targets
        var planWithDoh = new FirewallPlanDto
        {
            Generation = 2,
            PolicyId = "p-15f-dns-doh",
            ProtectionMode = FirewallMode.Normal,
            SvchostExePath = SvchostExe,
            DnsAllowedAppPaths = new List<string> { ProxyControlExe, SingBoxExe },
            AllowedDohEndpoints = new List<string> { "1.1.1.1:443", "198.51.100.53:8443", "not-an-ip.invalid" },
            EnabledSystemExceptions = new List<SystemExceptionKind> { SystemExceptionKind.Dns }
        };

        WfpCompiledPlan compiledWithDoh = WfpFilterPlanCompiler.Compile(planWithDoh, fileExists: _ => true);

        // Zero wildcard RemotePort=443 filters anywhere in SystemExceptionDns
        Assert.DoesNotContain(compiledWithDoh.Filters, f =>
            f.Reason == "SystemExceptionDns"
            && f.RemotePort is 443 or 8443
            && string.IsNullOrWhiteSpace(f.RemoteAddress));

        // Configured DoH endpoints emitted for dnscache, ProxyControl.exe, and sing-box.exe
        foreach (WfpIpProtocol proto in new[] { WfpIpProtocol.Tcp, WfpIpProtocol.Udp })
        {
            Assert.Contains(compiledWithDoh.Filters, f =>
                f.Layer == WfpLayerKind.AleAuthConnectV4
                && f.Reason == "SystemExceptionDns"
                && string.Equals(f.AppPath, SvchostExe, StringComparison.OrdinalIgnoreCase)
                && string.Equals(f.ServiceName, "dnscache", StringComparison.OrdinalIgnoreCase)
                && f.Protocol == proto
                && f.RemoteAddress == "1.1.1.1"
                && f.RemotePrefixLength == 32
                && f.RemotePort == 443);

            Assert.Contains(compiledWithDoh.Filters, f =>
                f.Layer == WfpLayerKind.AleAuthConnectV4
                && f.Reason == "SystemExceptionDns"
                && string.Equals(f.AppPath, SingBoxExe, StringComparison.OrdinalIgnoreCase)
                && string.IsNullOrWhiteSpace(f.ServiceName)
                && f.Protocol == proto
                && f.RemoteAddress == "198.51.100.53"
                && f.RemotePrefixLength == 32
                && f.RemotePort == 8443);
        }

        // Unauthorized apps never receive DNS/DoH filters
        Assert.DoesNotContain(compiledWithDoh.Filters, f =>
            f.Reason == "SystemExceptionDns"
            && (string.IsNullOrWhiteSpace(f.AppPath)
                || string.Equals(f.AppPath, UnauthorizedAppExe, StringComparison.OrdinalIgnoreCase)));

        // Non-IP DoH entry is skipped with non-error diagnostic (fail-closed, never widened to *)
        Assert.Contains(compiledWithDoh.Diagnostics, d => !d.IsError && d.Code == "DohEndpointSkippedInvalidDestination");
    }

    [Fact]
    public void FirewallPlanBuilder_PopulatesAllowedDohEndpoints_FromBootstrapDnsAndConfiguredDohEndpoint()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            DisableIpv6Dns = true,
            BootstrapDnsServer = "1.1.1.1",
            EnableDoh = true,
            DohEndpoint = "https://doh.custom.invalid:8443/dns-query"
        };

        FirewallPlanDto plan = FirewallPlanBuilder.Build(
            policy,
            new FirewallPlanBuildOptions
            {
                ActiveCoreExePath = SingBoxExe,
                ProxyControlExePath = ProxyControlExe,
                HostResolver = host => string.Equals(host, "doh.custom.invalid", StringComparison.OrdinalIgnoreCase)
                    ? new[] { IPAddress.Parse("198.51.100.77"), IPAddress.Parse("2001:db8::77") }
                    : Array.Empty<IPAddress>()
            });

        Assert.Contains("1.1.1.1:443", plan.AllowedDohEndpoints, StringComparer.OrdinalIgnoreCase);
        Assert.Contains("198.51.100.77:8443", plan.AllowedDohEndpoints, StringComparer.OrdinalIgnoreCase);
        // DisableIpv6Dns = true omits external IPv6 DoH endpoints
        Assert.DoesNotContain(plan.AllowedDohEndpoints, e => e.Contains("2001:db8::77", StringComparison.OrdinalIgnoreCase));

        // Known DoH provider (dns.google, cloudflare-dns.com) resolves deterministically even without live DNS
        var googleDohPolicy = policy with { DohEndpoint = "https://dns.google/dns-query" };
        FirewallPlanDto googlePlan = FirewallPlanBuilder.Build(
            googleDohPolicy,
            new FirewallPlanBuildOptions
            {
                ActiveCoreExePath = SingBoxExe,
                ProxyControlExePath = ProxyControlExe,
                HostResolver = _ => Array.Empty<IPAddress>()
            });
        Assert.Contains("8.8.8.8:443", googlePlan.AllowedDohEndpoints, StringComparer.OrdinalIgnoreCase);
        Assert.Contains("8.8.4.4:443", googlePlan.AllowedDohEndpoints, StringComparer.OrdinalIgnoreCase);

        var cloudflareDohPolicy = policy with { DohEndpoint = "https://cloudflare-dns.com/dns-query" };
        FirewallPlanDto cloudflarePlan = FirewallPlanBuilder.Build(
            cloudflareDohPolicy,
            new FirewallPlanBuildOptions
            {
                ActiveCoreExePath = SingBoxExe,
                ProxyControlExePath = ProxyControlExe,
                HostResolver = _ => Array.Empty<IPAddress>()
            });
        Assert.Contains("104.16.248.249:443", cloudflarePlan.AllowedDohEndpoints, StringComparer.OrdinalIgnoreCase);
        Assert.Contains("104.16.249.249:443", cloudflarePlan.AllowedDohEndpoints, StringComparer.OrdinalIgnoreCase);

        // When EnableDoh = false, AllowedDohEndpoints stays empty (do not open BootstrapDnsServer:443 unnecessarily)
        var noDohPolicy = policy with { EnableDoh = false };
        FirewallPlanDto noDohPlan = FirewallPlanBuilder.Build(
            noDohPolicy,
            new FirewallPlanBuildOptions
            {
                ActiveCoreExePath = SingBoxExe,
                ProxyControlExePath = ProxyControlExe,
                HostResolver = _ => Array.Empty<IPAddress>()
            });
        Assert.Empty(noDohPlan.AllowedDohEndpoints);
    }

    [Fact]
    public void FirewallPlanBuilder_StandaloneServiceFallbackAndDisabledCore_PreserveLoopbackAndBlockHiddenDns()
    {
        var profile = new ProxyProfile("p1", "Main", ProfileProtocol.VLess, "203.0.113.10", 443, IsEnabled: true, Username: Guid.NewGuid().ToString(), Password: Guid.NewGuid().ToString());

        // 1. Under standalone Network.Service (no explicit ProxyControlExePath and ProcessPath != ProxyControl.exe),
        //    essential-proxycontrol's ScopeId is used for loopback proxy & core forwarding.
        var standalonePolicy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            Profiles = new[] { profile },
            Rules = new[]
            {
                new PolicyRule(EssentialRuleConventions.ProxyControlRuleId, RuleScopeKind.App, ProxyControlExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct))
            }
        };
        FirewallPlanDto standalonePlan = FirewallPlanBuilder.Build(
            standalonePolicy,
            new FirewallPlanBuildOptions
            {
                ActiveCoreExePath = SingBoxExe,
                ProxyControlExePath = null,
                CoreInternalMixedPort = 10808
            });
        WfpCompiledPlan standaloneCompiled = WfpFilterPlanCompiler.Compile(standalonePlan, fileExists: _ => true);
        Assert.Contains(standaloneCompiled.Filters, f =>
            f.Layer == WfpLayerKind.AleAuthRecvAcceptV4
            && f.Action == FirewallRuleAction.Allow
            && string.Equals(f.AppPath, ProxyControlExe, StringComparison.OrdinalIgnoreCase)
            && f.LocalPort == 8000);
        Assert.Contains(standaloneCompiled.Filters, f =>
            f.Layer == WfpLayerKind.AleAuthConnectV4
            && f.Action == FirewallRuleAction.Allow
            && string.Equals(f.AppPath, ProxyControlExe, StringComparison.OrdinalIgnoreCase)
            && f.RemotePort == 10808
            && f.Weight == WfpFilterPlanCompiler.WeightCoreLoopbackAllow);

        // 2. When essential-sing-box is manually disabled, sing-box.exe receives ZERO core-upstream, loopback, or DNS/DoH allow filters.
        var disabledCorePolicy = PolicyDocument.CreateEmpty() with
        {
            Generation = 2,
            ProtectionMode = FirewallProtectionMode.Normal,
            EnableDoh = true,
            DohEndpoint = "https://cloudflare-dns.com/dns-query",
            Profiles = new[] { profile },
            Rules = new[]
            {
                new PolicyRule(EssentialRuleConventions.SingBoxRuleId, RuleScopeKind.App, SingBoxExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), IsEnabled: false)
            }
        };
        FirewallPlanDto disabledCorePlan = FirewallPlanBuilder.Build(
            disabledCorePolicy,
            new FirewallPlanBuildOptions
            {
                ActiveCoreExePath = SingBoxExe,
                ProxyControlExePath = ProxyControlExe,
                CoreInternalMixedPort = 10808
            });
        WfpCompiledPlan disabledCoreCompiled = WfpFilterPlanCompiler.Compile(disabledCorePlan, fileExists: _ => true);
        Assert.DoesNotContain(disabledCoreCompiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && string.Equals(f.AppPath, SingBoxExe, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void WfpFilterPlanCompiler_NormalMode_ClosesGlobalLoopback_AndEnforcesWeightOrdering()
    {
        var plan = new FirewallPlanDto
        {
            Generation = 1,
            PolicyId = "p-15f-loopback-weights",
            ProtectionMode = FirewallMode.Normal,
            SvchostExePath = SvchostExe,
            Rules = new List<FirewallRuleEntryDto>
            {
                new()
                {
                    RuleId = "loopback-local-proxy-app-0",
                    Action = FirewallRuleAction.Allow,
                    Direction = TrafficDirection.Outbound,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = AllowedBrowserExe,
                    DestinationPattern = "127.0.0.1:8000",
                    NetworkZone = FirewallNetworkZone.Loopback,
                    IsLoopbackProxyRule = true,
                    Reason = "Allowed app local proxy"
                },
                new()
                {
                    RuleId = "loopback-core-mixed",
                    Action = FirewallRuleAction.Allow,
                    Direction = TrafficDirection.Outbound,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = ProxyControlExe,
                    DestinationPattern = "127.0.0.1:10808",
                    NetworkZone = FirewallNetworkZone.Loopback,
                    IsLoopbackProxyRule = true,
                    IsCoreLoopbackRule = true,
                    Reason = "ProxyControl to core"
                },
                new()
                {
                    RuleId = "loopback-core-block-v4",
                    Action = FirewallRuleAction.Block,
                    Direction = TrafficDirection.Outbound,
                    ScopeKind = FirewallRuleScopeKind.Global,
                    DestinationPattern = "127.0.0.1:10808",
                    NetworkZone = FirewallNetworkZone.Loopback,
                    IsLoopbackProxyRule = true,
                    Reason = "Block third-party access to core"
                }
            }
        };

        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);

        // No global 127.0.0.0/8 or ::1/128 loopback allow filters exist in Normal mode
        Assert.DoesNotContain(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && f.Reason == "SystemExceptionLoopback");
        Assert.DoesNotContain(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && string.IsNullOrWhiteSpace(f.AppPath)
            && (f.RemoteAddress == "127.0.0.0" || f.RemoteAddress == "::1"));

        // User app loopback proxy rule uses WeightLoopbackProxyAllow (above ProxyOnlyBypassBlock, below BlockRule)
        WfpFilterSpec appLoopback = Assert.Single(compiled.Filters, f =>
            f.Layer == WfpLayerKind.AleAuthConnectV4
            && f.Action == FirewallRuleAction.Allow
            && f.Protocol == WfpIpProtocol.Tcp
            && string.Equals(f.AppPath, AllowedBrowserExe, StringComparison.OrdinalIgnoreCase)
            && f.RemoteAddress == "127.0.0.1"
            && f.RemotePort == 8000);
        Assert.Equal(WfpFilterPlanCompiler.WeightLoopbackProxyAllow, appLoopback.Weight);
        Assert.True(appLoopback.Weight > WfpFilterPlanCompiler.WeightProxyOnlyBypassBlock);
        Assert.True(appLoopback.Weight < WfpFilterPlanCompiler.WeightBlockRule);

        // Core loopback allow uses WeightCoreLoopbackAllow (above loopback-core-block at WeightBlockRule)
        WfpFilterSpec coreLoopback = Assert.Single(compiled.Filters, f =>
            f.Layer == WfpLayerKind.AleAuthConnectV4
            && f.Action == FirewallRuleAction.Allow
            && f.Protocol == WfpIpProtocol.Tcp
            && string.Equals(f.AppPath, ProxyControlExe, StringComparison.OrdinalIgnoreCase)
            && f.RemoteAddress == "127.0.0.1"
            && f.RemotePort == 10808);
        Assert.Equal(WfpFilterPlanCompiler.WeightCoreLoopbackAllow, coreLoopback.Weight);
        Assert.True(coreLoopback.Weight > WfpFilterPlanCompiler.WeightBlockRule);
    }

    [Fact]
    public void FirewallPlanBuilder_NormalMode_ScopesLoopbackToProxyControlCoreAndAllowedApps_AndBlocksUnauthorized()
    {
        const string lanOnlyExe = @"C:\Apps\lanonly.exe";
        const string fwBlockedExe = @"C:\Apps\fwblocked.exe";
        const string noProxyProtoExe = @"C:\Apps\noproxy.exe";

        var profile = new ProxyProfile("p1", "Main", ProfileProtocol.VLess, "203.0.113.10", 443, IsEnabled: true, Username: Guid.NewGuid().ToString(), Password: Guid.NewGuid().ToString());
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.ProxyOnly,
            ListMode = PolicyListMode.BlackList,
            DefaultProxyProfileId = "p1",
            LocalProxyPort = 8000,
            LocalDnsPort = 5353,
            Profiles = new[] { profile },
            Apps = new[]
            {
                new AppPolicyEntry(AllowedBrowserExe, "Browser", Array.Empty<string>(), DefaultRoute: null),
                new AppPolicyEntry(lanOnlyExe, "LanOnly", Array.Empty<string>(), new RouteDecision(RouteAction.Direct, LanOnly: true)),
                new AppPolicyEntry(noProxyProtoExe, "NoProxyProto", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "p1"), SupportsProxyProtocol: false)
            },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-browser", RuleScopeKind.App, AllowedBrowserExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-lanonly-app", RuleScopeKind.App, lanOnlyExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct, LanOnly: true), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-block-app", RuleScopeKind.App, fwBlockedExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Block), Origin: PolicyRuleOrigin.Firewall)
            }
        };

        FirewallPlanDto plan = FirewallPlanBuilder.Build(policy, new FirewallPlanBuildOptions
        {
            ActiveCoreExePath = SingBoxExe,
            ProxyControlExePath = ProxyControlExe,
            CoreInternalMixedPort = 10808
        });
        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);

        // Zero global Allow loopback filters in Normal mode
        Assert.DoesNotContain(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && string.IsNullOrWhiteSpace(f.AppPath)
            && (f.RemoteAddress == "127.0.0.1" || f.RemoteAddress == "127.0.0.0" || f.RemoteAddress == "::1"));

        // Allowed browser gets narrow loopback to local proxy (8000) and local DNS (5353), and NO direct Internet allow
        Assert.Contains(compiled.Filters, f =>
            f.Layer == WfpLayerKind.AleAuthConnectV4
            && f.Action == FirewallRuleAction.Allow
            && string.Equals(f.AppPath, AllowedBrowserExe, StringComparison.OrdinalIgnoreCase)
            && f.RemoteAddress == "127.0.0.1"
            && f.RemotePort == 8000
            && f.Weight == WfpFilterPlanCompiler.WeightLoopbackProxyAllow);
        Assert.Contains(compiled.Filters, f =>
            f.Layer == WfpLayerKind.AleAuthConnectV4
            && f.Action == FirewallRuleAction.Allow
            && string.Equals(f.AppPath, AllowedBrowserExe, StringComparison.OrdinalIgnoreCase)
            && f.RemoteAddress == "127.0.0.1"
            && f.RemotePort == 5353);
        Assert.DoesNotContain(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && string.Equals(f.AppPath, AllowedBrowserExe, StringComparison.OrdinalIgnoreCase)
            && f.RemoteAddress is not ("127.0.0.1" or "::1"));

        // ProxyControl.exe accepts inbound loopback on local proxy (8000) and local DNS (5353)
        Assert.Contains(compiled.Filters, f =>
            f.Layer == WfpLayerKind.AleAuthRecvAcceptV4
            && f.Action == FirewallRuleAction.Allow
            && string.Equals(f.AppPath, ProxyControlExe, StringComparison.OrdinalIgnoreCase)
            && f.RemoteAddress == "127.0.0.1"
            && f.LocalPort == 8000);
        Assert.Contains(compiled.Filters, f =>
            f.Layer == WfpLayerKind.AleAuthRecvAcceptV4
            && f.Action == FirewallRuleAction.Allow
            && string.Equals(f.AppPath, ProxyControlExe, StringComparison.OrdinalIgnoreCase)
            && f.RemoteAddress == "127.0.0.1"
            && f.LocalPort == 5353);

        // Active core accepts inbound loopback on core internal port (10808) and reaches local DNS (5353)
        Assert.Contains(compiled.Filters, f =>
            f.Layer == WfpLayerKind.AleAuthRecvAcceptV4
            && f.Action == FirewallRuleAction.Allow
            && string.Equals(f.AppPath, SingBoxExe, StringComparison.OrdinalIgnoreCase)
            && f.RemoteAddress == "127.0.0.1"
            && f.LocalPort == 10808
            && f.Weight == WfpFilterPlanCompiler.WeightCoreLoopbackAllow);
        Assert.Contains(compiled.Filters, f =>
            f.Layer == WfpLayerKind.AleAuthConnectV4
            && f.Action == FirewallRuleAction.Allow
            && string.Equals(f.AppPath, SingBoxExe, StringComparison.OrdinalIgnoreCase)
            && f.RemoteAddress == "127.0.0.1"
            && f.RemotePort == 5353);

        // LanOnly, FireWall-blocked, non-proxy-capable, and unauthorized apps NEVER get loopback-local-proxy (8000)
        foreach (string disallowedExe in new[] { lanOnlyExe, fwBlockedExe, noProxyProtoExe, UnauthorizedAppExe })
        {
            Assert.DoesNotContain(compiled.Filters, f =>
                f.Action == FirewallRuleAction.Allow
                && string.Equals(f.AppPath, disallowedExe, StringComparison.OrdinalIgnoreCase)
                && f.RemotePort == 8000);
        }

        // Unauthorized app has zero allow filters anywhere
        Assert.DoesNotContain(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && string.Equals(f.AppPath, UnauthorizedAppExe, StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData(CoreEngineKind.SingBox)]
    [InlineData(CoreEngineKind.Xray)]
    public void FirewallPlanBuilder_NormalMode_PreservesActiveCoreDirectBypassInTunAndMixed_WhileKeepingProxyOnlyIpUpstreamNarrow(
        CoreEngineKind activeCore)
    {
        string activeCoreExe = activeCore == CoreEngineKind.Xray ? XrayExe : SingBoxExe;
        string inactiveCoreExe = activeCore == CoreEngineKind.Xray ? SingBoxExe : XrayExe;
        var ipProfile = new ProxyProfile("p-ip", "IpNode", ProfileProtocol.VLess, "203.0.113.10", 443, IsEnabled: true, Username: Guid.NewGuid().ToString(), Password: Guid.NewGuid().ToString());

        // 1. ProxyOnly + IP upstream: active core stays narrow (no wildcard * outbound)
        PolicyDocument proxyOnlyPolicy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            ActiveCore = activeCore,
            GlobalTransportMode = TransportMode.ProxyOnly,
            DefaultProxyProfileId = "p-ip",
            Profiles = new[] { ipProfile }
        };
        FirewallPlanDto proxyOnlyPlan = FirewallPlanBuilder.Build(proxyOnlyPolicy, new FirewallPlanBuildOptions
        {
            ActiveCoreExePath = activeCoreExe,
            ProxyControlExePath = ProxyControlExe,
            CoreInternalMixedPort = 10808
        });
        WfpCompiledPlan proxyOnlyCompiled = WfpFilterPlanCompiler.Compile(proxyOnlyPlan, fileExists: _ => true);
        Assert.DoesNotContain(proxyOnlyCompiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && string.Equals(f.AppPath, activeCoreExe, StringComparison.OrdinalIgnoreCase)
            && f.RemoteAddress == null
            && f.RemotePort == null);

        // 2. TunOnly and Mixed: active core receives Outbound direct-bypass so TUN/Mixed Direct traffic and subscriptions work
        foreach (TransportMode tunMode in new[] { TransportMode.TunOnly, TransportMode.Mixed })
        {
            PolicyDocument tunPolicy = proxyOnlyPolicy with { GlobalTransportMode = tunMode };
            FirewallPlanDto tunPlan = FirewallPlanBuilder.Build(tunPolicy, new FirewallPlanBuildOptions
            {
                ActiveCoreExePath = activeCoreExe,
                ProxyControlExePath = ProxyControlExe,
                CoreInternalMixedPort = 10808
            });
            WfpCompiledPlan tunCompiled = WfpFilterPlanCompiler.Compile(tunPlan, fileExists: _ => true);

            Assert.Contains(tunCompiled.Filters, f =>
                f.Layer == WfpLayerKind.AleAuthConnectV4
                && f.Action == FirewallRuleAction.Allow
                && string.Equals(f.AppPath, activeCoreExe, StringComparison.OrdinalIgnoreCase)
                && f.RemoteAddress == null
                && f.RemotePort == null);
            Assert.DoesNotContain(tunCompiled.Filters, f =>
                f.Action == FirewallRuleAction.Allow
                && string.Equals(f.AppPath, inactiveCoreExe, StringComparison.OrdinalIgnoreCase));

            // Respect 15c: if user explicitly disabled essential core rule, never emit hidden auto-essential-active-core
            PolicyDocument disabledCorePolicy = tunPolicy with
            {
                Rules = new[]
                {
                    new PolicyRule(
                        EssentialRuleConventions.GetCoreRuleId(activeCore),
                        RuleScopeKind.App,
                        activeCoreExe,
                        DestinationMatchKind.Any,
                        "*",
                        new RouteDecision(RouteAction.Direct),
                        IsEnabled: false)
                }
            };
            FirewallPlanDto disabledCorePlan = FirewallPlanBuilder.Build(disabledCorePolicy, new FirewallPlanBuildOptions
            {
                ActiveCoreExePath = activeCoreExe,
                ProxyControlExePath = ProxyControlExe,
                CoreInternalMixedPort = 10808
            });
            Assert.DoesNotContain(disabledCorePlan.Rules, r => r.RuleId == "auto-essential-active-core");
        }
    }

    [Theory]
    [InlineData(TransportMode.ProxyOnly, PolicyListMode.BlackList)]
    [InlineData(TransportMode.ProxyOnly, PolicyListMode.WhiteList)]
    [InlineData(TransportMode.TunOnly, PolicyListMode.BlackList)]
    [InlineData(TransportMode.TunOnly, PolicyListMode.WhiteList)]
    [InlineData(TransportMode.Mixed, PolicyListMode.BlackList)]
    [InlineData(TransportMode.Mixed, PolicyListMode.WhiteList)]
    public void FirewallPlanBuilder_NormalMode_WithAllowEssentials_SupportsAllTransportsAndListModes_WithoutBypassLeaks(
        TransportMode transportMode,
        PolicyListMode listMode)
    {
        const string pingExe = @"C:\Windows\System32\PING.EXE";
        var profile = new ProxyProfile("p1", "Main", ProfileProtocol.VLess, "203.0.113.10", 443, IsEnabled: true, Username: Guid.NewGuid().ToString(), Password: Guid.NewGuid().ToString());
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = transportMode,
            ListMode = listMode,
            DefaultProxyProfileId = "p1",
            BootstrapDnsServer = "1.1.1.1",
            EnableDoh = true,
            DohEndpoint = "https://cloudflare-dns.com/dns-query",
            Profiles = new[] { profile },
            EnabledSystemExceptions = new[]
            {
                FirewallSystemException.Dns,
                FirewallSystemException.Dhcp,
                FirewallSystemException.Icmp,
                FirewallSystemException.Ncsi
            },
            Apps = new[]
            {
                new AppPolicyEntry(AllowedBrowserExe, "Browser", Array.Empty<string>(), DefaultRoute: null)
            },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-browser", RuleScopeKind.App, AllowedBrowserExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule(EssentialRuleConventions.ProxyControlRuleId, RuleScopeKind.App, ProxyControlExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule(EssentialRuleConventions.SingBoxRuleId, RuleScopeKind.App, SingBoxExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule(EssentialRuleConventions.XrayRuleId, RuleScopeKind.App, XrayExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            }
        };

        FirewallPlanDto plan = FirewallPlanBuilder.Build(policy, new FirewallPlanBuildOptions
        {
            ActiveCoreExePath = SingBoxExe,
            ProxyControlExePath = ProxyControlExe,
            CoreInternalMixedPort = 10808
        });
        plan.SvchostExePath = SvchostExe;
        plan.PingExePath = pingExe;

        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);

        // No global (AppPath==null) Allow filters for loopback, DHCP, DNS, or 443
        Assert.DoesNotContain(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && string.IsNullOrWhiteSpace(f.AppPath)
            && f.Reason != "SystemExceptionIcmpError");

        // Ping works
        Assert.Contains(compiled.Filters, f =>
            f.Layer == WfpLayerKind.AleAuthConnectV4
            && f.Action == FirewallRuleAction.Allow
            && f.Protocol == WfpIpProtocol.IcmpV4
            && f.IcmpType == 8
            && string.Equals(f.AppPath, pingExe, StringComparison.OrdinalIgnoreCase));

        // 16c: WFP does not depend on ListMode. Allowed browser gets narrow 127.0.0.1:8000 in ProxyOnly+Normal,
        // and outbound Allow * in TunOnly / Mixed regardless of WhiteList vs BlackList.
        bool expectDirectAllowForBrowser = transportMode != TransportMode.ProxyOnly;
        Assert.Equal(
            expectDirectAllowForBrowser,
            compiled.Filters.Any(f =>
                f.Layer == WfpLayerKind.AleAuthConnectV4
                && f.Action == FirewallRuleAction.Allow
                && string.Equals(f.AppPath, AllowedBrowserExe, StringComparison.OrdinalIgnoreCase)
                && f.RemoteAddress == null));

        Assert.Contains(compiled.Filters, f =>
            f.Layer == WfpLayerKind.AleAuthConnectV4
            && f.Action == FirewallRuleAction.Allow
            && string.Equals(f.AppPath, AllowedBrowserExe, StringComparison.OrdinalIgnoreCase)
            && ((f.RemoteAddress == "127.0.0.1" && f.RemotePort == 8000) || (expectDirectAllowForBrowser && f.RemoteAddress == null)));

        // Unauthorized app has zero allow filters
        Assert.DoesNotContain(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && string.Equals(f.AppPath, UnauthorizedAppExe, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task FirewallService_Ipc_RoundTrips15fNarrowPlan_WithDohEndpointsAndCoreLoopback_AndDisablesCleanly()
    {
        string fwPipe = $"ProxyControlNext.Test.15f.{Guid.NewGuid():N}";
        string tempRoot = Path.Combine(Path.GetTempPath(), $"pcn-15f-ipc-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        string tempStateDir = Path.Combine(tempRoot, "state");
        string fakeHosts = Path.Combine(tempRoot, "hosts");
        File.WriteAllText(fakeHosts, "127.0.0.1 localhost\r\n");
        string fwExe = TestFirewallServiceLocator.LocateDebugExe();

        using var fwProcess = Process.Start(new ProcessStartInfo
        {
            FileName = fwExe,
            Arguments = $"--console --pipe {fwPipe} --hosts-path \"{fakeHosts}\" --state-dir \"{tempStateDir}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        });
        Assert.NotNull(fwProcess);

        try
        {
            var client = new NamedPipeIpcClient(fwPipe, "ProxyControl.Test.15f", "4.0.0-alpha.1");
            IpcResponse? health = null;
            for (int i = 0; i < 20; i++)
            {
                try
                {
                    health = await client.SendAsync(IpcCommands.GetHealth);
                    if (health.Success) break;
                }
                catch (Exception ex)
                {
                    Trace.TraceInformation($"[Ticket15f] Waiting for firewall service pipe: {ex.Message}");
                    await Task.Delay(150);
                }
            }
            Assert.NotNull(health);
            Assert.True(health!.Success, health.ErrorMessage);

            var profile = new ProxyProfile("p1", "Main", ProfileProtocol.VLess, "203.0.113.10", 443, IsEnabled: true, Username: Guid.NewGuid().ToString(), Password: Guid.NewGuid().ToString());
            var policy = PolicyDocument.CreateEmpty() with
            {
                Generation = 1,
                ProtectionMode = FirewallProtectionMode.Normal,
                GlobalTransportMode = TransportMode.Mixed,
                DefaultProxyProfileId = "p1",
                BootstrapDnsServer = "1.1.1.1",
                EnableDoh = true,
                DohEndpoint = "https://cloudflare-dns.com/dns-query",
                Profiles = new[] { profile },
                EnabledSystemExceptions = new[]
                {
                    FirewallSystemException.Dns,
                    FirewallSystemException.Dhcp,
                    FirewallSystemException.Icmp,
                    FirewallSystemException.Ncsi
                }
            };

            FirewallPlanDto narrowPlan = FirewallPlanBuilder.Build(policy, new FirewallPlanBuildOptions
            {
                ActiveCoreExePath = fwExe,
                ProxyControlExePath = fwExe,
                CoreInternalMixedPort = 10808
            });
            Assert.Contains("1.1.1.1:443", narrowPlan.AllowedDohEndpoints, StringComparer.OrdinalIgnoreCase);

            IpcResponse applyResp = await client.SendAsync(IpcCommands.FirewallApplyPlan, narrowPlan);
            Assert.True(applyResp.Success, applyResp.ErrorMessage);
            var applyRes = JsonSerializer.Deserialize<FirewallApplyResultDto>(applyResp.PayloadJson!, IpcFraming.JsonOptions);
            Assert.NotNull(applyRes);
            Assert.True(applyRes!.Applied);
            Assert.Equal(FirewallMode.Normal, applyRes.ActiveProtectionMode);
            Assert.Equal(0, applyRes.RejectedCoreRuleCount);
            Assert.True(applyRes.CompiledFilterCount > 30);

            var disabledPlan = new FirewallPlanDto
            {
                Generation = 2,
                PolicyId = "p-15f-disabled",
                ProtectionMode = FirewallMode.Disabled
            };
            IpcResponse disableResp = await client.SendAsync(IpcCommands.FirewallApplyPlan, disabledPlan);
            Assert.True(disableResp.Success, disableResp.ErrorMessage);
            var disableRes = JsonSerializer.Deserialize<FirewallApplyResultDto>(disableResp.PayloadJson!, IpcFraming.JsonOptions);
            Assert.NotNull(disableRes);
            Assert.True(disableRes!.Applied);
            Assert.Equal(0, disableRes.CompiledFilterCount);

            IpcResponse cleanupResp = await client.SendAsync(IpcCommands.FirewallCleanup);
            Assert.True(cleanupResp.Success, cleanupResp.ErrorMessage);
        }
        finally
        {
            try
            {
                if (!fwProcess!.HasExited) fwProcess.Kill(entireProcessTree: true);
            }
            catch (Exception ex)
            {
                Trace.TraceWarning($"[Ticket15f] Failed to kill test firewall process: {ex.Message}");
            }

            try
            {
                Directory.Delete(tempRoot, recursive: true);
            }
            catch (Exception ex)
            {
                Trace.TraceWarning($"[Ticket15f] Failed to delete temp directory '{tempRoot}': {ex.Message}");
            }
        }
    }
}
