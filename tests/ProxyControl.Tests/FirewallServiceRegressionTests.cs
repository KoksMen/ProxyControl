using System.Diagnostics;
using System.Text.Json;
using ProxyControl.Contracts;
using ProxyControl.Domain;
using ProxyControl.Network.Service;
using Xunit;

namespace ProxyControl.Tests;

public sealed class FirewallServiceRegressionTests
{
    [Fact]
    public void LanOnly_IPv6_EmitsOnlyLocalZones_AndNeverUnconditionalPermit()
    {
        var plan = new FirewallPlanDto
        {
            Generation = 1,
            PolicyId = "pol-lan-v6",
            ProtectionMode = FirewallMode.Normal,
            Rules = new List<FirewallRuleEntryDto>
            {
                new FirewallRuleEntryDto
                {
                    RuleId = "r-lan-app",
                    Action = FirewallRuleAction.Allow,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = @"C:\Apps\lanapp.exe",
                    DestinationPattern = "*",
                    NetworkZone = FirewallNetworkZone.Lan,
                    Reason = "LAN only app"
                },
                new FirewallRuleEntryDto
                {
                    RuleId = "r-lan-public-ip",
                    Action = FirewallRuleAction.Allow,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = @"C:\Apps\lanapp.exe",
                    DestinationPattern = "2606:4700:4700::1111",
                    NetworkZone = FirewallNetworkZone.Lan,
                    Reason = "Attempted public IPv6 under LAN-only"
                }
            }
        };

        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);

        List<WfpFilterSpec> v6Allows = compiled.Filters
            .Where(f => f.Layer == WfpLayerKind.AleAuthConnectV6
                && f.Action == FirewallRuleAction.Allow
                && !f.Reason.StartsWith("SystemException", StringComparison.Ordinal))
            .ToList();

        Assert.Equal(4, v6Allows.Count);
        Assert.DoesNotContain(v6Allows, f => string.IsNullOrWhiteSpace(f.RemoteAddress) || !f.RemotePrefixLength.HasValue);
        Assert.Contains(v6Allows, f => f.RemoteAddress == "fe80::" && f.RemotePrefixLength == 10 && f.AppPath == @"C:\Apps\lanapp.exe");
        Assert.Contains(v6Allows, f => f.RemoteAddress == "fc00::" && f.RemotePrefixLength == 7 && f.AppPath == @"C:\Apps\lanapp.exe");
        Assert.Contains(v6Allows, f => f.RemoteAddress == "::1" && f.RemotePrefixLength == 128 && f.AppPath == @"C:\Apps\lanapp.exe");
        Assert.Contains(v6Allows, f => f.RemoteAddress == "ff02::" && f.RemotePrefixLength == 16 && f.AppPath == @"C:\Apps\lanapp.exe");

        List<WfpFilterSpec> v4Allows = compiled.Filters
            .Where(f => f.Layer == WfpLayerKind.AleAuthConnectV4
                && f.Action == FirewallRuleAction.Allow
                && !f.Reason.StartsWith("SystemException", StringComparison.Ordinal))
            .ToList();

        Assert.Equal(7, v4Allows.Count);
        Assert.DoesNotContain(v4Allows, f => string.IsNullOrWhiteSpace(f.RemoteAddress));
        Assert.Contains(v4Allows, f => f.RemoteAddress == "10.0.0.0" && f.RemotePrefixLength == 8);
        Assert.Contains(v4Allows, f => f.RemoteAddress == "172.16.0.0" && f.RemotePrefixLength == 12);
        Assert.Contains(v4Allows, f => f.RemoteAddress == "192.168.0.0" && f.RemotePrefixLength == 16);
        Assert.Contains(v4Allows, f => f.RemoteAddress == "169.254.0.0" && f.RemotePrefixLength == 16);
        Assert.Contains(v4Allows, f => f.RemoteAddress == "127.0.0.0" && f.RemotePrefixLength == 8);
        Assert.Contains(v4Allows, f => f.RemoteAddress == "224.0.0.0" && f.RemotePrefixLength == 4);
        Assert.Contains(v4Allows, f => f.RemoteAddress == "255.255.255.255" && f.RemotePrefixLength == 32);
        Assert.Contains(compiled.Diagnostics, d => d.Code == "LanOnlyNonLanDestinationRejected");
    }

    [Fact]
    public void CoreBootstrapRule_AcceptsFullExePath_AndIpOrCidrUpstream_AndReportsInvalidRules()
    {
        const string coreExe = @"C:\ProxyControl\cores\sing-box.exe";
        var validPlan = new FirewallPlanDto
        {
            Generation = 2,
            PolicyId = "pol-core-valid",
            ProtectionMode = FirewallMode.Normal,
            Rules = new List<FirewallRuleEntryDto>
            {
                new FirewallRuleEntryDto
                {
                    RuleId = "core-v4-ip",
                    Action = FirewallRuleAction.Allow,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = coreExe,
                    DestinationPattern = "203.0.113.10:443",
                    NetworkZone = FirewallNetworkZone.Internet,
                    IsCoreBootstrapRule = true,
                    Reason = "Core IPv4 upstream"
                },
                new FirewallRuleEntryDto
                {
                    RuleId = "core-v4-cidr",
                    Action = FirewallRuleAction.Allow,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = coreExe,
                    DestinationPattern = "198.51.100.0/24:8443",
                    NetworkZone = FirewallNetworkZone.Internet,
                    IsCoreBootstrapRule = true,
                    Reason = "Core IPv4 CIDR upstream"
                },
                new FirewallRuleEntryDto
                {
                    RuleId = "core-v6-ip",
                    Action = FirewallRuleAction.Allow,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = coreExe,
                    DestinationPattern = "[2001:db8::1]:443",
                    NetworkZone = FirewallNetworkZone.Internet,
                    IsCoreBootstrapRule = true,
                    Reason = "Core IPv6 upstream"
                },
                new FirewallRuleEntryDto
                {
                    RuleId = "core-v6-cidr",
                    Action = FirewallRuleAction.Allow,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = coreExe,
                    DestinationPattern = "2001:db8::/32",
                    NetworkZone = FirewallNetworkZone.Internet,
                    IsCoreBootstrapRule = true,
                    Reason = "Core IPv6 CIDR upstream"
                }
            }
        };

        WfpCompiledPlan validCompiled = WfpFilterPlanCompiler.Compile(validPlan, fileExists: p => p == coreExe);
        Assert.Equal(0, validCompiled.RejectedCoreRuleCount);

        List<WfpFilterSpec> allows = validCompiled.Filters
            .Where(f => f.Action == FirewallRuleAction.Allow && !f.Reason.StartsWith("SystemException", StringComparison.Ordinal))
            .ToList();
        Assert.Equal(4, allows.Count);
        Assert.All(allows, f =>
        {
            Assert.Equal(coreExe, f.AppPath);
            Assert.False(f.BootTime); // BFE rejects BOOTTIME on ALE_APP_ID
        });
        Assert.Contains(allows, f => f.Layer == WfpLayerKind.AleAuthConnectV4 && f.RemoteAddress == "203.0.113.10" && f.RemotePrefixLength == 32 && f.RemotePort == 443);
        Assert.Contains(allows, f => f.Layer == WfpLayerKind.AleAuthConnectV4 && f.RemoteAddress == "198.51.100.0" && f.RemotePrefixLength == 24 && f.RemotePort == 8443);
        Assert.Contains(allows, f => f.Layer == WfpLayerKind.AleAuthConnectV6 && f.RemoteAddress == "2001:db8::1" && f.RemotePrefixLength == 128 && f.RemotePort == 443);
        Assert.Contains(allows, f => f.Layer == WfpLayerKind.AleAuthConnectV6 && f.RemoteAddress == "2001:db8::" && f.RemotePrefixLength == 32 && f.RemotePort == null);

        // Relative path or unresolved domain must NOT be silently dropped
        var invalidPlan = new FirewallPlanDto
        {
            Generation = 3,
            PolicyId = "pol-core-invalid",
            ProtectionMode = FirewallMode.Normal,
            Rules = new List<FirewallRuleEntryDto>
            {
                new FirewallRuleEntryDto
                {
                    RuleId = "core-relative-exe",
                    Action = FirewallRuleAction.Allow,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = "sing-box.exe",
                    DestinationPattern = "203.0.113.10:443",
                    NetworkZone = FirewallNetworkZone.Internet,
                    IsCoreBootstrapRule = true
                },
                new FirewallRuleEntryDto
                {
                    RuleId = "core-domain-dest",
                    Action = FirewallRuleAction.Allow,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = coreExe,
                    DestinationPattern = "vpn.example.invalid:443",
                    NetworkZone = FirewallNetworkZone.Internet,
                    IsCoreBootstrapRule = true
                }
            }
        };

        WfpCompiledPlan invalidCompiled = WfpFilterPlanCompiler.Compile(invalidPlan, fileExists: p => p == coreExe);
        Assert.Equal(2, invalidCompiled.RejectedCoreRuleCount);
        Assert.Contains(invalidCompiled.Diagnostics, d => d.IsError && d.Code == "CoreRuleInvalidAppPath");
        Assert.Contains(invalidCompiled.Diagnostics, d => d.IsError && d.Code == "CoreRuleInvalidDestination");
    }

    [Fact]
    public void NormalMode_AutoIncludesEssentials_AndBlockAllRemainsStrict()
    {
        var normalNoExplicit = new FirewallPlanDto
        {
            Generation = 1,
            PolicyId = "pol-normal-auto-essentials",
            ProtectionMode = FirewallMode.Normal
        };

        WfpCompiledPlan normalCompiled = WfpFilterPlanCompiler.Compile(normalNoExplicit);
        Assert.Equal(4, normalCompiled.Filters.Count(f => f.Action == FirewallRuleAction.Block && f.Reason == "DefaultDeny"));

        // Auto-included DHCP (IPv4 UDP 67/68 + IPv6 UDP 546/547)
        List<WfpFilterSpec> dhcpAllows = normalCompiled.Filters
            .Where(f => f.Action == FirewallRuleAction.Allow && f.Reason == "SystemExceptionDhcp")
            .ToList();
        Assert.Equal(8, dhcpAllows.Count);
        Assert.Contains(dhcpAllows, f => f.Layer == WfpLayerKind.AleAuthConnectV4 && f.Protocol == WfpIpProtocol.Udp && f.RemotePort == 67);
        Assert.Contains(dhcpAllows, f => f.Layer == WfpLayerKind.AleAuthConnectV4 && f.Protocol == WfpIpProtocol.Udp && f.RemotePort == 68);
        Assert.Contains(dhcpAllows, f => f.Layer == WfpLayerKind.AleAuthRecvAcceptV4 && f.Protocol == WfpIpProtocol.Udp && f.LocalPort == 67);
        Assert.Contains(dhcpAllows, f => f.Layer == WfpLayerKind.AleAuthRecvAcceptV4 && f.Protocol == WfpIpProtocol.Udp && f.LocalPort == 68);
        Assert.Contains(dhcpAllows, f => f.Layer == WfpLayerKind.AleAuthConnectV6 && f.Protocol == WfpIpProtocol.Udp && f.RemotePort == 546);
        Assert.Contains(dhcpAllows, f => f.Layer == WfpLayerKind.AleAuthConnectV6 && f.Protocol == WfpIpProtocol.Udp && f.RemotePort == 547);
        Assert.Contains(dhcpAllows, f => f.Layer == WfpLayerKind.AleAuthRecvAcceptV6 && f.Protocol == WfpIpProtocol.Udp && f.LocalPort == 546);
        Assert.Contains(dhcpAllows, f => f.Layer == WfpLayerKind.AleAuthRecvAcceptV6 && f.Protocol == WfpIpProtocol.Udp && f.LocalPort == 547);

        // Auto-included DNS is strictly scoped (no global port 53) to dnscache/svchost
        List<WfpFilterSpec> dnsAllows = normalCompiled.Filters
            .Where(f => f.Action == FirewallRuleAction.Allow && f.Reason == "SystemExceptionDns")
            .ToList();
        Assert.Equal(10, dnsAllows.Count);
        Assert.All(dnsAllows, f =>
        {
            Assert.False(string.IsNullOrWhiteSpace(f.AppPath));
            Assert.Equal("dnscache", f.ServiceName);
        });
        Assert.Contains(dnsAllows, f => f.Layer == WfpLayerKind.AleAuthConnectV4 && f.Protocol == WfpIpProtocol.Udp && f.RemotePort == 53);
        Assert.Contains(dnsAllows, f => f.Layer == WfpLayerKind.AleAuthConnectV4 && f.Protocol == WfpIpProtocol.Tcp && f.RemotePort == 53);
        Assert.Contains(dnsAllows, f => f.Layer == WfpLayerKind.AleAuthConnectV6 && f.Protocol == WfpIpProtocol.Udp && f.RemotePort == 53);
        Assert.Contains(dnsAllows, f => f.Layer == WfpLayerKind.AleAuthConnectV6 && f.Protocol == WfpIpProtocol.Tcp && f.RemotePort == 53);
        Assert.Contains(dnsAllows, f => f.Layer == WfpLayerKind.AleAuthConnectV4 && f.Protocol == WfpIpProtocol.Tcp && f.RemotePort == 853);
        Assert.Contains(dnsAllows, f => f.Layer == WfpLayerKind.AleAuthConnectV6 && f.Protocol == WfpIpProtocol.Tcp && f.RemotePort == 443);

        // Auto-included Loopback (127.0.0.0/8 and ::1/128)
        List<WfpFilterSpec> loopbackAllows = normalCompiled.Filters
            .Where(f => f.Action == FirewallRuleAction.Allow && f.Reason == "SystemExceptionLoopback")
            .ToList();
        Assert.Equal(4, loopbackAllows.Count);
        Assert.Contains(loopbackAllows, f => f.Layer == WfpLayerKind.AleAuthConnectV4 && f.RemoteAddress == "127.0.0.0" && f.RemotePrefixLength == 8);
        Assert.Contains(loopbackAllows, f => f.Layer == WfpLayerKind.AleAuthRecvAcceptV4 && f.RemoteAddress == "127.0.0.0" && f.RemotePrefixLength == 8);
        Assert.Contains(loopbackAllows, f => f.Layer == WfpLayerKind.AleAuthConnectV6 && f.RemoteAddress == "::1" && f.RemotePrefixLength == 128);
        Assert.Contains(loopbackAllows, f => f.Layer == WfpLayerKind.AleAuthRecvAcceptV6 && f.RemoteAddress == "::1" && f.RemotePrefixLength == 128);

        // Third-party apps without explicit rules remain blocked (no global allow)
        Assert.DoesNotContain(normalCompiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && f.AppPath == null
            && f.RemoteAddress == null
            && f.RemotePort == null
            && f.LocalPort == null);

        var blockAllWithDhcp = new FirewallPlanDto
        {
            Generation = 3,
            PolicyId = "pol-blockall",
            ProtectionMode = FirewallMode.BlockAll,
            EnabledSystemExceptions = new List<SystemExceptionKind> { SystemExceptionKind.Dhcp }
        };

        WfpCompiledPlan blockAllCompiled = WfpFilterPlanCompiler.Compile(blockAllWithDhcp);
        Assert.DoesNotContain(blockAllCompiled.Filters, f => f.Action == FirewallRuleAction.Allow);
    }

    [Fact]
    public void PolicyCoordinator_CompileFirewallPlan_UsesRootedCorePath_AndTypedEnums()
    {
        const string coreExe = @"C:\ProxyControl\cores\xray.exe";
        var profile = new ProxyProfile("p1", "UpstreamIP", ProfileProtocol.VLess, "203.0.113.20", 443);
        var policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Normal,
            Profiles = new[] { profile },
            Rules = new[]
            {
                new PolicyRule("r-lan", RuleScopeKind.App, @"C:\Apps\lan.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct, LanOnly: true))
            }
        };

        FirewallPlanDto plan = PolicyCoordinator.CompileFirewallPlan(policy, simulateFailure: false, activeCoreExePath: coreExe);
        Assert.Equal(FirewallMode.Normal, plan.ProtectionMode);
        Assert.Contains(SystemExceptionKind.Dns, plan.EnabledSystemExceptions);
        Assert.Contains(SystemExceptionKind.Dhcp, plan.EnabledSystemExceptions);

        PolicyDocument policyWithDhcp = policy with
        {
            EnabledSystemExceptions = new[] { FirewallSystemException.Dhcp }
        };
        FirewallPlanDto planWithDhcp = PolicyCoordinator.CompileFirewallPlan(policyWithDhcp, simulateFailure: false, activeCoreExePath: coreExe);
        Assert.Contains(SystemExceptionKind.Dhcp, planWithDhcp.EnabledSystemExceptions);
        Assert.Contains(SystemExceptionKind.Dns, planWithDhcp.EnabledSystemExceptions);

        FirewallRuleEntryDto coreRule = Assert.Single(plan.Rules, r => r.IsCoreBootstrapRule);
        Assert.Equal(coreExe, coreRule.AppPathOrId);
        Assert.Equal("203.0.113.20:443", coreRule.DestinationPattern);
        Assert.Equal(FirewallRuleAction.Allow, coreRule.Action);
        Assert.Equal(FirewallRuleScopeKind.App, coreRule.ScopeKind);

        FirewallRuleEntryDto lanRule = Assert.Single(plan.Rules, r => r.RuleId == "r-lan");
        Assert.Equal(FirewallNetworkZone.Lan, lanRule.NetworkZone);
    }

    [Fact]
    public void PolicyCoordinator_CompileFirewallPlan_ExpandsNestedGroups_AppGroupDefaults_AndBlockOverlays()
    {
        const string childAppPath = @"C:\Apps\childapp.exe";
        const string overrideAppPath = @"C:\Apps\overrideapp.exe";

        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            Groups = new[]
            {
                new PolicyGroup("grp-parent", "ParentGroup", ParentGroupId: null, DefaultRoute: new RouteDecision(RouteAction.Direct, LanOnly: true)),
                new PolicyGroup("grp-child", "ChildGroup", ParentGroupId: "grp-parent", DefaultRoute: null)
            },
            Apps = new[]
            {
                new AppPolicyEntry(childAppPath, "ChildApp", new[] { "grp-child" }, DefaultRoute: null),
                new AppPolicyEntry(overrideAppPath, "OverrideApp", new[] { "grp-child" }, DefaultRoute: new RouteDecision(RouteAction.Direct, LanOnly: false))
            },
            Rules = new[]
            {
                new PolicyRule("r-grp-dest", RuleScopeKind.Group, "grp-parent", DestinationMatchKind.ExactIp, "198.51.100.10", new RouteDecision(RouteAction.Direct))
            },
            BlockOverlays = new[]
            {
                new BlockOverlayEntry("ov-app", RuleScopeKind.App, "childapp.exe", DestinationMatchKind.ExactIp, "203.0.113.5", DateTimeOffset.UtcNow),
                new BlockOverlayEntry("ov-grp", RuleScopeKind.Group, "grp-parent", DestinationMatchKind.ExactIp, "203.0.113.6", DateTimeOffset.UtcNow)
            }
        };

        FirewallPlanDto plan = PolicyCoordinator.CompileFirewallPlan(policy, simulateFailure: false);

        // AppPolicyEntry.DefaultRoute & recursive PolicyGroup.DefaultRoute
        FirewallRuleEntryDto childDefault = Assert.Single(plan.Rules, r =>
            string.Equals(r.AppPathOrId, childAppPath, StringComparison.OrdinalIgnoreCase) && r.DestinationPattern == "*");
        Assert.Equal(FirewallNetworkZone.Lan, childDefault.NetworkZone);
        Assert.Equal(FirewallRuleAction.Allow, childDefault.Action);

        FirewallRuleEntryDto overrideDefault = Assert.Single(plan.Rules, r =>
            string.Equals(r.AppPathOrId, overrideAppPath, StringComparison.OrdinalIgnoreCase) && r.DestinationPattern == "*");
        Assert.Equal(FirewallNetworkZone.Any, overrideDefault.NetworkZone);

        // Recursive Group rule expansion
        Assert.Contains(plan.Rules, r =>
            string.Equals(r.AppPathOrId, childAppPath, StringComparison.OrdinalIgnoreCase)
            && r.DestinationPattern == "198.51.100.10"
            && r.Action == FirewallRuleAction.Allow);
        Assert.Contains(plan.Rules, r =>
            string.Equals(r.AppPathOrId, overrideAppPath, StringComparison.OrdinalIgnoreCase)
            && r.DestinationPattern == "198.51.100.10"
            && r.Action == FirewallRuleAction.Allow);

        // CompileBlockOverlays resolves unrooted app path and expands Group overlays recursively
        Assert.Contains(plan.BlockOverlayRules, o =>
            o.IsBlockOverlay
            && o.ScopeKind == FirewallRuleScopeKind.App
            && string.Equals(o.AppPathOrId, childAppPath, StringComparison.OrdinalIgnoreCase)
            && o.DestinationPattern == "203.0.113.5");
        Assert.Contains(plan.BlockOverlayRules, o =>
            o.IsBlockOverlay
            && o.ScopeKind == FirewallRuleScopeKind.App
            && string.Equals(o.AppPathOrId, childAppPath, StringComparison.OrdinalIgnoreCase)
            && o.DestinationPattern == "203.0.113.6");
        Assert.Contains(plan.BlockOverlayRules, o =>
            o.IsBlockOverlay
            && o.ScopeKind == FirewallRuleScopeKind.App
            && string.Equals(o.AppPathOrId, overrideAppPath, StringComparison.OrdinalIgnoreCase)
            && o.DestinationPattern == "203.0.113.6");
    }

    [Fact]
    public async Task LiveFirewallServiceIpc_RoundTripsTypedEnums_AndCompilesPlanWithoutHostMutation()
    {
        string fwExe = LocateFirewallServiceExe();
        string pipeName = $"ProxyControlNext.Test.T02.{Guid.NewGuid():N}";
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-t02-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string fakeHosts = Path.Combine(tempDir, "hosts");
        string stateDir = Path.Combine(tempDir, "state");
        File.WriteAllText(fakeHosts, "127.0.0.1 localhost\r\n");

        using var proc = Process.Start(new ProcessStartInfo
        {
            FileName = fwExe,
            Arguments = $"--console --pipe {pipeName} --hosts-path \"{fakeHosts}\" --state-dir \"{stateDir}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        });
        Assert.NotNull(proc);

        try
        {
            var client = new NamedPipeIpcClient(pipeName, "T02Test", "4.0.0");
            IpcResponse? health = null;
            for (int i = 0; i < 20; i++)
            {
                try
                {
                    health = await client.SendAsync(IpcCommands.GetHealth);
                    if (health.Success) break;
                }
                catch
                {
                    await Task.Delay(150);
                }
            }
            Assert.NotNull(health);
            Assert.True(health!.Success);

            var plan = new FirewallPlanDto
            {
                Generation = 5,
                PolicyId = "pol-ipc-t02",
                ProtectionMode = FirewallMode.Normal,
                EnabledSystemExceptions = new List<SystemExceptionKind> { SystemExceptionKind.Dhcp },
                Rules = new List<FirewallRuleEntryDto>
                {
                    new FirewallRuleEntryDto
                    {
                        RuleId = "core-ip",
                        Action = FirewallRuleAction.Allow,
                        ScopeKind = FirewallRuleScopeKind.App,
                        AppPathOrId = fwExe,
                        DestinationPattern = "203.0.113.55:443",
                        NetworkZone = FirewallNetworkZone.Internet,
                        IsCoreBootstrapRule = true,
                        Reason = "Core narrow upstream"
                    },
                    new FirewallRuleEntryDto
                    {
                        RuleId = "lan-app",
                        Action = FirewallRuleAction.Allow,
                        ScopeKind = FirewallRuleScopeKind.App,
                        AppPathOrId = fwExe,
                        DestinationPattern = "*",
                        NetworkZone = FirewallNetworkZone.Lan,
                        Reason = "LAN-only test"
                    }
                }
            };

            IpcResponse applyResp = await client.SendAsync(IpcCommands.FirewallApplyPlan, plan);
            Assert.True(applyResp.Success, applyResp.ErrorMessage);
            var applyRes = JsonSerializer.Deserialize<FirewallApplyResultDto>(applyResp.PayloadJson!, IpcFraming.JsonOptions)!;
            Assert.True(applyRes.Applied);
            Assert.True(applyRes.DryRunMode);
            Assert.Equal(FirewallMode.Normal, applyRes.ActiveProtectionMode);
            Assert.Equal(0, applyRes.RejectedCoreRuleCount);
            // 4 DefaultDeny + 8 DHCP (v4+v6) + 10 narrow DNS (dnscache) + 4 Loopback + 1 core IPv4 (Outbound) + 14 LAN IPv4 (Both) + 8 LAN IPv6 (Both) = 49 filters
            Assert.Equal(49, applyRes.CompiledFilterCount);

            // Verify HostsProtectionPolicy typed enum round-trip over IPC
            IpcResponse approveResp = await client.SendAsync(IpcCommands.HostsApproveBaseline);
            Assert.True(approveResp.Success);
            IpcResponse policyResp = await client.SendAsync(IpcCommands.HostsSetPolicy, new SetHostsPolicyRequestDto
            {
                Policy = HostsProtectionPolicy.RestoreBaseline
            });
            Assert.True(policyResp.Success);
            Assert.Contains("\"RestoreBaseline\"", policyResp.PayloadJson);
            var hostsStatus = JsonSerializer.Deserialize<HostsStatusDto>(policyResp.PayloadJson!, IpcFraming.JsonOptions)!;
            Assert.Equal(HostsProtectionPolicy.RestoreBaseline, hostsStatus.Policy);
        }
        finally
        {
            try { if (!proc!.HasExited) proc.Kill(entireProcessTree: true); } catch { }
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task HostsProtectionEngine_PersistsPolicyAcrossRestarts_AndEnforcesOnStartup()
    {
        string fwExe = LocateFirewallServiceExe();
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-hosts-persist-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string fakeHosts = Path.Combine(tempDir, "hosts");
        string stateDir = Path.Combine(tempDir, "state");
        const string baselineContent = "127.0.0.1 localhost\r\n";
        File.WriteAllText(fakeHosts, baselineContent);

        static async Task<Process> StartServiceAsync(string exe, string pipe, string hostsPath, string statePath)
        {
            var process = Process.Start(new ProcessStartInfo
            {
                FileName = exe,
                Arguments = $"--console --pipe {pipe} --hosts-path \"{hostsPath}\" --state-dir \"{statePath}\"",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            Assert.NotNull(process);

            var probe = new NamedPipeIpcClient(pipe, "HostsPersistTest", "4.0.0");
            for (int i = 0; i < 25; i++)
            {
                try
                {
                    IpcResponse h = await probe.SendAsync(IpcCommands.GetHealth);
                    if (h.Success) return process!;
                }
                catch
                {
                    await Task.Delay(120);
                }
            }
            throw new TimeoutException("Firewall.Service did not become healthy in time.");
        }

        Process? firstProc = null;
        Process? secondProc = null;
        try
        {
            string pipe1 = $"ProxyControlNext.Test.F04.1.{Guid.NewGuid():N}";
            firstProc = await StartServiceAsync(fwExe, pipe1, fakeHosts, stateDir);
            var client1 = new NamedPipeIpcClient(pipe1, "HostsPersistTest", "4.0.0");

            IpcResponse approveResp = await client1.SendAsync(IpcCommands.HostsApproveBaseline);
            Assert.True(approveResp.Success);
            IpcResponse setResp = await client1.SendAsync(IpcCommands.HostsSetPolicy, new SetHostsPolicyRequestDto
            {
                Policy = HostsProtectionPolicy.RestoreBaseline
            });
            Assert.True(setResp.Success);

            try { if (!firstProc.HasExited) firstProc.Kill(entireProcessTree: true); } catch { }
            firstProc.Dispose();
            firstProc = null;

            // Tamper with hosts while service is stopped
            File.WriteAllText(fakeHosts, "127.0.0.1 tampered.example\r\n");

            // Restart service with same stateDir and hostsPath
            string pipe2 = $"ProxyControlNext.Test.F04.2.{Guid.NewGuid():N}";
            secondProc = await StartServiceAsync(fwExe, pipe2, fakeHosts, stateDir);
            var client2 = new NamedPipeIpcClient(pipe2, "HostsPersistTest", "4.0.0");

            IpcResponse statusResp = await client2.SendAsync(IpcCommands.HostsGetStatus);
            Assert.True(statusResp.Success, statusResp.ErrorMessage);
            var status = JsonSerializer.Deserialize<HostsStatusDto>(statusResp.PayloadJson!, IpcFraming.JsonOptions)!;

            Assert.Equal(HostsProtectionPolicy.RestoreBaseline, status.Policy);
            Assert.True(status.MatchesBaseline);
            Assert.Equal(baselineContent, File.ReadAllText(fakeHosts));
        }
        finally
        {
            try { if (firstProc != null && !firstProc.HasExited) firstProc.Kill(entireProcessTree: true); } catch { }
            try { if (secondProc != null && !secondProc.HasExited) secondProc.Kill(entireProcessTree: true); } catch { }
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Scripts_FollowTwoProcessModel_AndCleanupCoversWfpServiceTunDnsHosts()
    {
        DirectoryInfo dir = LocateSolutionRoot();

        string wfpIds = File.ReadAllText(Path.Combine(dir.FullName, "src", "ProxyControl.Firewall.Service", "WfpNextIds.cs"));
        Assert.Contains("ServiceName = \"ProxyControl.Firewall.Service\"", wfpIds);

        string registerScript = File.ReadAllText(Path.Combine(dir.FullName, "scripts", "Register-Services.ps1"));
        Assert.Contains("-Name 'ProxyControl.Firewall.Service'", registerScript);
        Assert.Contains("Start-Service -Name 'ProxyControl.Firewall.Service'", registerScript);
        Assert.Contains("--enable-wfp", registerScript);
        Assert.DoesNotContain("Start-Service ProxyControlNextNetworkService", registerScript);
        Assert.DoesNotContain("Start-Service -Name 'ProxyControlNextFirewallService'", registerScript);

        string cleanupScript = File.ReadAllText(Path.Combine(dir.FullName, "scripts", "Cleanup-All.ps1"));
        Assert.Contains("--cleanup-wfp", cleanupScript);
        Assert.Contains("ProxyControl.Firewall.Service", cleanupScript);
        Assert.Contains("ProxyControlNextFirewallService", cleanupScript);
        Assert.Contains("Get-NetAdapter", cleanupScript);
        Assert.Contains("Set-DnsClientServerAddress", cleanupScript);
        Assert.Contains("hosts.baseline.bak", cleanupScript);
        Assert.Contains("xray", cleanupScript);
        // Verify processes & service are stopped BEFORE & $fwExe --cleanup-wfp runs
        Assert.True(cleanupScript.IndexOf("Stop-Service", StringComparison.Ordinal) < cleanupScript.IndexOf("& $fwExe --cleanup-wfp", StringComparison.Ordinal));
    }

    private static DirectoryInfo LocateSolutionRoot()
    {
        DirectoryInfo? dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "ProxyControl.Next.sln")))
        {
            dir = dir.Parent;
        }
        Assert.NotNull(dir);
        return dir!;
    }

    private static string LocateFirewallServiceExe()
    {
        DirectoryInfo dir = LocateSolutionRoot();
        string release = Path.Combine(dir.FullName, "src", "ProxyControl.Firewall.Service", "bin", "Release", "net48", "ProxyControl.Firewall.Service.exe");
        string debug = Path.Combine(dir.FullName, "src", "ProxyControl.Firewall.Service", "bin", "Debug", "net48", "ProxyControl.Firewall.Service.exe");
        if (File.Exists(release)) return release;
        if (File.Exists(debug)) return debug;
        throw new FileNotFoundException("ProxyControl.Firewall.Service.exe not found.");
    }
}
