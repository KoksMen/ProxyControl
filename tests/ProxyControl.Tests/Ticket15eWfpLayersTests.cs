using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using ProxyControl.Contracts;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket15eWfpLayersTests
{
    [Theory]
    [InlineData(WfpLayerKind.AleResourceAssignmentV4, "Outbound")]
    [InlineData(WfpLayerKind.AleResourceAssignmentV6, "Outbound")]
    [InlineData(WfpLayerKind.OutboundIcmpErrorV4, "Outbound")]
    [InlineData(WfpLayerKind.OutboundIcmpErrorV6, "Outbound")]
    [InlineData(WfpLayerKind.InboundIcmpErrorV4, "Inbound")]
    [InlineData(WfpLayerKind.InboundIcmpErrorV6, "Inbound")]
    [InlineData(WfpLayerKind.InboundTransportDiscardV4, "Inbound")]
    [InlineData(WfpLayerKind.InboundTransportDiscardV6, "Inbound")]
    public void WfpPathAndEndpointHelper_NewLayers_ResolveExpectedDirection(WfpLayerKind layer, string expectedDirection)
    {
        Assert.Equal(expectedDirection, WfpPathAndEndpointHelper.ResolveLayerDirection(layer).ToString());
        Assert.Equal(expectedDirection, WfpPathAndEndpointHelper.ResolveWfpDirection(null, layer));
    }

    [Theory]
    [InlineData(FirewallMode.Normal)]
    [InlineData(FirewallMode.BlockAll)]
    [InlineData(FirewallMode.AllowOutgoing)]
    public void WfpFilterPlanCompiler_ActiveModes_IncludeRawSocketBlock_IcmpError_And_InboundSilentDrop(FirewallMode mode)
    {
        var plan = new FirewallPlanDto
        {
            Generation = 1,
            PolicyId = "p-15e",
            ProtectionMode = mode
        };

        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);

        // Raw socket blocking on ALE_RESOURCE_ASSIGNMENT_V4/V6
        foreach (WfpLayerKind layer in new[] { WfpLayerKind.AleResourceAssignmentV4, WfpLayerKind.AleResourceAssignmentV6 })
        {
            Assert.Contains(compiled.Filters, f =>
                f.Layer == layer
                && f.Action == FirewallRuleAction.Block
                && f.Weight == WfpFilterPlanCompiler.WeightRawSocketBlock
                && f.RequireRawEndpoint
                && f.Persistent
                && f.BootTime
                && f.Reason == "RawSocketBlock");
        }

        // Silent drop on INBOUND_TRANSPORT_V4/V6_DISCARD (loopback excluded)
        foreach (WfpLayerKind layer in new[] { WfpLayerKind.InboundTransportDiscardV4, WfpLayerKind.InboundTransportDiscardV6 })
        {
            Assert.Contains(compiled.Filters, f =>
                f.Layer == layer
                && f.Action == FirewallRuleAction.Block
                && f.UseSilentDropCallout
                && f.ExcludeLoopback
                && f.Persistent
                && f.BootTime);
        }

        // ICMP_ERROR layers covered by DefaultDeny (and AllowOutgoing on OutboundIcmpError when in AllowOutgoing mode)
        foreach (WfpLayerKind layer in new[]
        {
            WfpLayerKind.OutboundIcmpErrorV4,
            WfpLayerKind.OutboundIcmpErrorV6,
            WfpLayerKind.InboundIcmpErrorV4,
            WfpLayerKind.InboundIcmpErrorV6
        })
        {
            Assert.Contains(compiled.Filters, f =>
                f.Layer == layer
                && f.Action == FirewallRuleAction.Block
                && f.Weight == WfpFilterPlanCompiler.WeightDefaultDeny
                && f.Persistent
                && f.BootTime);
        }

        if (mode == FirewallMode.AllowOutgoing)
        {
            Assert.Contains(compiled.Filters, f =>
                f.Layer == WfpLayerKind.OutboundIcmpErrorV4
                && f.Action == FirewallRuleAction.Allow
                && f.Reason == "AllowOutgoing");
            Assert.Contains(compiled.Filters, f =>
                f.Layer == WfpLayerKind.OutboundIcmpErrorV6
                && f.Action == FirewallRuleAction.Allow
                && f.Reason == "AllowOutgoing");
            Assert.DoesNotContain(compiled.Filters, f =>
                (f.Layer == WfpLayerKind.InboundIcmpErrorV4 || f.Layer == WfpLayerKind.InboundIcmpErrorV6)
                && f.Action == FirewallRuleAction.Allow);
        }
    }

    [Fact]
    public void WfpFilterPlanCompiler_DisabledMode_EmitsZeroFiltersAcrossAllLayers()
    {
        var plan = new FirewallPlanDto
        {
            Generation = 2,
            PolicyId = "p-15e-disabled",
            ProtectionMode = FirewallMode.Disabled,
            EnabledSystemExceptions = new List<SystemExceptionKind>
            {
                SystemExceptionKind.Dns,
                SystemExceptionKind.Dhcp,
                SystemExceptionKind.Icmp,
                SystemExceptionKind.Ncsi
            },
            Rules = new List<FirewallRuleEntryDto>
            {
                new()
                {
                    RuleId = "r1",
                    Action = FirewallRuleAction.Allow,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = @"C:\Apps\app.exe",
                    DestinationPattern = "*"
                }
            }
        };

        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);
        Assert.Empty(compiled.Filters);
    }

    [Fact]
    public void WfpFilterPlanCompiler_NormalModeWithEssentials_PreservesPingIcmp_AllowsInboundIcmpErrors_AndNeverPutsAppIdOrPortsOnIcmpErrorLayers()
    {
        const string pingExe = @"C:\Windows\System32\PING.EXE";
        const string svchostExe = @"C:\Windows\System32\svchost.exe";
        const string proxyControlExe = @"C:\Apps\ProxyControl.exe";
        const string xrayExe = @"C:\Apps\xray.exe";

        var plan = new FirewallPlanDto
        {
            Generation = 3,
            PolicyId = "p-15e-essentials",
            ProtectionMode = FirewallMode.Normal,
            PingExePath = pingExe,
            SvchostExePath = svchostExe,
            EnabledSystemExceptions = new List<SystemExceptionKind>
            {
                SystemExceptionKind.Dns,
                SystemExceptionKind.Dhcp,
                SystemExceptionKind.Icmp,
                SystemExceptionKind.Ncsi
            },
            Rules = new List<FirewallRuleEntryDto>
            {
                new()
                {
                    RuleId = "core-bootstrap-xray",
                    Action = FirewallRuleAction.Allow,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = xrayExe,
                    DestinationPattern = "203.0.113.10:443",
                    IsCoreBootstrapRule = true,
                    Reason = "CoreBootstrap"
                },
                new()
                {
                    RuleId = "app-proxycontrol",
                    Action = FirewallRuleAction.Allow,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = proxyControlExe,
                    DestinationPattern = "198.51.100.5:443",
                    Reason = "SubscriptionUpdate"
                }
            }
        };

        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);
        Assert.Equal(0, compiled.RejectedCoreRuleCount);

        // Ping Echo Request / Reply preserved
        Assert.Contains(compiled.Filters, f =>
            f.Layer == WfpLayerKind.AleAuthConnectV4
            && f.Action == FirewallRuleAction.Allow
            && f.Protocol == WfpIpProtocol.IcmpV4
            && f.IcmpType == 8
            && string.Equals(f.AppPath, pingExe, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(compiled.Filters, f =>
            f.Layer == WfpLayerKind.AleAuthRecvAcceptV4
            && f.Action == FirewallRuleAction.Allow
            && f.Protocol == WfpIpProtocol.IcmpV4
            && f.IcmpType == 0
            && string.Equals(f.AppPath, pingExe, StringComparison.OrdinalIgnoreCase));

        // Windows IcmpSendEcho2 executes in kernel ("System"), so ALE_AUTH_CONNECT/RECV_ACCEPT see AppId="System".
        Assert.Contains(compiled.Filters, f =>
            f.Layer == WfpLayerKind.AleAuthConnectV4
            && f.Action == FirewallRuleAction.Allow
            && f.Protocol == WfpIpProtocol.IcmpV4
            && f.IcmpType == 8
            && string.Equals(f.AppPath, "System", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(compiled.Filters, f =>
            f.Layer == WfpLayerKind.AleAuthRecvAcceptV4
            && f.Action == FirewallRuleAction.Allow
            && f.Protocol == WfpIpProtocol.IcmpV4
            && f.IcmpType == 0
            && string.Equals(f.AppPath, "System", StringComparison.OrdinalIgnoreCase));

        // PING.EXE (IcmpCreateFile / IcmpSendEcho2) must be allowed on ALE_RESOURCE_ASSIGNMENT_V4/V6
        // above RawSocketBlock weight, scoped strictly to PING.EXE and ICMPv4/ICMPv6.
        Assert.Contains(compiled.Filters, f =>
            f.Layer == WfpLayerKind.AleResourceAssignmentV4
            && f.Action == FirewallRuleAction.Allow
            && f.Protocol == WfpIpProtocol.IcmpV4
            && f.Weight > WfpFilterPlanCompiler.WeightRawSocketBlock
            && string.Equals(f.AppPath, pingExe, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(compiled.Filters, f =>
            f.Layer == WfpLayerKind.AleResourceAssignmentV6
            && f.Action == FirewallRuleAction.Allow
            && f.Protocol == WfpIpProtocol.IcmpV6
            && f.Weight > WfpFilterPlanCompiler.WeightRawSocketBlock
            && string.Equals(f.AppPath, pingExe, StringComparison.OrdinalIgnoreCase));

        // Inbound ICMP Error (Dest Unreachable / Time Exceeded / Packet Too Big) allowed without AppId or IP_PROTOCOL
        Assert.Contains(compiled.Filters, f =>
            f.Layer == WfpLayerKind.InboundIcmpErrorV4
            && f.Action == FirewallRuleAction.Allow
            && f.IcmpType == 3
            && f.Reason == "SystemExceptionIcmpError");
        Assert.Contains(compiled.Filters, f =>
            f.Layer == WfpLayerKind.InboundIcmpErrorV6
            && f.Action == FirewallRuleAction.Allow
            && f.IcmpType == 2
            && f.Reason == "SystemExceptionIcmpError");

        // Invariant: BFE rejects ALE_APP_ID, ALE_USER_ID, IP_PROTOCOL, and PORT conditions on ICMP_ERROR layers
        var icmpErrorFilters = compiled.Filters.Where(f =>
            f.Layer is WfpLayerKind.OutboundIcmpErrorV4
                or WfpLayerKind.OutboundIcmpErrorV6
                or WfpLayerKind.InboundIcmpErrorV4
                or WfpLayerKind.InboundIcmpErrorV6).ToList();
        Assert.NotEmpty(icmpErrorFilters);
        Assert.All(icmpErrorFilters, f =>
        {
            Assert.Null(f.AppPath);
            Assert.Null(f.ServiceName);
            Assert.Null(f.Protocol);
            Assert.Null(f.RemotePort);
            Assert.Null(f.LocalPort);
        });
    }

    [Fact]
    public void RealWfpEnforcer_And_WfpNextIds_CoverAll15eLayers_Sublayers_Conditions_And_SilentDropCallouts()
    {
        DirectoryInfo root = TestFirewallServiceLocator.LocateSolutionRoot();
        string wfpIds = File.ReadAllText(Path.Combine(root.FullName, "src", "ProxyControl.Firewall.Service", "WfpNextIds.cs"));
        string enforcer = File.ReadAllText(Path.Combine(root.FullName, "src", "ProxyControl.Firewall.Service", "RealWfpEnforcer.cs"));

        var guidMatches = Regex.Matches(wfpIds, @"new Guid\(""([0-9A-Fa-f-]+)""\)");
        var guids = guidMatches.Cast<Match>().Select(m => Guid.Parse(m.Groups[1].Value)).ToList();
        // 1 provider + 4 core + 2 resource assignment + 4 overlay + 4 icmp error + 2 inbound discard = 17 unique GUIDs
        Assert.Equal(17, guids.Count);
        Assert.Equal(guids.Count, guids.Distinct().Count());

        foreach (string expectedLayer in new[]
        {
            "FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4",
            "FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6",
            "FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4",
            "FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6",
            "FWPM_LAYER_INBOUND_ICMP_ERROR_V4",
            "FWPM_LAYER_INBOUND_ICMP_ERROR_V6",
            "FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD",
            "FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD"
        })
        {
            Assert.Contains(expectedLayer, enforcer);
        }

        Assert.Contains("FWP_CONDITION_FLAG_IS_RAW_ENDPOINT", enforcer);
        Assert.Contains("FWP_CONDITION_FLAG_IS_LOOPBACK", enforcer);
        Assert.Contains("FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP", enforcer);
        Assert.Contains("FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V6_SILENT_DROP", enforcer);
        Assert.Contains("FWP_ACTION_CALLOUT_TERMINATING", enforcer);
    }

    [Fact]
    public async Task FirewallService_Ipc_AppliesNormalWith15eLayers_And_DisablesCleanlyToZeroFilters()
    {
        string fwPipe = $"ProxyControlNext.Test.15e.{Guid.NewGuid():N}";
        string tempRoot = Path.Combine(Path.GetTempPath(), $"pcn-15e-{Guid.NewGuid():N}");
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
            var client = new NamedPipeIpcClient(fwPipe, "ProxyControl.Test.15e", "4.0.0-alpha.1");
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
                    Trace.TraceInformation($"[Ticket15e] Waiting for firewall service pipe: {ex.Message}");
                    await Task.Delay(150);
                }
            }
            Assert.NotNull(health);
            Assert.True(health!.Success, health.ErrorMessage);

            var normalPlan = new FirewallPlanDto
            {
                Generation = 1,
                PolicyId = "p-15e-live",
                ProtectionMode = FirewallMode.Normal,
                EnabledSystemExceptions = new List<SystemExceptionKind>
                {
                    SystemExceptionKind.Dns,
                    SystemExceptionKind.Dhcp,
                    SystemExceptionKind.Icmp,
                    SystemExceptionKind.Ncsi
                }
            };

            IpcResponse applyResp = await client.SendAsync(IpcCommands.FirewallApplyPlan, normalPlan);
            Assert.True(applyResp.Success, applyResp.ErrorMessage);
            var applyRes = JsonSerializer.Deserialize<FirewallApplyResultDto>(applyResp.PayloadJson!, IpcFraming.JsonOptions);
            Assert.NotNull(applyRes);
            Assert.True(applyRes!.Applied);
            Assert.Equal(FirewallMode.Normal, applyRes.ActiveProtectionMode);
            Assert.True(applyRes.CompiledFilterCount >= 12);

            var disabledPlan = new FirewallPlanDto
            {
                Generation = 2,
                PolicyId = "p-15e-live-disabled",
                ProtectionMode = FirewallMode.Disabled
            };

            IpcResponse disableResp = await client.SendAsync(IpcCommands.FirewallApplyPlan, disabledPlan);
            Assert.True(disableResp.Success, disableResp.ErrorMessage);
            var disableRes = JsonSerializer.Deserialize<FirewallApplyResultDto>(disableResp.PayloadJson!, IpcFraming.JsonOptions);
            Assert.NotNull(disableRes);
            Assert.True(disableRes!.Applied);
            Assert.Equal(FirewallMode.Disabled, disableRes.ActiveProtectionMode);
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
                Trace.TraceWarning($"[Ticket15e] Failed to kill test firewall process: {ex.Message}");
            }

            try
            {
                Directory.Delete(tempRoot, recursive: true);
            }
            catch (Exception ex)
            {
                Trace.TraceWarning($"[Ticket15e] Failed to delete temp directory '{tempRoot}': {ex.Message}");
            }
        }
    }

    [Fact]
    public void WfpPathAndEndpointHelper_SanitizeWfpDisplayText_StripsSurrogatePairsAndControlChars_PreservingBmpText()
    {
        const string input = "Resolved upstream IP allow for profile '🇺🇸 АВТО - Лучший США\0\u0007' (sub.xxteam.xyz, Outbound)";
        string sanitized = WfpPathAndEndpointHelper.SanitizeWfpDisplayText(input, "PCN Filter");

        Assert.DoesNotContain(sanitized, char.IsSurrogate);
        Assert.DoesNotContain(sanitized, c => char.IsControl(c));
        Assert.Contains("АВТО - Лучший США", sanitized, StringComparison.Ordinal);
        Assert.Contains("sub.xxteam.xyz", sanitized, StringComparison.Ordinal);
        Assert.Equal("PCN Filter", WfpPathAndEndpointHelper.SanitizeWfpDisplayText("🇺🇸\0", "PCN Filter"));
    }
}
