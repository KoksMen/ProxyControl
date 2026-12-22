using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using ProxyControl.Contracts;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Policy;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class AllowEssentialsHardeningTests
{
    [Fact]
    public void WfpFilterPlanCompiler_NormalMode_RemovesGlobalPort53_AndEnforcesNarrowDnsAndDhcpV4V6()
    {
        const string proxyControlExe = @"C:\App\ProxyControl.exe";
        const string singBoxExe = @"C:\App\cores\sing-box.exe";
        const string xrayExe = @"C:\App\cores\xray.exe";
        const string svchostExe = @"C:\Windows\System32\svchost.exe";

        var plan = new FirewallPlanDto
        {
            Generation = 1,
            PolicyId = "pol-12d-narrow-dns",
            ProtectionMode = FirewallMode.Normal,
            SvchostExePath = svchostExe,
            DnsAllowedAppPaths = new List<string> { proxyControlExe, singBoxExe, xrayExe },
            AllowedDohEndpoints = new List<string> { "1.1.1.1:443", "[2606:4700:4700::1111]:443" },
            EnabledSystemExceptions = new List<SystemExceptionKind> { SystemExceptionKind.Dns, SystemExceptionKind.Dhcp }
        };

        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);

        // 1. CRITICAL ADR 0008 + 15f invariant: ZERO global (unscoped) DNS/53/853/443 filters and ZERO wildcard 443 DNS filters
        Assert.DoesNotContain(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && string.IsNullOrWhiteSpace(f.AppPath)
            && string.IsNullOrWhiteSpace(f.ServiceName)
            && (f.RemotePort is 53 or 853 or 443 || f.Reason == "SystemExceptionDns"));
        Assert.DoesNotContain(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && f.Reason == "SystemExceptionDns"
            && f.RemotePort == 443
            && string.IsNullOrWhiteSpace(f.RemoteAddress));

        // 2. Classic DNS (UDP/TCP 53, TCP 853 DoT) + targeted DoH (TCP/UDP 443 to configured IPs) strictly scoped to dnscache/svchost, ProxyControl, sing-box, xray
        var dnsFilters = compiled.Filters
            .Where(f => f.Action == FirewallRuleAction.Allow && f.Reason == "SystemExceptionDns")
            .ToList();

        Assert.NotEmpty(dnsFilters);
        Assert.All(dnsFilters, f => Assert.False(string.IsNullOrWhiteSpace(f.AppPath)));

        var classicPairs = new (WfpIpProtocol Proto, ushort Port)[]
        {
            (WfpIpProtocol.Udp, 53),
            (WfpIpProtocol.Tcp, 53),
            (WfpIpProtocol.Tcp, 853)
        };

        foreach (WfpLayerKind layer in new[] { WfpLayerKind.AleAuthConnectV4, WfpLayerKind.AleAuthConnectV6 })
        {
            foreach (var (proto, port) in classicPairs)
            {
                Assert.Contains(dnsFilters, f =>
                    f.Layer == layer
                    && string.Equals(f.AppPath, svchostExe, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(f.ServiceName, "dnscache", StringComparison.OrdinalIgnoreCase)
                    && f.Protocol == proto
                    && f.RemotePort == port);

                foreach (string appPath in new[] { proxyControlExe, singBoxExe, xrayExe })
                {
                    Assert.Contains(dnsFilters, f =>
                        f.Layer == layer
                        && string.Equals(f.AppPath, appPath, StringComparison.OrdinalIgnoreCase)
                        && string.IsNullOrWhiteSpace(f.ServiceName)
                        && f.Protocol == proto
                        && f.RemotePort == port);
                }
            }

            string expectedDohIp = layer == WfpLayerKind.AleAuthConnectV6 ? "2606:4700:4700::1111" : "1.1.1.1";
            foreach (WfpIpProtocol dohProto in new[] { WfpIpProtocol.Tcp, WfpIpProtocol.Udp })
            {
                Assert.Contains(dnsFilters, f =>
                    f.Layer == layer
                    && string.Equals(f.AppPath, svchostExe, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(f.ServiceName, "dnscache", StringComparison.OrdinalIgnoreCase)
                    && f.Protocol == dohProto
                    && f.RemoteAddress == expectedDohIp
                    && f.RemotePort == 443);

                foreach (string appPath in new[] { proxyControlExe, singBoxExe, xrayExe })
                {
                    Assert.Contains(dnsFilters, f =>
                        f.Layer == layer
                        && string.Equals(f.AppPath, appPath, StringComparison.OrdinalIgnoreCase)
                        && string.IsNullOrWhiteSpace(f.ServiceName)
                        && f.Protocol == dohProto
                        && f.RemoteAddress == expectedDohIp
                        && f.RemotePort == 443);
                }
            }
        }

        // Arbitrary third-party apps have no DNS filters
        Assert.DoesNotContain(dnsFilters, f =>
            string.Equals(Path.GetFileName(f.AppPath), "curl.exe", StringComparison.OrdinalIgnoreCase));

        // 3. DHCP includes IPv4 (67/68) AND IPv6 (546/547), strictly scoped to svchost.exe + dhcp service + local/broadcast subnets (15f)
        var dhcpFilters = compiled.Filters
            .Where(f => f.Action == FirewallRuleAction.Allow && f.Reason == "SystemExceptionDhcp")
            .ToList();

        Assert.Equal(16, dhcpFilters.Count);
        Assert.All(dhcpFilters, f =>
        {
            Assert.Equal(svchostExe, f.AppPath, StringComparer.OrdinalIgnoreCase);
            Assert.Equal("dhcp", f.ServiceName, StringComparer.OrdinalIgnoreCase);
            Assert.False(string.IsNullOrWhiteSpace(f.RemoteAddress));
        });
        Assert.Contains(dhcpFilters, f => f.Layer == WfpLayerKind.AleAuthConnectV4 && f.Protocol == WfpIpProtocol.Udp && f.RemotePort == 67 && f.RemoteAddress == "255.255.255.255");
        Assert.Contains(dhcpFilters, f => f.Layer == WfpLayerKind.AleAuthRecvAcceptV4 && f.Protocol == WfpIpProtocol.Udp && f.LocalPort == 68 && f.RemoteAddress == "192.168.0.0");
        Assert.Contains(dhcpFilters, f => f.Layer == WfpLayerKind.AleAuthConnectV6 && f.Protocol == WfpIpProtocol.Udp && f.RemotePort == 547 && f.RemoteAddress == "ff02::");
        Assert.Contains(dhcpFilters, f => f.Layer == WfpLayerKind.AleAuthRecvAcceptV6 && f.Protocol == WfpIpProtocol.Udp && f.LocalPort == 546 && f.RemoteAddress == "fe80::");
    }

    [Fact]
    public void WfpFilterPlanCompiler_MissingCoreBinary_SkipsMissingBinaryCleanly_AndKeepsOtherCoreAndDns()
    {
        const string proxyControlExe = @"C:\App\ProxyControl.exe";
        const string singBoxExe = @"C:\App\cores\sing-box.exe";
        const string missingXrayExe = @"C:\App\cores\xray.exe";
        const string svchostExe = @"C:\Windows\System32\svchost.exe";

        var plan = new FirewallPlanDto
        {
            Generation = 1,
            PolicyId = "pol-12d-missing-bin",
            ProtectionMode = FirewallMode.Normal,
            SvchostExePath = svchostExe,
            DnsAllowedAppPaths = new List<string> { proxyControlExe, singBoxExe, missingXrayExe },
            EnabledSystemExceptions = new List<SystemExceptionKind> { SystemExceptionKind.Dns, SystemExceptionKind.Dhcp },
            Rules = new List<FirewallRuleEntryDto>
            {
                new()
                {
                    RuleId = "essential-proxycontrol",
                    Action = FirewallRuleAction.Allow,
                    Direction = TrafficDirection.Both,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = proxyControlExe,
                    DestinationPattern = "*",
                    Reason = "Essential ProxyControl"
                },
                new()
                {
                    RuleId = "essential-sing-box",
                    Action = FirewallRuleAction.Allow,
                    Direction = TrafficDirection.Both,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = singBoxExe,
                    DestinationPattern = "*",
                    Reason = "Essential sing-box"
                },
                new()
                {
                    RuleId = "essential-xray",
                    Action = FirewallRuleAction.Allow,
                    Direction = TrafficDirection.Both,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = missingXrayExe,
                    DestinationPattern = "*",
                    Reason = "Essential xray"
                }
            }
        };

        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(
            plan,
            fileExists: p => !string.Equals(p, missingXrayExe, StringComparison.OrdinalIgnoreCase));

        Assert.Equal(0, compiled.RejectedCoreRuleCount);
        Assert.DoesNotContain(compiled.Filters, f =>
            string.Equals(f.AppPath, missingXrayExe, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow && string.Equals(f.AppPath, singBoxExe, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow && string.Equals(f.AppPath, proxyControlExe, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(compiled.Diagnostics, d => !d.IsError && d.RuleId == "essential-xray" && d.Code == "UserAppRuleSkippedInvalidPath");
    }

    [Fact]
    public void PolicyCoordinator_NormalMode_WithAllowEssentialsRules_AllowsBothCores_AndPopulatesNarrowDnsWithoutGlobal53()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12d-both-cores-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string proxyControlExe = Path.Combine(tempDir, "ProxyControl.exe");
            string singBoxExe = Path.Combine(tempDir, "sing-box.exe");
            string xrayExe = Path.Combine(tempDir, "xray.exe");
            File.WriteAllText(proxyControlExe, string.Empty);
            File.WriteAllText(singBoxExe, string.Empty);
            File.WriteAllText(xrayExe, string.Empty);

            var policy = PolicyDocument.CreateEmpty() with
            {
                ProtectionMode = FirewallProtectionMode.Normal,
                ActiveCore = CoreEngineKind.SingBox,
                EnabledSystemExceptions = new[] { FirewallSystemException.Dns, FirewallSystemException.Dhcp },
                Profiles = new[]
                {
                    new ProxyProfile("p-ip", "IpProfile", ProfileProtocol.VLess, "203.0.113.10", 443, IsEnabled: true)
                },
                Rules = new[]
                {
                    new PolicyRule(EssentialRuleConventions.ProxyControlRuleId, RuleScopeKind.App, proxyControlExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct)),
                    new PolicyRule(EssentialRuleConventions.SingBoxRuleId, RuleScopeKind.App, singBoxExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct)),
                    new PolicyRule(EssentialRuleConventions.XrayRuleId, RuleScopeKind.App, xrayExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct))
                }
            };

            FirewallPlanDto plan = PolicyCoordinator.CompileFirewallPlan(
                policy,
                simulateFailure: false,
                activeCoreExePath: singBoxExe,
                proxyControlExePath: proxyControlExe);

            WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);

            Assert.Contains(compiled.Filters, f =>
                f.Action == FirewallRuleAction.Allow
                && string.Equals(f.AppPath, proxyControlExe, StringComparison.OrdinalIgnoreCase)
                && f.RemoteAddress == null
                && f.RemotePort == null);
            Assert.Contains(compiled.Filters, f =>
                f.Action == FirewallRuleAction.Allow
                && string.Equals(f.AppPath, singBoxExe, StringComparison.OrdinalIgnoreCase)
                && f.RemoteAddress == null
                && f.RemotePort == null);
            Assert.Contains(compiled.Filters, f =>
                f.Action == FirewallRuleAction.Allow
                && string.Equals(f.AppPath, xrayExe, StringComparison.OrdinalIgnoreCase)
                && f.RemoteAddress == null
                && f.RemotePort == null);

            Assert.DoesNotContain(compiled.Filters, f =>
                f.Action == FirewallRuleAction.Allow
                && string.IsNullOrWhiteSpace(f.AppPath)
                && string.IsNullOrWhiteSpace(f.RemoteAddress)
                && f.RemotePort is 53 or 853 or 443);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task PolicyCoordinator_ApplyAndRestart_PreservesBothCoreEssentialRules()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12d-preserve-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"ProxyControlNext.Test.12d.{Guid.NewGuid():N}";
        var capturedPlans = new List<FirewallPlanDto>();

        using var fwServer = new NamedPipeIpcServer(
            pipeName,
            (req, _) =>
            {
                if (req.Command == IpcCommands.FirewallApplyPlan && !string.IsNullOrWhiteSpace(req.PayloadJson))
                {
                    FirewallPlanDto? p = JsonSerializer.Deserialize<FirewallPlanDto>(req.PayloadJson!, IpcFraming.JsonOptions);
                    if (p != null)
                    {
                        lock (capturedPlans) capturedPlans.Add(p);
                    }
                    return Task.FromResult(IpcResponse.Ok(req.CorrelationId, JsonSerializer.Serialize(new FirewallApplyResultDto
                    {
                        Applied = true,
                        ActiveGeneration = p?.Generation ?? 0,
                        DryRunMode = true
                    }, IpcFraming.JsonOptions)));
                }
                return Task.FromResult(IpcResponse.Ok(req.CorrelationId));
            });
        fwServer.Start();

        try
        {
            string proxyControlExe = Path.Combine(tempDir, "ProxyControl.exe");
            string singBoxExe = Path.Combine(tempDir, "sing-box.exe");
            string xrayExe = Path.Combine(tempDir, "xray.exe");
            File.WriteAllText(proxyControlExe, string.Empty);
            File.WriteAllText(singBoxExe, string.Empty);
            File.WriteAllText(xrayExe, string.Empty);

            var store = new PolicyStore(tempDir);
            var diagnostics = new InMemoryDiagnosticSink();
            var fwClient = new NamedPipeIpcClient(pipeName, "Test12d", "4.0.0");
            using var coordinator = new PolicyCoordinator(store, fwClient, diagnostics);

            PolicyDocument doc = PolicyDocument.CreateEmpty() with
            {
                ProtectionMode = FirewallProtectionMode.Normal,
                ActiveCore = CoreEngineKind.Xray,
                EnabledSystemExceptions = new[] { FirewallSystemException.Dns, FirewallSystemException.Dhcp },
                Rules = new[]
                {
                    new PolicyRule(EssentialRuleConventions.ProxyControlRuleId, RuleScopeKind.App, proxyControlExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct)),
                    new PolicyRule(EssentialRuleConventions.SingBoxRuleId, RuleScopeKind.App, singBoxExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct)),
                    new PolicyRule(EssentialRuleConventions.XrayRuleId, RuleScopeKind.App, xrayExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct))
                }
            };

            await coordinator.SaveDraftAsync(doc, "12d-save", CancellationToken.None);
            var (ok, _, err, state) = await coordinator.ApplyAndRestartAsync("12d-apply", simulateFirewallFailure: false, CancellationToken.None);
            Assert.True(ok, err);

            PolicyDocument active = JsonSerializer.Deserialize<PolicyDocument>(state.ActivePolicyJson!, PolicyStore.JsonOptions)!;
            Assert.Contains(active.FirewallRules!, r => r.RuleId == EssentialRuleConventions.SingBoxRuleId);
            Assert.Contains(active.FirewallRules!, r => r.RuleId == EssentialRuleConventions.XrayRuleId);

            FirewallPlanDto lastPlan;
            lock (capturedPlans) lastPlan = capturedPlans.Last();
            WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(lastPlan, fileExists: _ => true);
            Assert.Contains(compiled.Filters, f => f.Action == FirewallRuleAction.Allow && string.Equals(f.AppPath, singBoxExe, StringComparison.OrdinalIgnoreCase));
            Assert.Contains(compiled.Filters, f => f.Action == FirewallRuleAction.Allow && string.Equals(f.AppPath, xrayExe, StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            await fwServer.StopAsync();
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task PolicyCoordinator_ApplyFirewallOnlyAsync_WhenFirewallServiceOffline_ReturnsFailureInsteadOfFalseSuccess()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12d-offline-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new PolicyStore(tempDir);
            var diagnostics = new InMemoryDiagnosticSink();
            var fwClient = new NamedPipeIpcClient($"nonexistent-fw-{Guid.NewGuid():N}", "Test12d", "4.0.0");
            using var coordinator = new PolicyCoordinator(store, fwClient, diagnostics);

            PolicyDocument doc = PolicyDocument.CreateEmpty() with
            {
                ProtectionMode = FirewallProtectionMode.Normal,
                EnabledSystemExceptions = new[] { FirewallSystemException.Dns, FirewallSystemException.Dhcp },
                Rules = new[]
                {
                    new PolicyRule(EssentialRuleConventions.ProxyControlRuleId, RuleScopeKind.App, @"C:\App\ProxyControl.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct))
                }
            };

            await coordinator.SaveDraftAsync(doc, "12d-offline-save", CancellationToken.None);
            var (ok, errorCode, errorMessage, state) = await coordinator.ApplyFirewallOnlyAsync(
                "12d-offline-apply",
                simulateFirewallFailure: false,
                CancellationToken.None);

            Assert.False(ok);
            Assert.NotEqual(IpcErrorCode.None, errorCode);
            Assert.False(string.IsNullOrWhiteSpace(errorMessage));
            Assert.Equal(0, state.ActiveGeneration);
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task MainViewModel_AllowFirewallEssentialsAsync_AllowsBothCores_WhenBothBinariesExist()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12d-ui-both-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"ProxyControlNext.Test.12d.UiBoth.{Guid.NewGuid():N}";
        var capturedPlans = new List<FirewallPlanDto>();

        using var fwServer = new NamedPipeIpcServer(
            pipeName,
            (req, _) =>
            {
                if (req.Command == IpcCommands.FirewallApplyPlan && !string.IsNullOrWhiteSpace(req.PayloadJson))
                {
                    FirewallPlanDto? p = JsonSerializer.Deserialize<FirewallPlanDto>(req.PayloadJson!, IpcFraming.JsonOptions);
                    if (p != null) { lock (capturedPlans) capturedPlans.Add(p); }
                    return Task.FromResult(IpcResponse.Ok(req.CorrelationId, JsonSerializer.Serialize(new FirewallApplyResultDto
                    {
                        Applied = true,
                        ActiveGeneration = p?.Generation ?? 0,
                        DryRunMode = true
                    }, IpcFraming.JsonOptions)));
                }
                return Task.FromResult(IpcResponse.Ok(req.CorrelationId));
            });
        fwServer.Start();

        try
        {
            string proxyControlExe = Path.Combine(tempDir, "ProxyControl.exe");
            string singBoxExe = Path.Combine(tempDir, "sing-box.exe");
            string xrayExe = Path.Combine(tempDir, "xray.exe");
            File.WriteAllText(proxyControlExe, string.Empty);
            File.WriteAllText(singBoxExe, string.Empty);
            File.WriteAllText(xrayExe, string.Empty);

            using var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient(pipeName, "Test12d", "4.0.0"),
                new InMemoryDiagnosticSink());
            await coord.SaveDraftAsync(PolicyDocument.CreateEmpty() with
            {
                ProtectionMode = FirewallProtectionMode.Normal,
                ActiveCore = CoreEngineKind.SingBox
            }, "init", CancellationToken.None);

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps(), skipStartupSideEffects: true)
            {
                EssentialExecutableResolverForTest = exeName => exeName.ToLowerInvariant() switch
                {
                    "proxycontrol.exe" => proxyControlExe,
                    "sing-box.exe" => singBoxExe,
                    "xray.exe" => xrayExe,
                    _ => null
                }
            };

            try
            {
                await vm.FirewallMonitorVm.ExecuteAllowEssentialsSafeAsync();

                PolicyStateEnvelopeDto state = coord.GetStateEnvelope();
                PolicyDocument active = JsonSerializer.Deserialize<PolicyDocument>(state.ActivePolicyJson!, PolicyStore.JsonOptions)!;
                Assert.Contains(active.FirewallRules!, r => r.RuleId == EssentialRuleConventions.ProxyControlRuleId && string.Equals(r.ScopeId, proxyControlExe, StringComparison.OrdinalIgnoreCase));
                Assert.Contains(active.FirewallRules!, r => r.RuleId == EssentialRuleConventions.SingBoxRuleId && string.Equals(r.ScopeId, singBoxExe, StringComparison.OrdinalIgnoreCase));
                Assert.Contains(active.FirewallRules!, r => r.RuleId == EssentialRuleConventions.XrayRuleId && string.Equals(r.ScopeId, xrayExe, StringComparison.OrdinalIgnoreCase));

                Assert.Contains("ProxyControl.exe", vm.FirewallMonitorVm.LastActionStatus, StringComparison.OrdinalIgnoreCase);
                Assert.Contains("sing-box.exe", vm.FirewallMonitorVm.LastActionStatus, StringComparison.OrdinalIgnoreCase);
                Assert.Contains("xray.exe", vm.FirewallMonitorVm.LastActionStatus, StringComparison.OrdinalIgnoreCase);
                Assert.False(vm.IsConfirmModalVisible);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            await fwServer.StopAsync();
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task MainViewModel_AllowFirewallEssentialsAsync_SkipsMissingCoreBinary_AndReportsHonestly()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12d-ui-miss-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"ProxyControlNext.Test.12d.UiMiss.{Guid.NewGuid():N}";

        using var fwServer = new NamedPipeIpcServer(
            pipeName,
            (req, _) => Task.FromResult(IpcResponse.Ok(req.CorrelationId, JsonSerializer.Serialize(new FirewallApplyResultDto
            {
                Applied = true,
                DryRunMode = true
            }, IpcFraming.JsonOptions))));
        fwServer.Start();

        try
        {
            string proxyControlExe = Path.Combine(tempDir, "ProxyControl.exe");
            string singBoxExe = Path.Combine(tempDir, "sing-box.exe");
            File.WriteAllText(proxyControlExe, string.Empty);
            File.WriteAllText(singBoxExe, string.Empty);

            using var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient(pipeName, "Test12d", "4.0.0"),
                new InMemoryDiagnosticSink());
            await coord.SaveDraftAsync(PolicyDocument.CreateEmpty() with
            {
                ProtectionMode = FirewallProtectionMode.Normal,
                ActiveCore = CoreEngineKind.SingBox
            }, "init", CancellationToken.None);

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps(), skipStartupSideEffects: true)
            {
                EssentialExecutableResolverForTest = exeName => exeName.ToLowerInvariant() switch
                {
                    "proxycontrol.exe" => proxyControlExe,
                    "sing-box.exe" => singBoxExe,
                    "xray.exe" => null,
                    _ => null
                }
            };

            var prevUiCulture = CultureInfo.CurrentUICulture;
            CultureInfo.CurrentUICulture = CultureInfo.InvariantCulture;
            try
            {
                await vm.FirewallMonitorVm.ExecuteAllowEssentialsSafeAsync();

                PolicyStateEnvelopeDto state = coord.GetStateEnvelope();
                PolicyDocument active = JsonSerializer.Deserialize<PolicyDocument>(state.ActivePolicyJson!, PolicyStore.JsonOptions)!;
                Assert.Contains(active.FirewallRules!, r => r.RuleId == EssentialRuleConventions.ProxyControlRuleId);
                Assert.Contains(active.FirewallRules!, r => r.RuleId == EssentialRuleConventions.SingBoxRuleId);
                Assert.DoesNotContain(active.FirewallRules!, r => r.RuleId == EssentialRuleConventions.XrayRuleId);

                Assert.Contains("sing-box.exe", vm.FirewallMonitorVm.LastActionStatus, StringComparison.OrdinalIgnoreCase);
                Assert.Contains("xray.exe", vm.FirewallMonitorVm.LastActionStatus, StringComparison.OrdinalIgnoreCase);
                Assert.Contains("missing", vm.FirewallMonitorVm.LastActionStatus, StringComparison.OrdinalIgnoreCase);
            }
            finally
            {
                CultureInfo.CurrentUICulture = prevUiCulture;
                vm.Cleanup();
            }
        }
        finally
        {
            await fwServer.StopAsync();
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task MainViewModel_AllowFirewallEssentialsAsync_WhenFirewallServiceOfflineAndNotAdmin_ReportsErrorAndOffersUac()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12d-ui-offline-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string proxyControlExe = Path.Combine(tempDir, "ProxyControl.exe");
            string singBoxExe = Path.Combine(tempDir, "sing-box.exe");
            string xrayExe = Path.Combine(tempDir, "xray.exe");
            File.WriteAllText(proxyControlExe, string.Empty);
            File.WriteAllText(singBoxExe, string.Empty);
            File.WriteAllText(xrayExe, string.Empty);

            using var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient($"nonexistent-fw-{Guid.NewGuid():N}", "Test12d", "4.0.0"),
                new InMemoryDiagnosticSink());
            await coord.SaveDraftAsync(PolicyDocument.CreateEmpty() with
            {
                ProtectionMode = FirewallProtectionMode.Normal
            }, "init", CancellationToken.None);

            var lifecycle = new FakeLifecycleOps { IsAdministrator = false };
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, lifecycle, skipStartupSideEffects: true)
            {
                EssentialExecutableResolverForTest = exeName => exeName.ToLowerInvariant() switch
                {
                    "proxycontrol.exe" => proxyControlExe,
                    "sing-box.exe" => singBoxExe,
                    "xray.exe" => xrayExe,
                    _ => null
                }
            };

            try
            {
                await vm.FirewallMonitorVm.ExecuteAllowEssentialsSafeAsync();

                Assert.False(vm.FirewallMonitorVm.IsFirewallServiceRunning);
                Assert.True(vm.FirewallMonitorVm.ShowFirewallServiceWarning);
                Assert.True(vm.IsConfirmModalVisible);
                Assert.Contains("UAC", vm.ConfirmMessage, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("Allowed essentials", vm.FirewallMonitorVm.LastActionStatus, StringComparison.OrdinalIgnoreCase);

                vm.ConfirmActionCommand.Execute(null);
                Assert.Equal(1, lifecycle.RestartAsAdminCalls);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task MainViewModel_AllowFirewallEssentialsAsync_WhenFirewallServiceOfflineAndAdmin_ReportsErrorAndOffersServiceStart()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12d-ui-admin-off-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string proxyControlExe = Path.Combine(tempDir, "ProxyControl.exe");
            string singBoxExe = Path.Combine(tempDir, "sing-box.exe");
            string xrayExe = Path.Combine(tempDir, "xray.exe");
            File.WriteAllText(proxyControlExe, string.Empty);
            File.WriteAllText(singBoxExe, string.Empty);
            File.WriteAllText(xrayExe, string.Empty);

            using var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient($"nonexistent-fw-{Guid.NewGuid():N}", "Test12d", "4.0.0"),
                new InMemoryDiagnosticSink());
            await coord.SaveDraftAsync(PolicyDocument.CreateEmpty() with
            {
                ProtectionMode = FirewallProtectionMode.Normal
            }, "init", CancellationToken.None);

            var lifecycle = new FakeLifecycleOps { IsAdministrator = true };
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, lifecycle, skipStartupSideEffects: true)
            {
                EssentialExecutableResolverForTest = exeName => exeName.ToLowerInvariant() switch
                {
                    "proxycontrol.exe" => proxyControlExe,
                    "sing-box.exe" => singBoxExe,
                    "xray.exe" => xrayExe,
                    _ => null
                }
            };

            try
            {
                await vm.FirewallMonitorVm.ExecuteAllowEssentialsSafeAsync();

                Assert.False(vm.FirewallMonitorVm.IsFirewallServiceRunning);
                Assert.True(vm.FirewallMonitorVm.ShowFirewallServiceWarning);
                Assert.True(vm.IsConfirmModalVisible);
                Assert.DoesNotContain("Allowed essentials", vm.FirewallMonitorVm.LastActionStatus, StringComparison.OrdinalIgnoreCase);

                vm.ConfirmActionCommand.Execute(null);
                Assert.True(lifecycle.EnsureServiceCalls >= 1);
                Assert.Equal(0, lifecycle.RestartAsAdminCalls);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public void PolicyCoordinator_CompileFirewallPlan_PopulatesNativeSystem32SvchostPath()
    {
        FirewallPlanDto plan = PolicyCoordinator.CompileFirewallPlan(
            PolicyDocument.CreateEmpty() with { ProtectionMode = FirewallProtectionMode.Normal },
            simulateFailure: false);

        Assert.False(string.IsNullOrWhiteSpace(plan.SvchostExePath));
        Assert.EndsWith(Path.Combine("System32", "svchost.exe"), plan.SvchostExePath!, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("SysWOW64", plan.SvchostExePath!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task MainViewModel_AllowFirewallEssentialsAsync_WhenUacCancelled_DoesNotShutdownApp()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12d-uac-cancel-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            using var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient($"nonexistent-fw-{Guid.NewGuid():N}", "Test12d", "4.0.0"),
                new InMemoryDiagnosticSink());
            await coord.SaveDraftAsync(PolicyDocument.CreateEmpty() with { ProtectionMode = FirewallProtectionMode.Normal }, "init", CancellationToken.None);

            var lifecycle = new FakeLifecycleOps { IsAdministrator = false, RestartAsAdminResult = false };
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, lifecycle, skipStartupSideEffects: true);

            try
            {
                await vm.FirewallMonitorVm.ExecuteAllowEssentialsSafeAsync();
                Assert.True(vm.IsConfirmModalVisible);

                vm.ConfirmActionCommand.Execute(null);
                Assert.Equal(1, lifecycle.RestartAsAdminCalls);
                Assert.Equal(0, lifecycle.ShutdownCalls);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task MainViewModel_AllowFirewallEssentialsAsync_InBlockAllMode_ReportsModeWarningInsteadOfFalseSuccess()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12d-blockall-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"ProxyControlNext.Test.12d.BlockAll.{Guid.NewGuid():N}";
        using var fwServer = new NamedPipeIpcServer(
            pipeName,
            (req, _) => Task.FromResult(IpcResponse.Ok(req.CorrelationId, JsonSerializer.Serialize(new FirewallApplyResultDto
            {
                Applied = true,
                DryRunMode = true
            }, IpcFraming.JsonOptions))));
        fwServer.Start();

        try
        {
            string proxyControlExe = Path.Combine(tempDir, "ProxyControl.exe");
            string singBoxExe = Path.Combine(tempDir, "sing-box.exe");
            File.WriteAllText(proxyControlExe, string.Empty);
            File.WriteAllText(singBoxExe, string.Empty);

            using var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient(pipeName, "Test12d", "4.0.0"),
                new InMemoryDiagnosticSink());
            await coord.SaveDraftAsync(PolicyDocument.CreateEmpty() with { ProtectionMode = FirewallProtectionMode.BlockAll }, "init", CancellationToken.None);

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps(), skipStartupSideEffects: true)
            {
                EssentialExecutableResolverForTest = exeName => exeName.ToLowerInvariant() switch
                {
                    "proxycontrol.exe" => proxyControlExe,
                    "sing-box.exe" => singBoxExe,
                    _ => null
                }
            };

            var prevUiCulture = CultureInfo.CurrentUICulture;
            CultureInfo.CurrentUICulture = CultureInfo.InvariantCulture;
            try
            {
                await vm.FirewallMonitorVm.ExecuteAllowEssentialsSafeAsync();
                Assert.Contains("BlockAll", vm.FirewallMonitorVm.LastActionStatus, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("Allowed essentials", vm.FirewallMonitorVm.LastActionStatus, StringComparison.OrdinalIgnoreCase);
            }
            finally
            {
                CultureInfo.CurrentUICulture = prevUiCulture;
                vm.Cleanup();
            }
        }
        finally
        {
            await fwServer.StopAsync();
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    private sealed class FakeLifecycleOps : ILifecycleSystemOperations
    {
        public bool IsAdministrator { get; set; } = true;
        public bool RestartAsAdminResult { get; set; } = true;
        public int RestartAsAdminCalls { get; private set; }
        public int ShutdownCalls { get; private set; }
        public int EnsureServiceCalls { get; private set; }
        public void DisableSafetyNet() { }
        public void RestoreSystemProxy() { }
        public void RestoreSystemDnsIfManagedByProxyControl() { }
        public void FlushSystemDnsCache() { }
        public void StopOrphanedManagedProcesses() { }
        public Task CleanupFirewallServiceAndWfpAsync() => Task.CompletedTask;
        public Task RemoveTunAdaptersAsync() => Task.CompletedTask;
        public bool RestoreHostsBaselineFallback() => true;
        public Task<ExitWfpPromptResult> ShowWfpExitPromptAsync(CancellationToken cancellationToken = default) => Task.FromResult(new ExitWfpPromptResult(ExitWfpChoice.DisableWfpAndExit));
        public Task<bool> ShowWfpCleanupFailurePromptAsync(string sanitizedError, CancellationToken cancellationToken = default) => Task.FromResult(false);
        public void ShutdownApplication() => ShutdownCalls++;
        public bool RestartAsAdmin()
        {
            RestartAsAdminCalls++;
            return RestartAsAdminResult;
        }
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default)
        {
            EnsureServiceCalls++;
            return Task.FromResult("Stopped (start code 1060)");
        }
    }
}
