using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Policy;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket14bEssentialsAndDisableTests
{
    [Fact]
    public void WfpFilterPlanCompiler_IcmpAndNcsiExceptions_EmitNarrowPingAndNlaSvcWithoutOpeningThirdPartyOrBroadSvchost()
    {
        const string svchostExe = @"C:\Windows\System32\svchost.exe";
        const string pingExe = @"C:\Windows\System32\PING.EXE";

        var plan = new FirewallPlanDto
        {
            Generation = 1,
            PolicyId = "pol-14b-icmp-ncsi",
            ProtectionMode = FirewallMode.Normal,
            SvchostExePath = svchostExe,
            PingExePath = pingExe,
            EnabledSystemExceptions = new List<SystemExceptionKind>
            {
                SystemExceptionKind.Dns,
                SystemExceptionKind.Dhcp,
                SystemExceptionKind.Icmp,
                SystemExceptionKind.Ncsi
            }
        };

        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);

        Assert.Equal(1, (int)WfpIpProtocol.IcmpV4);
        Assert.Equal(58, (int)WfpIpProtocol.IcmpV6);

        var icmpFilters = compiled.Filters
            .Where(f => f.Action == FirewallRuleAction.Allow && f.Reason == "SystemExceptionIcmp")
            .ToList();

        Assert.NotEmpty(icmpFilters);
        Assert.All(icmpFilters, f =>
        {
            Assert.Equal(pingExe, f.AppPath, StringComparer.OrdinalIgnoreCase);
            Assert.True(f.Protocol is WfpIpProtocol.IcmpV4 or WfpIpProtocol.IcmpV6);
        });

        Assert.Contains(icmpFilters, f =>
            f.Layer == WfpLayerKind.AleAuthConnectV4
            && f.Protocol == WfpIpProtocol.IcmpV4
            && f.IcmpType == 8);
        Assert.Contains(icmpFilters, f =>
            f.Layer == WfpLayerKind.AleAuthConnectV6
            && f.Protocol == WfpIpProtocol.IcmpV6
            && f.IcmpType == 128);
        Assert.Contains(icmpFilters, f =>
            f.Layer == WfpLayerKind.AleAuthRecvAcceptV4
            && f.Protocol == WfpIpProtocol.IcmpV4
            && f.IcmpType == 0);
        Assert.Contains(icmpFilters, f =>
            f.Layer == WfpLayerKind.AleAuthRecvAcceptV6
            && f.Protocol == WfpIpProtocol.IcmpV6
            && f.IcmpType == 129);

        var ncsiFilters = compiled.Filters
            .Where(f => f.Action == FirewallRuleAction.Allow && f.Reason == "SystemExceptionNcsi")
            .ToList();

        Assert.NotEmpty(ncsiFilters);
        foreach (WfpLayerKind layer in new[] { WfpLayerKind.AleAuthConnectV4, WfpLayerKind.AleAuthConnectV6 })
        {
            foreach (ushort port in new ushort[] { 80, 443 })
            {
                Assert.Contains(ncsiFilters, f =>
                    f.Layer == layer
                    && string.Equals(f.AppPath, svchostExe, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(f.ServiceName, "nlasvc", StringComparison.OrdinalIgnoreCase)
                    && f.Protocol == WfpIpProtocol.Tcp
                    && f.RemotePort == port);
            }
        }

        // Security invariant: svchost.exe MUST never be allowed broadly without a service SID
        Assert.DoesNotContain(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && string.Equals(Path.GetFileName(f.AppPath), "svchost.exe", StringComparison.OrdinalIgnoreCase)
            && string.IsNullOrWhiteSpace(f.ServiceName));

        // Security invariant: arbitrary third-party apps stay blocked by Default Deny
        Assert.DoesNotContain(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && string.Equals(Path.GetFileName(f.AppPath), "curl.exe", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void TcpProxyService_GeoHttpClient_BypassesSystemProxy_AndTunBypassAllowsProxyControlAndBootstrapDns()
    {
        HttpClientHandler geoHandler = TcpProxyService.CreateGeoHttpClientHandler();
        Assert.False(geoHandler.UseProxy);

        const string proxyControlExe = @"C:\Apps\ProxyControl.exe";
        var profile = new ProxyProfile("p1", "Main", ProfileProtocol.VLess, "203.0.113.10", 443, IsEnabled: true, Username: Guid.NewGuid().ToString(), Password: Guid.NewGuid().ToString(), IsPinned: true);
        var policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.Mixed,
            DefaultProxyProfileId = "p1",
            BootstrapDnsServer = "1.1.1.1",
            Profiles = new[] { profile },
            Rules = new[]
            {
                new PolicyRule(EssentialRuleConventions.ProxyControlRuleId, RuleScopeKind.App, proxyControlExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct))
            }
        };

        var sbJson = SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(
            new[] { profile },
            new SingBoxRuntimeOptions(
                TransportMode: TransportMode.Mixed,
                LocalMixedPort: 10808,
                BootstrapDnsServer: "1.1.1.1",
                CoreBypassProcessNames: CoreBypassProcessHelper.BuildCoreBypassProcesses(proxyControlExe)),
            policy,
            "p1");

        JsonNode root = JsonNode.Parse(sbJson)!;
        JsonArray routeRules = root["route"]!["rules"]!.AsArray();
        int hijackIndex = -1;
        int bypassIndex = -1;
        for (int i = 0; i < routeRules.Count; i++)
        {
            JsonObject ruleObj = routeRules[i]!.AsObject();
            if (string.Equals(ruleObj["action"]?.GetValue<string>(), "hijack-dns", StringComparison.OrdinalIgnoreCase))
            {
                hijackIndex = i;
            }
            if (ruleObj["process_path"] is JsonArray paths
                && paths.Any(p => string.Equals(p?.GetValue<string>(), proxyControlExe, StringComparison.OrdinalIgnoreCase))
                && string.Equals(ruleObj["outbound"]?.GetValue<string>(), "direct", StringComparison.OrdinalIgnoreCase))
            {
                bypassIndex = i;
            }
        }

        Assert.True(bypassIndex >= 0, "Expected explicit ProxyControl.exe tun-in direct bypass rule.");
        Assert.True(hijackIndex > bypassIndex, "ProxyControl.exe direct bypass must precede hijack-dns.");

        JsonArray dnsServers = root["dns"]!["servers"]!.AsArray();
        Assert.Contains(dnsServers, s =>
            string.Equals(s?["tag"]?.GetValue<string>(), "bootstrap-dns", StringComparison.Ordinal)
            && string.Equals(s?["detour"]?.GetValue<string>(), "direct", StringComparison.Ordinal));
    }

    [Fact]
    public async Task MainViewModel_AllowSystemDhcpAndDns_SyncFromPolicyDocument_AndApplyFirewallSettingsPreservesIcmpAndNcsi()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-14b-sync-ex-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"ProxyControlNext.Test.14b.SyncEx.{Guid.NewGuid():N}";
        using var fwServer = CreateOkFirewallServer(pipeName);
        fwServer.Start();

        try
        {
            using var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient(pipeName, "Test14b", "4.0.0"),
                new InMemoryDiagnosticSink());

            await coord.SaveDraftAsync(PolicyDocument.CreateEmpty() with
            {
                ProtectionMode = FirewallProtectionMode.Normal,
                EnabledSystemExceptions = new[]
                {
                    FirewallSystemException.Dhcp,
                    FirewallSystemException.Dns,
                    FirewallSystemException.Icmp,
                    FirewallSystemException.Ncsi
                }
            }, "init-ex", CancellationToken.None);
            await coord.ApplyAndRestartAsync("init-apply", simulateFirewallFailure: false, CancellationToken.None);

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps14b(), skipStartupSideEffects: true);
            try
            {
                await vm.InitializeCoordinatorAsync();
                Assert.True(vm.AllowSystemDhcp);
                Assert.True(vm.AllowSystemDns);

                // Toggle DHCP off and apply system exceptions via ApplyFirewallSettingsAsync(firewallOnly: true)
                vm.AllowSystemDhcp = false;
                await vm.ApplyFirewallSettingsAsync(firewallOnly: true);

                PolicyDocument active = JsonSerializer.Deserialize<PolicyDocument>(
                    coord.GetStateEnvelope().ActivePolicyJson!,
                    PolicyStore.JsonOptions)!;
                Assert.DoesNotContain(FirewallSystemException.Dhcp, active.EnabledSystemExceptions ?? Array.Empty<FirewallSystemException>());
                Assert.Contains(FirewallSystemException.Dns, active.EnabledSystemExceptions ?? Array.Empty<FirewallSystemException>());
                Assert.Contains(FirewallSystemException.Icmp, active.EnabledSystemExceptions ?? Array.Empty<FirewallSystemException>());
                Assert.Contains(FirewallSystemException.Ncsi, active.EnabledSystemExceptions ?? Array.Empty<FirewallSystemException>());
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            await fwServer.StopAsync();
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public async Task MainViewModel_AllowFirewallEssentialsAsync_EnablesIcmpNcsi_SyncsCheckboxes_AndShowsBrowserGuidance()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-14b-essentials-ui-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"ProxyControlNext.Test.14b.EssUi.{Guid.NewGuid():N}";
        using var fwServer = CreateOkFirewallServer(pipeName);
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
                new NamedPipeIpcClient(pipeName, "Test14b", "4.0.0"),
                new InMemoryDiagnosticSink());
            await coord.SaveDraftAsync(PolicyDocument.CreateEmpty() with
            {
                ProtectionMode = FirewallProtectionMode.Normal,
                GlobalTransportMode = TransportMode.TunOnly
            }, "init", CancellationToken.None);

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps14b(), skipStartupSideEffects: true)
            {
                EssentialExecutableResolverForTest = exeName => exeName.ToLowerInvariant() switch
                {
                    "proxycontrol.exe" => proxyControlExe,
                    "sing-box.exe" => singBoxExe,
                    "xray.exe" => xrayExe,
                    _ => null
                }
            };

            var prevUiCulture = CultureInfo.CurrentUICulture;
            CultureInfo.CurrentUICulture = CultureInfo.InvariantCulture;
            try
            {
                await vm.FirewallMonitorVm.ExecuteAllowEssentialsSafeAsync();

                PolicyDocument active = JsonSerializer.Deserialize<PolicyDocument>(
                    coord.GetStateEnvelope().ActivePolicyJson!,
                    PolicyStore.JsonOptions)!;
                Assert.Contains(FirewallSystemException.Dns, active.EnabledSystemExceptions ?? Array.Empty<FirewallSystemException>());
                Assert.Contains(FirewallSystemException.Dhcp, active.EnabledSystemExceptions ?? Array.Empty<FirewallSystemException>());
                Assert.Contains(FirewallSystemException.Icmp, active.EnabledSystemExceptions ?? Array.Empty<FirewallSystemException>());
                Assert.Contains(FirewallSystemException.Ncsi, active.EnabledSystemExceptions ?? Array.Empty<FirewallSystemException>());

                Assert.True(vm.AllowSystemDhcp);
                Assert.True(vm.AllowSystemDns);
                Assert.Contains("ICMP", vm.FirewallMonitorVm.LastActionStatus, StringComparison.OrdinalIgnoreCase);
                Assert.Contains("NCSI", vm.FirewallMonitorVm.LastActionStatus, StringComparison.OrdinalIgnoreCase);
                Assert.Contains("AllowOutgoing", vm.FirewallMonitorVm.LastActionStatus, StringComparison.OrdinalIgnoreCase);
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
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public void DisabledMode_BlackListWithoutDefaultProxy_NeverBlocksInPolicyEvaluator_SingBox_OrXray()
    {
        var profile = new ProxyProfile("p1", "Main", ProfileProtocol.VLess, "203.0.113.10", 443, IsEnabled: true, Username: Guid.NewGuid().ToString(), Password: Guid.NewGuid().ToString(), IsPinned: true);

        var blackListNoProxyPolicy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Disabled,
            ListMode = PolicyListMode.BlackList,
            DefaultProxyProfileId = null,
            GlobalDefaultRoute = new RouteDecision(RouteAction.Block),
            Profiles = new[] { profile }
        };

        var evaluator = new PolicyEvaluator(blackListNoProxyPolicy);
        PolicyEvaluationResult evalRes = evaluator.Evaluate(new ConnectionQuery("chrome.exe", "example.com", NetworkZone.Internet));
        Assert.Equal(RouteAction.Direct, evalRes.Action);
        Assert.Equal("ProtectionModeDisabled", evalRes.ReasonCode);

        string sbJson = SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(
            new[] { profile },
            new SingBoxRuntimeOptions(TransportMode: TransportMode.ProxyOnly, LocalMixedPort: 10808),
            blackListNoProxyPolicy);
        JsonNode sbRoot = JsonNode.Parse(sbJson)!;
        Assert.Equal("direct", sbRoot["route"]!["final"]!.GetValue<string>());

        string xrayJson = XrayConfigGenerator.GenerateMultiProfileTransportConfig(
            new[] { profile },
            new XrayRuntimeOptions(TransportMode: TransportMode.ProxyOnly, LocalSocksPort: 10808, LocalHttpPort: 10809),
            blackListNoProxyPolicy);
        JsonNode xrayRoot = JsonNode.Parse(xrayJson)!;
        JsonObject? finalXrayRule = xrayRoot["routing"]!["rules"]!.AsArray().LastOrDefault()?.AsObject();
        Assert.NotNull(finalXrayRule);
        Assert.Equal("direct", finalXrayRule!["outboundTag"]!.GetValue<string>());
    }

    [Fact]
    public async Task FirewallModeSwitch_ToDisabled_RunsSingleApply_ClearsWfp_AndRollsBackBothViewsOnError()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-14b-mode-race-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"ProxyControlNext.Test.14b.ModeRace.{Guid.NewGuid():N}";
        int applyPlanCalls = 0;
        bool failNextApply = false;
        FirewallPlanDto? lastPlan = null;

        using var fwServer = new NamedPipeIpcServer(pipeName, (req, _) =>
        {
            if (req.Command == IpcCommands.FirewallApplyPlan && !string.IsNullOrWhiteSpace(req.PayloadJson))
            {
                Interlocked.Increment(ref applyPlanCalls);
                FirewallPlanDto? p = JsonSerializer.Deserialize<FirewallPlanDto>(req.PayloadJson!, IpcFraming.JsonOptions);
                lastPlan = p;
                if (failNextApply)
                {
                    return Task.FromResult(IpcResponse.Fail(req.CorrelationId, IpcErrorCode.ApplyFailedRolledBack, "Simulated service failure"));
                }
                WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(p!, fileExists: _ => true);
                return Task.FromResult(IpcResponse.Ok(req.CorrelationId, JsonSerializer.Serialize(new FirewallApplyResultDto
                {
                    Applied = true,
                    ActiveGeneration = p?.Generation ?? 0,
                    ActiveProtectionMode = p?.ProtectionMode ?? FirewallMode.Normal,
                    CompiledFilterCount = compiled.Filters.Count,
                    DryRunMode = true
                }, IpcFraming.JsonOptions)));
            }
            return Task.FromResult(IpcResponse.Ok(req.CorrelationId));
        });
        fwServer.Start();

        try
        {
            using var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient(pipeName, "Test14b", "4.0.0"),
                new InMemoryDiagnosticSink());
            await coord.SaveDraftAsync(PolicyDocument.CreateEmpty() with
            {
                ProtectionMode = FirewallProtectionMode.Normal
            }, "init", CancellationToken.None);

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps14b(), skipStartupSideEffects: true);
            try
            {
                await vm.InitializeCoordinatorAsync();
                Interlocked.Exchange(ref applyPlanCalls, 0);

                // 1. Switch to Disabled via FirewallMonitorVm: must apply ONCE and compile 0 WFP filters
                vm.FirewallMonitorVm.SelectedProtectionMode = "Disabled";
                if (vm.FirewallMonitorVm.LastProtectionModeApplyTask != null)
                {
                    await vm.FirewallMonitorVm.LastProtectionModeApplyTask;
                }

                Assert.Equal(1, Volatile.Read(ref applyPlanCalls));
                Assert.Equal(FirewallMode.Disabled, vm.SelectedFirewallMode);
                Assert.Equal("Disabled", vm.FirewallMonitorVm.SelectedProtectionMode);
                Assert.NotNull(lastPlan);
                Assert.Equal(FirewallMode.Disabled, lastPlan!.ProtectionMode);
                Assert.Empty(WfpFilterPlanCompiler.Compile(lastPlan, fileExists: _ => true).Filters);

                // 2. Switching from Monitor back to Normal when service fails -> MUST roll back BOTH views to Disabled
                failNextApply = true;
                vm.FirewallMonitorVm.SelectedProtectionMode = "Normal";
                if (vm.FirewallMonitorVm.LastProtectionModeApplyTask != null)
                {
                    await vm.FirewallMonitorVm.LastProtectionModeApplyTask;
                }

                Assert.Equal(FirewallMode.Disabled, vm.SelectedFirewallMode);
                Assert.Equal("Disabled", vm.FirewallMonitorVm.SelectedProtectionMode);

                // 3. Switching from Settings to Normal when service fails -> MUST roll back BOTH views to Disabled
                vm.SelectedFirewallMode = FirewallMode.Normal;
                if (vm.LastFirewallSettingsApplyTask != null)
                {
                    await vm.LastFirewallSettingsApplyTask;
                }

                Assert.Equal(FirewallMode.Disabled, vm.SelectedFirewallMode);
                Assert.Equal("Disabled", vm.FirewallMonitorVm.SelectedProtectionMode);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            await fwServer.StopAsync();
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public async Task StopCoordinatorProtectionOnToggleOffAsync_ClearsWfpByDefault_AndRespectsKeepWfpOnExit()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-14b-toggle-off-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"ProxyControlNext.Test.14b.ToggleOff.{Guid.NewGuid():N}";
        int cleanupCalls = 0;

        using var fwServer = new NamedPipeIpcServer(pipeName, (req, _) =>
        {
            if (req.Command == IpcCommands.FirewallCleanup)
            {
                Interlocked.Increment(ref cleanupCalls);
            }
            return Task.FromResult(IpcResponse.Ok(req.CorrelationId));
        });
        fwServer.Start();

        try
        {
            using var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient(pipeName, "Test14b", "4.0.0"),
                new InMemoryDiagnosticSink());
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps14b(), skipStartupSideEffects: true);
            try
            {
                vm.KeepWfpOnExit = false;
                await vm.StopCoordinatorProtectionOnToggleOffAsync();
                Assert.Equal(0, Volatile.Read(ref cleanupCalls));

                vm.KeepWfpOnExit = true;
                vm.SetSelectedFirewallModeWithoutApply(FirewallMode.Normal);
                await vm.StopCoordinatorProtectionOnToggleOffAsync();
                Assert.Equal(0, Volatile.Read(ref cleanupCalls));
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            await fwServer.StopAsync();
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public async Task DefaultLifecycleSystemOperations_UnregisterFirewallService_InvokesScStopDeleteAndCleanupWfp()
    {
        var calls = new List<(string FileName, string Args)>();
        string fakeServiceExe = @"C:\App\firewall-service\ProxyControl.Firewall.Service.exe";

        int exitCode = await DefaultLifecycleSystemOperations.UnregisterFirewallServiceCoreAsync(
            (fileName, args, _) =>
            {
                calls.Add((fileName, args));
                return Task.FromResult(0);
            },
            () => fakeServiceExe,
            path => string.Equals(path, fakeServiceExe, StringComparison.OrdinalIgnoreCase),
            CancellationToken.None);

        Assert.Equal(0, exitCode);
        Assert.Equal(3, calls.Count);
        Assert.Equal(("sc.exe", $"stop {FirewallServiceInstaller.ServiceName}"), calls[0]);
        Assert.Equal(("sc.exe", $"delete {FirewallServiceInstaller.ServiceName}"), calls[1]);
        Assert.Equal((fakeServiceExe, "--cleanup-wfp"), calls[2]);

        calls.Clear();
        int cleanupFailExit = await DefaultLifecycleSystemOperations.UnregisterFirewallServiceCoreAsync(
            (fileName, args, _) =>
            {
                calls.Add((fileName, args));
                return Task.FromResult(args == "--cleanup-wfp" ? 5 : 0);
            },
            () => fakeServiceExe,
            path => string.Equals(path, fakeServiceExe, StringComparison.OrdinalIgnoreCase),
            CancellationToken.None);

        Assert.Equal(5, cleanupFailExit);
        Assert.Equal(3, calls.Count);
    }

    [Fact]
    public async Task FirewallServiceInstaller_WhenServiceIsStopPending_WaitsUntilStoppedBeforeConfiguringAndStarting()
    {
        var calls = new List<string>();
        var responses = new Queue<(int ExitCode, string Output)>(new[]
        {
            (0, "STATE              : 3  STOP_PENDING"), // initial query
            (0, "STATE              : 3  STOP_PENDING"), // poll 1
            (0, "STATE              : 1  STOPPED"),      // poll 2
            (0, "BINARY_PATH_NAME   : \"C:\\Old\\ProxyControl.Firewall.Service.exe\" --enable-wfp\r\nSTART_TYPE         : 2   AUTO_START\r\nSERVICE_START_NAME : LocalSystem"), // qc
            (0, ""), // config
            (0, "")  // start
        });
        var sc = new DelegateScRunner(args =>
        {
            calls.Add(args);
            return Task.FromResult(responses.Count > 0 ? responses.Dequeue() : (0, string.Empty));
        });

        const string targetExe = @"C:\New\firewall-service\ProxyControl.Firewall.Service.exe";
        string status = await FirewallServiceInstaller.EnsureRunningAsync(sc, targetExe, isAdmin: true, _ => true);

        Assert.Equal("Running", status);
        Assert.Contains(calls, c => c.StartsWith($"config {FirewallServiceInstaller.ServiceName}", StringComparison.OrdinalIgnoreCase));
        Assert.Contains($"start {FirewallServiceInstaller.ServiceName}", calls);
    }

    [Fact]
    public async Task FirewallServiceInstaller_WhenSameExeIsStopPendingAndStartReturns1061_WaitsAndRetriesStart()
    {
        const string targetExe = @"C:\New\firewall-service\ProxyControl.Firewall.Service.exe";
        var calls = new List<string>();
        var responses = new Queue<(int ExitCode, string Output)>(new[]
        {
            (0, "STATE              : 3  STOP_PENDING"), // initial query
            (0, $"BINARY_PATH_NAME   : \"{targetExe}\" --enable-wfp\r\nSTART_TYPE         : 2   AUTO_START\r\nSERVICE_START_NAME : LocalSystem"), // qc
            (0, "STATE              : 3  STOP_PENDING"), // poll 1
            (0, "STATE              : 1  STOPPED"),      // poll 2
            (1061, "Service cannot accept control messages"), // start 1 -> 1061
            (0, ""),                                   // start 2 -> OK
            (0, "STATE              : 4  RUNNING")     // confirm running
        });
        var sc = new DelegateScRunner(args =>
        {
            calls.Add(args);
            return Task.FromResult(responses.Count > 0 ? responses.Dequeue() : (0, "STATE              : 4  RUNNING"));
        });

        string status = await FirewallServiceInstaller.EnsureRunningAsync(sc, targetExe, isAdmin: true, _ => true);

        Assert.Equal("Running", status);
        Assert.Equal(2, calls.Count(c => string.Equals(c, $"start {FirewallServiceInstaller.ServiceName}", StringComparison.OrdinalIgnoreCase)));
    }

    [Fact]
    public async Task NamedPipeIpcServer_StopAsync_CompletesPromptlyWhileWaitingForConnection()
    {
        string pipeName = $"ProxyControlNext.Test.14b.StopFast.{Guid.NewGuid():N}";
        using var server = new NamedPipeIpcServer(pipeName, (req, _) => Task.FromResult(IpcResponse.Ok(req.CorrelationId)));
        server.Start();
        await Task.Delay(50);

        var sw = System.Diagnostics.Stopwatch.StartNew();
        await server.StopAsync().WaitAsync(TimeSpan.FromSeconds(2));
        sw.Stop();

        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), $"StopAsync took too long: {sw.Elapsed}");
    }

    private sealed class DelegateScRunner : IScRunner
    {
        private readonly Func<string, Task<(int ExitCode, string Output)>> _handler;
        public DelegateScRunner(Func<string, Task<(int ExitCode, string Output)>> handler) => _handler = handler;
        public Task<(int ExitCode, string Output)> RunAsync(string args) => _handler(args);
    }

    [Fact]
    public void WfpFilterPlanCompiler_IcmpAndNcsi_SkipMissingBinariesSafely_AndEmitZeroFiltersInBlockAllOrDisabled()
    {
        var basePlan = new FirewallPlanDto
        {
            Generation = 1,
            PolicyId = "pol-14b-missing",
            ProtectionMode = FirewallMode.Normal,
            SvchostExePath = @"C:\Missing\svchost.exe",
            PingExePath = @"C:\Missing\PING.EXE",
            EnabledSystemExceptions = new List<SystemExceptionKind>
            {
                SystemExceptionKind.Icmp,
                SystemExceptionKind.Ncsi
            }
        };

        WfpCompiledPlan missingCompiled = WfpFilterPlanCompiler.Compile(basePlan, fileExists: _ => false);
        Assert.DoesNotContain(missingCompiled.Filters, f => f.Reason is "SystemExceptionIcmp" or "SystemExceptionNcsi");
        Assert.Contains(missingCompiled.Diagnostics, d => !d.IsError && d.Code == "IcmpPingAppSkippedInvalidPath");
        Assert.Contains(missingCompiled.Diagnostics, d => !d.IsError && d.Code == "NcsiServiceSkippedInvalidPath");

        foreach (FirewallMode inactiveMode in new[] { FirewallMode.BlockAll, FirewallMode.Disabled })
        {
            var modePlan = new FirewallPlanDto
            {
                Generation = 2,
                PolicyId = $"pol-14b-{inactiveMode}",
                ProtectionMode = inactiveMode,
                SvchostExePath = @"C:\Windows\System32\svchost.exe",
                PingExePath = @"C:\Windows\System32\PING.EXE",
                EnabledSystemExceptions = new List<SystemExceptionKind>
                {
                    SystemExceptionKind.Dns,
                    SystemExceptionKind.Dhcp,
                    SystemExceptionKind.Icmp,
                    SystemExceptionKind.Ncsi
                }
            };
            WfpCompiledPlan inactiveCompiled = WfpFilterPlanCompiler.Compile(modePlan, fileExists: _ => true);
            Assert.DoesNotContain(inactiveCompiled.Filters, f => f.Reason is "SystemExceptionIcmp" or "SystemExceptionNcsi");
            if (inactiveMode == FirewallMode.Disabled)
            {
                Assert.Empty(inactiveCompiled.Filters);
            }
        }
    }

    [Fact]
    public void DisabledMode_GlobalDefaultProxyReferencingMissingOrUnpinnedProfile_ResolvesToDirect()
    {
        var unpinnedSubProfile = new ProxyProfile(
            "p-sub",
            "SubNode",
            ProfileProtocol.VLess,
            "203.0.113.10",
            443,
            IsEnabled: true,
            Username: Guid.NewGuid().ToString(),
            Password: Guid.NewGuid().ToString(),
            SubscriptionId: "sub-1",
            IsPinned: false);

        var disabledWithBrokenDefault = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Disabled,
            ListMode = PolicyListMode.BlackList,
            DefaultProxyProfileId = "p-missing",
            GlobalDefaultRoute = new RouteDecision(RouteAction.Proxy, "p-missing"),
            Profiles = new[] { unpinnedSubProfile }
        };

        var evaluator = new PolicyEvaluator(disabledWithBrokenDefault);
        PolicyEvaluationResult evalRes = evaluator.Evaluate(new ConnectionQuery("chrome.exe", "example.com", NetworkZone.Internet));
        Assert.Equal(RouteAction.Direct, evalRes.Action);
        Assert.Equal("ProtectionModeDisabled", evalRes.ReasonCode);

        string sbJson = SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(
            new[] { unpinnedSubProfile },
            new SingBoxRuntimeOptions(TransportMode: TransportMode.ProxyOnly, LocalMixedPort: 10808),
            disabledWithBrokenDefault);
        Assert.Equal("direct", JsonNode.Parse(sbJson)!["route"]!["final"]!.GetValue<string>());

        string xrayJson = XrayConfigGenerator.GenerateMultiProfileTransportConfig(
            new[] { unpinnedSubProfile },
            new XrayRuntimeOptions(TransportMode: TransportMode.ProxyOnly, LocalSocksPort: 10808, LocalHttpPort: 10809),
            disabledWithBrokenDefault);
        JsonObject? finalXrayRule = JsonNode.Parse(xrayJson)!["routing"]!["rules"]!.AsArray().LastOrDefault()?.AsObject();
        Assert.NotNull(finalXrayRule);
        Assert.Equal("direct", finalXrayRule!["outboundTag"]!.GetValue<string>());
    }

    [Fact]
    public async Task FirewallModeSwitch_WhenApplyThrowsException_RollsBackUiAndCoordinatorDraft()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-14b-throw-rb-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var initialDoc = PolicyDocument.CreateEmpty() with { ProtectionMode = FirewallProtectionMode.Normal };
            string draftJson = JsonSerializer.Serialize(initialDoc, PolicyStore.JsonOptions);
            using var throwingCoordinator = new ThrowingApplyCoordinator(draftJson);
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(throwingCoordinator, settingsSvc, new FakeLifecycleOps14b(), skipStartupSideEffects: true);
            try
            {
                await vm.InitializeCoordinatorAsync();
                vm.SelectedFirewallMode = FirewallMode.Disabled;
                if (vm.LastFirewallSettingsApplyTask != null)
                {
                    await vm.LastFirewallSettingsApplyTask;
                }

                Assert.Equal(FirewallMode.Normal, vm.SelectedFirewallMode);
                Assert.Equal("Normal", vm.FirewallMonitorVm.SelectedProtectionMode);
                PolicyDocument persistedDraft = JsonSerializer.Deserialize<PolicyDocument>(throwingCoordinator.DraftJson, PolicyStore.JsonOptions)!;
                Assert.Equal(FirewallProtectionMode.Normal, persistedDraft.ProtectionMode);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    private sealed class ThrowingApplyCoordinator : INetworkCoordinator
    {
        public string DraftJson { get; private set; }
        public ThrowingApplyCoordinator(string initialDraftJson) => DraftJson = initialDraftJson;
        public event Action? PolicyChanged { add { } remove { } }
        public int LocalProxyPort { get; set; } = 8000;
        public int LocalDnsPort => 53;
        public RuleApplicationMode RuleApplicationMode { get; set; } = RuleApplicationMode.PendingRestart;
        public bool HasActivePolicy => true;
        public FirewallMode ActiveProtectionMode => FirewallMode.Normal;
        public int? GetActiveCoreSocksPort() => null;
        public string? GetActiveCoreAuthPassword() => null;
        public void Dispose() { }
        public Task<PolicyStateEnvelopeDto> InitializeAsync(CancellationToken cancellationToken = default) => Task.FromResult(GetState());
        public Task<PolicyStateEnvelopeDto> GetPolicyStateAsync(CancellationToken cancellationToken = default) => Task.FromResult(GetState());
        public Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicySaveRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            DraftJson = request.PolicyJson;
            return Task.FromResult(GetState());
        }
        public Task<PolicyApplyResponseDto> ApplyAndRestartAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
            => throw new InvalidOperationException("Simulated apply exception");
        public Task<PolicyApplyResponseDto> ApplyFirewallOnlyAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
            => throw new InvalidOperationException("Simulated apply exception");
        public CoordinatorSimulationResultDto EvaluateConnection(PolicySimulateRequestDto request) => new();
        public string EvaluateDomainAction(string domain) => "Direct";
        public Task<CoordinatorActionResultDto> ImportShareUriAsync(ImportUriRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto());
        public Task<CoordinatorActionResultDto> ImportSubscriptionAsync(ImportSubscriptionRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto());
        public Task<CoordinatorActionResultDto> AddAndFetchSubscriptionUrlAsync(AddSubscriptionUrlRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto());
        public Task<CoordinatorActionResultDto> RefreshAllSubscriptionsAsync(string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto());
        public Task<PolicyStateEnvelopeDto> StopProtectionAsync(ProtectionStopRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(GetState());
        public Task<NetworkServiceStatusDto> GetStatusAsync(string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new NetworkServiceStatusDto());
        public Task<IReadOnlyList<BlockedConnectionEventDto>> GetBlockedEventsAsync(CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<BlockedConnectionEventDto>>(Array.Empty<BlockedConnectionEventDto>());
        public Task<IReadOnlyList<CoreConnectionLogDto>> GetRecentCoreConnectionLogsAsync(long afterSequence = 0, DateTimeOffset? sinceUtc = null, CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<CoreConnectionLogDto>>(Array.Empty<CoreConnectionLogDto>());
        public Task RecordBlockedEventAsync(BlockedConnectionEventDto blockedEvent, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<HostsStatusDto?> GetHostsStatusAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> ApproveHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> SetHostsPolicyAsync(SetHostsPolicyRequestDto request, CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RestoreHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> TemporaryUnlockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RelockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        private PolicyStateEnvelopeDto GetState() => new() { ActivePolicyJson = DraftJson, DraftPolicyJson = DraftJson };
    }

    private static NamedPipeIpcServer CreateOkFirewallServer(string pipeName) =>
        new(pipeName, (req, _) =>
        {
            if (req.Command == IpcCommands.FirewallApplyPlan && !string.IsNullOrWhiteSpace(req.PayloadJson))
            {
                FirewallPlanDto? p = JsonSerializer.Deserialize<FirewallPlanDto>(req.PayloadJson!, IpcFraming.JsonOptions);
                return Task.FromResult(IpcResponse.Ok(req.CorrelationId, JsonSerializer.Serialize(new FirewallApplyResultDto
                {
                    Applied = true,
                    ActiveGeneration = p?.Generation ?? 0,
                    ActiveProtectionMode = p?.ProtectionMode ?? FirewallMode.Normal,
                    DryRunMode = true
                }, IpcFraming.JsonOptions)));
            }
            return Task.FromResult(IpcResponse.Ok(req.CorrelationId));
        });

    private static void TryDeleteDir(string dir)
    {
        try { if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private sealed class FakeLifecycleOps14b : ILifecycleSystemOperations
    {
        public bool IsAdministrator { get; set; } = true;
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
        public void ShutdownApplication() { }
        public bool RestartAsAdmin() => false;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default)
            => Task.FromResult("Running");
        public Task<int> UnregisterFirewallServiceAsync(CancellationToken cancellationToken = default) => Task.FromResult(0);
    }
}
