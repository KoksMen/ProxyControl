using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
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

public sealed class FirewallModalLanOnlyTests
{
    private sealed class FakeLifecycleOps : ILifecycleSystemOperations
    {
        public bool IsAdministrator => true;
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
        public bool RestartAsAdmin() => true;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default) => Task.FromResult("Running");
    }

    private static async Task RunWithModalHarnessAsync(Func<string, PolicyCoordinator, MainViewModel, SettingsService, Task> body)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-modal-lanonly-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"pcn-fw-modal-{Guid.NewGuid():N}";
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
            using var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient(pipeName, "Test", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            await coord.InitializeAsync();

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                await body(tempDir, coord, vm, settingsSvc);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            await fwServer.StopAsync();
            try
            {
                if (Directory.Exists(tempDir))
                {
                    Directory.Delete(tempDir, recursive: true);
                }
            }
            catch (IOException)
            {
                // Best-effort temp directory cleanup in test teardown.
            }
            catch (UnauthorizedAccessException)
            {
                // Best-effort temp directory cleanup in test teardown.
            }
        }
    }

    private static async Task<string> SendRawProxyRequestAsync(int proxyPort, string request)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, proxyPort);
        client.ReceiveTimeout = 5000;
        using NetworkStream stream = client.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes(request));

        using var ms = new MemoryStream();
        var buffer = new byte[4096];
        using var readCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            int read;
            while ((read = await stream.ReadAsync(buffer, readCts.Token)) > 0)
            {
                ms.Write(buffer, 0, read);
            }
        }
        catch (OperationCanceledException)
        {
            // Stop waiting once drain window elapses.
        }
        catch (IOException)
        {
            // Peer closed or reset connection after sending error response.
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }

    [Fact]
    public Task ModalLanOnly_SavesPolicyRuleWithLanOnlyTrue_WithoutNotesHack_AndPreservesAcrossConfigSync() =>
        RunWithModalHarnessAsync(async (_, coord, vm, settingsSvc) =>
        {
            vm.OpenRuleModalCommand.Execute(null);
            vm.ModalSaveAsFirewallOnly = true;
            vm.ModalProcessName = @"C:\Apps\lanapp.exe";
            vm.ModalHost = "*";
            vm.ModalFirewallAction = "LanOnly";

            await vm.SaveRuleFromModalAsync();

            var state = await ((INetworkCoordinator)coord).GetPolicyStateAsync();
            var doc = JsonSerializer.Deserialize<PolicyDocument>(
                state.ActivePolicyJson!,
                PolicyStore.JsonOptions)!;

            PolicyRule savedRule = Assert.Single(doc.FirewallRules!, r => r.RuleId.StartsWith("fw-", StringComparison.OrdinalIgnoreCase));
            Assert.Equal(RouteAction.Direct, savedRule.Decision.Action);
            Assert.True(savedRule.Decision.LanOnly, "Modal LanOnly must set Decision.LanOnly = true.");
            Assert.Null(savedRule.Notes);
            Assert.Equal(RuleScopeKind.App, savedRule.ScopeKind);
            Assert.Equal(@"C:\Apps\lanapp.exe", savedRule.ScopeId);

            Assert.True(vm.SaveSettingsCore());
            var persisted = Assert.Single(settingsSvc.Load().Config.FirewallRules, r => r.RuleId == savedRule.RuleId);
            Assert.True(persisted.LanOnly, "SavedFirewallRule.LanOnly must persist as true.");
            Assert.Null(persisted.Notes);

            // Re-syncing UI policy to coordinator (e.g. after editing unrelated UI rules or restart) must preserve LanOnly = true
            PolicyDocument rebuilt = vm.BuildPolicyDocumentFromUi(PolicyDocument.CreateEmpty(), settingsSvc.Load().Config, vm.Proxies.ToList());
            PolicyRule rebuiltRule = Assert.Single(rebuilt.FirewallRules!, r => r.RuleId == savedRule.RuleId);
            Assert.True(rebuiltRule.Decision.LanOnly, "BuildPolicyDocumentFromUi must preserve LanOnly = true from config.");
        });

    [Fact]
    public Task ReopeningLanOnlyRuleFromMonitor_PreselectsLanOnly_AndResetsOnNewModal() =>
        RunWithModalHarnessAsync(async (_, _, vm, _) =>
        {
            vm.OpenRuleModalCommand.Execute(null);
            vm.ModalSaveAsFirewallOnly = true;
            vm.ModalProcessName = @"C:\Apps\lanapp.exe";
            vm.ModalHost = "*";
            vm.ModalFirewallAction = "LanOnly";
            await vm.SaveRuleFromModalAsync();

            await vm.FirewallMonitorVm.LoadActiveRulesAsync();
            ActiveRuleItem activeRule = Assert.Single(vm.FirewallMonitorVm.ActiveRules, r => r.RuleId.StartsWith("fw-", StringComparison.OrdinalIgnoreCase));
            Assert.True(activeRule.LanOnly);
            Assert.Equal("LanOnly", activeRule.ActionDisplay);

            // Reopen from monitor active rules list
            vm.FirewallMonitorVm.EditRuleCommand.Execute(activeRule);

            Assert.True(vm.IsModalVisible);
            Assert.True(vm.ModalSaveAsFirewallOnly);
            Assert.Equal("LanOnly", vm.ModalFirewallAction);
            Assert.Equal(@"C:\Apps\lanapp.exe", vm.ModalProcessName);
            Assert.Equal("*", vm.ModalHost);

            // Opening a fresh new-rule modal must reset ModalFirewallAction back to Allow
            vm.OpenRuleModalCommand.Execute(null);
            Assert.Equal("Allow", vm.ModalFirewallAction);
            Assert.False(vm.ModalSaveAsFirewallOnly);

            // Reopen LanOnly rule and switch it to Allow -> clears LanOnly on save and next reopen
            vm.FirewallMonitorVm.EditRuleCommand.Execute(activeRule);
            Assert.Equal("LanOnly", vm.ModalFirewallAction);
            vm.ModalFirewallAction = "Allow";
            await vm.SaveRuleFromModalAsync();

            await vm.FirewallMonitorVm.LoadActiveRulesAsync();
            ActiveRuleItem updatedItem = Assert.Single(vm.FirewallMonitorVm.ActiveRules, r => r.RuleId == activeRule.RuleId);
            Assert.False(updatedItem.LanOnly);
            Assert.Equal("Allow", updatedItem.ActionDisplay);

            vm.FirewallMonitorVm.EditRuleCommand.Execute(updatedItem);
            Assert.Equal("Allow", vm.ModalFirewallAction);
        });

    [Fact]
    public Task ModalLanOnly_FromMonitorEvent_EndToEnd_BlocksInternetInPolicyAndLocalProxy_AndCompilesLanOnlyWfpFilters() =>
        RunWithModalHarnessAsync(async (tempDir, coord, vm, _) =>
        {
            // Open Monitor Preset Modal via ConfigureRuleCommand on a blocked Internet event (pre-filled with Destination = "1.1.1.1")
            await vm.FirewallMonitorVm.OpenPresetModalAsync(new FirewallMonitorEvent
            {
                ProcessName = @"C:\Apps\lanonly-client.exe",
                ProcessPath = @"C:\Apps\lanonly-client.exe",
                Destination = "1.1.1.1",
                Port = 443,
                Transport = MonitorTransport.Wfp,
                Decision = MonitorDecision.BlockedWfp
            });
            Assert.True(vm.FirewallMonitorVm.IsPresetModalVisible);
            Assert.True(vm.FirewallMonitorVm.PresetCreateFirewallRule);

            vm.FirewallMonitorVm.PresetFirewallAction = "LanOnly";
            vm.FirewallMonitorVm.PresetCreateProxyRule = false;
            await vm.FirewallMonitorVm.ConfirmPresetModalAsync();

            INetworkCoordinator iface = coord;

            // 1. Internet destination (both direct and via local proxy endpoint) must be blocked
            CoordinatorSimulationResultDto internetDirect = iface.EvaluateConnection(new PolicySimulateRequestDto
            {
                AppId = @"C:\Apps\lanonly-client.exe",
                Destination = "1.1.1.1",
                Zone = "Internet",
                ViaLocalProxyEndpoint = false
            });
            Assert.Equal("Block", internetDirect.Action);
            Assert.Equal("LanOnlyInternetBlocked", internetDirect.ReasonCode);
            Assert.True(internetDirect.IsLanOnly);

            // 2. Real TcpProxyService attached to coordinator must enforce 403 Forbidden for Internet traffic
            var trafficMonitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
            var localProxy = new TcpProxyService(trafficMonitor)
            {
                BindAddress = IPAddress.Loopback,
                LocalPort = 0,
                EnableSystemProxyManagement = false,
                AllowHeaderAppOverride = true
            };
            localProxy.AttachCoordinator(iface);
            localProxy.UpdateConfig(new AppConfig { LocalProxyPort = 0, IsSystemProxyEnabled = false }, new System.Collections.Generic.List<ProxyItem>());
            localProxy.Start();
            try
            {
                string proxyResp = await SendRawProxyRequestAsync(
                    localProxy.ListeningPort,
                    "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nX-ProxyControl-App: C:\\Apps\\lanonly-client.exe\r\n\r\n");
                Assert.Contains("403 Forbidden", proxyResp);
                Assert.Contains("LanOnlyInternetBlocked", proxyResp);
            }
            finally
            {
                localProxy.Stop();
            }

            // 3. LAN destination must be allowed Direct (host normalized to '*' for LanOnly rule)
            CoordinatorSimulationResultDto lanDirect = iface.EvaluateConnection(new PolicySimulateRequestDto
            {
                AppId = @"C:\Apps\lanonly-client.exe",
                Destination = "192.168.1.50",
                Zone = "Lan",
                ViaLocalProxyEndpoint = false
            });
            Assert.Equal("Direct", lanDirect.Action);
            Assert.True(lanDirect.IsLanOnly);

            // 4. WFP plan must map rule to FirewallNetworkZone.Lan with '*' and compile ONLY local subnet Allow filters
            var state = await iface.GetPolicyStateAsync();
            var activeDoc = JsonSerializer.Deserialize<PolicyDocument>(
                state.ActivePolicyJson!,
                PolicyStore.JsonOptions)!;

            PolicyRule activeRule = Assert.Single(
                activeDoc.FirewallRules!,
                r => string.Equals(r.ScopeId, @"C:\Apps\lanonly-client.exe", StringComparison.OrdinalIgnoreCase));
            Assert.Equal(DestinationMatchKind.Any, activeRule.MatchKind);
            Assert.Equal("*", activeRule.DestinationPattern);
            Assert.True(activeRule.Decision.LanOnly);

            FirewallPlanDto plan = PolicyCoordinator.CompileFirewallPlan(
                activeDoc,
                simulateFailure: false,
                activeCoreExePath: @"C:\app\cores\sing-box.exe");

            FirewallRuleEntryDto fwEntry = Assert.Single(
                plan.Rules,
                r => string.Equals(r.AppPathOrId, @"C:\Apps\lanonly-client.exe", StringComparison.OrdinalIgnoreCase));
            Assert.Equal(FirewallRuleAction.Allow, fwEntry.Action);
            Assert.Equal(FirewallNetworkZone.Lan, fwEntry.NetworkZone);

            WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);
            var appAllowFilters = compiled.Filters
                .Where(f => f.Action == FirewallRuleAction.Allow
                    && string.Equals(f.AppPath, @"C:\Apps\lanonly-client.exe", StringComparison.OrdinalIgnoreCase))
                .ToList();

            Assert.NotEmpty(appAllowFilters);
            Assert.All(appAllowFilters, f => Assert.False(string.IsNullOrWhiteSpace(f.RemoteAddress)));
            Assert.Contains(appAllowFilters, f => f.RemoteAddress == "192.168.0.0" && f.RemotePrefixLength == 16);
            Assert.Contains(appAllowFilters, f => f.RemoteAddress == "fc00::" && f.RemotePrefixLength == 7);
        });
}
