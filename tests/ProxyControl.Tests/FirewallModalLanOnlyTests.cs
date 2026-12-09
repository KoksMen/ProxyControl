using System;
using System.IO;
using System.Linq;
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
        public System.Windows.MessageBoxResult ShowExitPrompt(string message, string title) => System.Windows.MessageBoxResult.No;
        public void ShutdownApplication() { }
    }

    private static PolicyCoordinator CreateCoordinator(string tempDir) =>
        new(
            new PolicyStore(tempDir),
            new NamedPipeIpcClient($"pcn-test-unused-{Guid.NewGuid():N}", "Test", "4.0.0"),
            new InMemoryDiagnosticSink(),
            coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());

    [Fact]
    public async Task ModalLanOnly_SavesPolicyRuleWithLanOnlyTrue_AndPreservesAcrossConfigSync()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-modal-lanonly-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            using PolicyCoordinator coord = CreateCoordinator(tempDir);
            await coord.InitializeAsync();
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps(), skipStartupSideEffects: true);

            try
            {
                vm.OpenRuleModalCommand.Execute(null);
                vm.ModalSaveAsFirewallOnly = true;
                vm.ModalProcessName = @"C:\Apps\lanapp.exe";
                vm.ModalHost = "*";
                vm.ModalFirewallAction = "LanOnly";

                await vm.SaveRuleFromModalAsync();

                var state = await ((INetworkCoordinator)coord).GetPolicyStateAsync();
                var doc = System.Text.Json.JsonSerializer.Deserialize<PolicyDocument>(
                    state.ActivePolicyJson!,
                    PolicyStore.JsonOptions)!;

                PolicyRule savedRule = Assert.Single(doc.Rules, r => r.RuleId.StartsWith("fw-", StringComparison.OrdinalIgnoreCase));
                Assert.Equal(RouteAction.Direct, savedRule.Decision.Action);
                Assert.True(savedRule.Decision.LanOnly, "Modal LanOnly must set Decision.LanOnly = true.");
                Assert.Equal(RuleScopeKind.App, savedRule.ScopeKind);
                Assert.Equal(@"C:\Apps\lanapp.exe", savedRule.ScopeId);

                Assert.True(vm.SaveSettingsCore());
                var persisted = Assert.Single(settingsSvc.Load().Config.FirewallRules, r => r.RuleId == savedRule.RuleId);
                Assert.True(persisted.LanOnly, "SavedFirewallRule.LanOnly must persist as true.");

                // Re-syncing UI policy to coordinator (e.g. after editing unrelated UI rules or restart) must preserve LanOnly = true
                PolicyDocument rebuilt = vm.BuildPolicyDocumentFromUi(PolicyDocument.CreateEmpty(), settingsSvc.Load().Config, vm.Proxies.ToList());
                PolicyRule rebuiltRule = Assert.Single(rebuilt.Rules, r => r.RuleId == savedRule.RuleId);
                Assert.True(rebuiltRule.Decision.LanOnly, "BuildPolicyDocumentFromUi must preserve LanOnly = true from config.");
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task ReopeningLanOnlyRuleFromMonitor_PreselectsLanOnly_AndResetsOnNewModal()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-modal-edit-lanonly-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            using PolicyCoordinator coord = CreateCoordinator(tempDir);
            await coord.InitializeAsync();
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps(), skipStartupSideEffects: true);

            try
            {
                vm.OpenRuleModalCommand.Execute(null);
                vm.ModalSaveAsFirewallOnly = true;
                vm.ModalProcessName = @"C:\Apps\lanapp.exe";
                vm.ModalHost = "*";
                vm.ModalFirewallAction = "LanOnly";
                await vm.SaveRuleFromModalAsync();

                await vm.FirewallMonitorVm.LoadActiveRulesAsync();
                ActiveRuleItem activeRule = Assert.Single(vm.FirewallMonitorVm.ActiveRules, r => r.RuleId.StartsWith("fw-", StringComparison.OrdinalIgnoreCase));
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
                Assert.Equal("Allow", updatedItem.ActionDisplay);

                vm.FirewallMonitorVm.EditRuleCommand.Execute(updatedItem);
                Assert.Equal("Allow", vm.ModalFirewallAction);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task ModalLanOnly_EndToEnd_BlocksInternetInPolicyAndLocalProxy_AndCompilesLanOnlyWfpFilters()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-modal-e2e-lanonly-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            using PolicyCoordinator coord = CreateCoordinator(tempDir);
            await coord.InitializeAsync();
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps(), skipStartupSideEffects: true);

            try
            {
                // Open modal via FirewallMonitor AddFirewallRuleCommand (real UI entry point)
                vm.FirewallMonitorVm.AddFirewallRuleCommand.Execute(null);
                Assert.True(vm.IsModalVisible);
                Assert.True(vm.ModalSaveAsFirewallOnly);

                vm.ModalProcessName = @"C:\Apps\lanonly-client.exe";
                vm.ModalHost = "*";
                vm.ModalFirewallAction = "LanOnly";

                await vm.SaveRuleFromModalAsync();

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

                CoordinatorSimulationResultDto internetViaLocalProxy = iface.EvaluateConnection(new PolicySimulateRequestDto
                {
                    AppId = @"C:\Apps\lanonly-client.exe",
                    Destination = "example.com",
                    Zone = "Internet",
                    ViaLocalProxyEndpoint = true
                });
                Assert.Equal("Block", internetViaLocalProxy.Action);
                Assert.Equal("LanOnlyInternetBlocked", internetViaLocalProxy.ReasonCode);
                Assert.True(internetViaLocalProxy.IsLanOnly);

                // 2. LAN destination must be allowed Direct
                CoordinatorSimulationResultDto lanDirect = iface.EvaluateConnection(new PolicySimulateRequestDto
                {
                    AppId = @"C:\Apps\lanonly-client.exe",
                    Destination = "192.168.1.50",
                    Zone = "Lan",
                    ViaLocalProxyEndpoint = false
                });
                Assert.Equal("Direct", lanDirect.Action);
                Assert.True(lanDirect.IsLanOnly);

                // 3. WFP plan must map rule to FirewallNetworkZone.Lan and compile ONLY local subnet Allow filters
                var state = await iface.GetPolicyStateAsync();
                var activeDoc = System.Text.Json.JsonSerializer.Deserialize<PolicyDocument>(
                    state.ActivePolicyJson!,
                    PolicyStore.JsonOptions)!;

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
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }
}
