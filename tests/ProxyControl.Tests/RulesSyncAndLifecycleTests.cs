using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using ProxyControl.Contracts;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class RulesSyncAndLifecycleTests
{
    [Fact]
    public void BuildPolicyDocumentFromUi_MapsExactVsWildcard_UsesStableRuleId_PreservesGroupAndMigratedRules_AndExportsSchedule()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-sync-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new StubNetworkCoordinator(PolicyDocument.CreateEmpty());
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleSystemOperations(), skipStartupSideEffects: true);

            try
            {
                var expiry = new DateTimeOffset(2027, 1, 15, 12, 0, 0, TimeSpan.Zero);
                var baseDoc = PolicyDocument.CreateEmpty() with
                {
                    Generation = 1,
                    Profiles = new[] { new ProxyProfile("p1", "Main", ProfileProtocol.Socks5, "127.0.0.1", 1080) },
                    Rules = new[]
                    {
                        new PolicyRule("grp-rule-1", RuleScopeKind.Group, "grp-browsers", DestinationMatchKind.ExactDomain, "corp.internal", new RouteDecision(RouteAction.Direct)),
                        new PolicyRule("legacy-rule-1", RuleScopeKind.App, "legacy.exe", DestinationMatchKind.ExactDomain, "legacy.example", new RouteDecision(RouteAction.Proxy, "p1")),
                        new PolicyRule("fw-rule-1", RuleScopeKind.App, @"C:\Apps\tool.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct)),
                        new PolicyRule("ui-BlackList-1-stale", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "stale.example", new RouteDecision(RouteAction.Block))
                    }
                };

                var ruleA = new TrafficRule
                {
                    Id = "rule-stable-a",
                    IsEnabled = true,
                    Action = RuleAction.Direct,
                    TargetApps = new List<string> { "chrome.exe" },
                    TargetHosts = new List<string> { "api.example.com", "*.cdn.example.com" },
                    IsScheduleEnabled = true,
                    ScheduleStart = TimeSpan.FromHours(9),
                    ScheduleEnd = TimeSpan.FromHours(18),
                    ScheduleDays = new[] { DayOfWeek.Monday, DayOfWeek.Friday },
                    ExpiresAt = expiry
                };
                var ruleB = new TrafficRule
                {
                    Id = "rule-stable-b",
                    IsEnabled = true,
                    Action = RuleAction.Block,
                    TargetApps = new List<string> { "*" },
                    TargetHosts = new List<string> { "direct.org" }
                };

                var config1 = new AppConfig
                {
                    CurrentMode = RuleMode.BlackList,
                    BlackListRules = new List<TrafficRule> { ruleA, ruleB }
                };
                var config2 = new AppConfig
                {
                    CurrentMode = RuleMode.BlackList,
                    BlackListRules = new List<TrafficRule> { ruleB, ruleA }
                };

                PolicyDocument doc1 = vm.BuildPolicyDocumentFromUi(baseDoc, config1, new List<ProxyItem>());
                PolicyDocument doc2 = vm.BuildPolicyDocumentFromUi(baseDoc, config2, new List<ProxyItem>());

                PolicyRule apiRule1 = Assert.Single(doc1.ProxyRules!, r => r.DestinationPattern == "api.example.com");
                PolicyRule wildcardRule1 = Assert.Single(doc1.ProxyRules!, r => r.DestinationPattern == "*.cdn.example.com");
                PolicyRule directOrgRule1 = Assert.Single(doc1.ProxyRules!, r => r.DestinationPattern == "direct.org");
                PolicyRule directOrgRule2 = Assert.Single(doc2.ProxyRules!, r => r.DestinationPattern == "direct.org");

                // ExactDomain vs WildcardDomain
                Assert.Equal(DestinationMatchKind.ExactDomain, apiRule1.MatchKind);
                Assert.Equal(DestinationMatchKind.WildcardDomain, wildcardRule1.MatchKind);
                Assert.Equal(DestinationMatchKind.ExactDomain, directOrgRule1.MatchKind);

                // Stable RuleId independent of list position
                Assert.Contains("rule-stable-b", directOrgRule1.RuleId, StringComparison.OrdinalIgnoreCase);
                Assert.Equal(directOrgRule1.RuleId, directOrgRule2.RuleId);
                Assert.Contains("rule-stable-a", apiRule1.RuleId, StringComparison.OrdinalIgnoreCase);

                // Schedule fields exported to PolicyRule
                Assert.True(apiRule1.IsScheduleEnabled);
                Assert.Equal(TimeSpan.FromHours(9), apiRule1.ScheduleStart);
                Assert.Equal(TimeSpan.FromHours(18), apiRule1.ScheduleEnd);
                Assert.Equal(new[] { DayOfWeek.Monday, DayOfWeek.Friday }, apiRule1.ScheduleDays);
                Assert.Equal(expiry, apiRule1.ExpiresAtUtc);

                // Group, migrated, and firewall rules preserved; stale ui-* replaced
                Assert.Contains(doc1.ProxyRules!, r => r.RuleId == "grp-rule-1");
                Assert.Contains(doc1.ProxyRules!, r => r.RuleId == "legacy-rule-1");
                Assert.Contains(doc1.FirewallRules!, r => r.RuleId == "fw-rule-1");
                Assert.DoesNotContain(doc1.ProxyRules!, r => r.RuleId == "ui-BlackList-1-stale");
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
    public void LoadPreset_CopiesIdAndScheduleAndExpiresAt_WarnsAndSwitchesModeOnMismatch()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-preset-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new StubNetworkCoordinator(PolicyDocument.CreateEmpty());
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleSystemOperations(), skipStartupSideEffects: true);

            try
            {
                Assert.True(vm.IsBlackListMode);
                var expiry = new DateTimeOffset(2027, 3, 1, 0, 0, 0, TimeSpan.Zero);
                var presetRule = new TrafficRule
                {
                    Id = "preset-rule-42",
                    IsEnabled = true,
                    Action = RuleAction.Proxy,
                    GroupName = "Work",
                    TargetApps = new List<string> { "code.exe" },
                    TargetHosts = new List<string> { "github.com" },
                    IsScheduleEnabled = true,
                    ScheduleStart = TimeSpan.FromHours(8),
                    ScheduleEnd = TimeSpan.FromHours(20),
                    ScheduleDays = new[] { DayOfWeek.Tuesday },
                    ExpiresAt = expiry
                };

                var preset = new RulePreset
                {
                    Name = "Work Whitelist",
                    Mode = RuleMode.WhiteList,
                    Rules = new List<TrafficRule> { presetRule }
                };
                vm.Presets.Add(preset);
                vm.SelectedPreset = preset;

                vm.LoadPresetCommand.Execute(null);

                Assert.True(vm.IsConfirmModalVisible);
                Assert.Contains("Whitelist", vm.ConfirmMessage, StringComparison.OrdinalIgnoreCase);
                Assert.Contains("Blacklist", vm.ConfirmMessage, StringComparison.OrdinalIgnoreCase);

                vm.ConfirmActionCommand.Execute(null);

                Assert.False(vm.IsBlackListMode);
                TrafficRule loaded = Assert.Single(vm.RulesList);
                Assert.Equal("preset-rule-42", loaded.Id);
                Assert.True(loaded.IsScheduleEnabled);
                Assert.Equal(expiry, loaded.ExpiresAt);
                Assert.Equal(TimeSpan.FromHours(8), loaded.ScheduleStart);
                Assert.Equal(TimeSpan.FromHours(20), loaded.ScheduleEnd);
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
    public async Task ExitApplicationAsync_WithRemoveWfpChoice_PassesFullCleanupFalse_AndPreservesPolicyStoreOnDisk()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-exit-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = "pcn-exit-fw-" + Guid.NewGuid().ToString("N");
        using var fwServer = new NamedPipeIpcServer(
            pipeName,
            (req, _) => Task.FromResult(IpcResponse.Ok(req.CorrelationId)));
        fwServer.Start();
        try
        {
            var store = new PolicyStore(tempDir);
            var fwClient = new NamedPipeIpcClient(pipeName, "Test", "4.0.0");
            using var coordinator = new PolicyCoordinator(store, fwClient, new ProxyControl.Diagnostics.InMemoryDiagnosticSink(), coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());

            var seeded = PolicyDocument.CreateEmpty() with
            {
                ProtectionMode = FirewallProtectionMode.AllowOutgoing,
                Profiles = new[] { new ProxyProfile("p1", "MainHttp", ProfileProtocol.Http, "127.0.0.1", 8888) },
                Groups = new[] { new PolicyGroup("g1", "Browsers") },
                Rules = new[] { new PolicyRule("r1", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Direct)) }
            };
            await coordinator.SaveDraftAsync(seeded, "seed-save", CancellationToken.None);
            var (ok, _, err, _) = await coordinator.ApplyAndRestartAsync("seed-apply", simulateFirewallFailure: false, CancellationToken.None);
            Assert.True(ok, err);

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var lifecycleOps = new FakeLifecycleSystemOperations
            {
                WfpExitPromptResult = new ExitWfpPromptResult(ExitWfpChoice.DisableWfpAndExit)
            };
            var vm = new MainViewModel(coordinator, settingsSvc, lifecycleOps, skipStartupSideEffects: true);
            vm.AskWfpOnExit = true;

            try
            {
                await vm.ExitApplicationAsync();
            }
            finally
            {
                vm.Cleanup();
            }

            // Profiles, groups, and rules MUST remain intact on disk
            var reloaded = store.LoadEffective();
            Assert.False(reloaded.IsFirstRun);
            Assert.Single(reloaded.Policy.Profiles);
            Assert.Single(reloaded.Policy.Groups);
            Assert.Single(reloaded.Policy.ProxyRules!);
            Assert.Equal(1, lifecycleOps.RestoreProxyCalls);
            Assert.Equal(1, lifecycleOps.ShutdownCalls);
        }
        finally
        {
            await fwServer.StopAsync();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void KeepWfpOnExit_And_AskWfpOnExit_PersistAcrossSettingsReload()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-exit-settings-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string settingsPath = Path.Combine(tempDir, "settings.json");
        try
        {
            var coord1 = new StubNetworkCoordinator(PolicyDocument.CreateEmpty());
            var vm1 = new MainViewModel(coord1, new SettingsService(settingsPath), new FakeLifecycleSystemOperations(), skipStartupSideEffects: true);
            try
            {
                vm1.KeepWfpOnExit = true;
                vm1.AskWfpOnExit = false;
                Assert.True(vm1.SaveSettingsCore());
            }
            finally
            {
                vm1.Cleanup();
            }

            var coord2 = new StubNetworkCoordinator(PolicyDocument.CreateEmpty());
            var vm2 = new MainViewModel(coord2, new SettingsService(settingsPath), new FakeLifecycleSystemOperations(), skipStartupSideEffects: true);
            try
            {
                Assert.True(vm2.KeepWfpOnExit);
                Assert.False(vm2.AskWfpOnExit);
            }
            finally
            {
                vm2.Cleanup();
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task FullFirewallCleanupAsync_RequiresConfirmation_AndPerformsFullRollback()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-fullcleanup-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new StubNetworkCoordinator(PolicyDocument.CreateEmpty());
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var lifecycleOps = new FakeLifecycleSystemOperations { IsAdministrator = true };
            var vm = new MainViewModel(coord, settingsSvc, lifecycleOps, skipStartupSideEffects: true);

            try
            {
                await vm.FullFirewallCleanupAsync();

                // Must ask confirmation first before stopping anything
                Assert.True(vm.IsConfirmModalVisible);
                Assert.Empty(coord.StopCalls);

                vm.ConfirmActionCommand.Execute(null);
                await Task.Delay(100);

                ProtectionStopRequestDto stopCall = Assert.Single(coord.StopCalls);
                Assert.False(stopCall.KeepWfpPolicy);
                Assert.True(stopCall.FullCleanup);
                Assert.Equal(1, coord.RestoreHostsCalls);
                Assert.True(lifecycleOps.RestoreProxyCalls >= 1);
                Assert.True(lifecycleOps.RestoreDnsCalls >= 1);
                Assert.True(lifecycleOps.DisableSafetyNetCalls >= 1);
                Assert.True(lifecycleOps.StopOrphanedCalls >= 1);
                Assert.Equal(1, lifecycleOps.RemoveTunAdaptersCalls);
                Assert.Equal(1, lifecycleOps.CleanupFirewallServiceCalls);
                Assert.Equal(0, lifecycleOps.RestoreHostsFallbackCalls);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    [Fact]
    public async Task FullFirewallCleanupAsync_FallsBackToOfflineHostsRestore_WhenIpcUnavailable()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-fullcleanup-offline-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new StubNetworkCoordinator(PolicyDocument.CreateEmpty()) { ReturnNullOnRestoreHosts = true };
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var lifecycleOps = new FakeLifecycleSystemOperations { IsAdministrator = true };
            var vm = new MainViewModel(coord, settingsSvc, lifecycleOps, skipStartupSideEffects: true);

            try
            {
                await vm.ExecuteFullFirewallCleanupAsync();
                Assert.Equal(1, lifecycleOps.RestoreHostsFallbackCalls);
                Assert.Equal(1, lifecycleOps.CleanupFirewallServiceCalls);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    private static void CleanupTempDir(string dir)
    {
        try { Directory.Delete(dir, recursive: true); }
        catch (IOException) { /* best-effort temp cleanup */ }
        catch (UnauthorizedAccessException) { /* best-effort temp cleanup */ }
    }

    [Fact]
    public async Task ApplyFirewallSettingsAsync_WritesEnabledSystemExceptionsKey()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-sysexc-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new StubNetworkCoordinator(PolicyDocument.CreateEmpty());
            var vm = new MainViewModel(coord, new SettingsService(Path.Combine(tempDir, "settings.json")), new FakeLifecycleSystemOperations(), skipStartupSideEffects: true);

            try
            {
                vm.AllowSystemDhcp = true;
                vm.AllowSystemDns = false;
                await vm.ApplyFirewallSettingsAsync();

                Assert.NotNull(coord.CurrentDoc.EnabledSystemExceptions);
                Assert.Contains(FirewallSystemException.Dhcp, coord.CurrentDoc.EnabledSystemExceptions!);
                Assert.DoesNotContain(FirewallSystemException.Dns, coord.CurrentDoc.EnabledSystemExceptions!);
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
    public async Task SaveFirewallOnlyRuleFromModalAsync_UsesApplyFirewallOnly_ForNonProxyRules()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-modal-fwonly-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new StubNetworkCoordinator(PolicyDocument.CreateEmpty());
            var vm = new MainViewModel(coord, new SettingsService(Path.Combine(tempDir, "settings.json")), new FakeLifecycleSystemOperations(), skipStartupSideEffects: true);

            try
            {
                await vm.SaveFirewallOnlyRuleFromModalAsync(null, "notepad.exe", "1.1.1.1", RuleAction.Direct, null);
                await vm.SaveFirewallOnlyRuleFromModalAsync(null, "notepad.exe", "evil.example", RuleAction.Block, null);

                Assert.Equal(2, coord.ApplyFirewallOnlyCalls);
                Assert.Equal(0, coord.ApplyAndRestartCalls);

                await vm.SaveFirewallOnlyRuleFromModalAsync(null, "notepad.exe", "proxy.example", RuleAction.Proxy, "p1");
                Assert.Equal(1, coord.ApplyAndRestartCalls);

                // FireWall-only rules in TunOnly or Mixed apply immediately via ApplyFirewallOnlyAsync without blocking on a core restart.
                await coord.SaveDraftAsync(new PolicySaveRequestDto
                {
                    PolicyJson = JsonSerializer.Serialize(PolicyDocument.CreateEmpty() with
                    {
                        GlobalTransportMode = TransportMode.TunOnly,
                        ProtectionMode = FirewallProtectionMode.Normal
                    }, PolicyStore.JsonOptions)
                });
                int prevFwOnlyCalls = coord.ApplyFirewallOnlyCalls;
                int prevRestartCalls = coord.ApplyAndRestartCalls;
                await vm.SaveFirewallOnlyRuleFromModalAsync(null, @"C:\Apps\Telegram.exe", "*", RuleAction.Direct, null);
                Assert.Equal(prevFwOnlyCalls + 1, coord.ApplyFirewallOnlyCalls);
                Assert.Equal(prevRestartCalls, coord.ApplyAndRestartCalls);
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
    public void App_HandleDispatcherUnhandledException_ReturnsHandled_AndSanitizesMessage()
    {
        string? shown = null;
        var ex = new InvalidOperationException("Error connecting to https://user:secretpass@example.com/sub/secret-token");
        bool handled = App.HandleDispatcherUnhandledException(ex, msg => shown = msg);

        Assert.True(handled);
        Assert.NotNull(shown);
        Assert.DoesNotContain("secretpass", shown!, StringComparison.Ordinal);
        Assert.DoesNotContain("secret-token", shown!, StringComparison.Ordinal);
    }

    private sealed class FakeLifecycleSystemOperations : ILifecycleSystemOperations
    {
        public bool IsAdministrator { get; set; } = true;
        public int CleanupFirewallServiceCalls { get; private set; }
        public int RemoveTunAdaptersCalls { get; private set; }
        public int RestoreHostsFallbackCalls { get; private set; }
        public int RestoreProxyCalls { get; private set; }
        public int RestoreDnsCalls { get; private set; }
        public int FlushDnsCalls { get; private set; }
        public int DisableSafetyNetCalls { get; private set; }
        public int StopOrphanedCalls { get; private set; }
        public int ShutdownCalls { get; private set; }
        public ExitWfpPromptResult WfpExitPromptResult { get; set; } = new(ExitWfpChoice.DisableWfpAndExit);
        public bool WfpCleanupFailureProceedResult { get; set; }

        public void DisableSafetyNet() => DisableSafetyNetCalls++;
        public void RestoreSystemProxy() => RestoreProxyCalls++;
        public void RestoreSystemDnsIfManagedByProxyControl() => RestoreDnsCalls++;
        public void FlushSystemDnsCache() => FlushDnsCalls++;
        public void StopOrphanedManagedProcesses() => StopOrphanedCalls++;

        public Task CleanupFirewallServiceAndWfpAsync()
        {
            CleanupFirewallServiceCalls++;
            return Task.CompletedTask;
        }

        public Task RemoveTunAdaptersAsync()
        {
            RemoveTunAdaptersCalls++;
            return Task.CompletedTask;
        }

        public bool RestoreHostsBaselineFallback()
        {
            RestoreHostsFallbackCalls++;
            return true;
        }

        public Task<ExitWfpPromptResult> ShowWfpExitPromptAsync(CancellationToken cancellationToken = default) => Task.FromResult(WfpExitPromptResult);
        public Task<bool> ShowWfpCleanupFailurePromptAsync(string sanitizedError, CancellationToken cancellationToken = default) => Task.FromResult(WfpCleanupFailureProceedResult);
        public void ShutdownApplication() => ShutdownCalls++;
        public bool RestartAsAdmin() => true;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default) => Task.FromResult("Running");
    }

    private sealed class StubNetworkCoordinator : INetworkCoordinator
    {
        public PolicyDocument CurrentDoc { get; private set; }
        public PolicyDocument? ActiveDocOverride { get; set; }
        public List<ProtectionStopRequestDto> StopCalls { get; } = new();
        public int ApplyAndRestartCalls { get; private set; }
        public int ApplyFirewallOnlyCalls { get; private set; }
        public int RestoreHostsCalls { get; private set; }
        public bool ReturnNullOnRestoreHosts { get; set; }
        public Func<AddSubscriptionUrlRequestDto, CoordinatorActionResultDto>? OnAddAndFetch { get; set; }

        public StubNetworkCoordinator(PolicyDocument initial) => CurrentDoc = initial;

        public event Action? PolicyChanged { add { } remove { } }
        public int LocalProxyPort { get; set; } = 8000;
        public int LocalDnsPort => 53;
        public RuleApplicationMode RuleApplicationMode { get; set; } = RuleApplicationMode.PendingRestart;
        public bool HasActivePolicy => true;
        public FirewallMode ActiveProtectionMode => FirewallMode.Normal;
        public string? GetActiveCoreAuthPassword() => null;

        private PolicyStateEnvelopeDto BuildEnvelope()
        {
            PolicyDocument activeDoc = ActiveDocOverride ?? CurrentDoc;
            return new()
            {
                ActivePolicyJson = JsonSerializer.Serialize(activeDoc, PolicyStore.JsonOptions),
                DraftPolicyJson = JsonSerializer.Serialize(CurrentDoc, PolicyStore.JsonOptions),
                ActiveGeneration = activeDoc.Generation,
                RuleApplicationMode = RuleApplicationMode,
                LocalProxyPort = LocalProxyPort
            };
        }

        public Task<PolicyStateEnvelopeDto> InitializeAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(BuildEnvelope());

        public Task<PolicyStateEnvelopeDto> GetPolicyStateAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(BuildEnvelope());

        public Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicySaveRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            CurrentDoc = JsonSerializer.Deserialize<PolicyDocument>(request.PolicyJson, PolicyStore.JsonOptions)!;
            return Task.FromResult(BuildEnvelope());
        }

        public Task<PolicyApplyResponseDto> ApplyAndRestartAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            ApplyAndRestartCalls++;
            return Task.FromResult(new PolicyApplyResponseDto { Success = true, State = BuildEnvelope() });
        }

        public Task<PolicyApplyResponseDto> ApplyFirewallOnlyAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            ApplyFirewallOnlyCalls++;
            return Task.FromResult(new PolicyApplyResponseDto { Success = true, State = BuildEnvelope() });
        }

        public CoordinatorSimulationResultDto EvaluateConnection(PolicySimulateRequestDto request) => new() { Action = "Block" };
        public string EvaluateDomainAction(string domain) => "Direct";
        public Task<CoordinatorActionResultDto> ImportShareUriAsync(ImportUriRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<CoordinatorActionResultDto> ImportSubscriptionAsync(ImportSubscriptionRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<CoordinatorActionResultDto> AddAndFetchSubscriptionUrlAsync(AddSubscriptionUrlRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) =>
            Task.FromResult(OnAddAndFetch != null
                ? OnAddAndFetch(request)
                : new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });
        public Task<CoordinatorActionResultDto> RefreshAllSubscriptionsAsync(string? correlationId = null, CancellationToken cancellationToken = default) => throw new NotImplementedException();

        public Task<PolicyStateEnvelopeDto> StopProtectionAsync(ProtectionStopRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            StopCalls.Add(request);
            return Task.FromResult(BuildEnvelope());
        }

        public Task<NetworkServiceStatusDto> GetStatusAsync(string? correlationId = null, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<IReadOnlyList<BlockedConnectionEventDto>> GetBlockedEventsAsync(CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<BlockedConnectionEventDto>>(Array.Empty<BlockedConnectionEventDto>());
        public Task<IReadOnlyList<CoreConnectionLogDto>> GetRecentCoreConnectionLogsAsync(long afterSequence = 0, DateTimeOffset? sinceUtc = null, CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<CoreConnectionLogDto>>(Array.Empty<CoreConnectionLogDto>());
        public Task RecordBlockedEventAsync(BlockedConnectionEventDto blockedEvent, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public int? GetActiveCoreSocksPort() => null;
        public Task<HostsStatusDto?> GetHostsStatusAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> ApproveHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> SetHostsPolicyAsync(SetHostsPolicyRequestDto request, CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);

        public Task<HostsStatusDto?> RestoreHostsBaselineAsync(CancellationToken cancellationToken = default)
        {
            RestoreHostsCalls++;
            return Task.FromResult<HostsStatusDto?>(ReturnNullOnRestoreHosts ? null : new HostsStatusDto());
        }

        public Task<HostsStatusDto?> TemporaryUnlockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RelockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);

        public void Dispose() { }
    }

    [Fact]
    public async Task MainViewModel_TogglePinServerAsync_Unpinning_SyncsUiRules_ClearsDefaultProxy_And_UpdatesFastRuleIndex()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-unpin-ui-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var sub = new SubscriptionSource("sub-1", "Provider", "https://a.example.com/sub/tok1", LastSuccessfulUpdateUtc: DateTimeOffset.UtcNow);
            var pinnedProfile = new ProxyProfile("p1", "Server-1", ProfileProtocol.VLess, "1.1.1.1", 443, true, SubscriptionId: "sub-1", IsPinned: true);
            var policyRule = new PolicyRule("ui-BlackList-r1", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "blocked-on-unpin.example", new RouteDecision(RouteAction.Proxy, "p1"));
            var coord = new StubNetworkCoordinator(PolicyDocument.CreateEmpty() with
            {
                Profiles = new[] { pinnedProfile },
                Subscriptions = new[] { sub },
                Rules = new[] { policyRule },
                DefaultProxyProfileId = "p1"
            });

            var uiRule = new TrafficRule
            {
                Id = "r1",
                IsEnabled = true,
                Action = RuleAction.Proxy,
                ProxyId = "p1",
                TargetApps = new List<string> { "chrome.exe" },
                TargetHosts = new List<string> { "blocked-on-unpin.example" }
            };
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            settingsSvc.Save(new AppSettings
            {
                Config = new AppConfig
                {
                    CurrentMode = RuleMode.BlackList,
                    DefaultProxyProfileId = "p1",
                    BlackListRules = new List<TrafficRule> { uiRule }
                }
            });
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleSystemOperations(), skipStartupSideEffects: true);
            try
            {
                await vm.SubscriptionsVm.ReloadAsync();
                vm.SyncSubscriptionsToProxies();

                ProxyItem subGroup = Assert.Single(vm.Proxies, p => p.IsSubscription);
                ProxyItem serverItem = Assert.Single(subGroup.SubscriptionServers);
                Assert.True(serverItem.IsPinned);
                vm.SelectedBlackListMainProxy = serverItem;

                await vm.TogglePinServerAsync(serverItem);

                Assert.False(serverItem.IsPinned);
                TrafficRule updatedUiRule = Assert.Single(vm.RulesList, r => r.Id == "r1");
                Assert.Equal(RuleAction.Block, updatedUiRule.Action);
                Assert.Null(updatedUiRule.ProxyId);
                Assert.Null(vm.SelectedBlackListMainProxy);
                Assert.True(vm.TryMatchFastRule("chrome.exe", "blocked-on-unpin.example", out TrafficRule? matched));
                Assert.NotNull(matched);
                Assert.Equal(RuleAction.Block, matched!.Action);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            try
            {
                if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task MainViewModel_CheckSelectedSubscriptionAsync_ShowsErrorOnFailure_And_UsesUpdatedServerCountOnSuccess()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-sub-check-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var sub = new SubscriptionSource("sub-1", "Provider", "https://a.example.com/sub/tok1", LastSuccessfulUpdateUtc: DateTimeOffset.UtcNow);
            var p1 = new ProxyProfile("p1", "S1", ProfileProtocol.VLess, "1.1.1.1", 443, true, SubscriptionId: "sub-1");
            var p2 = new ProxyProfile("p2", "S2", ProfileProtocol.VLess, "2.2.2.2", 443, true, SubscriptionId: "sub-1");

            var docInitial = PolicyDocument.CreateEmpty() with
            {
                Profiles = new[] { p1 },
                Subscriptions = new[] { sub }
            };
            var docUpdated = PolicyDocument.CreateEmpty() with
            {
                Profiles = new[] { p1, p2 },
                Subscriptions = new[] { sub }
            };

            var coord = new StubNetworkCoordinator(docInitial);
            coord.OnAddAndFetch = _ => new CoordinatorActionResultDto { Success = false, ErrorMessage = "HTTP 502" };

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleSystemOperations(), skipStartupSideEffects: true);
            try
            {
                await vm.SubscriptionsVm.ReloadAsync();
                vm.SyncSubscriptionsToProxies();
                ProxyItem subProxy = Assert.Single(vm.Proxies, p => p.IsSubscription);

                // Failure must set Error status
                await vm.CheckSelectedSubscriptionAsync(subProxy);
                Assert.Equal("Error", vm.ProxyCheckStatus);

                // Success must read Servers.Count from updated group (2, not stale 1)
                string updatedJson = JsonSerializer.Serialize(docUpdated, PolicyStore.JsonOptions);
                coord.OnAddAndFetch = _ => new CoordinatorActionResultDto
                {
                    Success = true,
                    State = new PolicyStateEnvelopeDto
                    {
                        DraftPolicyJson = updatedJson,
                        ActivePolicyJson = updatedJson
                    }
                };
                await vm.CheckSelectedSubscriptionAsync(subProxy);
                Assert.Equal("Online", vm.ProxyCheckStatus);
                Assert.Contains("2", vm.ProxyCheckDetails);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            try
            {
                if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task MainViewModel_AllowFirewallEssentialsAsync_AllowsBothExistingCores_AndKeepsIpUpstreamNarrowInAutoPlan()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-essentials-ui-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string proxyControlExe = Path.Combine(tempDir, "ProxyControl.exe");
            string singBoxExe = Path.Combine(tempDir, "sing-box.exe");
            string xrayExe = Path.Combine(tempDir, "xray.exe");
            File.WriteAllText(proxyControlExe, string.Empty);
            File.WriteAllText(singBoxExe, string.Empty);
            File.WriteAllText(xrayExe, string.Empty);

            var ipProfile = new ProxyProfile("p-ip", "IpServer", ProfileProtocol.VLess, "203.0.113.10", 443, IsEnabled: true);
            var staleDoc = PolicyDocument.CreateEmpty() with
            {
                ProtectionMode = FirewallProtectionMode.Normal,
                ActiveCore = CoreEngineKind.SingBox,
                Profiles = new[] { ipProfile },
                Rules = new[]
                {
                    new PolicyRule("essential-sing-box", RuleScopeKind.App, @"C:\stale\sing-box.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct)),
                    new PolicyRule("essential-xray", RuleScopeKind.App, @"C:\stale\xray.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct))
                }
            };

            var coord = new StubNetworkCoordinator(staleDoc);
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            settingsSvc.Save(new AppSettings
            {
                Config = new AppConfig
                {
                    FirewallRules = new List<SavedFirewallRule>
                    {
                        new() { RuleId = "essential-sing-box", ScopeKind = "App", ScopeId = @"C:\stale\sing-box.exe", MatchKind = "Any", DestinationPattern = "*", Action = "Direct", IsEnabled = true },
                        new() { RuleId = "essential-xray", ScopeKind = "App", ScopeId = @"C:\stale\xray.exe", MatchKind = "Any", DestinationPattern = "*", Action = "Direct", IsEnabled = true }
                    }
                }
            });

            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleSystemOperations(), skipStartupSideEffects: true)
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
                vm.ActiveCoreEngine = CoreEngineKind.SingBox;
                await vm.AllowFirewallEssentialsAsync();

                Assert.Equal(1, coord.ApplyFirewallOnlyCalls);
                Assert.NotNull(coord.CurrentDoc.EnabledSystemExceptions);
                Assert.Contains(FirewallSystemException.Dns, coord.CurrentDoc.EnabledSystemExceptions!);
                Assert.Contains(FirewallSystemException.Dhcp, coord.CurrentDoc.EnabledSystemExceptions!);
                Assert.Contains(coord.CurrentDoc.FirewallRules!, r => string.Equals(r.RuleId, "essential-proxycontrol", StringComparison.OrdinalIgnoreCase));
                Assert.Contains(coord.CurrentDoc.FirewallRules!, r => string.Equals(r.RuleId, "essential-sing-box", StringComparison.OrdinalIgnoreCase) && string.Equals(r.ScopeId, singBoxExe, StringComparison.OrdinalIgnoreCase));
                Assert.Contains(coord.CurrentDoc.FirewallRules!, r => string.Equals(r.RuleId, "essential-xray", StringComparison.OrdinalIgnoreCase) && string.Equals(r.ScopeId, xrayExe, StringComparison.OrdinalIgnoreCase));

                Assert.True(vm.SaveSettingsCore());
                var savedRules1 = settingsSvc.Load().Config.FirewallRules;
                Assert.Contains(savedRules1, r => string.Equals(r.RuleId, "essential-sing-box", StringComparison.OrdinalIgnoreCase));
                Assert.Contains(savedRules1, r => string.Equals(r.RuleId, "essential-xray", StringComparison.OrdinalIgnoreCase));

                // Compiled WFP plan allows ProxyControl, sing-box, and xray in Normal mode (ADR 0008 / 12d) and keeps IP upstream narrow
                FirewallPlanDto plan1 = PolicyCoordinator.CompileFirewallPlan(coord.CurrentDoc, simulateFailure: false, activeCoreExePath: singBoxExe, proxyControlExePath: proxyControlExe);
                WfpCompiledPlan compiled1 = WfpFilterPlanCompiler.Compile(plan1, fileExists: _ => true);
                Assert.Contains(compiled1.Filters, f =>
                    f.Action == FirewallRuleAction.Allow
                    && string.Equals(f.AppPath, singBoxExe, StringComparison.OrdinalIgnoreCase)
                    && f.RemoteAddress == "203.0.113.10"
                    && f.RemotePort == 443);
                Assert.Contains(compiled1.Filters, f =>
                    f.Action == FirewallRuleAction.Allow
                    && string.Equals(f.AppPath, singBoxExe, StringComparison.OrdinalIgnoreCase)
                    && f.RemoteAddress == null
                    && f.RemotePort == null);
                Assert.Contains(compiled1.Filters, f =>
                    f.Action == FirewallRuleAction.Allow
                    && string.Equals(f.AppPath, xrayExe, StringComparison.OrdinalIgnoreCase)
                    && f.RemoteAddress == null
                    && f.RemotePort == null);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            try
            {
                if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task MainViewModel_AllowFirewallEssentialsAsync_WithPendingCoreSwitch_PreservesPendingDraftCore_AndAllowsBothCores()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-essentials-pending-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string proxyControlExe = Path.Combine(tempDir, "ProxyControl.exe");
            string singBoxExe = Path.Combine(tempDir, "sing-box.exe");
            string xrayExe = Path.Combine(tempDir, "xray.exe");
            File.WriteAllText(proxyControlExe, string.Empty);
            File.WriteAllText(singBoxExe, string.Empty);
            File.WriteAllText(xrayExe, string.Empty);

            PolicyDocument activeDoc = PolicyDocument.CreateEmpty() with
            {
                Generation = 1,
                ActiveCore = CoreEngineKind.SingBox
            };
            PolicyDocument draftDoc = activeDoc with
            {
                ActiveCore = CoreEngineKind.Xray
            };

            var coord = new StubNetworkCoordinator(draftDoc)
            {
                ActiveDocOverride = activeDoc
            };
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleSystemOperations(), skipStartupSideEffects: true)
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
                vm.ActiveCoreEngine = CoreEngineKind.Xray;
                await vm.AllowFirewallEssentialsAsync();

                // Preserves pending Draft.ActiveCore while allowing both existing cores
                Assert.Equal(CoreEngineKind.Xray, coord.CurrentDoc.ActiveCore);
                Assert.Contains(coord.CurrentDoc.FirewallRules!, r => string.Equals(r.RuleId, EssentialRuleConventions.SingBoxRuleId, StringComparison.OrdinalIgnoreCase));
                Assert.Contains(coord.CurrentDoc.FirewallRules!, r => string.Equals(r.RuleId, EssentialRuleConventions.XrayRuleId, StringComparison.OrdinalIgnoreCase));
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            try
            {
                if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public void MainViewModel_HasNoAsyncVoidMethods()
    {
        var methods = typeof(MainViewModel).GetMethods(
            System.Reflection.BindingFlags.Public |
            System.Reflection.BindingFlags.NonPublic |
            System.Reflection.BindingFlags.Instance |
            System.Reflection.BindingFlags.Static |
            System.Reflection.BindingFlags.DeclaredOnly);

        var asyncVoidMethods = methods
            .Where(m => m.ReturnType == typeof(void)
                && m.GetCustomAttributes(typeof(System.Runtime.CompilerServices.AsyncStateMachineAttribute), inherit: false).Length > 0)
            .Select(m => m.Name)
            .ToList();

        Assert.Empty(asyncVoidMethods);
    }

    [Fact]
    public async Task MainViewModel_SaveSettingsErrors_AreLoggedSanitized_AndReportedToUser()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-save-err-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        const string secretUrl = "https://user:super-secret-pass@panel.example.com/sub/secret-token-xyz";
        try
        {
            var coord = new StubNetworkCoordinator(PolicyDocument.CreateEmpty());
            var failingSettings = new FailingSettingsService(
                Path.Combine(tempDir, "settings.json"),
                $"Disk write error for {secretUrl}");
            var vm = new MainViewModel(coord, failingSettings, new FakeLifecycleSystemOperations(), skipStartupSideEffects: true);

            var capturedLogs = new List<LogEntry>();
            void OnEntry(LogEntry entry)
            {
                lock (capturedLogs) capturedLogs.Add(entry);
            }

            AppLoggerService.Instance.EntryLogged += OnEntry;
            try
            {
                // 1. Synchronous SaveSettingsCore failure
                bool savedSync = vm.SaveSettingsCore();
                Assert.False(savedSync);
                Assert.True(vm.IsConfirmModalVisible);
                Assert.DoesNotContain("super-secret-pass", vm.ConfirmMessage, StringComparison.Ordinal);
                Assert.DoesNotContain("secret-token-xyz", vm.ConfirmMessage, StringComparison.Ordinal);

                // Reset modal and test async delayed save exception path
                vm.CloseConfirmModalCommand.Execute(null);
                Assert.False(vm.IsConfirmModalVisible);

                failingSettings.ThrowOnSaveAsync = true;
                await vm.SaveSettingsAfterDelayAsync(CancellationToken.None);

                Assert.True(vm.IsConfirmModalVisible);
                Assert.DoesNotContain("super-secret-pass", vm.ConfirmMessage, StringComparison.Ordinal);
                Assert.DoesNotContain("secret-token-xyz", vm.ConfirmMessage, StringComparison.Ordinal);

                // Verify AppLoggerService recorded sanitized error without leaking secret
                LogEntry? logged;
                lock (capturedLogs)
                {
                    logged = capturedLogs
                        .LastOrDefault(e => e.Level == LogLevel.Error && e.Source == "Settings" && e.Message.Contains("Disk write error", StringComparison.Ordinal));
                }
                Assert.NotNull(logged);
                Assert.DoesNotContain("super-secret-pass", logged!.Message, StringComparison.Ordinal);
                Assert.DoesNotContain("secret-token-xyz", logged.Message, StringComparison.Ordinal);
            }
            finally
            {
                AppLoggerService.Instance.EntryLogged -= OnEntry;
                vm.Cleanup();
            }
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    [Fact]
    public async Task MainViewModel_SaveProxyFromModalAsync_And_CheckSelectedProxyAsync_HandleErrorsSafely()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-async-safe-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        const string secretUrl = "https://user:modal-secret-pass@panel.example.com/sub/modal-token-123";
        try
        {
            var coord = new StubNetworkCoordinator(PolicyDocument.CreateEmpty());
            var failingSettings = new FailingSettingsService(
                Path.Combine(tempDir, "settings.json"),
                $"Write failure for {secretUrl}")
            {
                ThrowOnSaveAsync = true
            };
            var vm = new MainViewModel(coord, failingSettings, new FakeLifecycleSystemOperations(), skipStartupSideEffects: true);

            try
            {
                vm.OpenAddProxyModalCommand.Execute(null);
                vm.ProxyModalName = "TestProxy1";
                vm.ProxyModalIp = "127.0.0.1";
                vm.ProxyModalPort = 8080;

                await vm.SaveProxyFromModalAsync();

                Assert.True(vm.IsConfirmModalVisible);
                Assert.DoesNotContain("modal-secret-pass", vm.ConfirmMessage, StringComparison.Ordinal);
                Assert.DoesNotContain("modal-token-123", vm.ConfirmMessage, StringComparison.Ordinal);

                // CheckSelectedProxyAsync on subscription proxy with failing coordinator must sanitize and not crash
                coord.OnAddAndFetch = _ => throw new InvalidOperationException($"Fetch crashed for {secretUrl}");
                var sub = new SubscriptionSource("sub-err", "ErrSub", secretUrl);
                var doc = PolicyDocument.CreateEmpty() with { Subscriptions = new[] { sub } };
                await coord.SaveDraftAsync(new PolicySaveRequestDto { PolicyJson = JsonSerializer.Serialize(doc, PolicyStore.JsonOptions) });
                await vm.SubscriptionsVm.ReloadAsync();
                vm.SyncSubscriptionsToProxies();
                vm.SelectedProxy = Assert.Single(vm.Proxies, p => p.IsSubscription);

                await vm.CheckSelectedProxyAsync();
                Assert.Equal("Error", vm.ProxyCheckStatus);
                Assert.DoesNotContain("modal-secret-pass", vm.ProxyCheckDetails, StringComparison.Ordinal);
                Assert.DoesNotContain("modal-token-123", vm.ProxyCheckDetails, StringComparison.Ordinal);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    private sealed class FailingSettingsService : SettingsService
    {
        private readonly string _errorMessage;
        public bool ThrowOnSaveAsync { get; set; }

        public FailingSettingsService(string filePath, string errorMessage) : base(filePath)
        {
            _errorMessage = errorMessage;
        }

        internal override bool TrySave(AppSettings settings, string? path, out string? errorMessage)
        {
            errorMessage = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(_errorMessage);
            AppLoggerService.Instance.Error("Settings", $"Failed to save settings: {errorMessage}");
            return false;
        }

        public override Task<bool> SaveAsync(AppSettings settings, CancellationToken token = default, string? path = null)
        {
            if (ThrowOnSaveAsync)
            {
                throw new IOException(_errorMessage);
            }
            return Task.FromResult(false);
        }
    }
}
