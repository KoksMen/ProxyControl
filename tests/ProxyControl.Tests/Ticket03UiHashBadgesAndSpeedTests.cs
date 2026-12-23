using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using ProxyControl.Contracts;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket03UiHashBadgesAndSpeedTests
{
    private sealed class MinimalLifecycleOps : ILifecycleSystemOperations
    {
        public bool IsAdministrator => false;
        public void DisableSafetyNet() { }
        public void RestoreSystemProxy() { }
        public void RestoreSystemDnsIfManagedByProxyControl() { }
        public void FlushSystemDnsCache() { }
        public void StopOrphanedManagedProcesses() { }
        public Task CleanupFirewallServiceAndWfpAsync() => Task.CompletedTask;
        public Task RemoveTunAdaptersAsync() => Task.CompletedTask;
        public bool RestoreHostsBaselineFallback() => false;
        public Task<ExitWfpPromptResult> ShowWfpExitPromptAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(new ExitWfpPromptResult(ExitWfpChoice.DisableWfpAndExit));
        public Task<bool> ShowWfpCleanupFailurePromptAsync(string sanitizedError, CancellationToken cancellationToken = default)
            => Task.FromResult(false);
        public void ShutdownApplication() { }
        public bool RestartAsAdmin() => false;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default)
            => Task.FromResult("Running");
    }

    private sealed class FakeAcceptHashRuleApplier : IFirewallMonitorRuleApplier
    {
        public List<string> AcceptedRuleIds { get; } = new();
        public List<ActiveRuleItem> RulesToReturn { get; } = new();
        public Action<string>? OnAccept { get; set; }

        public Task ApplyRuleAsync(FirewallMonitorRuleRequest request, CancellationToken cancellationToken = default)
            => Task.CompletedTask;

        public Task<IReadOnlyList<ActiveRuleItem>> GetActiveRulesAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<ActiveRuleItem>>(RulesToReturn.ToList());

        public Task AcceptNewHashAsync(string ruleId, CancellationToken cancellationToken = default)
        {
            AcceptedRuleIds.Add(ruleId);
            OnAccept?.Invoke(ruleId);
            return Task.CompletedTask;
        }
    }

    private sealed class FakeCoordinator : INetworkCoordinator
    {
        public PolicyDocument CurrentDoc { get; set; } = PolicyDocument.CreateEmpty();
        public int SaveDraftCalls { get; private set; }
        public int ApplyFirewallOnlyCalls { get; private set; }
        public int ApplyAndRestartCalls { get; private set; }

        public event Action? PolicyChanged { add { } remove { } }
        public int LocalProxyPort { get; set; } = 8000;
        public int LocalDnsPort => 53;
        public RuleApplicationMode RuleApplicationMode { get; set; } = RuleApplicationMode.PendingRestart;
        public bool HasActivePolicy => true;
        public FirewallMode ActiveProtectionMode => FirewallMode.Normal;
        public int? GetActiveCoreSocksPort() => null;
        public string? GetActiveCoreAuthPassword() => null;

        private PolicyStateEnvelopeDto BuildEnvelope()
        {
            string json = JsonSerializer.Serialize(CurrentDoc, UiPolicySynchronizer.CoordinatorJsonOptions);
            return new PolicyStateEnvelopeDto
            {
                ActivePolicyJson = json,
                DraftPolicyJson = json,
                ActiveGeneration = CurrentDoc.Generation,
                RuleApplicationMode = CurrentDoc.RuleApplicationMode,
                LocalProxyPort = CurrentDoc.LocalProxyPort
            };
        }

        public Task<PolicyStateEnvelopeDto> InitializeAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(BuildEnvelope());

        public Task<PolicyStateEnvelopeDto> GetPolicyStateAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(BuildEnvelope());

        public Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicySaveRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            SaveDraftCalls++;
            CurrentDoc = JsonSerializer.Deserialize<PolicyDocument>(request.PolicyJson, UiPolicySynchronizer.CoordinatorJsonOptions)
                ?? PolicyDocument.CreateEmpty();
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

        public CoordinatorSimulationResultDto EvaluateConnection(PolicySimulateRequestDto request) => new();
        public string EvaluateDomainAction(string domain) => "Direct";
        public Task<CoordinatorActionResultDto> ImportShareUriAsync(ImportUriRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto());
        public Task<CoordinatorActionResultDto> ImportSubscriptionAsync(ImportSubscriptionRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto());
        public Task<CoordinatorActionResultDto> AddAndFetchSubscriptionUrlAsync(AddSubscriptionUrlRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto());
        public Task<CoordinatorActionResultDto> RefreshAllSubscriptionsAsync(string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto());
        public Task<PolicyStateEnvelopeDto> StopProtectionAsync(ProtectionStopRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(BuildEnvelope());
        public Task<NetworkServiceStatusDto> GetStatusAsync(string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new NetworkServiceStatusDto());
        public Task<IReadOnlyList<BlockedConnectionEventDto>> GetBlockedEventsAsync(CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<BlockedConnectionEventDto>>(Array.Empty<BlockedConnectionEventDto>());
        public Task RecordBlockedEventAsync(BlockedConnectionEventDto blockedEvent, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<IReadOnlyList<CoreConnectionLogDto>> GetRecentCoreConnectionLogsAsync(long afterSequence = 0, DateTimeOffset? sinceUtc = null, CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<CoreConnectionLogDto>>(Array.Empty<CoreConnectionLogDto>());
        public Task<HostsStatusDto?> GetHostsStatusAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> ApproveHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> SetHostsPolicyAsync(SetHostsPolicyRequestDto request, CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RestoreHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> TemporaryUnlockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RelockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public void Dispose() { }
    }

    private static string ComputeExpectedSha256(byte[] bytes)
    {
        using var sha = SHA256.Create();
        return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", string.Empty).ToLowerInvariant();
    }

    private static void CleanupTempDir(string dir)
    {
        try
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    [Fact]
    public void EnsureMissingFirewallRuleHashes_FillsExistingFileHash_AndLeavesMissingFileNull()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-t03-autofill-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string existingExe = Path.Combine(tempDir, "app.exe");
            byte[] payload = new byte[] { 10, 20, 30, 40 };
            File.WriteAllBytes(existingExe, payload);
            string expectedHash = ComputeExpectedSha256(payload);
            string missingExe = Path.Combine(tempDir, "missing.exe");
            string presetHash = new string('c', 64);

            var config = new AppConfig
            {
                FirewallRules = new List<SavedFirewallRule>
                {
                    new() { RuleId = "fw-old-existing", ScopeKind = "App", ScopeId = existingExe, DestinationPattern = "*", Action = "Direct", ExpectedFileHashSha256 = null },
                    new() { RuleId = "fw-old-missing", ScopeKind = "App", ScopeId = missingExe, DestinationPattern = "*", Action = "Direct", ExpectedFileHashSha256 = null },
                    new() { RuleId = "fw-existing-hash", ScopeKind = "App", ScopeId = existingExe, DestinationPattern = "*", Action = "Direct", ExpectedFileHashSha256 = presetHash },
                    new() { RuleId = "fw-global", ScopeKind = "Global", ScopeId = null, DestinationPattern = "1.1.1.1", Action = "Direct", ExpectedFileHashSha256 = null }
                }
            };

            bool changed = UiPolicySynchronizer.EnsureMissingFirewallRuleHashes(config);

            Assert.True(changed);
            Assert.Equal(expectedHash, config.FirewallRules[0].ExpectedFileHashSha256);
            Assert.Null(config.FirewallRules[1].ExpectedFileHashSha256);
            Assert.Equal(presetHash, config.FirewallRules[2].ExpectedFileHashSha256);
            Assert.Null(config.FirewallRules[3].ExpectedFileHashSha256);
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    [Fact]
    public async Task NewFirewallRuleCreation_PopulatesExpectedFileHashSha256Immediately()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-t03-newrule-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string exePath = Path.Combine(tempDir, "tool.exe");
            byte[] payload = new byte[] { 1, 3, 5, 7, 9 };
            File.WriteAllBytes(exePath, payload);
            string expectedHash = ComputeExpectedSha256(payload);

            var fakeCoord = new FakeCoordinator();
            var applier = new CoordinatorFirewallMonitorRuleApplier(fakeCoord);

            await applier.ApplyPresetAsync(new MonitorPresetRuleRequest
            {
                ProcessPattern = exePath,
                DestinationPattern = "*",
                CreateFirewallRule = true,
                FirewallAction = "Allow",
                FirewallDirection = TrafficDirection.Outbound,
                CreateProxyRule = false
            });

            PolicyRule created = Assert.Single(fakeCoord.CurrentDoc.FirewallRules!);
            Assert.Equal(expectedHash, created.ExpectedFileHashSha256);

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(fakeCoord, settingsSvc, new MinimalLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                bool saved = await vm.SaveFirewallOnlyRuleFromModalAsync(
                    editingRuleId: null,
                    processName: exePath,
                    hostPattern: "example.org",
                    action: RuleAction.Direct,
                    proxyId: null);
                Assert.True(saved);

                PolicyRule modalRule = fakeCoord.CurrentDoc.FirewallRules!
                    .Single(r => string.Equals(r.DestinationPattern, "example.org", StringComparison.OrdinalIgnoreCase));
                Assert.Equal(expectedHash, modalRule.ExpectedFileHashSha256);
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
    public void BuildActiveRuleItems_MarksMismatchMissingFile_AndBlackListWithoutProxyAsProblematic()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-t03-badges-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string appMismatch = Path.Combine(tempDir, "changed.exe");
            File.WriteAllBytes(appMismatch, new byte[] { 1, 2, 3 });
            string actualHash = ComputeExpectedSha256(new byte[] { 1, 2, 3 });
            string oldHash = new string('0', 64);

            string appValid = Path.Combine(tempDir, "valid.exe");
            File.WriteAllBytes(appValid, new byte[] { 4, 5, 6 });
            string validHash = ComputeExpectedSha256(new byte[] { 4, 5, 6 });

            string appMissing = Path.Combine(tempDir, "gone.exe");

            var doc = PolicyDocument.CreateEmpty() with
            {
                ListMode = PolicyListMode.BlackList,
                DefaultProxyProfileId = null,
                Profiles = Array.Empty<ProxyProfile>(),
                FirewallRules = new[]
                {
                    new PolicyRule("fw-mismatch", RuleScopeKind.App, appMismatch, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall, ExpectedFileHashSha256: oldHash),
                    new PolicyRule("fw-missing", RuleScopeKind.App, appMissing, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall, ExpectedFileHashSha256: null),
                    new PolicyRule("fw-valid-covered", RuleScopeKind.App, appValid, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall, ExpectedFileHashSha256: validHash),
                    new PolicyRule("fw-block", RuleScopeKind.App, appMissing, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Block), Origin: PolicyRuleOrigin.Firewall, ExpectedFileHashSha256: oldHash)
                },
                ProxyRules = new[]
                {
                    new PolicyRule("ui-direct-valid", RuleScopeKind.App, appValid, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy)
                }
            };

            IReadOnlyList<ActiveRuleItem> items = CoordinatorFirewallMonitorRuleApplier.BuildActiveRuleItems(doc);

            ActiveRuleItem mismatchItem = Assert.Single(items, i => i.RuleId == "fw-mismatch");
            Assert.Equal(FirewallRuleHashStatus.Mismatch, mismatchItem.HashStatus);
            Assert.True(mismatchItem.IsHashInvalid);
            Assert.Equal(oldHash, mismatchItem.ExpectedFileHashSha256);
            Assert.Equal(actualHash, mismatchItem.ActualFileHashSha256);
            Assert.Contains("хэш не совпадает", mismatchItem.HashStatusText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(oldHash, mismatchItem.HashTooltipText);
            Assert.Contains(actualHash, mismatchItem.HashTooltipText);
            Assert.True(mismatchItem.IsProblematicRule);
            Assert.Contains("BlackList", mismatchItem.ProblematicReasonText);

            ActiveRuleItem missingItem = Assert.Single(items, i => i.RuleId == "fw-missing");
            Assert.Equal(FirewallRuleHashStatus.MissingFile, missingItem.HashStatus);
            Assert.True(missingItem.IsHashInvalid);
            Assert.Contains("Файл не найден", missingItem.HashStatusText, StringComparison.OrdinalIgnoreCase);
            Assert.True(missingItem.IsProblematicRule);

            ActiveRuleItem validCoveredItem = Assert.Single(items, i => i.RuleId == "fw-valid-covered");
            Assert.Equal(FirewallRuleHashStatus.Valid, validCoveredItem.HashStatus);
            Assert.False(validCoveredItem.IsHashInvalid);
            Assert.False(validCoveredItem.IsProblematicRule);

            ActiveRuleItem blockItem = Assert.Single(items, i => i.RuleId == "fw-block");
            Assert.Equal(FirewallRuleHashStatus.NotApplicable, blockItem.HashStatus);
            Assert.False(blockItem.IsHashInvalid);
            Assert.False(blockItem.IsProblematicRule);
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    [Fact]
    public async Task AcceptNewHash_UpdatesCoordinatorAndSettingsJson_ClearsInvalidBadge_AndReappliesPolicy()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-t03-accept-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string exePath = Path.Combine(tempDir, "updated.exe");
            byte[] v2Bytes = new byte[] { 9, 8, 7, 6 };
            File.WriteAllBytes(exePath, v2Bytes);
            string v2Hash = ComputeExpectedSha256(v2Bytes);
            string v1Hash = new string('1', 64);

            var coord = new FakeCoordinator
            {
                CurrentDoc = PolicyDocument.CreateEmpty() with
                {
                    ListMode = PolicyListMode.WhiteList,
                    FirewallRules = new[]
                    {
                        new PolicyRule("fw-upd-1", RuleScopeKind.App, exePath, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall, ExpectedFileHashSha256: v1Hash)
                    }
                }
            };

            string settingsPath = Path.Combine(tempDir, "settings.json");
            var settingsSvc = new SettingsService(settingsPath);
            PolicyDocument? syncedDoc = null;
            var applier = new CoordinatorFirewallMonitorRuleApplier(
                coord,
                onPolicySaved: doc =>
                {
                    syncedDoc = doc;
                    settingsSvc.TrySave(new AppSettings
                    {
                        Config = new AppConfig
                        {
                            FirewallRules = doc.FirewallRules!
                                .Select(r => new SavedFirewallRule
                                {
                                    RuleId = r.RuleId,
                                    ScopeKind = r.ScopeKind.ToString(),
                                    ScopeId = r.ScopeId,
                                    DestinationPattern = r.DestinationPattern,
                                    Action = r.Decision.Action.ToString(),
                                    Direction = r.Direction.ToString(),
                                    ExpectedFileHashSha256 = r.ExpectedFileHashSha256
                                })
                                .ToList()
                        }
                    }, null, out _);
                });

            var vm = new FirewallMonitorViewModel(applier);
            await vm.LoadActiveRulesAsync();
            ActiveRuleItem invalid = Assert.Single(vm.ActiveRules);
            Assert.True(invalid.IsHashInvalid);

            await vm.ExecuteAcceptNewHashAsync(invalid);

            Assert.NotNull(syncedDoc);
            Assert.Equal(1, coord.SaveDraftCalls);
            Assert.Equal(1, coord.ApplyFirewallOnlyCalls);
            Assert.Equal(v2Hash, coord.CurrentDoc.FirewallRules![0].ExpectedFileHashSha256);

            AppSettings reloadedSettings = settingsSvc.Load();
            Assert.Equal(v2Hash, reloadedSettings.Config.FirewallRules[0].ExpectedFileHashSha256);

            ActiveRuleItem refreshed = Assert.Single(vm.ActiveRules);
            Assert.Equal(FirewallRuleHashStatus.Valid, refreshed.HashStatus);
            Assert.False(refreshed.IsHashInvalid);
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    [Fact]
    public async Task PolicyCoordinator_Simulate_CachesPolicyEvaluatorPerActiveGeneration()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-t03-evalcache-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient("nonexistent-t03-pipe", "TestT03", "4.0.0"),
                new InMemoryDiagnosticSink());
            try
            {
                await coord.SaveDraftAsync(PolicyDocument.CreateEmpty() with
                {
                    RuleApplicationMode = RuleApplicationMode.ImmediateV350,
                    ListMode = PolicyListMode.WhiteList
                }, "seed-1", CancellationToken.None);

                for (int i = 0; i < 50; i++)
                {
                    coord.Simulate(new ConnectionQuery("app.exe", $"host{i}.example.com"));
                }

                Assert.Equal(1, coord.EvaluatorBuildCountForTest);

                await coord.SaveDraftAsync(PolicyDocument.CreateEmpty() with
                {
                    RuleApplicationMode = RuleApplicationMode.ImmediateV350,
                    ListMode = PolicyListMode.BlackList
                }, "seed-2", CancellationToken.None);

                coord.Simulate(new ConnectionQuery("app.exe", "other.example.com"));
                Assert.Equal(2, coord.EvaluatorBuildCountForTest);
            }
            finally
            {
                coord.Dispose();
            }
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    [Fact]
    public async Task AppLoggerService_BatchesUiUpdatesAndBulkTrimsAboveMaxLogEntries()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-t03-logger-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            using var logger = new AppLoggerService(tempDir, emitStartupEntry: false);
            logger.MaxLogEntries = 1000;

            int collectionEvents = 0;
            ((INotifyCollectionChanged)logger.LogEntries).CollectionChanged += (_, _) => collectionEvents++;

            for (int i = 0; i < 1250; i++)
            {
                logger.Info("Perf", $"Message #{i}");
            }

            await logger.StopAndFlushAsync();

            Assert.Equal(1000, logger.LogEntries.Count);
            Assert.Equal("Message #250", logger.LogEntries[0].Message);
            Assert.Equal("Message #1249", logger.LogEntries[^1].Message);
            Assert.True(logger.UiDispatchCount <= 2, $"Expected batched UI dispatch (<= 2), got {logger.UiDispatchCount}");
            Assert.True(collectionEvents <= 2, $"Expected <= 2 CollectionChanged notifications, got {collectionEvents}");
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    [Fact]
    public void IdleTicks_DoNotTriggerRebuildLogsDisplayOrRefreshFilter_AndRuleGettersAreCached()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-t03-idle-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient("nonexistent-t03-idle", "TestT03", "4.0.0"),
                new InMemoryDiagnosticSink());
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new MinimalLifecycleOps(), skipStartupSideEffects: true);

            try
            {
                vm.OnLogReceived(new ConnectionLog { ProcessName = "app.exe", Host = "example.com:443", Result = "Direct" });
                vm.FlushPendingBatch();
                int afterFirst = vm.LogsRebuildCountForTest;
                Assert.Equal(1, afterFirst);

                // Idle ticks without new logs
                vm.FlushPendingBatch();
                vm.FlushPendingBatch();
                Assert.Equal(afterFirst, vm.LogsRebuildCountForTest);

                // Idle WFP snapshot replacement in FirewallMonitorVm
                int monitorCollections = 0;
                ((INotifyCollectionChanged)vm.FirewallMonitorVm.FilteredEvents).CollectionChanged += (_, _) => monitorCollections++;
                vm.FirewallMonitorVm.EnqueueWfpEventsSnapshot(Array.Empty<FirewallMonitorEvent>());
                vm.FirewallMonitorVm.FlushPendingEvents();
                Assert.Equal(0, vm.FirewallMonitorVm.FilterRecalculationCount);
                Assert.Equal(0, monitorCollections);

                // Cached LINQ getters return identical instance until invalidated
                vm.RulesList.Add(new TrafficRule
                {
                    GroupName = "Browsers",
                    TargetApps = new List<string> { "chrome.exe" },
                    TargetHosts = new List<string> { "*" },
                    Action = RuleAction.Proxy,
                    IsEnabled = true
                });

                var g1 = vm.RuleGroups;
                var g2 = vm.RuleGroups;
                Assert.Same(g1, g2);

                var eg1 = vm.ExistingGroups;
                var eg2 = vm.ExistingGroups;
                Assert.Same(eg1, eg2);

                vm.SelectedGroupName = "Browsers";
                var a1 = vm.SelectedGroupApps;
                var a2 = vm.SelectedGroupApps;
                Assert.Same(a1, a2);

                var r1 = vm.SelectedGroupRules;
                var r2 = vm.SelectedGroupRules;
                Assert.Same(r1, r2);

                vm.RulesList.Add(new TrafficRule
                {
                    GroupName = "Tools",
                    TargetApps = new List<string> { "curl.exe" },
                    TargetHosts = new List<string> { "*" },
                    Action = RuleAction.Direct,
                    IsEnabled = true
                });

                var g3 = vm.RuleGroups;
                Assert.NotSame(g1, g3);
            }
            finally
            {
                vm.Cleanup();
                coord.Dispose();
            }
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    [Fact]
    public void TrafficMonitorService_GetOrAddLiveProcess_BatchesNewProcessesOnFlushUiBatch()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-t03-tms-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var monitor = new TrafficMonitorService(tempDir);
            int processListChanges = 0;
            ((INotifyCollectionChanged)monitor.DisplayedProcessList).CollectionChanged += (_, _) => processListChanges++;

            monitor.GetOrAddLiveProcess("proc1.exe", @"C:\Tools\proc1.exe", null);
            monitor.GetOrAddLiveProcess("proc2.exe", @"C:\Tools\proc2.exe", null);
            monitor.GetOrAddLiveProcess("proc3.exe", @"C:\Tools\proc3.exe", null);

            Assert.Empty(monitor.DisplayedProcessList);
            Assert.Equal(0, processListChanges);

            monitor.FlushUiBatch();

            Assert.Equal(3, monitor.DisplayedProcessList.Count);
            Assert.Equal(1, processListChanges);
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }
}
