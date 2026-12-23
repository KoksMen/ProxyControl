using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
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

public sealed class Ticket13eRegressionTests
{
    private sealed class FakeLifecycleOps : ILifecycleSystemOperations
    {
        public bool IsAdministrator => false;
        public void DisableSafetyNet() { }
        public void RestoreSystemProxy() { }
        public void RestoreSystemDnsIfManagedByProxyControl() { }
        public void FlushSystemDnsCache() { }
        public void StopOrphanedManagedProcesses() { }
        public Task CleanupFirewallServiceAndWfpAsync() => Task.CompletedTask;
        public Task RemoveTunAdaptersAsync() => Task.CompletedTask;
        public bool RestoreHostsBaselineFallback() => true;
        public Task<ExitWfpPromptResult> ShowWfpExitPromptAsync(CancellationToken cancellationToken = default) => Task.FromResult(new ExitWfpPromptResult(ExitWfpChoice.KeepWfpAndExit));
        public Task<bool> ShowWfpCleanupFailurePromptAsync(string sanitizedError, CancellationToken cancellationToken = default) => Task.FromResult(true);
        public void ShutdownApplication() { }
        public bool RestartAsAdmin() => false;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default)
            => Task.FromResult("Stopped");
    }

    private sealed class FakeCoordinator : INetworkCoordinator
    {
        public PolicyDocument ActiveDoc { get; set; }
        public PolicyDocument DraftDoc { get; set; }
        public bool HasPendingRestart { get; set; }
        public List<string> PendingRestartReasons { get; set; } = new();
        public int SaveDraftCalls { get; private set; }
        public int ApplyAndRestartCalls { get; private set; }
        public int ApplyFirewallOnlyCalls { get; private set; }

        public FakeCoordinator(PolicyDocument initialDoc)
        {
            ActiveDoc = initialDoc;
            DraftDoc = initialDoc;
        }

        public int LocalProxyPort { get; set; } = 8000;
        public int LocalDnsPort => 53;
        public RuleApplicationMode RuleApplicationMode { get; set; } = RuleApplicationMode.PendingRestart;
        public bool HasActivePolicy => ActiveDoc.Generation > 0;
        public FirewallMode ActiveProtectionMode => FirewallMode.Normal;
        public int? GetActiveCoreSocksPort() => null;
        public string? GetActiveCoreAuthPassword() => null;
        public event Action? PolicyChanged;

        private PolicyStateEnvelopeDto BuildEnvelope() => new()
        {
            ActivePolicyJson = JsonSerializer.Serialize(ActiveDoc, PolicyStore.JsonOptions),
            DraftPolicyJson = JsonSerializer.Serialize(DraftDoc, PolicyStore.JsonOptions),
            ActiveGeneration = ActiveDoc.Generation,
            IsInitialSetupRequired = ActiveDoc.Generation == 0,
            HasPendingRestart = HasPendingRestart,
            PendingRestartReasons = PendingRestartReasons.ToList(),
            ConflictCount = new ProxyControl.Policy.PolicyEvaluator(DraftDoc).Validate().Conflicts.Count,
            RuleApplicationMode = RuleApplicationMode,
            LocalProxyPort = LocalProxyPort
        };

        public Task<PolicyStateEnvelopeDto> InitializeAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(BuildEnvelope());

        public Task<PolicyStateEnvelopeDto> GetPolicyStateAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(BuildEnvelope());

        public Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicySaveRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            SaveDraftCalls++;
            DraftDoc = JsonSerializer.Deserialize<PolicyDocument>(request.PolicyJson, PolicyStore.JsonOptions) ?? DraftDoc;
            if (DraftDoc.RuleApplicationMode == RuleApplicationMode.ImmediateV350)
            {
                ActiveDoc = DraftDoc with { Generation = ActiveDoc.Generation + 1 };
                DraftDoc = ActiveDoc;
                HasPendingRestart = false;
                PendingRestartReasons.Clear();
            }
            else
            {
                var diff = ProxyControl.Policy.PolicyEvaluator.ClassifyChanges(ActiveDoc, DraftDoc);
                HasPendingRestart = diff.RequiresTunnelRestart;
                PendingRestartReasons = diff.PendingRestartReasons.ToList();
            }
            PolicyChanged?.Invoke();
            return Task.FromResult(BuildEnvelope());
        }

        public Task<PolicyApplyResponseDto> ApplyAndRestartAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            ApplyAndRestartCalls++;
            ActiveDoc = DraftDoc with { Generation = ActiveDoc.Generation + 1 };
            DraftDoc = ActiveDoc;
            HasPendingRestart = false;
            PendingRestartReasons.Clear();
            PolicyChanged?.Invoke();
            return Task.FromResult(new PolicyApplyResponseDto { Success = true, State = BuildEnvelope() });
        }

        public Task<PolicyApplyResponseDto> ApplyFirewallOnlyAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            ApplyFirewallOnlyCalls++;
            PolicyChanged?.Invoke();
            return Task.FromResult(new PolicyApplyResponseDto { Success = true, State = BuildEnvelope() });
        }

        public CoordinatorSimulationResultDto EvaluateConnection(PolicySimulateRequestDto request) => new();
        public string EvaluateDomainAction(string domain) => "Block";
        public Task<CoordinatorActionResultDto> ImportShareUriAsync(ImportUriRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });
        public Task<CoordinatorActionResultDto> ImportSubscriptionAsync(ImportSubscriptionRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });
        public Func<AddSubscriptionUrlRequestDto, CoordinatorActionResultDto>? OnAddAndFetchUrl { get; set; }

        public Task<CoordinatorActionResultDto> AddAndFetchSubscriptionUrlAsync(AddSubscriptionUrlRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            if (OnAddAndFetchUrl != null)
            {
                var res = OnAddAndFetchUrl(request);
                if (res.Success && res.State != null && !string.IsNullOrWhiteSpace(res.State.DraftPolicyJson))
                {
                    DraftDoc = JsonSerializer.Deserialize<PolicyDocument>(res.State.DraftPolicyJson, PolicyStore.JsonOptions) ?? DraftDoc;
                    PolicyChanged?.Invoke();
                }
                return Task.FromResult(res);
            }
            return Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });
        }
        public Task<CoordinatorActionResultDto> RefreshAllSubscriptionsAsync(string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });
        public Task<PolicyStateEnvelopeDto> StopProtectionAsync(ProtectionStopRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(BuildEnvelope());
        public Task<NetworkServiceStatusDto> GetStatusAsync(string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new NetworkServiceStatusDto());
        public Task<IReadOnlyList<BlockedConnectionEventDto>> GetBlockedEventsAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<BlockedConnectionEventDto>>(Array.Empty<BlockedConnectionEventDto>());
        public Task<IReadOnlyList<CoreConnectionLogDto>> GetRecentCoreConnectionLogsAsync(long afterSequence = 0, DateTimeOffset? sinceUtc = null, CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<CoreConnectionLogDto>>(Array.Empty<CoreConnectionLogDto>());
        public Task RecordBlockedEventAsync(BlockedConnectionEventDto blockedEvent, CancellationToken cancellationToken = default)
            => Task.CompletedTask;
        public Task<HostsStatusDto?> GetHostsStatusAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> ApproveHostsBaselineAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> SetHostsPolicyAsync(SetHostsPolicyRequestDto request, CancellationToken cancellationToken = default)
            => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RestoreHostsBaselineAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> TemporaryUnlockHostsAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RelockHostsAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<HostsStatusDto?>(null);
        public void Dispose() { }
    }

    private static void CleanupDir(string dir)
    {
        try
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    [Fact]
    public async Task SubscriptionOnlyUser_CanEnableTunAndMixed_AndTransportPersistsAcrossRestart()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13e-tun-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var sub = new SubscriptionSource("sub-1", "Provider", "https://sub.example.invalid/tok", LastSuccessfulUpdateUtc: DateTimeOffset.UtcNow);
            var subServer = new ProxyProfile("p-sub-1", "Node1", ProfileProtocol.VLess, "203.0.113.10", 443, IsEnabled: true, SubscriptionId: "sub-1", IsPinned: true);
            var initialDoc = PolicyDocument.CreateEmpty() with
            {
                Generation = 1,
                GlobalTransportMode = TransportMode.ProxyOnly,
                Subscriptions = new[] { sub },
                Profiles = new[] { subServer },
                DefaultProxyProfileId = "p-sub-1"
            };

            string settingsPath = Path.Combine(tempDir, "settings.json");
            int localPort = TestPortAllocator.AllocateConsecutiveCoreBasePort();
            var settingsSvc1 = new SettingsService(settingsPath);
            settingsSvc1.Save(new AppSettings
            {
                Config = new AppConfig { LocalProxyPort = localPort }
            });
            var coord1 = new FakeCoordinator(initialDoc) { LocalProxyPort = localPort };
            var vm1 = new MainViewModel(coord1, settingsSvc1, new FakeLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                await vm1.SubscriptionsVm.ReloadAsync();
                vm1.SyncSubscriptionsToProxies();

                Assert.True(vm1.CanEnableTunMode);

                vm1.RoutingMode = ProxyRoutingMode.Tun;
                Assert.Equal(ProxyRoutingMode.Tun, vm1.RoutingMode);
                Assert.True(vm1.IsTunMode);
                Assert.False(vm1.IsConfirmModalVisible);

                vm1.RoutingMode = ProxyRoutingMode.Mixed;
                Assert.Equal(ProxyRoutingMode.Mixed, vm1.RoutingMode);
                Assert.True(vm1.IsTunMode);
                Assert.True(vm1.SaveSettingsCore());

                // Re-syncing subscriptions must NOT transiently drop Mixed back to SystemProxy
                vm1.SyncSubscriptionsToProxies();
                Assert.Equal(ProxyRoutingMode.Mixed, vm1.RoutingMode);
            }
            finally
            {
                vm1.Cleanup();
            }

            // Simulate app restart with persisted settings.json + PolicyCoordinator state
            var coord2 = new FakeCoordinator(coord1.DraftDoc);
            var vm2 = new MainViewModel(coord2, new SettingsService(settingsPath), new FakeLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                Assert.Equal(ProxyRoutingMode.Mixed, vm2.RoutingMode);
                await vm2.SubscriptionsVm.ReloadAsync();
                vm2.SyncSubscriptionsToProxies();
                Assert.True(vm2.CanEnableTunMode);
                Assert.Equal(ProxyRoutingMode.Mixed, vm2.RoutingMode);
                Assert.True(vm2.IsTunMode);
            }
            finally
            {
                vm2.Cleanup();
            }
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task UnpinnedSubscriptionServer_CannotBeSelectedAsDefaultProxy_AndNoArbitraryFirstProfileFallbackExists()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13e-defproxy-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var sub = new SubscriptionSource("sub-1", "Provider", "https://sub.example.invalid/tok", LastSuccessfulUpdateUtc: DateTimeOffset.UtcNow);
            var unpinnedSub = new ProxyProfile("p-sub-unpinned", "UnpinnedNode", ProfileProtocol.VLess, "203.0.113.10", 443, IsEnabled: true, SubscriptionId: "sub-1", IsPinned: false);
            var pinnedSub = new ProxyProfile("p-sub-pinned", "PinnedNode", ProfileProtocol.VLess, "203.0.113.11", 443, IsEnabled: true, SubscriptionId: "sub-1", IsPinned: true);
            var regularProxy = new ProxyProfile("p-reg", "RegularHTTP", ProfileProtocol.Http, "127.0.0.1", 8888, IsEnabled: true);

            var initialDoc = PolicyDocument.CreateEmpty() with
            {
                Generation = 1,
                ListMode = PolicyListMode.BlackList,
                Subscriptions = new[] { sub },
                Profiles = new[] { unpinnedSub, pinnedSub, regularProxy },
                DefaultProxyProfileId = null,
                FirewallRules = new[]
                {
                    new PolicyRule("fw-allow-chrome", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
                },
                Apps = new[] { new AppPolicyEntry("chrome.exe", "Chrome", Array.Empty<string>(), DefaultRoute: null) },
                ProxyRules = new[]
                {
                    new PolicyRule("r-implicit", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "implicit.test", new RouteDecision(RouteAction.Proxy, null), Origin: PolicyRuleOrigin.Proxy)
                }
            };

            // 1. PolicyEvaluator must NOT fall back to first enabled profile when DefaultProxyProfileId is null
            var eval = new ProxyControl.Policy.PolicyEvaluator(initialDoc);
            PolicyEvaluationResult implicitRes = eval.Evaluate(new ConnectionQuery("chrome.exe", "implicit.test"));
            Assert.Equal(RouteAction.Block, implicitRes.Action);
            Assert.Equal(PriorityLevel.ConflictBlock, implicitRes.WinningLevel);
            Assert.Equal("MissingOrDisabledProxyProfile", implicitRes.ReasonCode);

            // 2. Core config generators must route implicit Proxy rules to "block" (not arbitrary first profile) when DefaultProxyProfileId is null
            string sbJson = ProxyControl.Cores.SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(
                new[] { unpinnedSub, pinnedSub, regularProxy },
                new ProxyControl.Cores.SingBoxRuntimeOptions(TransportMode: TransportMode.Mixed),
                initialDoc,
                defaultProfileId: null);
            Assert.Contains("\"outbound\": \"block\"", sbJson);
            Assert.DoesNotContain("\"outbound\": \"proxy\"", sbJson);

            // 3. CoordinatorFirewallMonitorRuleApplier must NOT fall back to first enabled profile
            var coord = new FakeCoordinator(initialDoc);
            var monitorApplier = new CoordinatorFirewallMonitorRuleApplier(coord);
            await monitorApplier.ApplyRuleAsync(new FirewallMonitorRuleRequest
            {
                ActionKind = OneClickRuleActionKind.AllowDomainProxy,
                ProcessName = "chrome.exe",
                DomainPattern = "monitor-proxy.test"
            });
            PolicyRule monProxyRule = Assert.Single(coord.DraftDoc.ProxyRules!, r => r.DestinationPattern == "monitor-proxy.test");
            Assert.Null(monProxyRule.Decision.ProfileId);

            // 4. MainViewModel: unpinned subscription server rejected from AvailableRuleProxies & DefaultProxyProfileId
            string settingsPath = Path.Combine(tempDir, "settings.json");
            var settingsSvc = new SettingsService(settingsPath);
            settingsSvc.Save(new AppSettings
            {
                Proxies = new List<ProxyItem>
                {
                    new() { Id = "p-reg", Name = "RegularHTTP", IpAddress = "127.0.0.1", Port = 8888, IsEnabled = true }
                },
                Config = new AppConfig
                {
                    CurrentMode = RuleMode.BlackList,
                    DefaultProxyProfileId = null,
                    LocalProxyPort = TestPortAllocator.AllocateConsecutiveCoreBasePort()
                }
            });

            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                await vm.SubscriptionsVm.ReloadAsync();
                vm.SyncSubscriptionsToProxies();

                ProxyItem subCard = Assert.Single(vm.Proxies, p => p.IsSubscription);
                ProxyItem unpinnedItem = Assert.Single(subCard.SubscriptionServers, s => s.Id == "p-sub-unpinned");
                ProxyItem pinnedItem = Assert.Single(subCard.SubscriptionServers, s => s.Id == "p-sub-pinned");

                Assert.DoesNotContain(vm.AvailableRuleProxies, p => p.Id == "p-sub-unpinned");
                Assert.Contains(vm.AvailableRuleProxies, p => p.Id == "p-sub-pinned");

                // Attempt to set unpinned server via SelectedBlackListMainProxy, SelectProxyCommand, SetAsMainProxyCommand, SetAsTunProxyCommand
                vm.SelectedBlackListMainProxy = unpinnedItem;
                Assert.Null(vm.SelectedBlackListMainProxy);

                vm.SelectProxyCommand.Execute(unpinnedItem);
                Assert.Null(vm.SelectedBlackListMainProxy);

                vm.SetAsMainProxyCommand.Execute(unpinnedItem);
                Assert.Null(vm.SelectedBlackListMainProxy);

                vm.SetAsTunProxyCommand.Execute(unpinnedItem);
                Assert.Null(vm.SelectedBlackListMainProxy);

                // BuildPolicyDocumentFromUi must NOT silently pick an arbitrary first profile when none is selected
                PolicyDocument builtNoDefault = vm.BuildPolicyDocumentFromUi(
                    PolicyDocument.CreateEmpty() with { Profiles = initialDoc.Profiles },
                    settingsSvc.Load().Config,
                    vm.Proxies.ToList());
                Assert.Null(builtNoDefault.DefaultProxyProfileId);

                // Pinned subscription server CAN be selected as DefaultProxyProfileId
                vm.SelectedBlackListMainProxy = pinnedItem;
                Assert.NotNull(vm.SelectedBlackListMainProxy);
                Assert.Equal("p-sub-pinned", vm.SelectedBlackListMainProxy!.Id);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task RuleModals_PreservePinnedSubscriptionServer_And_CheckAllProxies_ChecksSubscriptionServers()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13e-modals-check-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        using var tcpServer = new TcpListener(IPAddress.Loopback, 0);
        tcpServer.Start();
        int livePort = ((IPEndPoint)tcpServer.LocalEndpoint).Port;
        try
        {
            var sub = new SubscriptionSource("sub-1", "Provider", "https://sub.example.invalid/tok", LastSuccessfulUpdateUtc: DateTimeOffset.UtcNow);
            var pinnedSub = new ProxyProfile("p-sub-pinned", "PinnedLive", ProfileProtocol.VLess, "127.0.0.1", livePort, IsEnabled: true, SubscriptionId: "sub-1", IsPinned: true);
            var initialDoc = PolicyDocument.CreateEmpty() with
            {
                Generation = 1,
                Subscriptions = new[] { sub },
                Profiles = new[] { pinnedSub },
                DefaultProxyProfileId = "p-sub-pinned"
            };

            var existingRule = new TrafficRule
            {
                Id = "r-pinned-edit",
                IsEnabled = true,
                Action = RuleAction.Proxy,
                ProxyId = "p-sub-pinned",
                TargetApps = new List<string> { @"C:\Apps\tool.exe" },
                TargetHosts = new List<string> { "example.com" }
            };

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            settingsSvc.Save(new AppSettings
            {
                Config = new AppConfig
                {
                    CurrentMode = RuleMode.BlackList,
                    DefaultProxyProfileId = "p-sub-pinned",
                    BlackListRules = new List<TrafficRule> { existingRule },
                    LocalProxyPort = TestPortAllocator.AllocateConsecutiveCoreBasePort()
                }
            });

            var coord = new FakeCoordinator(initialDoc);
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                await vm.SubscriptionsVm.ReloadAsync();
                vm.SyncSubscriptionsToProxies();

                // 1. Editing existing rule bound to pinned subscription server must preserve ModalSelectedProxy
                vm.EditRuleCommand.Execute(existingRule);
                Assert.NotNull(vm.ModalSelectedProxy);
                Assert.Equal("p-sub-pinned", vm.ModalSelectedProxy!.Id);
                vm.IsModalVisible = false;

                // 2. Creating a new rule must NOT select the "sub:" header card; it should pick SelectedBlackListMainProxy (real pinned server)
                vm.OpenRuleModalCommand.Execute(null);
                Assert.NotNull(vm.ModalSelectedProxy);
                Assert.False(vm.ModalSelectedProxy!.IsSubscription);
                Assert.Equal("p-sub-pinned", vm.ModalSelectedProxy.Id);
                vm.IsModalVisible = false;

                // 3. Mass proxy check (CheckAllProxies) checks real subscription servers, NOT subscription header cards
                await vm.CheckAllProxies();
                ProxyItem subCard = Assert.Single(vm.Proxies, p => p.IsSubscription);
                ProxyItem serverItem = Assert.Single(subCard.SubscriptionServers, s => s.Id == "p-sub-pinned");
                Assert.NotEqual("Offline", subCard.Status);
                Assert.Equal("Online", serverItem.Status);
                Assert.True(serverItem.PingMs > 0);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            tcpServer.Stop();
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task SubscriptionDeletion_And_ServerDisappearanceOnRefresh_TransitionRulesAndDefaultProxyToConflictBlock_WithUiAndFastIndexSync()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13e-subloss-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var sub1 = new SubscriptionSource("sub-1", "Provider1", "https://sub1.example.invalid/tok", LastSuccessfulUpdateUtc: DateTimeOffset.UtcNow);
            var sub2 = new SubscriptionSource("sub-2", "Provider2", "https://sub2.example.invalid/tok", LastSuccessfulUpdateUtc: DateTimeOffset.UtcNow);
            var srv1 = new ProxyProfile("p-s1", "S1", ProfileProtocol.VLess, "203.0.113.10", 443, IsEnabled: true, SubscriptionId: "sub-1", IsPinned: true);
            var srv2 = new ProxyProfile("p-s2", "S2", ProfileProtocol.VLess, "203.0.113.11", 443, IsEnabled: true, SubscriptionId: "sub-1", IsPinned: true);
            var srv3 = new ProxyProfile("p-s3", "S3", ProfileProtocol.VLess, "203.0.113.12", 443, IsEnabled: true, SubscriptionId: "sub-2", IsPinned: true);

            var doc = PolicyDocument.CreateEmpty() with
            {
                Generation = 1,
                Subscriptions = new[] { sub1, sub2 },
                Profiles = new[] { srv1, srv2, srv3 },
                DefaultProxyProfileId = "p-s1",
                Rules = new[]
                {
                    new PolicyRule("ui-BlackList-r-s1", RuleScopeKind.App, "app1.exe", DestinationMatchKind.ExactDomain, "s1.test", new RouteDecision(RouteAction.Proxy, "p-s1")),
                    new PolicyRule("ui-BlackList-r-s3", RuleScopeKind.App, "app2.exe", DestinationMatchKind.ExactDomain, "s3.test", new RouteDecision(RouteAction.Proxy, "p-s3"))
                }
            };

            var uiRuleS1 = new TrafficRule
            {
                Id = "r-s1",
                IsEnabled = true,
                Action = RuleAction.Proxy,
                ProxyId = "p-s1",
                TargetApps = new List<string> { "app1.exe" },
                TargetHosts = new List<string> { "s1.test" }
            };
            var uiRuleS3 = new TrafficRule
            {
                Id = "r-s3",
                IsEnabled = true,
                Action = RuleAction.Proxy,
                ProxyId = "p-s3",
                TargetApps = new List<string> { "app2.exe" },
                TargetHosts = new List<string> { "s3.test" }
            };

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            settingsSvc.Save(new AppSettings
            {
                Config = new AppConfig
                {
                    CurrentMode = RuleMode.BlackList,
                    DefaultProxyProfileId = "p-s1",
                    BlackListRules = new List<TrafficRule> { uiRuleS1, uiRuleS3 },
                    LocalProxyPort = TestPortAllocator.AllocateConsecutiveCoreBasePort()
                }
            });

            var coord = new FakeCoordinator(doc);
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                await vm.SubscriptionsVm.ReloadAsync();
                vm.SyncSubscriptionsToProxies();

                // Part A: Refreshing sub-1 removes srv1 ("p-s1"), keeping srv2 ("p-s2")
                coord.OnAddAndFetchUrl = _ =>
                {
                    var refreshedDoc = coord.DraftDoc with
                    {
                        Profiles = new[] { srv2, srv3 }
                    };
                    return new CoordinatorActionResultDto
                    {
                        Success = true,
                        State = new PolicyStateEnvelopeDto
                        {
                            DraftPolicyJson = JsonSerializer.Serialize(refreshedDoc, PolicyStore.JsonOptions),
                            ActivePolicyJson = JsonSerializer.Serialize(coord.ActiveDoc, PolicyStore.JsonOptions),
                            ConflictCount = new ProxyControl.Policy.PolicyEvaluator(refreshedDoc).Validate().Conflicts.Count
                        }
                    };
                };

                ProxyItem sub1Card = Assert.Single(vm.Proxies, p => p.SubscriptionId == "sub-1");
                await vm.CheckSelectedSubscriptionAsync(sub1Card);

                Assert.Null(vm.SelectedBlackListMainProxy);
                Assert.Null(coord.DraftDoc.DefaultProxyProfileId);
                Assert.Equal(RuleAction.Block, vm.RulesList.Single(r => r.Id == "r-s1").Action);
                Assert.Null(vm.RulesList.Single(r => r.Id == "r-s1").ProxyId);
                Assert.True(vm.TryMatchFastRule("app1.exe", "s1.test", out TrafficRule? fastS1));
                Assert.Equal(RuleAction.Block, fastS1!.Action);

                // Independent sub-2 rule remains Proxy
                Assert.Equal(RuleAction.Proxy, vm.RulesList.Single(r => r.Id == "r-s3").Action);

                // Part B: Deleting sub-2 transitions r-s3 to Conflict (Block) and updates UI + FastRuleIndex
                ProxyItem sub2Card = Assert.Single(vm.Proxies, p => p.SubscriptionId == "sub-2");
                vm.SelectedProxy = sub2Card;
                vm.RemoveProxyCommand.Execute(null);
                Assert.True(vm.IsConfirmModalVisible);
                vm.ConfirmActionCommand.Execute(null);

                var deadline = DateTime.UtcNow.AddSeconds(3);
                while (DateTime.UtcNow < deadline && vm.Proxies.Any(p => p.SubscriptionId == "sub-2"))
                {
                    await Task.Delay(25);
                }

                Assert.DoesNotContain(vm.Proxies, p => p.SubscriptionId == "sub-2");
                Assert.Equal(RuleAction.Block, vm.RulesList.Single(r => r.Id == "r-s3").Action);
                Assert.Null(vm.RulesList.Single(r => r.Id == "r-s3").ProxyId);
                Assert.True(vm.TryMatchFastRule("app2.exe", "s3.test", out TrafficRule? fastS3));
                Assert.Equal(RuleAction.Block, fastS3!.Action);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task QuickCreateRuleFromLog_BindsTargetApp_PersistsToPermanentConfig_AndUpdatesFastRuleIndex()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13e-quick-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string settingsPath = Path.Combine(tempDir, "settings.json");
            var settingsSvc = new SettingsService(settingsPath);
            settingsSvc.Save(new AppSettings
            {
                Proxies = new List<ProxyItem>
                {
                    new() { Id = "p1", Name = "Main", IpAddress = "127.0.0.1", Port = 8080, IsEnabled = true }
                },
                Config = new AppConfig
                {
                    CurrentMode = RuleMode.BlackList,
                    DefaultProxyProfileId = "p1",
                    LocalProxyPort = TestPortAllocator.AllocateConsecutiveCoreBasePort()
                }
            });

            var coord = new FakeCoordinator(PolicyDocument.CreateEmpty() with
            {
                Generation = 1,
                Profiles = new[] { new ProxyProfile("p1", "Main", ProfileProtocol.Http, "127.0.0.1", 8080, IsEnabled: true) },
                DefaultProxyProfileId = "p1"
            });

            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                var logWithPath = new ConnectionLog
                {
                    ProcessName = "curl.exe",
                    ProcessPath = @"C:\Tools\Bin\..\curl.exe",
                    Host = "api.quick.test:443"
                };

                await vm.QuickCreateRuleFromLogAsync(logWithPath, viaProxy: true);

                TrafficRule created = Assert.Single(vm.RulesList);
                Assert.Equal(RuleAction.Proxy, created.Action);
                Assert.False(created.IsTemporary);
                Assert.Contains("api.quick.test", created.TargetHosts);
                Assert.Contains(@"C:\Tools\curl.exe", created.TargetApps);

                // Must persist to _config.BlackListRules and update FastRuleIndex immediately
                Assert.True(vm.SaveSettingsCore());
                TrafficRule persisted = Assert.Single(settingsSvc.Load().Config.BlackListRules);
                Assert.Contains(@"C:\Tools\curl.exe", persisted.TargetApps);

                Assert.True(vm.TryMatchFastRule(@"C:\Tools\curl.exe", "api.quick.test", out TrafficRule? matched));
                Assert.Equal(RuleAction.Proxy, matched!.Action);

                // Must survive full reload / restart
                var vmReloaded = new MainViewModel(coord, new SettingsService(settingsPath), new FakeLifecycleOps(), skipStartupSideEffects: true);
                try
                {
                    TrafficRule reloaded = Assert.Single(vmReloaded.RulesList);
                    Assert.Contains(@"C:\Tools\curl.exe", reloaded.TargetApps);
                    Assert.True(vmReloaded.TryMatchFastRule(@"C:\Tools\curl.exe", "api.quick.test", out TrafficRule? matchedReloaded));
                    Assert.Equal(RuleAction.Proxy, matchedReloaded!.Action);
                }
                finally
                {
                    vmReloaded.Cleanup();
                }
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task ModalAppSelection_AndSaveFirewallRule_PreserveNormalizedFullExePaths()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13e-exepath-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string settingsPath = Path.Combine(tempDir, "settings.json");
            var settingsSvc = new SettingsService(settingsPath);
            settingsSvc.Save(new AppSettings
            {
                Config = new AppConfig
                {
                    CurrentMode = RuleMode.BlackList,
                    LocalProxyPort = TestPortAllocator.AllocateConsecutiveCoreBasePort()
                }
            });

            var coord = new FakeCoordinator(PolicyDocument.CreateEmpty() with { Generation = 1 });
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                // 1. Selecting active process with FilePath must preserve full normalized .exe path
                vm.ModalSelectedActiveProcess = new ActiveProcessInfo
                {
                    ProcessName = "chrome.exe",
                    FilePath = @"D:\Apps\Chrome\..\Chrome\chrome.exe"
                };
                Assert.Equal(@"D:\Apps\Chrome\chrome.exe", vm.ModalProcessName);

                // 2. Saving a regular rule from modal must keep normalized full path
                vm.OpenRuleModalCommand.Execute(null);
                vm.ModalAction = RuleAction.Block;
                vm.ModalProcessName = @"C:\Games\Sub\..\game.exe";
                vm.ModalHost = "ads.game.test";
                await vm.SaveRuleFromModalAsync();

                TrafficRule uiRule = Assert.Single(vm.RulesList);
                Assert.Contains(@"C:\Games\game.exe", uiRule.TargetApps);

                // 3. Saving a firewall-only rule must preserve normalized full path on ScopeId and SavedFirewallRule
                await vm.SaveFirewallOnlyRuleFromModalAsync(
                    editingRuleId: null,
                    processName: @"C:\Tools\Sub\..\tool.exe",
                    hostPattern: "telemetry.tool.test",
                    action: RuleAction.Block,
                    proxyId: null);

                PolicyRule fwRule = Assert.Single(coord.DraftDoc.FirewallRules!, r => r.DestinationPattern == "telemetry.tool.test");
                Assert.Equal(@"C:\Tools\tool.exe", fwRule.ScopeId);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task FirewallMonitorDirectionChange_OnExpandedTrafficRule_DoesNotOverwriteSiblingRows()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13e-rowdir-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string settingsPath = Path.Combine(tempDir, "settings.json");
            var settingsSvc = new SettingsService(settingsPath);
            var multiRule = new TrafficRule
            {
                Id = "multi-row-1",
                IsEnabled = true,
                Action = RuleAction.Direct,
                BlockDirection = BlockDirection.Both,
                TargetApps = new List<string> { @"C:\Apps\multi.exe" },
                TargetHosts = new List<string> { "alpha.example", "beta.example" }
            };
            settingsSvc.Save(new AppSettings
            {
                Config = new AppConfig
                {
                    CurrentMode = RuleMode.BlackList,
                    BlackListRules = new List<TrafficRule> { multiRule },
                    LocalProxyPort = TestPortAllocator.AllocateConsecutiveCoreBasePort()
                }
            });

            var coord = new FakeCoordinator(PolicyDocument.CreateEmpty() with { Generation = 1 });
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                var config = settingsSvc.Load().Config;
                PolicyDocument doc = vm.BuildPolicyDocumentFromUi(PolicyDocument.CreateEmpty() with { Generation = 1 }, config, new List<ProxyItem>());
                await ((INetworkCoordinator)coord).SaveDraftAsync(new PolicySaveRequestDto
                {
                    PolicyJson = JsonSerializer.Serialize(doc, PolicyStore.JsonOptions)
                });

                await vm.FirewallMonitorVm.LoadActiveRulesAsync();
                Assert.DoesNotContain(vm.FirewallMonitorVm.ActiveRules, r => r.RuleId.EndsWith("-alpha.example", StringComparison.OrdinalIgnoreCase));

                PolicyRule alphaPolicyRule = Assert.Single(doc.ProxyRules!,
                    r => r.RuleId.EndsWith("-alpha.example", StringComparison.OrdinalIgnoreCase));
                await vm.FirewallMonitorVm.UpdateRuleDirectionAsync(
                    new ActiveRuleItem
                    {
                        RuleId = alphaPolicyRule.RuleId,
                        Scope = @"C:\Apps\multi.exe",
                        Pattern = "alpha.example",
                        Action = "Proxy",
                        Direction = "Both",
                        Origin = PolicyRuleOrigin.Proxy
                    },
                    "Inbound");

                Assert.True(vm.SaveSettingsCore());
                PolicyDocument rebuilt = vm.BuildPolicyDocumentFromUi(PolicyDocument.CreateEmpty(), settingsSvc.Load().Config, new List<ProxyItem>());

                PolicyRule rebuiltAlpha = Assert.Single(rebuilt.ProxyRules!, r => r.DestinationPattern == "alpha.example");
                PolicyRule rebuiltBeta = Assert.Single(rebuilt.ProxyRules!, r => r.DestinationPattern == "beta.example");
                Assert.Equal(TrafficDirection.Inbound, rebuiltAlpha.Direction);
                Assert.Equal(TrafficDirection.Both, rebuiltBeta.Direction);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    private static Task InvokePrivateAsync(object instance, string methodName, params object?[] args)
    {
        var method = instance.GetType().GetMethod(methodName, System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Public)
            ?? throw new MissingMethodException(instance.GetType().FullName, methodName);
        return (Task)method.Invoke(instance, args)!;
    }

    [Fact]
    public async Task Startup_PreservesPendingRestart_AndDoesNotDoubleRestartOrRaceWithSubscriptions()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13e-startup-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            // Part A: Real PolicyCoordinator must restore HasPendingRestart when Draft differs from Effective on disk
            var store = new PolicyStore(Path.Combine(tempDir, "policy-store"));
            var sub = new SubscriptionSource("sub-1", "Provider", "https://sub.example.invalid/tok", LastSuccessfulUpdateUtc: DateTimeOffset.UtcNow);
            var subProfile = new ProxyProfile("p-sub-1", "SubNode", ProfileProtocol.VLess, "203.0.113.20", 443, IsEnabled: true, SubscriptionId: "sub-1", IsPinned: true);

            PolicyDocument activeDoc = PolicyDocument.CreateEmpty() with
            {
                Generation = 3,
                ListMode = PolicyListMode.BlackList,
                GlobalTransportMode = TransportMode.Mixed,
                Subscriptions = new[] { sub },
                Profiles = new[] { subProfile },
                DefaultProxyProfileId = "p-sub-1"
            };
            PolicyDocument draftDoc = activeDoc with
            {
                Rules = new[]
                {
                    new PolicyRule("ui-BlackList-pending-1", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "pending.test", new RouteDecision(RouteAction.Proxy, "p-sub-1"))
                }
            };

            store.SaveEffective(activeDoc);
            store.SaveDraft(draftDoc);

            using var realCoord = new PolicyCoordinator(
                store,
                new NamedPipeIpcClient($"pcn-none-{Guid.NewGuid():N}", "test", "1.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());

            PolicyStateEnvelopeDto loadedState = await ((INetworkCoordinator)realCoord).GetPolicyStateAsync();
            Assert.True(realCoord.HasPendingRestart);
            Assert.True(loadedState.HasPendingRestart);
            Assert.Equal("PendingRestart", loadedState.GenerationStatus);

            // Part B: MainViewModel startup sequence preserves PendingRestart, does not wipe draft or double-restart, and keeps subscription-only Mixed mode
            string settingsPath = Path.Combine(tempDir, "settings.json");
            var settingsSvc = new SettingsService(settingsPath);
            settingsSvc.Save(new AppSettings
            {
                Proxies = new List<ProxyItem>(),
                Config = new AppConfig
                {
                    CurrentMode = RuleMode.BlackList,
                    IsTunMode = true,
                    RoutingMode = ProxyRoutingMode.Mixed,
                    DefaultProxyProfileId = "p-sub-1",
                    LocalProxyPort = TestPortAllocator.AllocateConsecutiveCoreBasePort()
                }
            });

            var coord = new FakeCoordinator(activeDoc)
            {
                DraftDoc = draftDoc,
                HasPendingRestart = true,
                PendingRestartReasons = new List<string> { "Pending rule edit" }
            };

            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                await InvokePrivateAsync(vm, "InitializeCoordinatorAsync");
                await InvokePrivateAsync(vm, "LoadSubscriptionsOnStartupAsync");
                await InvokePrivateAsync(vm, "SyncStartupFirewallAndRulesAsync");

                Assert.True(vm.HasPendingRestart);
                Assert.True(coord.HasPendingRestart);
                Assert.Equal(0, coord.ApplyAndRestartCalls);
                Assert.Equal(0, coord.SaveDraftCalls);
                Assert.Contains(vm.Proxies.SelectMany(p => p.SubscriptionServers), p => p.Id == "p-sub-1");
                Assert.True(vm.CanEnableTunMode);
                Assert.True(vm.IsTunMode);
                Assert.Equal(ProxyRoutingMode.Mixed, vm.RoutingMode);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task OneClickProxyDomainRule_AndDeleteUiRuleFromMonitor_StaySyncedWithActivePolicyUiListFastIndexAndCore()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13e-mon-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string settingsPath = Path.Combine(tempDir, "settings.json");
            var settingsSvc = new SettingsService(settingsPath);
            var uiRule = new TrafficRule
            {
                Id = "r-ui-1",
                IsEnabled = true,
                Action = RuleAction.Proxy,
                ProxyId = "p1",
                TargetApps = new List<string> { "chrome.exe" },
                TargetHosts = new List<string> { "ads.ui.test" }
            };
            settingsSvc.Save(new AppSettings
            {
                Proxies = new List<ProxyItem>
                {
                    new() { Id = "p1", Name = "Main", IpAddress = "127.0.0.1", Port = 8080, IsEnabled = true }
                },
                Config = new AppConfig
                {
                    CurrentMode = RuleMode.BlackList,
                    IsTunMode = true,
                    RoutingMode = ProxyRoutingMode.Tun,
                    DefaultProxyProfileId = "p1",
                    BlackListRules = new List<TrafficRule> { uiRule },
                    LocalProxyPort = TestPortAllocator.AllocateConsecutiveCoreBasePort(),
                    UseImmediateRuleReapplyV350 = true
                }
            });

            var profile = new ProxyProfile("p1", "Main", ProfileProtocol.VLess, "203.0.113.50", 443, IsEnabled: true, Password: "00000000-0000-0000-0000-000000000001");
            var activeDoc = PolicyDocument.CreateEmpty() with
            {
                Generation = 2,
                GlobalTransportMode = TransportMode.TunOnly,
                ListMode = PolicyListMode.BlackList,
                RuleApplicationMode = RuleApplicationMode.ImmediateV350,
                Profiles = new[] { profile },
                DefaultProxyProfileId = "p1",
                Rules = new[]
                {
                    new PolicyRule("ui-BlackList-r-ui-1", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "ads.ui.test", new RouteDecision(RouteAction.Proxy, "p1"))
                }
            };

            var coord = new FakeCoordinator(activeDoc);
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                // Part A: 1-click AllowDomainProxy in ImmediateV350 TunOnly must update ActiveDoc, FirewallRules, and core config without silent ApplyAndRestart
                await vm.FirewallMonitorVm.ApplyOneClickActionAsync(
                    new FirewallMonitorEvent
                    {
                        ProcessName = "firefox.exe",
                        Destination = "oneclick-proxy.test",
                        Transport = MonitorTransport.Wfp,
                        Decision = MonitorDecision.BlockedDefaultDeny
                    },
                    OneClickRuleActionKind.AllowDomainProxy);

                Assert.Contains(coord.ActiveDoc.ProxyRules!, r => r.DestinationPattern == "oneclick-proxy.test" && r.Decision.Action == RouteAction.Proxy);
                Assert.Contains(coord.ActiveDoc.FirewallRules!, r => r.DestinationPattern == "oneclick-proxy.test" && r.Decision.Action == RouteAction.Direct);
                Assert.Contains(settingsSvc.Load().Config.FirewallRules, r => r.DestinationPattern == "oneclick-proxy.test");

                string sbAfterAdd = ProxyControl.Cores.SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(
                    coord.ActiveDoc.Profiles,
                    new ProxyControl.Cores.SingBoxRuntimeOptions(TransportMode: TransportMode.TunOnly),
                    coord.ActiveDoc,
                    coord.ActiveDoc.DefaultProxyProfileId);
                Assert.Contains("oneclick-proxy.test", sbAfterAdd);

                // Part B: ActiveRules in FireWall shows only FireWall rules (no ui-* Proxy rules); deleting ui-* via Rules RemoveRuleCommand removes it from UI, settings, FastRuleIndex, ActivePolicy, and Core config
                await vm.FirewallMonitorVm.LoadActiveRulesAsync();
                Assert.DoesNotContain(vm.FirewallMonitorVm.ActiveRules, r => r.RuleId == "ui-BlackList-r-ui-1");

                TrafficRule uiTrafficRule = Assert.Single(vm.RulesList, r => r.Id == "r-ui-1");
                vm.RemoveRuleCommand.Execute(uiTrafficRule);
                var delDeadline = DateTime.UtcNow.AddSeconds(3);
                while (DateTime.UtcNow < delDeadline && (coord.ActiveDoc.ProxyRules ?? Array.Empty<PolicyRule>()).Any(r => r.RuleId == "ui-BlackList-r-ui-1"))
                {
                    await Task.Delay(20);
                }
                Assert.True(vm.SaveSettingsCore());

                Assert.DoesNotContain(coord.ActiveDoc.ProxyRules!, r => r.RuleId == "ui-BlackList-r-ui-1");
                TrafficRule remainingRule = Assert.Single(vm.RulesList);
                Assert.Contains("oneclick-proxy.test", remainingRule.TargetHosts);
                Assert.DoesNotContain(settingsSvc.Load().Config.BlackListRules, r => r.Id == "r-ui-1");
                Assert.False(vm.TryMatchFastRule("chrome.exe", "ads.ui.test", out _));

                string sbAfterDelete = ProxyControl.Cores.SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(
                    coord.ActiveDoc.Profiles,
                    new ProxyControl.Cores.SingBoxRuntimeOptions(TransportMode: TransportMode.TunOnly),
                    coord.ActiveDoc,
                    coord.ActiveDoc.DefaultProxyProfileId);
                Assert.DoesNotContain("ads.ui.test", sbAfterDelete);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public void FirewallMonitor_DirectionDropdown_GuardsFalseMutations()
    {
        // ComboBox guard helper must reject unloaded / no-removed / unfocused tab-switch and recycling events
        Assert.False(ProxyControl.Views.FirewallMonitorView.ShouldCommitSelection(isLoaded: false, isDropDownOpen: true, isKeyboardFocusWithin: true, removedItemsCount: 1));
        Assert.False(ProxyControl.Views.FirewallMonitorView.ShouldCommitSelection(isLoaded: true, isDropDownOpen: false, isKeyboardFocusWithin: false, removedItemsCount: 1));
        Assert.False(ProxyControl.Views.FirewallMonitorView.ShouldCommitSelection(isLoaded: true, isDropDownOpen: true, isKeyboardFocusWithin: true, removedItemsCount: 0));
        Assert.True(ProxyControl.Views.FirewallMonitorView.ShouldCommitSelection(isLoaded: true, isDropDownOpen: true, isKeyboardFocusWithin: false, removedItemsCount: 1));
        Assert.True(ProxyControl.Views.FirewallMonitorView.ShouldCommitSelection(isLoaded: true, isDropDownOpen: false, isKeyboardFocusWithin: true, removedItemsCount: 1));
    }

    [Fact]
    public async Task DirectSubscriptionsVmRefresh_AndInitialSetupStartup_PreserveSyncAndTransportInvariants()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13e-rev-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var sub = new SubscriptionSource("sub-1", "Provider", "https://sub.example.invalid/tok", LastSuccessfulUpdateUtc: DateTimeOffset.UtcNow);
            var srv1 = new ProxyProfile("p-s1", "Node1", ProfileProtocol.VLess, "203.0.113.10", 443, IsEnabled: true, SubscriptionId: "sub-1", IsPinned: true);
            var srv2 = new ProxyProfile("p-s2", "Node2", ProfileProtocol.VLess, "203.0.113.11", 443, IsEnabled: true, SubscriptionId: "sub-1", IsPinned: true);

            // 1. Direct call to SubscriptionsVm.RefreshSubscriptionAsync when DefaultProxyProfileId was already cleared on refresh
            // must STILL transition implicit Proxy(null) Group/App/Rule entries to Block AND reconcile UI rules & FastRuleIndex.
            var settingsPath1 = Path.Combine(tempDir, "settings1.json");
            var svc1 = new SettingsService(settingsPath1);
            svc1.Save(new AppSettings
            {
                Config = new AppConfig
                {
                    CurrentMode = RuleMode.BlackList,
                    DefaultProxyProfileId = "p-s1",
                    BlackListRules = new List<TrafficRule>
                    {
                        new()
                        {
                            Id = "r-implicit",
                            IsEnabled = true,
                            Action = RuleAction.Proxy,
                            ProxyId = null,
                            TargetApps = new List<string> { "app1.exe" },
                            TargetHosts = new List<string> { "implicit-sub.test" }
                        }
                    },
                    LocalProxyPort = TestPortAllocator.AllocateConsecutiveCoreBasePort()
                }
            });

            var doc1 = PolicyDocument.CreateEmpty() with
            {
                Generation = 1,
                Subscriptions = new[] { sub },
                Profiles = new[] { srv1, srv2 },
                DefaultProxyProfileId = "p-s1",
                Groups = new[] { new PolicyGroup("g1", "Work", DefaultRoute: new RouteDecision(RouteAction.Proxy, null)) },
                Apps = new[] { new AppPolicyEntry("app1.exe", "App1", new[] { "g1" }, DefaultRoute: new RouteDecision(RouteAction.Proxy, null)) },
                Rules = new[] { new PolicyRule("ui-BlackList-r-implicit", RuleScopeKind.App, "app1.exe", DestinationMatchKind.ExactDomain, "implicit-sub.test", new RouteDecision(RouteAction.Proxy, null)) }
            };

            var coord1 = new FakeCoordinator(doc1);
            var notifications = new List<string>();
            coord1.OnAddAndFetchUrl = _ =>
            {
                // Simulate coordinator clearing DefaultProxyProfileId first before returning state
                var clearedDoc = coord1.DraftDoc with
                {
                    Profiles = new[] { srv2 },
                    DefaultProxyProfileId = null
                };
                return new CoordinatorActionResultDto
                {
                    Success = true,
                    State = new PolicyStateEnvelopeDto
                    {
                        DraftPolicyJson = JsonSerializer.Serialize(clearedDoc, PolicyStore.JsonOptions),
                        ActivePolicyJson = JsonSerializer.Serialize(coord1.ActiveDoc, PolicyStore.JsonOptions),
                        ConflictCount = new ProxyControl.Policy.PolicyEvaluator(clearedDoc).Validate().Conflicts.Count
                    }
                };
            };

            var vm1 = new MainViewModel(coord1, svc1, new FakeLifecycleOps(), skipStartupSideEffects: true);
            vm1.SubscriptionsVm.NotificationRequested += msg => notifications.Add(msg);
            try
            {
                await vm1.SubscriptionsVm.ReloadAsync();
                vm1.SyncSubscriptionsToProxies();

                SubscriptionGroupItem subGroup = Assert.Single(vm1.SubscriptionsVm.Subscriptions);
                bool ok = await vm1.SubscriptionsVm.RefreshSubscriptionAsync(subGroup);
                Assert.True(ok);

                // Implicit Proxy(null) rules in coordinator draft & UI & FastRuleIndex must all be Block now
                Assert.Equal(RouteAction.Block, Assert.Single(coord1.DraftDoc.Groups).DefaultRoute!.Action);
                Assert.Equal(RouteAction.Block, Assert.Single(coord1.DraftDoc.Apps).DefaultRoute!.Action);
                Assert.Equal(RouteAction.Block, Assert.Single(coord1.DraftDoc.ProxyRules!).Decision.Action);
                Assert.Contains(notifications, n => n.Contains("Conflict (Block)", StringComparison.OrdinalIgnoreCase));

                Assert.Equal(RuleAction.Block, Assert.Single(vm1.RulesList).Action);
                Assert.True(vm1.TryMatchFastRule("app1.exe", "implicit-sub.test", out TrafficRule? matched));
                Assert.Equal(RuleAction.Block, matched!.Action);
            }
            finally
            {
                vm1.Cleanup();
            }

            // 2. Startup with IsInitialSetupRequired=true and coordinator GlobalTransportMode=ProxyOnly must NOT overwrite persisted Mixed mode
            var settingsPath2 = Path.Combine(tempDir, "settings2.json");
            var svc2 = new SettingsService(settingsPath2);
            svc2.Save(new AppSettings
            {
                Config = new AppConfig
                {
                    CurrentMode = RuleMode.BlackList,
                    IsTunMode = true,
                    RoutingMode = ProxyRoutingMode.Mixed,
                    DefaultProxyProfileId = "p-s2",
                    LocalProxyPort = TestPortAllocator.AllocateConsecutiveCoreBasePort()
                }
            });

            var firstRunDoc = PolicyDocument.CreateEmpty() with
            {
                Generation = 0,
                GlobalTransportMode = TransportMode.ProxyOnly,
                Subscriptions = new[] { sub },
                Profiles = new[] { srv2 }
            };
            var coord2 = new FakeCoordinator(firstRunDoc);
            var vm2 = new MainViewModel(coord2, svc2, new FakeLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                await InvokePrivateAsync(vm2, "InitializeCoordinatorAsync");
                Assert.Equal(ProxyRoutingMode.Mixed, vm2.RoutingMode);
                Assert.True(vm2.IsTunMode);
            }
            finally
            {
                vm2.Cleanup();
            }
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }
}
