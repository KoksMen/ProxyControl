using System;
using System.Collections.Generic;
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
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket15bHonestUiAndSyncTests
{
    private sealed class FakeLifecycleOps15b : ILifecycleSystemOperations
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
        public Task<ExitWfpPromptResult> ShowWfpExitPromptAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(new ExitWfpPromptResult(ExitWfpChoice.KeepWfpAndExit));
        public Task<bool> ShowWfpCleanupFailurePromptAsync(string sanitizedError, CancellationToken cancellationToken = default)
            => Task.FromResult(false);
        public void ShutdownApplication() { }
        public bool RestartAsAdmin() => false;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default)
            => Task.FromResult(string.Empty);
    }

    private sealed class StubCoordinator15b : INetworkCoordinator
    {
        public PolicyDocument ActiveDoc { get; set; } = PolicyDocument.CreateEmpty();
        public PolicyDocument? DraftDoc { get; set; }
        public bool HasPendingRestart { get; set; }
        public bool TunActive { get; set; }
        public bool CoreRunning { get; set; }
        public RuleApplicationMode RuleApplicationMode { get; set; } = RuleApplicationMode.PendingRestart;
        public int SaveDraftCalls { get; private set; }
        public int ApplyAndRestartCalls { get; private set; }
        public int ApplyFirewallOnlyCalls { get; private set; }
        public List<bool> StopProtectionKeepWfpHistory { get; } = new();
        public Func<PolicyApplyRestartRequestDto?, CancellationToken, Task<PolicyApplyResponseDto>>? OnApplyFirewallOnly { get; set; }
        public Func<PolicyApplyRestartRequestDto?, CancellationToken, Task<PolicyApplyResponseDto>>? OnApplyAndRestart { get; set; }

        public event Action? PolicyChanged;

        public int LocalProxyPort { get; set; } = 8000;
        public int LocalDnsPort => 53;

        public void RaisePolicyChanged() => PolicyChanged?.Invoke();

        public PolicyStateEnvelopeDto BuildEnvelope() => new()
        {
            ActiveGeneration = ActiveDoc.Generation,
            GenerationStatus = HasPendingRestart ? "PendingRestart" : "Active",
            RuleApplicationMode = RuleApplicationMode,
            HasPendingRestart = HasPendingRestart,
            ActivePolicyJson = JsonSerializer.Serialize(ActiveDoc, PolicyStore.JsonOptions),
            DraftPolicyJson = JsonSerializer.Serialize(DraftDoc ?? ActiveDoc, PolicyStore.JsonOptions)
        };

        public Task<PolicyStateEnvelopeDto> InitializeAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(BuildEnvelope());

        public Task<PolicyStateEnvelopeDto> GetPolicyStateAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(BuildEnvelope());

        public Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicySaveRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            SaveDraftCalls++;
            var doc = JsonSerializer.Deserialize<PolicyDocument>(request.PolicyJson, PolicyStore.JsonOptions)!;
            DraftDoc = doc;
            if (doc.RuleApplicationMode == RuleApplicationMode.ImmediateV350)
            {
                ActiveDoc = doc;
                HasPendingRestart = false;
            }
            else
            {
                HasPendingRestart = true;
            }
            return Task.FromResult(BuildEnvelope());
        }

        public async Task<PolicyApplyResponseDto> ApplyAndRestartAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            ApplyAndRestartCalls++;
            if (OnApplyAndRestart != null)
            {
                return await OnApplyAndRestart(request, cancellationToken);
            }
            if (DraftDoc != null) ActiveDoc = DraftDoc;
            HasPendingRestart = false;
            TunActive = ActiveDoc.GlobalTransportMode is TransportMode.TunOnly or TransportMode.Mixed;
            CoreRunning = true;
            return new PolicyApplyResponseDto { Success = true, State = BuildEnvelope() };
        }

        public async Task<PolicyApplyResponseDto> ApplyFirewallOnlyAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            ApplyFirewallOnlyCalls++;
            if (OnApplyFirewallOnly != null)
            {
                return await OnApplyFirewallOnly(request, cancellationToken);
            }
            return new PolicyApplyResponseDto { Success = true, State = BuildEnvelope() };
        }

        public Task<PolicyStateEnvelopeDto> StopProtectionAsync(ProtectionStopRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            StopProtectionKeepWfpHistory.Add(request.KeepWfpPolicy);
            TunActive = false;
            CoreRunning = false;
            return Task.FromResult(BuildEnvelope());
        }

        public CoordinatorSimulationResultDto EvaluateConnection(PolicySimulateRequestDto request)
            => new() { Action = "Direct" };

        public string EvaluateDomainAction(string domain) => "Direct";

        public Task<CoordinatorActionResultDto> ImportShareUriAsync(ImportUriRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });

        public Task<CoordinatorActionResultDto> ImportSubscriptionAsync(ImportSubscriptionRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });

        public Task<CoordinatorActionResultDto> AddAndFetchSubscriptionUrlAsync(AddSubscriptionUrlRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });

        public Task<CoordinatorActionResultDto> RefreshAllSubscriptionsAsync(string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });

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

        public int? GetActiveCoreSocksPort() => null;
        public string? GetActiveCoreAuthPassword() => null;
        public FirewallMode ActiveProtectionMode => FirewallMode.Normal;
        public bool HasActivePolicy => true;
        public void Dispose() { }
    }

    [Fact]
    public void UiPolicySynchronizer_UpdatesGlobalDefaultRoute_WhenSwitchingBlackListAndWhiteList_EvenWithAppsPresent()
    {
        var baseDoc = PolicyDocument.CreateEmpty() with
        {
            Apps = new[]
            {
                new AppPolicyEntry("app-1", "curl.exe", new[] { "grp-1" }, new RouteDecision(RouteAction.Direct))
            },
            ListMode = PolicyListMode.WhiteList,
            GlobalDefaultRoute = new RouteDecision(RouteAction.Direct)
        };

        var proxy = new ProxyItem
        {
            Id = "proxy-1",
            Name = "Main Proxy",
            IpAddress = "127.0.0.1",
            Port = 1080,
            Type = ProxyType.Socks5,
            IsEnabled = true
        };

        var config = new AppConfig
        {
            CurrentMode = RuleMode.BlackList,
            DefaultProxyProfileId = "proxy-1"
        };

        var sync = new UiPolicySynchronizer();
        PolicyDocument blackDoc = sync.BuildPolicyDocumentFromUi(
            baseDoc,
            config,
            new[] { proxy },
            new UiPolicySyncInput(
                FirewallMode.Normal,
                ProxyRoutingMode.SystemProxy,
                8000,
                UseImmediateRuleReapplyV350: false,
                CoreEngineKind.SingBox,
                LocalDnsPort: 53,
                SelectedBlackListProfileId: "proxy-1"));

        Assert.Equal(PolicyListMode.BlackList, blackDoc.ListMode);
        Assert.Equal(RouteAction.Proxy, blackDoc.GlobalDefaultRoute?.Action);
        Assert.Equal("proxy-1", blackDoc.GlobalDefaultRoute?.ProfileId);

        config.CurrentMode = RuleMode.WhiteList;
        PolicyDocument whiteDoc = sync.BuildPolicyDocumentFromUi(
            blackDoc,
            config,
            new[] { proxy },
            new UiPolicySyncInput(
                FirewallMode.Normal,
                ProxyRoutingMode.SystemProxy,
                8000,
                UseImmediateRuleReapplyV350: false,
                CoreEngineKind.SingBox,
                LocalDnsPort: 53,
                SelectedBlackListProfileId: "proxy-1"));

        Assert.Equal(PolicyListMode.WhiteList, whiteDoc.ListMode);
        Assert.Equal(RouteAction.Direct, whiteDoc.GlobalDefaultRoute?.Action);
    }

    [Fact]
    public void MainViewModel_SyncUiIndicatorsFromEnvelope_SyncsListModeBackToUi()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-15b-listmode-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new StubCoordinator15b
            {
                ActiveDoc = PolicyDocument.CreateEmpty() with { ListMode = PolicyListMode.WhiteList }
            };
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps15b(), skipStartupSideEffects: true);
            try
            {
                Assert.True(vm.IsBlackListMode);
                vm.SyncUiIndicatorsFromEnvelopeForTest(coord.BuildEnvelope());
                Assert.False(vm.IsBlackListMode);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                System.Diagnostics.Debug.WriteLine($"Test temp dir cleanup skipped: {ex.Message}");
            }
        }
    }

    [Fact]
    public async Task MainViewModel_PendingRestartMode_SwitchingToTun_ShowsPendingApplyInsteadOfTunActive()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-15b-tunstatus-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new StubCoordinator15b { RuleApplicationMode = RuleApplicationMode.PendingRestart };
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps15b(), skipStartupSideEffects: true);
            try
            {
                vm.Proxies.Add(new ProxyItem
                {
                    Id = "p1",
                    Name = "P1",
                    IpAddress = "127.0.0.1",
                    Port = 1080,
                    Type = ProxyType.Socks5,
                    IsEnabled = true
                });
                vm.UseImmediateRuleReapplyV350 = false;
                vm.IsProxyRunning = true;

                vm.RoutingMode = ProxyRoutingMode.Tun;
                await Task.Delay(50);

                Assert.True(vm.HasPendingRestart);
                Assert.DoesNotContain("TUN (", vm.TunModeStatus, StringComparison.OrdinalIgnoreCase);
                Assert.True(
                    vm.TunModeStatus.Contains("Pending", StringComparison.OrdinalIgnoreCase)
                    || vm.TunModeStatus.Contains("Ожидает", StringComparison.OrdinalIgnoreCase),
                    $"Expected pending apply status, got: {vm.TunModeStatus}");

                await vm.ApplyPendingRestartForTestAsync();
                Assert.False(vm.HasPendingRestart);
                Assert.Contains("TUN (", vm.TunModeStatus, StringComparison.OrdinalIgnoreCase);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                System.Diagnostics.Debug.WriteLine($"Test temp dir cleanup skipped: {ex.Message}");
            }
        }
    }

    [Fact]
    public async Task MainViewModel_ToggleProxyOff_NeverTouchesFirewall_AndShowsFirewallActiveInStatus()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-15b-toggle-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new StubCoordinator15b();
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps15b(), skipStartupSideEffects: true);
            try
            {
                vm.KeepWfpOnExit = false;
                vm.SetSelectedFirewallModeWithoutApply(FirewallMode.Normal);
                vm.IsProxyRunning = false;

                await vm.StopCoordinatorProtectionOnToggleOffAsync();
                Assert.Single(coord.StopProtectionKeepWfpHistory);
                Assert.True(coord.StopProtectionKeepWfpHistory[0]);
                Assert.Equal(FirewallMode.Normal, vm.SelectedFirewallMode);
                Assert.Contains("FireWall", vm.ProxyStatusText, StringComparison.OrdinalIgnoreCase);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                System.Diagnostics.Debug.WriteLine($"Test temp dir cleanup skipped: {ex.Message}");
            }
        }
    }

    [Fact]
    public async Task MainViewModel_ImportSettingsSnapshot_AppliesConfigToCoordinatorImmediately()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-15b-import-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new StubCoordinator15b();
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps15b(), skipStartupSideEffects: true);
            try
            {
                int initialSaves = coord.SaveDraftCalls;
                var imported = new AppSettings
                {
                    Config = new AppConfig
                    {
                        CurrentMode = RuleMode.WhiteList,
                        RoutingMode = ProxyRoutingMode.SystemProxy,
                        LocalProxyPort = 9090
                    },
                    Proxies = new List<ProxyItem>
                    {
                        new()
                        {
                            Id = "imp-1",
                            Name = "Imported",
                            IpAddress = "10.0.0.2",
                            Port = 1080,
                            Type = ProxyType.Socks5,
                            IsEnabled = true
                        }
                    }
                };

                vm.ImportSettingsSnapshot(imported);
                await Task.Delay(50);

                Assert.False(vm.IsBlackListMode);
                Assert.Equal(9090, vm.LocalProxyPort);
                Assert.True(coord.SaveDraftCalls > initialSaves);
                Assert.Equal(PolicyListMode.WhiteList, coord.DraftDoc?.ListMode);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                System.Diagnostics.Debug.WriteLine($"Test temp dir cleanup skipped: {ex.Message}");
            }
        }
    }

    [Fact]
    public void DnsProxyService_FindsPinnedSubscriptionServer_AndUsesDefaultProxyProfileId()
    {
        var monitor = new TrafficMonitorService();
        var dns = new DnsProxyService(monitor) { EnableSystemDnsConfiguration = false };

        var unpinnedSubServer = new ProxyItem
        {
            Id = "sub-srv-unpinned",
            Name = "Unpinned",
            IpAddress = "10.0.0.1",
            Port = 1080,
            Type = ProxyType.Socks5,
            IsEnabled = true,
            SubscriptionId = "sub-1",
            IsPinned = false
        };
        var pinnedSubServer = new ProxyItem
        {
            Id = "sub-srv-pinned",
            Name = "Pinned",
            IpAddress = "10.0.0.2",
            Port = 1081,
            Type = ProxyType.Socks5,
            IsEnabled = true,
            SubscriptionId = "sub-1",
            IsPinned = true
        };
        var subGroup = new ProxyItem
        {
            Id = "sub-1",
            Name = "MySub",
            IsSubscription = true,
            IsEnabled = true
        };
        subGroup.SubscriptionServers.Add(unpinnedSubServer);
        subGroup.SubscriptionServers.Add(pinnedSubServer);

        var config = new AppConfig
        {
            CurrentMode = RuleMode.BlackList,
            DefaultProxyProfileId = "sub-srv-pinned",
            BlackListRules = new List<TrafficRule>
            {
                new()
                {
                    Id = "r1",
                    IsEnabled = true,
                    Action = RuleAction.Proxy,
                    TargetApps = new List<string> { "*" },
                    TargetHosts = new List<string> { "example.org" }
                }
            }
        };

        dns.UpdateConfig(config, new List<ProxyItem> { subGroup });
        var (action, proxy, _) = dns.ResolveDnsDecisionForTest("example.org");
        Assert.Equal(RuleAction.Proxy, action);
        Assert.NotNull(proxy);
        Assert.Equal("sub-srv-pinned", proxy!.Id);

        // Unpinned server cannot be used as default proxy
        config.DefaultProxyProfileId = "sub-srv-unpinned";
        dns.UpdateConfig(config, new List<ProxyItem> { subGroup });
        var (blockedAction, blockedProxy, blockCode) = dns.ResolveDnsDecisionForTest("example.org");
        Assert.Equal(RuleAction.Block, blockedAction);
        Assert.Null(blockedProxy);
        Assert.Equal(2, blockCode); // DnsResponseCode.ServFail
    }

    [Fact]
    public async Task FirewallModeSwitch_UsesFirewallOnly_AndRapidSwitchCancelsPreviousWithoutOverwritingNewerChoice()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-15b-fwrace-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var firstCallStarted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var releaseFirstCall = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            int callCount = 0;

            var coord = new StubCoordinator15b
            {
                OnApplyFirewallOnly = async (_, ct) =>
                {
                    int idx = Interlocked.Increment(ref callCount);
                    if (idx == 1)
                    {
                        firstCallStarted.TrySetResult(true);
                        await releaseFirstCall.Task.WaitAsync(ct);
                        return new PolicyApplyResponseDto
                        {
                            Success = false,
                            ErrorCode = IpcErrorCode.ApplyFailedRolledBack,
                            ErrorMessage = "Simulated stale failure"
                        };
                    }
                    return new PolicyApplyResponseDto { Success = true, State = new PolicyStateEnvelopeDto() };
                }
            };

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps15b(), skipStartupSideEffects: true);
            try
            {
                // Switch rapidly: Normal -> AllowOutgoing (slow/failing) -> BlockAll (succeeds)
                vm.SelectedFirewallMode = FirewallMode.AllowOutgoing;
                await firstCallStarted.Task;

                vm.SelectedFirewallMode = FirewallMode.BlockAll;
                Task? secondTask = vm.LastFirewallSettingsApplyTask;
                if (secondTask != null) await secondTask;

                // Now let the first (stale) call fail; it must NOT overwrite BlockAll!
                releaseFirstCall.TrySetResult(true);
                await Task.Delay(50);

                Assert.Equal(0, coord.ApplyAndRestartCalls);
                Assert.True(coord.ApplyFirewallOnlyCalls >= 2);
                Assert.Equal(FirewallMode.BlockAll, vm.SelectedFirewallMode);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                System.Diagnostics.Debug.WriteLine($"Test temp dir cleanup skipped: {ex.Message}");
            }
        }
    }

    [Fact]
    public async Task FirewallMonitorViewModel_RapidProtectionModeSwitch_CancelsPreviousAndKeepsLatestSelection()
    {
        var firstStarted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirst = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var tokens = new List<CancellationToken>();

        var monitorVm = new FirewallMonitorViewModel(
            new CoordinatorFirewallMonitorRuleApplier(new StubCoordinator15b()),
            setProtectionModeCallback: async mode =>
            {
                if (mode == "AllowOutgoing")
                {
                    firstStarted.TrySetResult(true);
                    await releaseFirst.Task;
                    throw new InvalidOperationException("Stale failure");
                }
            });

        monitorVm.SelectedProtectionMode = "AllowOutgoing";
        await firstStarted.Task;

        monitorVm.SelectedProtectionMode = "Disabled";
        Task? secondTask = monitorVm.LastProtectionModeApplyTask;
        if (secondTask != null) await secondTask;

        releaseFirst.TrySetResult(true);
        await Task.Delay(50);

        Assert.Equal("Disabled", monitorVm.SelectedProtectionMode);
    }

    [Fact]
    public async Task CoordinatorFirewallMonitorRuleApplier_PendingRestartMode_NeverRestartsCoreSilently_AndSavesDirection()
    {
        var coord = new StubCoordinator15b
        {
            RuleApplicationMode = RuleApplicationMode.PendingRestart,
            ActiveDoc = PolicyDocument.CreateEmpty() with
            {
                RuleApplicationMode = RuleApplicationMode.PendingRestart,
                GlobalTransportMode = TransportMode.TunOnly
            },
            DraftDoc = PolicyDocument.CreateEmpty() with
            {
                RuleApplicationMode = RuleApplicationMode.PendingRestart,
                GlobalTransportMode = TransportMode.TunOnly,
                Rules = new[]
                {
                    new PolicyRule("ui-BlackList-draft", RuleScopeKind.App, "app.exe", DestinationMatchKind.ExactDomain, "draft.example", new RouteDecision(RouteAction.Proxy, "p1"))
                }
            }
        };

        var applier = new CoordinatorFirewallMonitorRuleApplier(coord);

        // 1. Adding a Proxy domain preset in PendingRestart mode must NOT call ApplyAndRestartAsync (applies КПП 1 Allow only to WFP)
        await applier.ApplyRuleAsync(new FirewallMonitorRuleRequest
        {
            ProcessName = "curl.exe",
            DomainPattern = "api.example.com",
            ActionKind = OneClickRuleActionKind.AllowDomainProxy
        });
        Assert.Equal(0, coord.ApplyAndRestartCalls);
        Assert.Equal(1, coord.ApplyFirewallOnlyCalls);

        // 2. Adding a firewall-only Direct rule uses ApplyFirewallOnlyAsync, not ApplyAndRestartAsync
        await applier.ApplyRuleAsync(new FirewallMonitorRuleRequest
        {
            ProcessName = "ping.exe",
            DomainPattern = "*",
            ActionKind = OneClickRuleActionKind.AllowAppDirect
        });
        Assert.Equal(0, coord.ApplyAndRestartCalls);
        Assert.Equal(2, coord.ApplyFirewallOnlyCalls);

        // 3. Updating direction on a firewall rule persists Inbound and calls ApplyFirewallOnlyAsync
        var fwRule = coord.DraftDoc!.FirewallRules!.First(r => string.Equals(r.ScopeId, "ping.exe", StringComparison.OrdinalIgnoreCase));
        await applier.UpdateRuleDirectionAsync(fwRule.RuleId, "Inbound");
        var updatedRule = coord.DraftDoc!.FirewallRules!.First(r => r.RuleId == fwRule.RuleId);
        Assert.Equal(TrafficDirection.Inbound, updatedRule.Direction);
        Assert.Equal(3, coord.ApplyFirewallOnlyCalls);

        // 4. Deleting a ui- rule in PendingRestart mode must NOT silently call ApplyAndRestartAsync
        await applier.DeleteRuleAsync("ui-BlackList-draft");
        Assert.Equal(0, coord.ApplyAndRestartCalls);
        Assert.DoesNotContain(coord.DraftDoc!.ProxyRules!, r => r.RuleId == "ui-BlackList-draft");
    }

    [Fact]
    public async Task PolicyCoordinator_ApplyAndRestart_RollsBackWfpToPreviousGeneration_WhenCoreStartFails()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-15b-rollback-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"pcn-fw-mock-{Guid.NewGuid():N}";
        var appliedModes = new List<FirewallMode>();

        using var fwServer = new NamedPipeIpcServer(pipeName, (req, _) =>
        {
            if (req.Command == IpcCommands.FirewallApplyPlan && !string.IsNullOrWhiteSpace(req.PayloadJson))
            {
                var plan = JsonSerializer.Deserialize<FirewallPlanDto>(req.PayloadJson, IpcFraming.JsonOptions);
                if (plan != null)
                {
                    lock (appliedModes) appliedModes.Add(plan.ProtectionMode);
                }
            }
            return Task.FromResult(IpcResponse.Ok(req.CorrelationId, JsonSerializer.Serialize(new FirewallApplyResultDto
            {
                Applied = true,
                DryRunMode = true
            }, IpcFraming.JsonOptions)));
        });
        fwServer.Start();

        try
        {
            using var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient(pipeName, "test", "1.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());

            var profile = new ProxyProfile("sub-vless-rb", "SubVLESS", ProfileProtocol.VLess, "vless.example.invalid", 443,
                Password: "00000000-0000-0000-0000-000000000002",
                Security: new StreamSecuritySettings(StreamSecurityKind.Tls, ServerName: "vless.example.invalid"));

            var initial = PolicyDocument.CreateEmpty() with
            {
                PolicyId = "pol-rb",
                ProtectionMode = FirewallProtectionMode.AllowOutgoing,
                GlobalTransportMode = TransportMode.ProxyOnly,
                GlobalDefaultRoute = new RouteDecision(RouteAction.Proxy, "sub-vless-rb"),
                Profiles = new[] { profile },
                DefaultProxyProfileId = "sub-vless-rb",
                ActiveCore = CoreEngineKind.Xray
            };

            await coord.SaveDraftAsync(initial, "init-save", CancellationToken.None);
            var initRes = await coord.ApplyAndRestartAsync("init-apply", simulateFirewallFailure: false, CancellationToken.None);
            Assert.True(initRes.Success, initRes.ErrorMessage);

            // Now stage a change to Normal mode with simulated core start failure
            coord.CoreExecutableOverrideForTest = "C:\\fake\\xray.exe";
            coord.SkipCoreCliValidationForTest = true;
            coord.CoreStartHookForTest = (_, _) => throw new InvalidOperationException("Simulated core start crash");

            var nextDraft = initial with { ProtectionMode = FirewallProtectionMode.Normal };
            await coord.SaveDraftAsync(nextDraft, "next-save", CancellationToken.None);
            var failRes = await coord.ApplyAndRestartAsync("next-apply", simulateFirewallFailure: false, CancellationToken.None);

            Assert.False(failRes.Success);
            Assert.Equal(IpcErrorCode.ApplyFailedRolledBack, failRes.ErrorCode);
            // Last WFP plan sent must be the rollback to AllowOutgoing (previous working gen)
            Assert.True(appliedModes.Count >= 3);
            Assert.Equal(FirewallMode.Normal, appliedModes[^2]);
            Assert.Equal(FirewallMode.AllowOutgoing, appliedModes[^1]);
        }
        finally
        {
            await fwServer.StopAsync();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task PolicyCoordinator_ApplyFirewallOnly_PreservesPendingRestart_WhenCoreRequiresRestart_AndImmediateModePreservesCoreError()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-15b-fwonly-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"pcn-fw-mock-{Guid.NewGuid():N}";

        using var fwServer = new NamedPipeIpcServer(pipeName, (req, _) =>
            Task.FromResult(IpcResponse.Ok(req.CorrelationId, JsonSerializer.Serialize(new FirewallApplyResultDto
            {
                Applied = true,
                DryRunMode = true
            }, IpcFraming.JsonOptions))));
        fwServer.Start();

        try
        {
            using var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient(pipeName, "test", "1.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: 19839);

            var profile = new ProxyProfile("sub-vless-imm", "SubVLESS", ProfileProtocol.VLess, "vless.example.invalid", 443,
                Password: "00000000-0000-0000-0000-000000000002",
                Security: new StreamSecuritySettings(StreamSecurityKind.Tls, ServerName: "vless.example.invalid"));

            // 1. Initial setup with enabled profile -> ApplyFirewallOnly must NOT clear PendingRestart because core has not started
            var draft = PolicyDocument.CreateEmpty() with
            {
                PolicyId = "pol-fwonly-keep-pending",
                ProtectionMode = FirewallProtectionMode.Normal,
                GlobalTransportMode = TransportMode.ProxyOnly,
                GlobalDefaultRoute = new RouteDecision(RouteAction.Proxy, "sub-vless-imm"),
                Profiles = new[] { profile },
                DefaultProxyProfileId = "sub-vless-imm",
                ActiveCore = CoreEngineKind.Xray
            };
            await coord.SaveDraftAsync(draft, "save-1", CancellationToken.None);
            var fwRes = await coord.ApplyFirewallOnlyAsync("fw-1", simulateFirewallFailure: false, CancellationToken.None);
            Assert.True(fwRes.Success, fwRes.ErrorMessage);
            Assert.True(fwRes.State.HasPendingRestart);

            // 2. ImmediateV350: core start failure error must NOT be cleared by successful WFP response
            coord.CoreExecutableOverrideForTest = "C:\\fake\\xray.exe";
            coord.SkipCoreCliValidationForTest = true;
            coord.CoreStartHookForTest = (_, _) => throw new InvalidOperationException("Immediate core failure");

            var immDraft = draft with { RuleApplicationMode = RuleApplicationMode.ImmediateV350 };
            PolicyStateEnvelopeDto immState = await coord.SaveDraftAsync(immDraft, "imm-save", CancellationToken.None);
            Assert.False(string.IsNullOrWhiteSpace(immState.LastError));
            Assert.Contains("Immediate core failure", immState.LastError, StringComparison.Ordinal);
        }
        finally
        {
            await fwServer.StopAsync();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }
}
