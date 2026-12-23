using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using ProxyControl.Contracts;
using ProxyControl.Domain;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket17hButtonReentrancyLocksTests
{
    private sealed class BlockingRuleApplier : IFirewallMonitorRuleApplier
    {
        public TaskCompletionSource<bool> Gate { get; set; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Exception? ExceptionToThrow { get; set; }

        public int ApplyRuleCalls;
        public int UpdateDirectionCalls;
        public int PreviewImportCalls;
        public int ImportCalls;
        public int DeleteAllCalls;
        public int DeleteRuleCalls;

        private Task WaitAndMaybeThrowAsync(ref int calls)
        {
            Interlocked.Increment(ref calls);
            return WaitAndMaybeThrowCoreAsync();
        }

        private async Task WaitAndMaybeThrowCoreAsync()
        {
            await Gate.Task.ConfigureAwait(false);
            if (ExceptionToThrow != null) throw ExceptionToThrow;
        }

        public Task ApplyRuleAsync(FirewallMonitorRuleRequest request, CancellationToken cancellationToken = default)
            => WaitAndMaybeThrowAsync(ref ApplyRuleCalls);

        public Task UpdateRuleDirectionAsync(string ruleId, string direction, CancellationToken cancellationToken = default)
            => WaitAndMaybeThrowAsync(ref UpdateDirectionCalls);

        public async Task<ProxyToFirewallImportPlan> PreviewProxyToFirewallImportAsync(CancellationToken cancellationToken = default)
        {
            await WaitAndMaybeThrowAsync(ref PreviewImportCalls);
            return new ProxyToFirewallImportPlan(
                new[] { new PolicyRule("pr1", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Proxy, "p1")) },
                0,
                0);
        }

        public async Task<ProxyToFirewallImportResult> ImportProxyToFirewallAsync(CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref ImportCalls);
            await Task.Yield();
            return new ProxyToFirewallImportResult(1, 0, 0);
        }

        public Task DeleteAllFirewallRulesAsync(CancellationToken cancellationToken = default)
            => WaitAndMaybeThrowAsync(ref DeleteAllCalls);

        public Task DeleteRuleAsync(string ruleId, CancellationToken cancellationToken = default)
            => WaitAndMaybeThrowAsync(ref DeleteRuleCalls);

        public Task<IReadOnlyList<ActiveRuleItem>> GetActiveRulesAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<ActiveRuleItem>>(Array.Empty<ActiveRuleItem>());
    }

    private sealed class BlockingCoordinator : INetworkCoordinator
    {
        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            PropertyNameCaseInsensitive = true,
            Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() }
        };

        public TaskCompletionSource<bool> Gate { get; set; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Exception? ExceptionToThrow { get; set; }
        public PolicyDocument CurrentDocument { get; set; } = CreateSampleDocument();

        public int GetStateCalls;
        public int SaveDraftCalls;
        public int ApplyCalls;
        public int AddSubscriptionCalls;

        public event Action? PolicyChanged { add { } remove { } }
        public int LocalProxyPort { get; set; } = 8000;
        public int LocalDnsPort => 5353;
        public RuleApplicationMode RuleApplicationMode { get; set; } = RuleApplicationMode.PendingRestart;
        public bool HasActivePolicy => true;
        public FirewallMode ActiveProtectionMode => FirewallMode.Normal;
        public string? GetActiveCoreAuthPassword() => null;

        private PolicyStateEnvelopeDto BuildState() => new()
        {
            ActivePolicyJson = JsonSerializer.Serialize(CurrentDocument, JsonOptions),
            DraftPolicyJson = JsonSerializer.Serialize(CurrentDocument, JsonOptions),
            HasPendingRestart = true,
            PendingRestartReasons = new List<string> { "Draft updated" },
            ConflictCount = 1,
            RuleApplicationMode = RuleApplicationMode
        };

        public Task<PolicyStateEnvelopeDto> InitializeAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(BuildState());

        private Task WaitAndMaybeThrowAsync(ref int calls)
        {
            Interlocked.Increment(ref calls);
            return WaitAndMaybeThrowCoreAsync();
        }

        private async Task WaitAndMaybeThrowCoreAsync()
        {
            await Gate.Task.ConfigureAwait(false);
            if (ExceptionToThrow != null) throw ExceptionToThrow;
        }

        public async Task<PolicyStateEnvelopeDto> GetPolicyStateAsync(CancellationToken cancellationToken = default)
        {
            await WaitAndMaybeThrowAsync(ref GetStateCalls);
            return BuildState();
        }

        public async Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicySaveRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            await WaitAndMaybeThrowAsync(ref SaveDraftCalls);
            CurrentDocument = JsonSerializer.Deserialize<PolicyDocument>(request.PolicyJson, JsonOptions)!;
            return BuildState();
        }

        public async Task<PolicyApplyResponseDto> ApplyAndRestartAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            await WaitAndMaybeThrowAsync(ref ApplyCalls);
            return new PolicyApplyResponseDto { Success = true, State = BuildState() };
        }

        public Task<PolicyApplyResponseDto> ApplyFirewallOnlyAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new PolicyApplyResponseDto { Success = true, State = BuildState() });

        public CoordinatorSimulationResultDto EvaluateConnection(PolicySimulateRequestDto request)
            => new() { Action = "Block", ReasonCode = "DefaultDeny", Explanation = "Blocked", WinningLevel = 1 };

        public string EvaluateDomainAction(string domain) => "Block";
        public Task<CoordinatorActionResultDto> ImportShareUriAsync(ImportUriRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildState() });
        public Task<CoordinatorActionResultDto> ImportSubscriptionAsync(ImportSubscriptionRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildState() });
        public async Task<CoordinatorActionResultDto> AddAndFetchSubscriptionUrlAsync(AddSubscriptionUrlRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            await WaitAndMaybeThrowAsync(ref AddSubscriptionCalls);
            return new CoordinatorActionResultDto { Success = true, State = BuildState() };
        }
        public Task<CoordinatorActionResultDto> RefreshAllSubscriptionsAsync(string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildState() });
        public Task<PolicyStateEnvelopeDto> StopProtectionAsync(ProtectionStopRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(BuildState());
        public Task<NetworkServiceStatusDto> GetStatusAsync(string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new NetworkServiceStatusDto());
        public Task<IReadOnlyList<BlockedConnectionEventDto>> GetBlockedEventsAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<BlockedConnectionEventDto>>(Array.Empty<BlockedConnectionEventDto>());
        public Task<IReadOnlyList<CoreConnectionLogDto>> GetRecentCoreConnectionLogsAsync(long afterSequence = 0, DateTimeOffset? sinceUtc = null, CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<CoreConnectionLogDto>>(Array.Empty<CoreConnectionLogDto>());
        public Task RecordBlockedEventAsync(BlockedConnectionEventDto blockedEvent, CancellationToken cancellationToken = default)
            => Task.CompletedTask;
        public int? GetActiveCoreSocksPort() => null;
        public Task<HostsStatusDto?> GetHostsStatusAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> ApproveHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> SetHostsPolicyAsync(SetHostsPolicyRequestDto request, CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RestoreHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> TemporaryUnlockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RelockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public void Dispose() { }
    }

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
        public Task<ExitWfpPromptResult> ShowWfpExitPromptAsync(CancellationToken cancellationToken = default) => Task.FromResult(new ExitWfpPromptResult(ExitWfpChoice.DisableWfpAndExit));
        public Task<bool> ShowWfpCleanupFailurePromptAsync(string sanitizedError, CancellationToken cancellationToken = default) => Task.FromResult(false);
        public void ShutdownApplication() { }
        public bool RestartAsAdmin() => false;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default)
            => Task.FromResult("Running");
    }

    private static PolicyDocument CreateSampleDocument() => new(
        SchemaVersion: 1,
        Generation: 1,
        PolicyId: "pol-17h",
        ProtectionMode: FirewallProtectionMode.Normal,
        GlobalTransportMode: TransportMode.ProxyOnly,
        GlobalDefaultRoute: new RouteDecision(RouteAction.Block),
        Profiles: new[] { new ProxyProfile("p1", "TestProxy", ProfileProtocol.Socks5, "127.0.0.1", 1080) },
        Subscriptions: Array.Empty<SubscriptionSource>(),
        Groups: Array.Empty<PolicyGroup>(),
        Apps: new[] { new AppPolicyEntry("chrome.exe", "Chrome", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "p1"), TransportMode.Mixed) },
        Rules: new[]
        {
            new PolicyRule("r1", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Direct)),
            new PolicyRule("r2", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Proxy, "p1"))
        },
        BlockOverlays: Array.Empty<BlockOverlayEntry>());

    [Fact]
    public async Task FirewallMonitor_ApplyOneClickActionAsync_IgnoresReentry_AndResetsOnException()
    {
        var applier = new BlockingRuleApplier { ExceptionToThrow = new InvalidOperationException("boom") };
        var vm = new FirewallMonitorViewModel(applier);
        var evt = new FirewallMonitorEvent { ProcessName = "chrome.exe", Destination = "example.com", Port = 443 };

        var first = vm.ApplyOneClickActionAsync(evt, OneClickRuleActionKind.AllowDomainProxy);
        Assert.True(vm.IsBusy);
        Assert.False(vm.DeleteRuleCommand.CanExecute(null));
        Assert.False(vm.DeleteAllFirewallRulesCommand.CanExecute(null));
        Assert.False(vm.ImportProxyToFirewallCommand.CanExecute(null));

        var second = vm.ApplyOneClickActionAsync(evt, OneClickRuleActionKind.AllowDomainProxy);
        await second;
        Assert.Equal(1, Volatile.Read(ref applier.ApplyRuleCalls));

        applier.Gate.SetResult(true);
        await Assert.ThrowsAsync<InvalidOperationException>(() => first);
        Assert.False(vm.IsBusy);
        Assert.True(vm.DeleteRuleCommand.CanExecute(null));
    }

    [Fact]
    public async Task FirewallMonitor_UpdateRuleDirectionAsync_IgnoresReentry_AndResetsOnException()
    {
        var applier = new BlockingRuleApplier { ExceptionToThrow = new InvalidOperationException("boom") };
        var vm = new FirewallMonitorViewModel(applier);
        var rule = new ActiveRuleItem { RuleId = "r1", Pattern = "example.com", Direction = "Outbound" };

        var first = vm.UpdateRuleDirectionAsync(rule, "Inbound");
        Assert.True(vm.IsBusy);

        await vm.UpdateRuleDirectionAsync(rule, "Both");
        Assert.Equal(1, Volatile.Read(ref applier.UpdateDirectionCalls));

        applier.Gate.SetResult(true);
        await first;
        Assert.False(vm.IsBusy);
    }

    [Fact]
    public async Task FirewallMonitor_ExecuteImportProxyToFirewallAsync_IgnoresReentry_AndResetsOnException()
    {
        var applier = new BlockingRuleApplier { ExceptionToThrow = new InvalidOperationException("boom") };
        var vm = new FirewallMonitorViewModel(applier);

        var first = vm.ExecuteImportProxyToFirewallAsync();
        Assert.True(vm.IsBusy);
        Assert.False(vm.ImportProxyToFirewallCommand.CanExecute(null));

        await vm.ExecuteImportProxyToFirewallAsync();
        Assert.Equal(1, Volatile.Read(ref applier.PreviewImportCalls));

        applier.Gate.SetResult(true);
        await first;
        Assert.False(vm.IsBusy);
        Assert.True(vm.ImportProxyToFirewallCommand.CanExecute(null));
    }

    [Fact]
    public async Task FirewallMonitor_ExecuteDeleteAllFirewallRulesAsync_IgnoresReentry_AndResetsOnException()
    {
        var applier = new BlockingRuleApplier { ExceptionToThrow = new InvalidOperationException("boom") };
        var vm = new FirewallMonitorViewModel(applier);

        var first = vm.ExecuteDeleteAllFirewallRulesAsync();
        Assert.True(vm.IsBusy);
        Assert.False(vm.DeleteAllFirewallRulesCommand.CanExecute(null));

        await vm.ExecuteDeleteAllFirewallRulesAsync();
        Assert.Equal(1, Volatile.Read(ref applier.DeleteAllCalls));

        applier.Gate.SetResult(true);
        await first;
        Assert.False(vm.IsBusy);
        Assert.True(vm.DeleteAllFirewallRulesCommand.CanExecute(null));
    }

    [Fact]
    public async Task FirewallMonitor_ExecuteDeleteRuleAsync_IgnoresReentry_AndResetsOnException()
    {
        var applier = new BlockingRuleApplier { ExceptionToThrow = new InvalidOperationException("boom") };
        var vm = new FirewallMonitorViewModel(applier);
        var rule = new ActiveRuleItem { RuleId = "r1", Pattern = "example.com" };

        var first = vm.ExecuteDeleteRuleAsync(rule);
        Assert.True(vm.IsBusy);
        Assert.False(vm.DeleteRuleCommand.CanExecute(rule));

        await vm.ExecuteDeleteRuleAsync(rule);
        Assert.Equal(1, Volatile.Read(ref applier.DeleteRuleCalls));

        applier.Gate.SetResult(true);
        await first;
        Assert.False(vm.IsBusy);
        Assert.True(vm.DeleteRuleCommand.CanExecute(rule));
    }

    [Fact]
    public async Task RulesNext_LoadAsync_IgnoresReentry_AndResetsOnException()
    {
        var coord = new BlockingCoordinator { ExceptionToThrow = new InvalidOperationException("state boom") };
        var vm = new RulesNextViewModel(coord);

        var first = vm.LoadAsync();
        Assert.True(vm.IsBusy);
        Assert.False(vm.RefreshCommand.CanExecute(null));
        Assert.False(vm.ResolveConflictCommand.CanExecute(null));

        await vm.LoadAsync();
        Assert.Equal(1, Volatile.Read(ref coord.GetStateCalls));

        coord.Gate.SetResult(true);
        await first;
        Assert.False(vm.IsBusy);
        Assert.True(vm.RefreshCommand.CanExecute(null));
    }

    [Fact]
    public async Task RulesNext_ApplyPendingChangesAsync_IgnoresReentry_AndResetsOnException()
    {
        var coord = new BlockingCoordinator { ExceptionToThrow = new InvalidOperationException("apply boom") };
        var vm = new RulesNextViewModel(coord);

        var first = vm.ApplyPendingChangesAsync();
        Assert.True(vm.IsBusy);
        Assert.False(vm.ApplyPendingChangesCommand.CanExecute(null));

        await vm.ApplyPendingChangesAsync();
        Assert.Equal(1, Volatile.Read(ref coord.ApplyCalls));

        coord.Gate.SetResult(true);
        await first;
        Assert.False(vm.IsBusy);
    }

    [Fact]
    public async Task RulesNext_ResolveConflictAsync_IgnoresReentry_AndResetsOnException()
    {
        var coord = new BlockingCoordinator();
        var vm = new RulesNextViewModel(coord);
        coord.Gate.SetResult(true);
        await vm.LoadAsync();
        Assert.Single(vm.Conflicts);

        var conflict = vm.Conflicts[0];
        conflict.ManualWinnerRuleId = "r2";

        coord.Gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        coord.ExceptionToThrow = new InvalidOperationException("save boom");

        var first = vm.ResolveConflictAsync(conflict);
        Assert.True(vm.IsBusy);
        Assert.False(vm.ResolveConflictCommand.CanExecute(conflict));

        await vm.ResolveConflictAsync(conflict);
        Assert.Equal(1, Volatile.Read(ref coord.SaveDraftCalls));

        coord.Gate.SetResult(true);
        await first;
        Assert.False(vm.IsBusy);
        Assert.True(vm.ResolveConflictCommand.CanExecute(conflict));
    }

    [Fact]
    public async Task MainViewModel_SaveProxyFromModalAsync_IgnoresReentry_AndResetsOnException()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "pc_17h_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new BlockingCoordinator { ExceptionToThrow = new InvalidOperationException("sub boom") };
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new MinimalLifecycleOps(), skipStartupSideEffects: true)
            {
                SelectedProxyModalKind = "Подписка",
                ProxyModalSubscriptionUrl = "https://example.com/sub.txt",
                ProxyModalName = "TestSub"
            };

            var first = vm.SaveProxyFromModalAsync();
            Assert.True(vm.IsSavingProxyModal);
            Assert.False(vm.SaveProxyModalCommand.CanExecute(null));

            await vm.SaveProxyFromModalAsync();
            Assert.Equal(1, Volatile.Read(ref coord.AddSubscriptionCalls));

            coord.Gate.SetResult(true);
            await first;
            Assert.False(vm.IsSavingProxyModal);
            Assert.True(vm.SaveProxyModalCommand.CanExecute(null));
        }
        finally
        {
            try
            {
                if (Directory.Exists(tempDir))
                    Directory.Delete(tempDir, true);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
