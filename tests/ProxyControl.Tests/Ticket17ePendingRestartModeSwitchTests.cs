using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using ProxyControl.Contracts;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket17ePendingRestartModeSwitchTests
{
    private sealed class TrackingLifecycleOps : ILifecycleSystemOperations
    {
        public int RestoreSystemProxyCalls { get; private set; }
        public bool IsAdministrator => false;
        public void DisableSafetyNet() { }
        public void RestoreSystemProxy() => RestoreSystemProxyCalls++;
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

    private sealed class StubCoordinator17e : INetworkCoordinator
    {
        public PolicyDocument ActiveDoc { get; set; } = PolicyDocument.CreateEmpty();
        public PolicyDocument? DraftDoc { get; set; }
        public bool HasPendingRestart { get; set; }
        public RuleApplicationMode RuleApplicationMode { get; set; } = RuleApplicationMode.PendingRestart;
        public int SaveDraftCalls { get; private set; }
        public int ApplyAndRestartCalls { get; private set; }

        public event Action? PolicyChanged;
        public int LocalProxyPort { get; set; } = 8000;
        public int LocalDnsPort => 53;

        private PolicyStateEnvelopeDto BuildEnvelope() => new()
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

        public Task<PolicyApplyResponseDto> ApplyAndRestartAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            ApplyAndRestartCalls++;
            if (DraftDoc != null) ActiveDoc = DraftDoc;
            HasPendingRestart = false;
            return Task.FromResult(new PolicyApplyResponseDto { Success = true, State = BuildEnvelope() });
        }

        public Task<PolicyApplyResponseDto> ApplyFirewallOnlyAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new PolicyApplyResponseDto { Success = true, State = BuildEnvelope() });

        public Task<PolicyStateEnvelopeDto> StopProtectionAsync(ProtectionStopRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(BuildEnvelope());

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

        public void RaisePolicyChanged() => PolicyChanged?.Invoke();

        public void Dispose() { }
    }

    private static ProxyItem CreateEnabledProxy() => new()
    {
        Id = "p1",
        Name = "P1",
        IpAddress = "127.0.0.1",
        Port = 1080,
        Type = ProxyType.Socks5,
        IsEnabled = true
    };

    private static void DeleteTempDir(string path)
    {
        try { Directory.Delete(path, recursive: true); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            System.Diagnostics.Debug.WriteLine($"Test temp dir cleanup skipped: {ex.Message}");
        }
    }

    private static async Task RunWithViewModelAsync(
        RuleApplicationMode mode,
        Func<MainViewModel, StubCoordinator17e, TrackingLifecycleOps, Task> body)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-17e-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new StubCoordinator17e
            {
                RuleApplicationMode = mode,
                ActiveDoc = PolicyDocument.CreateEmpty() with { GlobalTransportMode = TransportMode.ProxyOnly }
            };
            var lifecycle = new TrackingLifecycleOps();
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, lifecycle, skipStartupSideEffects: true);
            try
            {
                vm.Proxies.Add(CreateEnabledProxy());
                vm.UseImmediateRuleReapplyV350 = mode == RuleApplicationMode.ImmediateV350;
                vm.IsProxyRunning = true;
                await body(vm, coord, lifecycle);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            DeleteTempDir(tempDir);
        }
    }

    [Fact]
    public async Task PendingRestartMode_SystemProxyToTunMixedAndBack_OnlyMarksPendingRestart_WithoutTouchingSystemProxyOrTun()
    {
        await RunWithViewModelAsync(RuleApplicationMode.PendingRestart, async (vm, coord, lifecycle) =>
        {
            // SystemProxy -> Tun
            vm.RoutingMode = ProxyRoutingMode.Tun;
            await Task.Delay(50);

            Assert.True(vm.HasPendingRestart);
            Assert.NotEqual("Inactive", vm.TunStatusDescription);
            Assert.Equal(vm.TunModeStatus, vm.TunStatusDescription);
            Assert.Equal(0, lifecycle.RestoreSystemProxyCalls);
            Assert.Equal(0, vm.EnforceSystemProxyOnModeSwitchCountForTest);
            Assert.Equal(0, vm.TunToggleExecutionCountForTest);
            Assert.Equal(0, coord.ApplyAndRestartCalls);

            // Tun -> Mixed
            vm.RoutingMode = ProxyRoutingMode.Mixed;
            await Task.Delay(50);

            Assert.True(vm.HasPendingRestart);
            Assert.NotEqual("Inactive", vm.TunStatusDescription);
            Assert.Equal(vm.TunModeStatus, vm.TunStatusDescription);
            Assert.Equal(0, lifecycle.RestoreSystemProxyCalls);
            Assert.Equal(0, vm.EnforceSystemProxyOnModeSwitchCountForTest);
            Assert.Equal(0, vm.TunToggleExecutionCountForTest);
            Assert.Equal(0, coord.ApplyAndRestartCalls);

            // Mixed -> SystemProxy (back to active policy routing mode)
            vm.RoutingMode = ProxyRoutingMode.SystemProxy;
            await Task.Delay(50);

            Assert.True(vm.HasPendingRestart);
            Assert.Equal("Inactive", vm.TunStatusDescription);
            Assert.Equal(0, lifecycle.RestoreSystemProxyCalls);
            Assert.Equal(0, vm.EnforceSystemProxyOnModeSwitchCountForTest);
            Assert.Equal(0, vm.TunToggleExecutionCountForTest);
            Assert.Equal(0, coord.ApplyAndRestartCalls);
        });
    }

    [Fact]
    public async Task ImmediateV350Mode_SystemProxyToTunAndBack_AppliesImmediately()
    {
        await RunWithViewModelAsync(RuleApplicationMode.ImmediateV350, async (vm, coord, lifecycle) =>
        {
            // SystemProxy -> Tun
            vm.RoutingMode = ProxyRoutingMode.Tun;
            await Task.Delay(100);

            Assert.False(vm.HasPendingRestart);
            Assert.Equal(1, vm.TunToggleExecutionCountForTest);
            Assert.Equal(1, lifecycle.RestoreSystemProxyCalls);
            Assert.Equal(0, vm.EnforceSystemProxyOnModeSwitchCountForTest);

            // Tun -> SystemProxy
            vm.RoutingMode = ProxyRoutingMode.SystemProxy;
            await Task.Delay(100);

            Assert.False(vm.HasPendingRestart);
            Assert.Equal(2, vm.TunToggleExecutionCountForTest);
            Assert.Equal(1, lifecycle.RestoreSystemProxyCalls);
            Assert.Equal(1, vm.EnforceSystemProxyOnModeSwitchCountForTest);
        });
    }
}
