using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class TicketF1CoreLogCursorResetTests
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

    private sealed class RestartableCoreLogsCoordinator : INetworkCoordinator
    {
        public List<CoreConnectionLogDto> CoreLogs { get; } = new();
        public List<long> RequestedAfterSequences { get; } = new();

        public event Action? PolicyChanged { add { } remove { } }
        public int LocalProxyPort { get; set; } = 8000;
        public int LocalDnsPort => 5353;
        public RuleApplicationMode RuleApplicationMode { get; set; }
        public bool HasActivePolicy => false;
        public FirewallMode ActiveProtectionMode => FirewallMode.Normal;
        public int? GetActiveCoreSocksPort() => null;
        public string? GetActiveCoreAuthPassword() => null;
        public Task<PolicyStateEnvelopeDto> InitializeAsync(CancellationToken cancellationToken = default) => Task.FromResult(new PolicyStateEnvelopeDto());
        public Task<PolicyStateEnvelopeDto> GetPolicyStateAsync(CancellationToken cancellationToken = default) => Task.FromResult(new PolicyStateEnvelopeDto());
        public Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicySaveRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new PolicyStateEnvelopeDto());
        public Task<PolicyApplyResponseDto> ApplyAndRestartAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new PolicyApplyResponseDto { Success = true });
        public Task<PolicyApplyResponseDto> ApplyFirewallOnlyAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new PolicyApplyResponseDto { Success = true });
        public CoordinatorSimulationResultDto EvaluateConnection(PolicySimulateRequestDto request) => new();
        public string EvaluateDomainAction(string domain) => "Direct";
        public Task<CoordinatorActionResultDto> ImportShareUriAsync(ImportUriRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto());
        public Task<CoordinatorActionResultDto> ImportSubscriptionAsync(ImportSubscriptionRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto());
        public Task<CoordinatorActionResultDto> AddAndFetchSubscriptionUrlAsync(AddSubscriptionUrlRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto());
        public Task<CoordinatorActionResultDto> RefreshAllSubscriptionsAsync(string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto());
        public Task<PolicyStateEnvelopeDto> StopProtectionAsync(ProtectionStopRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new PolicyStateEnvelopeDto());
        public Task<NetworkServiceStatusDto> GetStatusAsync(string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new NetworkServiceStatusDto());
        public Task<IReadOnlyList<BlockedConnectionEventDto>> GetBlockedEventsAsync(CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<BlockedConnectionEventDto>>(Array.Empty<BlockedConnectionEventDto>());
        public Task RecordBlockedEventAsync(BlockedConnectionEventDto blockedEvent, CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task<IReadOnlyList<CoreConnectionLogDto>> GetRecentCoreConnectionLogsAsync(long afterSequence = 0, DateTimeOffset? sinceUtc = null, CancellationToken cancellationToken = default)
        {
            RequestedAfterSequences.Add(afterSequence);
            long maxSeq = CoreLogs.Count == 0 ? 0 : CoreLogs.Max(l => l.Sequence);
            long effectiveAfter = afterSequence > maxSeq ? 0 : afterSequence;

            var filtered = CoreLogs
                .Where(l => l.Sequence > effectiveAfter && (!sinceUtc.HasValue || l.TimestampUtc >= sinceUtc.Value))
                .ToList();
            return Task.FromResult<IReadOnlyList<CoreConnectionLogDto>>(filtered);
        }

        public Task<HostsStatusDto?> GetHostsStatusAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> ApproveHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> SetHostsPolicyAsync(SetHostsPolicyRequestDto request, CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RestoreHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> TemporaryUnlockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RelockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public void Dispose() { }
    }

    [Fact]
    public void CoreProcessManager_GetRecentConnectionLogs_ResetsCursorWhenClientAheadOfSequence()
    {
        var t0 = new DateTimeOffset(2026, 12, 23, 18, 0, 0, TimeSpan.Zero);

        long lastCursor;
        using (var beforeRestart = new CoreProcessManager(new InMemoryDiagnosticSink()))
        {
            for (int i = 1; i <= 5; i++)
            {
                Assert.True(beforeRestart.RecordCoreOutputLine(
                    CoreEngineKind.SingBox,
                    $"INFO[0001] [{100 + i} 1ms] outbound/vless[p1]: outbound connection to old{i}.example.com:443",
                    t0.AddSeconds(i)));
            }

            IReadOnlyList<CoreConnectionLogEntry> initial = beforeRestart.GetRecentConnectionLogs();
            Assert.Equal(5, initial.Count);
            lastCursor = initial[^1].Sequence;
            Assert.Equal(5, lastCursor);
        }

        // Simulate Network.Service restart with a fresh CoreProcessManager whose sequence starts at 0.
        using (var afterRestart = new CoreProcessManager(new InMemoryDiagnosticSink()))
        {
            Assert.True(afterRestart.RecordCoreOutputLine(
                CoreEngineKind.SingBox,
                "INFO[0001] [201 1ms] outbound/direct[direct]: outbound connection to fresh1.example.com:443",
                t0.AddSeconds(10)));
            Assert.True(afterRestart.RecordCoreOutputLine(
                CoreEngineKind.Xray,
                "2026/12/23 18:00:11.000000 from 127.0.0.1:50000 accepted tcp:fresh2.example.com:443 [tun-in -> proxy]",
                t0.AddSeconds(11)));

            IReadOnlyList<CoreConnectionLogEntry> recovered = afterRestart.GetRecentConnectionLogs(afterSequence: lastCursor);
            Assert.Equal(2, recovered.Count);
            Assert.Equal(1, recovered[0].Sequence);
            Assert.Equal("fresh1.example.com", recovered[0].DestinationHost);
            Assert.Equal(2, recovered[1].Sequence);
            Assert.Equal("fresh2.example.com", recovered[1].DestinationHost);

            // Once client cursor catches up to 2, polling with cursor=2 returns no duplicates.
            Assert.Empty(afterRestart.GetRecentConnectionLogs(afterSequence: 2));
        }
    }

    [Fact]
    public async Task MainViewModel_RefreshCoreConnectionLogsAsync_ResetsCursorOnSequenceRollback()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-f1-vm-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var coord = new RestartableCoreLogsCoordinator();
        var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
        var vm = new MainViewModel(coord, settingsSvc, new MinimalLifecycleOps(), skipStartupSideEffects: true);

        try
        {
            vm.CurrentView = "Logs";
            var t0 = new DateTimeOffset(2026, 12, 23, 18, 10, 0, TimeSpan.Zero);

            coord.CoreLogs.Add(new CoreConnectionLogDto
            {
                Sequence = 10,
                TimestampUtc = t0,
                CoreName = "SingBox",
                Protocol = "TCP",
                DestinationHost = "before-restart.example.com",
                DestinationPort = 443,
                Action = "Proxy",
                RawLine = "outbound connection to before-restart.example.com:443"
            });

            await vm.RefreshCoreConnectionLogsAsync();
            vm.FlushPendingBatch();

            Assert.Single(vm.Logs);
            Assert.Equal("before-restart.example.com:443", vm.Logs[0].Host);

            // Simulate Network.Service restart: sequence counter resets to 1.
            coord.CoreLogs.Clear();
            coord.CoreLogs.Add(new CoreConnectionLogDto
            {
                Sequence = 1,
                TimestampUtc = t0.AddSeconds(5),
                CoreName = "SingBox",
                Protocol = "TCP",
                DestinationHost = "after-restart-1.example.com",
                DestinationPort = 443,
                Action = "Proxy",
                RawLine = "outbound connection to after-restart-1.example.com:443"
            });
            coord.CoreLogs.Add(new CoreConnectionLogDto
            {
                Sequence = 2,
                TimestampUtc = t0.AddSeconds(6),
                CoreName = "Xray",
                Protocol = "UDP",
                DestinationHost = "1.1.1.1",
                DestinationPort = 53,
                Action = "Direct",
                RawLine = "accepted udp:1.1.1.1:53"
            });

            await vm.RefreshCoreConnectionLogsAsync();
            vm.FlushPendingBatch();

            Assert.Equal(10, coord.RequestedAfterSequences[^1]);
            Assert.Contains(vm.Logs, l => l.Host == "after-restart-1.example.com:443");
            Assert.Contains(vm.Logs, l => l.Host == "1.1.1.1:53" && l.Type == TrafficType.UDP);

            // Subsequent poll must use the new reset sequence cursor (2), not the stale one (10).
            await vm.RefreshCoreConnectionLogsAsync();
            Assert.Equal(2, coord.RequestedAfterSequences[^1]);
        }
        finally
        {
            vm.Cleanup();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task MainViewModel_ResetCoreConnectionLogCursor_ResetsNextRequestCursorToZero()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-f1-reset-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var coord = new RestartableCoreLogsCoordinator();
        var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
        var vm = new MainViewModel(coord, settingsSvc, new MinimalLifecycleOps(), skipStartupSideEffects: true);

        try
        {
            vm.CurrentView = "Logs";
            coord.CoreLogs.Add(new CoreConnectionLogDto
            {
                Sequence = 7,
                TimestampUtc = new DateTimeOffset(2026, 12, 23, 18, 20, 0, TimeSpan.Zero),
                CoreName = "SingBox",
                Protocol = "TCP",
                DestinationHost = "initial.example.com",
                DestinationPort = 443,
                Action = "Proxy",
                RawLine = "outbound connection to initial.example.com:443"
            });

            await vm.RefreshCoreConnectionLogsAsync();
            await vm.RefreshCoreConnectionLogsAsync();
            Assert.Equal(7, coord.RequestedAfterSequences[^1]);

            vm.ResetCoreConnectionLogCursor();
            await vm.RefreshCoreConnectionLogsAsync();
            Assert.Equal(0, coord.RequestedAfterSequences[^1]);
        }
        finally
        {
            vm.Cleanup();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }
}
