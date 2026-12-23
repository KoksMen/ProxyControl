using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket15aWfpFoundationTests
{
    [Fact]
    public void WfpFilterPlanCompiler_PortRule_AlwaysEmitsExplicitTcpAndUdpProtocols_AndUsesLocalPortForInbound()
    {
        var plan = new FirewallPlanDto
        {
            Generation = 1,
            PolicyId = "p1",
            ProtectionMode = FirewallMode.Normal,
            Rules = new List<FirewallRuleEntryDto>
            {
                new()
                {
                    RuleId = "rule-inbound-port",
                    Action = FirewallRuleAction.Allow,
                    Direction = TrafficDirection.Inbound,
                    ScopeKind = FirewallRuleScopeKind.Global,
                    DestinationPattern = "203.0.113.10:8443",
                    NetworkZone = FirewallNetworkZone.Any,
                    Reason = "InboundTest"
                },
                new()
                {
                    RuleId = "rule-outbound-port",
                    Action = FirewallRuleAction.Allow,
                    Direction = TrafficDirection.Outbound,
                    ScopeKind = FirewallRuleScopeKind.Global,
                    DestinationPattern = "198.51.100.20:443",
                    NetworkZone = FirewallNetworkZone.Any,
                    Reason = "OutboundTest"
                },
                new()
                {
                    RuleId = "rule-lan-port",
                    Action = FirewallRuleAction.Allow,
                    Direction = TrafficDirection.Both,
                    ScopeKind = FirewallRuleScopeKind.Global,
                    DestinationPattern = "192.168.1.50:8080",
                    NetworkZone = FirewallNetworkZone.Lan,
                    Reason = "LanPortTest"
                }
            }
        };

        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);

        // Invariant: EVERY filter with RemotePort or LocalPort must have an explicit Protocol
        foreach (WfpFilterSpec spec in compiled.Filters)
        {
            if (spec.RemotePort.HasValue || spec.LocalPort.HasValue)
            {
                Assert.True(spec.Protocol.HasValue, $"Filter '{spec.Name}' has a port without an explicit Protocol.");
            }
        }

        // Inbound rule: must use LocalPort = 8443, RemotePort = null, and emit both TCP and UDP on IPv4 inbound layer
        var inboundFilters = compiled.Filters.Where(f => f.Name.Contains("rule-inbound-port", StringComparison.Ordinal)).ToList();
        Assert.Equal(2, inboundFilters.Count);
        Assert.All(inboundFilters, f =>
        {
            Assert.Equal(WfpLayerKind.AleAuthRecvAcceptV4, f.Layer);
            Assert.Equal((ushort)8443, f.LocalPort);
            Assert.Null(f.RemotePort);
        });
        Assert.Contains(inboundFilters, f => f.Protocol == WfpIpProtocol.Tcp);
        Assert.Contains(inboundFilters, f => f.Protocol == WfpIpProtocol.Udp);

        // Outbound rule: must use RemotePort = 443, LocalPort = null, and emit both TCP and UDP
        var outboundFilters = compiled.Filters.Where(f => f.Name.Contains("rule-outbound-port", StringComparison.Ordinal)).ToList();
        Assert.Equal(2, outboundFilters.Count);
        Assert.All(outboundFilters, f =>
        {
            Assert.Equal(WfpLayerKind.AleAuthConnectV4, f.Layer);
            Assert.Equal((ushort)443, f.RemotePort);
            Assert.Null(f.LocalPort);
        });
        Assert.Contains(outboundFilters, f => f.Protocol == WfpIpProtocol.Tcp);
        Assert.Contains(outboundFilters, f => f.Protocol == WfpIpProtocol.Udp);

        // Both-direction rule: outbound uses RemotePort = 8080, inbound uses LocalPort = 8080
        var lanFilters = compiled.Filters.Where(f => f.Name.Contains("rule-lan-port", StringComparison.Ordinal)).ToList();
        Assert.Equal(4, lanFilters.Count);
        Assert.All(lanFilters.Where(f => f.Layer == WfpLayerKind.AleAuthConnectV4), f =>
        {
            Assert.Equal((ushort)8080, f.RemotePort);
            Assert.Null(f.LocalPort);
        });
        Assert.All(lanFilters.Where(f => f.Layer == WfpLayerKind.AleAuthRecvAcceptV4), f =>
        {
            Assert.Equal((ushort)8080, f.LocalPort);
            Assert.Null(f.RemotePort);
        });
    }

    [Fact]
    public async Task PolicyCoordinator_WhenFirewallServiceReturnsApplyFailedRolledBack_SurfacesErrorAndPreservesRollback()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-15a-coord-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"pcn-15a-fw-{Guid.NewGuid():N}";
        using var fwServer = new NamedPipeIpcServer(
            pipeName,
            (req, _) =>
            {
                if (req.Command == IpcCommands.FirewallApplyPlan)
                {
                    return Task.FromResult(IpcResponse.Fail(
                        req.CorrelationId,
                        IpcErrorCode.ApplyFailedRolledBack,
                        "WFP filter registration failed for 'PCN app-rule': Invalid parameter (0x80070057)"));
                }
                return Task.FromResult(IpcResponse.Ok(req.CorrelationId));
            });
        fwServer.Start();
        try
        {
            var store = new PolicyStore(tempDir);
            var diagnostics = new InMemoryDiagnosticSink();
            var fwClient = new NamedPipeIpcClient(pipeName, "Test15a", "4.0.0");
            using var coordinator = new PolicyCoordinator(store, fwClient, diagnostics);
            await coordinator.InitializeAsync();

            var (applied, errorCode, error, state) = await coordinator.ApplyAndRestartAsync(
                "15a-apply-fail",
                simulateFirewallFailure: false,
                CancellationToken.None);

            Assert.False(applied);
            Assert.Equal(IpcErrorCode.ApplyFailedRolledBack, errorCode);
            Assert.Contains("WFP filter registration failed", error ?? string.Empty, StringComparison.Ordinal);
            Assert.Contains("WFP filter registration failed", state.LastError ?? string.Empty, StringComparison.Ordinal);
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    [Theory]
    [InlineData("ProxyControlNextTUN", "Wintun Userspace Tunnel", true)]
    [InlineData("ProxyControlTUN", "Wintun Userspace Tunnel", true)]
    [InlineData("sing-tun", "Wintun Userspace Tunnel", true)]
    [InlineData("xray-tun", "Wintun Userspace Tunnel", true)]
    [InlineData("Ethernet 2", "ProxyControl Virtual Adapter", true)]
    [InlineData("WireGuard", "Wintun Userspace Tunnel", false)]
    [InlineData("Tailscale", "Wintun Userspace Tunnel", false)]
    [InlineData("Mullvad", "Wintun Userspace Tunnel", false)]
    [InlineData("tun0", "Wintun Userspace Tunnel", false)]
    public void SafeTunCleanup_MatchesOnlyProxyControlAdapters_NeverThirdPartyWintun(
        string adapterName,
        string interfaceDescription,
        bool expectedMatch)
    {
        Assert.Equal(expectedMatch, CoreProcessManager.IsProxyControlTunAdapter(adapterName, interfaceDescription));
    }

    [Fact]
    public void SafeTunCleanup_LifecycleCommandAndCleanupScript_DoNotMatchGenericWintunOrTun0()
    {
        string psCmd = DefaultLifecycleSystemOperations.BuildTunAdapterCleanupCommand();
        Assert.Contains("ProxyControl|sing-tun|xray-tun", psCmd, StringComparison.Ordinal);
        Assert.DoesNotContain("Wintun", psCmd, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("tun0", psCmd, StringComparison.OrdinalIgnoreCase);

        string repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        string scriptPath = Path.Combine(repoRoot, "scripts", "Cleanup-All.ps1");
        Assert.True(File.Exists(scriptPath), $"Cleanup-All.ps1 not found at {scriptPath}");
        string scriptText = File.ReadAllText(scriptPath);
        Assert.DoesNotContain("InterfaceDescription -match 'Wintun", scriptText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("^tun0$", scriptText, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void CoreProcessManager_GetManagedCoreExecutablePaths_IncludesSingBoxAndXrayCoordinatorPaths()
    {
        IReadOnlyList<string> paths = CoreProcessManager.GetManagedCoreExecutablePaths();

        Assert.Contains(paths, p => p.EndsWith(Path.Combine("cores", "sing-box.exe"), StringComparison.OrdinalIgnoreCase));
        Assert.Contains(paths, p => p.EndsWith(Path.Combine("cores", "xray.exe"), StringComparison.OrdinalIgnoreCase));
        Assert.Contains(paths, p => p.EndsWith(Path.Combine("ProxyControl", "tun", "sing-box.exe"), StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task MainViewModel_ForceExit_AfterStopProtectionThrows_StillRestoresSystemProxyAndDns()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-15a-exit-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new StubNetworkCoordinator15a(PolicyDocument.CreateEmpty())
            {
                StopExceptionToThrow = new TimeoutException("Firewall.Service timed out")
            };
            var settings = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var lifecycle = new FakeLifecycleOps15a
            {
                IsAdministrator = true,
                WfpCleanupFailureProceedResult = true // User chooses Force Exit
            };
            var vm = new MainViewModel(coord, settings, lifecycle, skipStartupSideEffects: true);
            vm.AskWfpOnExit = false;
            vm.KeepWfpOnExit = false;

            await vm.ExitApplicationAsync();

            Assert.Equal(1, lifecycle.WfpCleanupFailurePromptCalls);
            Assert.Equal(1, lifecycle.RestoreProxyCalls);
            Assert.Equal(1, lifecycle.RestoreDnsCalls);
            Assert.Equal(1, lifecycle.ShutdownCalls);
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public async Task MainViewModel_RunStartupPipeline_InitializesCoordinatorBeforeStartingLocalProxy()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-15a-start-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            int testPort = GetFreeTcpPort();
            var coord = new StubNetworkCoordinator15a(PolicyDocument.CreateEmpty());
            var settings = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var lifecycle = new FakeLifecycleOps15a();
            var vm = new MainViewModel(coord, settings, lifecycle, skipStartupSideEffects: true);
            vm.LocalProxyPort = testPort;
            vm.IsProxyRunning = true;

            bool portWasBoundDuringCoordinatorInit = false;
            coord.OnInitialize = () =>
            {
                portWasBoundDuringCoordinatorInit = IsPortListening(testPort);
            };

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await vm.RunStartupPipelineAsync(new List<ProxyItem>(), new List<TrafficRule>(), cts.Token);

            Assert.True(coord.InitializeCalls >= 1);
            Assert.False(portWasBoundDuringCoordinatorInit, "Local proxy must NOT start before coordinator initializes.");
            Assert.True(IsPortListening(testPort), "Local proxy should start after coordinator initialization.");
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    private static void TryDeleteDir(string dir)
    {
        try
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
        catch (IOException ex)
        {
            Trace.WriteLine($"Ticket15aWfpFoundationTests temp cleanup skipped: {ex.Message}");
        }
        catch (UnauthorizedAccessException ex)
        {
            Trace.WriteLine($"Ticket15aWfpFoundationTests temp cleanup skipped: {ex.Message}");
        }
    }

    private static int GetFreeTcpPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static bool IsPortListening(int port)
    {
        try
        {
            using var client = new TcpClient();
            client.Connect(IPAddress.Loopback, port);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private sealed class FakeLifecycleOps15a : ILifecycleSystemOperations
    {
        public bool IsAdministrator { get; set; } = true;
        public ExitWfpPromptResult WfpExitPromptResult { get; set; } = new(ExitWfpChoice.DisableWfpAndExit, false);
        public bool WfpCleanupFailureProceedResult { get; set; }
        public int WfpCleanupFailurePromptCalls { get; private set; }
        public int RestoreProxyCalls { get; private set; }
        public int RestoreDnsCalls { get; private set; }
        public int ShutdownCalls { get; private set; }

        public void DisableSafetyNet() { }
        public void RestoreSystemProxy() => RestoreProxyCalls++;
        public void RestoreSystemDnsIfManagedByProxyControl() => RestoreDnsCalls++;
        public void FlushSystemDnsCache() { }
        public void StopOrphanedManagedProcesses() { }
        public Task CleanupFirewallServiceAndWfpAsync() => Task.CompletedTask;
        public Task RemoveTunAdaptersAsync() => Task.CompletedTask;
        public bool RestoreHostsBaselineFallback() => true;
        public Task<ExitWfpPromptResult> ShowWfpExitPromptAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(WfpExitPromptResult);
        public Task<bool> ShowWfpCleanupFailurePromptAsync(string sanitizedError, CancellationToken cancellationToken = default)
        {
            WfpCleanupFailurePromptCalls++;
            return Task.FromResult(WfpCleanupFailureProceedResult);
        }
        public void ShutdownApplication() => ShutdownCalls++;
        public bool RestartAsAdmin() => false;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default)
            => Task.FromResult("Running");
    }

    private sealed class StubNetworkCoordinator15a : INetworkCoordinator
    {
        private string _draftJson;
        public Exception? StopExceptionToThrow { get; set; }
        public int InitializeCalls { get; private set; }
        public Action? OnInitialize { get; set; }

        public StubNetworkCoordinator15a(PolicyDocument initial)
        {
            _draftJson = JsonSerializer.Serialize(initial, PolicyStore.JsonOptions);
        }

        public event Action? PolicyChanged { add { } remove { } }
        public int LocalProxyPort { get; set; } = 8000;
        public int LocalDnsPort => 53;
        public RuleApplicationMode RuleApplicationMode { get; set; } = RuleApplicationMode.PendingRestart;
        public bool HasActivePolicy => true;
        public FirewallMode ActiveProtectionMode => FirewallMode.Normal;
        public int? GetActiveCoreSocksPort() => null;
        public string? GetActiveCoreAuthPassword() => null;
        public void Dispose() { }

        public Task<PolicyStateEnvelopeDto> InitializeAsync(CancellationToken cancellationToken = default)
        {
            InitializeCalls++;
            OnInitialize?.Invoke();
            return Task.FromResult(GetState());
        }

        public Task<PolicyStateEnvelopeDto> GetPolicyStateAsync(CancellationToken cancellationToken = default) => Task.FromResult(GetState());
        public Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicySaveRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            _draftJson = request.PolicyJson;
            return Task.FromResult(GetState());
        }
        public Task<PolicyApplyResponseDto> ApplyAndRestartAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new PolicyApplyResponseDto());
        public Task<PolicyApplyResponseDto> ApplyFirewallOnlyAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new PolicyApplyResponseDto());
        public CoordinatorSimulationResultDto EvaluateConnection(PolicySimulateRequestDto request) => new();
        public string EvaluateDomainAction(string domain) => "Direct";
        public Task<CoordinatorActionResultDto> ImportShareUriAsync(ImportUriRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto());
        public Task<CoordinatorActionResultDto> ImportSubscriptionAsync(ImportSubscriptionRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto());
        public Task<CoordinatorActionResultDto> AddAndFetchSubscriptionUrlAsync(AddSubscriptionUrlRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto());
        public Task<CoordinatorActionResultDto> RefreshAllSubscriptionsAsync(string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto());
        public Task<PolicyStateEnvelopeDto> StopProtectionAsync(ProtectionStopRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            if (StopExceptionToThrow != null) throw StopExceptionToThrow;
            return Task.FromResult(GetState());
        }
        public Task<NetworkServiceStatusDto> GetStatusAsync(string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new NetworkServiceStatusDto());
        public Task<IReadOnlyList<BlockedConnectionEventDto>> GetBlockedEventsAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<BlockedConnectionEventDto>>(Array.Empty<BlockedConnectionEventDto>());
        public Task<IReadOnlyList<CoreConnectionLogDto>> GetRecentCoreConnectionLogsAsync(long afterSequence = 0, DateTimeOffset? sinceUtc = null, CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<CoreConnectionLogDto>>(Array.Empty<CoreConnectionLogDto>());
        public Task RecordBlockedEventAsync(BlockedConnectionEventDto blockedEvent, CancellationToken cancellationToken = default)
            => Task.CompletedTask;
        public Task<HostsStatusDto?> GetHostsStatusAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> ApproveHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> SetHostsPolicyAsync(SetHostsPolicyRequestDto request, CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RestoreHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> TemporaryUnlockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RelockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        private PolicyStateEnvelopeDto GetState() => new() { ActivePolicyJson = _draftJson, DraftPolicyJson = _draftJson };
    }
}
