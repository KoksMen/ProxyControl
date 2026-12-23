using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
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

public sealed class Ticket02CoreUdpWfpLogsTests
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

    private sealed class StubCoreLogsCoordinator : INetworkCoordinator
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
            var filtered = CoreLogs
                .Where(l => l.Sequence > afterSequence && (!sinceUtc.HasValue || l.TimestampUtc >= sinceUtc.Value))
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

    private sealed class CapturingTraceListener : TraceListener
    {
        public List<string> Messages { get; } = new();
        public override void Write(string? message)
        {
            if (message != null) Messages.Add(message);
        }
        public override void WriteLine(string? message)
        {
            if (message != null) Messages.Add(message);
        }
    }

    private static ProxyProfile CreateTestProfile(string id = "p1") => new(
        ProfileId: id,
        Name: "TestNode",
        Protocol: ProfileProtocol.VLess,
        Host: "example.invalid",
        Port: 443,
        IsEnabled: true);

    [Fact]
    public void SingBoxAndXrayConfigGenerators_UseInfoLogLevel()
    {
        var profiles = new[] { CreateTestProfile() };
        var policy = PolicyDocument.CreateEmpty() with { DefaultProxyProfileId = "p1" };

        string singBoxJson = SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(
            profiles,
            new SingBoxRuntimeOptions(),
            policy);
        JsonNode? singRoot = JsonNode.Parse(singBoxJson);
        Assert.Equal("info", singRoot?["log"]?["level"]?.GetValue<string>());

        string xrayJson = XrayConfigGenerator.GenerateMultiProfileTransportConfig(
            profiles,
            new XrayRuntimeOptions(),
            policy);
        JsonNode? xrayRoot = JsonNode.Parse(xrayJson);
        Assert.Equal("info", xrayRoot?["log"]?["loglevel"]?.GetValue<string>());
    }

    [Fact]
    public void CoreProcessManager_ParsesSingBoxAndXrayLines_AndCapsRingBufferAt2000()
    {
        Assert.Equal(2000, CoreProcessManager.MaxConnectionLogEntries);

        var sink = new InMemoryDiagnosticSink();
        using var manager = new CoreProcessManager(sink);

        var t0 = new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);

        // sing-box inbound + outbound upgrade by connection id
        Assert.True(manager.RecordCoreOutputLine(
            CoreEngineKind.SingBox,
            "INFO[0001] [112233 0ms] inbound/tun[tun-in]: inbound connection to api.example.com:443",
            t0));
        Assert.True(manager.RecordCoreOutputLine(
            CoreEngineKind.SingBox,
            "INFO[0001] [112233 5ms] outbound/vless[p1]: outbound connection to api.example.com:443",
            t0.AddMilliseconds(5)));
        Assert.True(manager.RecordCoreOutputLine(
            CoreEngineKind.SingBox,
            "INFO[0002] [445566 1ms] outbound/direct[direct]: outbound packet connection to 8.8.8.8:53",
            t0.AddSeconds(1)));

        // Xray accepted + taking detour lines
        Assert.True(manager.RecordCoreOutputLine(
            CoreEngineKind.Xray,
            "2026/12/23 12:00:02.100000 from 127.0.0.1:50000 accepted tcp:[2001:4860:4860::8888]:443 [tun-in -> block]",
            t0.AddSeconds(2)));
        Assert.True(manager.RecordCoreOutputLine(
            CoreEngineKind.Xray,
            "2026/12/23 12:00:03.100000 [Info] [998877] app/dispatcher: taking detour [proxy-out] for [udp:1.1.1.1:53]",
            t0.AddSeconds(3)));

        // Non-connection line is ignored
        Assert.False(manager.RecordCoreOutputLine(
            CoreEngineKind.SingBox,
            "INFO[0000] sing-box started (1.11.0)",
            t0));

        IReadOnlyList<CoreConnectionLogEntry> initial = manager.GetRecentConnectionLogs();
        Assert.Equal(4, initial.Count);

        Assert.Equal("SingBox", initial[0].CoreName);
        Assert.Equal("TCP", initial[0].Protocol);
        Assert.Equal("api.example.com", initial[0].DestinationHost);
        Assert.Equal(443, initial[0].DestinationPort);
        Assert.Equal("Proxy", initial[0].Action);

        Assert.Equal("UDP", initial[1].Protocol);
        Assert.Equal("8.8.8.8", initial[1].DestinationHost);
        Assert.Equal(53, initial[1].DestinationPort);
        Assert.Equal("Direct", initial[1].Action);

        Assert.Equal("Xray", initial[2].CoreName);
        Assert.Equal("2001:4860:4860::8888", initial[2].DestinationHost);
        Assert.Equal(443, initial[2].DestinationPort);
        Assert.Equal("Block", initial[2].Action);

        Assert.Equal("UDP", initial[3].Protocol);
        Assert.Equal("1.1.1.1", initial[3].DestinationHost);
        Assert.Equal(53, initial[3].DestinationPort);
        Assert.Equal("Proxy", initial[3].Action);

        // Cursor & time filtering
        long cursor = initial[1].Sequence;
        IReadOnlyList<CoreConnectionLogEntry> afterCursor = manager.GetRecentConnectionLogs(afterSequence: cursor);
        Assert.Equal(2, afterCursor.Count);
        Assert.Equal("2001:4860:4860::8888", afterCursor[0].DestinationHost);

        // Fill beyond 2000 entries and verify ring buffer cap
        for (int i = 0; i < 2010; i++)
        {
            manager.RecordCoreOutputLine(
                CoreEngineKind.SingBox,
                $"INFO[0010] [{700000 + i} 1ms] outbound/direct[direct]: outbound connection to h{i}.example.net:443",
                t0.AddSeconds(10 + i));
        }

        IReadOnlyList<CoreConnectionLogEntry> capped = manager.GetRecentConnectionLogs();
        Assert.Equal(2000, capped.Count);
        Assert.Equal("h10.example.net", capped[0].DestinationHost);
        Assert.Equal("h2009.example.net", capped[^1].DestinationHost);
    }

    [Fact]
    public async Task NetworkServiceHost_NetworkGetCoreConnectionLogs_ReturnsNewEntriesWithCursor()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-t02-ipc-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string netPipe = $"ProxyControlNext.Test.T02.Net.{Guid.NewGuid():N}";
        string fwPipe = $"ProxyControlNext.Test.T02.Fw.{Guid.NewGuid():N}";

        using var host = new NetworkServiceHost(
            networkPipeName: netPipe,
            firewallPipeName: fwPipe,
            dataDirectory: tempDir,
            coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
        host.Start();

        try
        {
            var coordinator = (PolicyCoordinator)host.Coordinator;
            var t0 = new DateTimeOffset(2026, 12, 23, 14, 0, 0, TimeSpan.Zero);
            coordinator.CoreManager.RecordCoreOutputLine(
                CoreEngineKind.SingBox,
                "INFO[0001] [1001 1ms] outbound/vless[p1]: outbound connection to first.example.com:443",
                t0);
            coordinator.CoreManager.RecordCoreOutputLine(
                CoreEngineKind.Xray,
                "2026/12/23 14:00:05.000000 from 127.0.0.1:50001 accepted udp:9.9.9.9:53 [tun-in -> direct]",
                t0.AddSeconds(5));

            var client = new NamedPipeIpcClient(netPipe, "TestClient", "4.0.0");
            IpcResponse firstResp = await client.SendAsync(IpcCommands.NetworkGetCoreConnectionLogs);
            Assert.True(firstResp.Success, firstResp.ErrorMessage);

            List<CoreConnectionLogDto>? firstBatch = JsonSerializer.Deserialize<List<CoreConnectionLogDto>>(
                firstResp.PayloadJson!,
                IpcFraming.JsonOptions);
            Assert.NotNull(firstBatch);
            Assert.Equal(2, firstBatch!.Count);
            Assert.Equal("first.example.com", firstBatch[0].DestinationHost);
            Assert.Equal("9.9.9.9", firstBatch[1].DestinationHost);

            long cursor = firstBatch[^1].Sequence;
            coordinator.CoreManager.RecordCoreOutputLine(
                CoreEngineKind.SingBox,
                "INFO[0002] [1002 1ms] outbound/direct[direct]: outbound connection to second.example.com:80",
                t0.AddSeconds(10));

            IpcResponse secondResp = await client.SendAsync(
                IpcCommands.NetworkGetCoreConnectionLogs,
                new CoreConnectionLogsRequestDto { AfterSequence = cursor });
            Assert.True(secondResp.Success, secondResp.ErrorMessage);

            List<CoreConnectionLogDto>? secondBatch = JsonSerializer.Deserialize<List<CoreConnectionLogDto>>(
                secondResp.PayloadJson!,
                IpcFraming.JsonOptions);
            Assert.NotNull(secondBatch);
            Assert.Single(secondBatch!);
            Assert.Equal("second.example.com", secondBatch![0].DestinationHost);
            Assert.Equal(80, secondBatch[0].DestinationPort);
        }
        finally
        {
            await host.StopAsync();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task MainViewModel_RefreshCoreConnectionLogsAsync_AddsWithoutDuplicates()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-t02-vm-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var coord = new StubCoreLogsCoordinator();
        var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
        var vm = new MainViewModel(coord, settingsSvc, new MinimalLifecycleOps(), skipStartupSideEffects: true);

        try
        {
            vm.CurrentView = "Logs";
            var now = new DateTimeOffset(2026, 12, 23, 15, 0, 0, TimeSpan.Zero);
            coord.CoreLogs.Add(new CoreConnectionLogDto
            {
                Sequence = 1,
                TimestampUtc = now,
                CoreName = "SingBox",
                Protocol = "TCP",
                DestinationHost = "alpha.example.com",
                DestinationPort = 443,
                Action = "Proxy",
                RawLine = "outbound connection to alpha.example.com:443"
            });

            await vm.RefreshCoreConnectionLogsAsync();
            vm.FlushPendingBatch();

            Assert.Single(vm.Logs);
            Assert.Equal("alpha.example.com:443", vm.Logs[0].Host);

            // Second poll with no new logs (and even if coordinator returned old item again) must not duplicate
            await vm.RefreshCoreConnectionLogsAsync();
            vm.FlushPendingBatch();
            Assert.Single(vm.Logs);
            Assert.Equal(1, coord.RequestedAfterSequences[^1]);

            coord.CoreLogs.Add(new CoreConnectionLogDto
            {
                Sequence = 2,
                TimestampUtc = now.AddSeconds(3),
                CoreName = "Xray",
                Protocol = "UDP",
                DestinationHost = "1.1.1.1",
                DestinationPort = 53,
                Action = "Direct",
                RawLine = "accepted udp:1.1.1.1:53"
            });

            await vm.RefreshCoreConnectionLogsAsync();
            vm.FlushPendingBatch();

            Assert.Equal(2, vm.Logs.Count);
            Assert.Contains(vm.Logs, l => l.Host == "1.1.1.1:53" && l.Type == TrafficType.UDP);
        }
        finally
        {
            vm.Cleanup();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task MainViewModel_InactiveFirewallMonitorTab_ContinuesBackgroundCollection_DeferringOnlyUiRedraw()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-t02-bg-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var coord = new StubCoreLogsCoordinator();
        var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
        var vm = new MainViewModel(coord, settingsSvc, new MinimalLifecycleOps(), skipStartupSideEffects: true);

        try
        {
            vm.SetHiddenTabUiPauseEnabled(true);
            vm.CurrentView = "Rules";
            Assert.True(vm.FirewallMonitorVm.IsUiUpdatesPaused);

            int fwUiChanges = 0;
            ((INotifyCollectionChanged)vm.FirewallMonitorVm.FilteredEvents).CollectionChanged += (_, _) => fwUiChanges++;

            // Background OS connection polling must NOT short-circuit when FirewallMonitor tab is inactive.
            await vm.PollLiveOsConnectionsAsync();

            // Core logs polling while FirewallMonitor & Logs are inactive must enqueue in background without UI redraw.
            coord.CoreLogs.Add(new CoreConnectionLogDto
            {
                Sequence = 10,
                TimestampUtc = DateTimeOffset.UtcNow,
                CoreName = "SingBox",
                Protocol = "TCP",
                DestinationHost = "bg.example.com",
                DestinationPort = 443,
                Action = "Proxy",
                RawLine = "outbound connection to bg.example.com:443"
            });
            await vm.RefreshCoreConnectionLogsAsync();
            vm.FlushPendingBatch();

            Assert.Equal(0, fwUiChanges);
            Assert.Empty(vm.FirewallMonitorVm.FilteredEvents);

            // Switching to FirewallMonitor immediately reveals all background-collected events.
            vm.CurrentView = "FirewallMonitor";
            Assert.False(vm.FirewallMonitorVm.IsUiUpdatesPaused);
            Assert.Contains(vm.FirewallMonitorVm.FilteredEvents, e => e.Destination == "bg.example.com" && e.Port == 443);
        }
        finally
        {
            vm.Cleanup();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task TcpProxyService_Socks5UdpAssociate_LogsUdpAndDeduplicatesWithin5Seconds()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-t02-udp-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        using var udpSink = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int sinkPort = ((IPEndPoint)udpSink.Client.LocalEndPoint!).Port;

        // WhiteList + AllowOutgoing -> Direct for all destinations without needing active core proxy
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.AllowOutgoing,
            ListMode = PolicyListMode.WhiteList
        };
        var store = new PolicyStore(tempDir);
        store.SaveEffective(policy);

        using INetworkCoordinator coordinator = new PolicyCoordinator(
            store,
            new NamedPipeIpcClient($"unused-fw-{Guid.NewGuid():N}", "Test", "4.0.0"),
            new InMemoryDiagnosticSink(),
            coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
        await coordinator.InitializeAsync();

        var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
        DateTimeOffset fakeNow = new(2026, 12, 23, 16, 0, 0, TimeSpan.Zero);
        var proxy = new TcpProxyService(monitor)
        {
            BindAddress = IPAddress.Loopback,
            LocalPort = 0,
            EnableSystemProxyManagement = false,
            UtcNowProviderForTest = () => fakeNow
        };
        proxy.AttachCoordinator(coordinator);
        proxy.UpdateConfig(new AppConfig { LocalProxyPort = 0, IsSystemProxyEnabled = false, CurrentMode = RuleMode.WhiteList }, new List<ProxyItem>());

        var capturedLogs = new List<ConnectionLog>();
        proxy.OnConnectionLog += log =>
        {
            lock (capturedLogs) capturedLogs.Add(log);
        };
        var capturedMonitorItems = new List<ConnectionHistoryItem>();
        monitor.ConnectionCreated += item =>
        {
            lock (capturedMonitorItems) capturedMonitorItems.Add(item);
        };

        proxy.Start();

        try
        {
            using var socksClient = new TcpClient();
            await socksClient.ConnectAsync(IPAddress.Loopback, proxy.ListeningPort);
            using NetworkStream ss = socksClient.GetStream();

            await ss.WriteAsync(new byte[] { 0x05, 0x01, 0x00 });
            byte[] greeting = new byte[2];
            Assert.Equal(2, await ss.ReadAsync(greeting));

            // UDP ASSOCIATE
            await ss.WriteAsync(new byte[] { 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0 });
            byte[] reply = new byte[10];
            Assert.Equal(10, await ss.ReadAsync(reply).AsTask().WaitAsync(TimeSpan.FromSeconds(3)));
            Assert.Equal(0x00, reply[1]);
            int relayPort = (reply[8] << 8) | reply[9];

            static byte[] BuildSocks5UdpPacket(int destPort, string payloadText)
            {
                byte[] payload = System.Text.Encoding.UTF8.GetBytes(payloadText);
                byte[] packet = new byte[10 + payload.Length];
                packet[3] = 0x01; // IPv4 127.0.0.1
                packet[4] = 127; packet[5] = 0; packet[6] = 0; packet[7] = 1;
                packet[8] = (byte)(destPort >> 8);
                packet[9] = (byte)(destPort & 0xFF);
                Buffer.BlockCopy(payload, 0, packet, 10, payload.Length);
                return packet;
            }

            using var senderUdp = new UdpClient();
            byte[] pkt = BuildSocks5UdpPacket(sinkPort, "hello-udp");

            // Packet 1 at t=0 -> must log
            await senderUdp.SendAsync(pkt, pkt.Length, new IPEndPoint(IPAddress.Loopback, relayPort));
            _ = await udpSink.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3));

            // Packet 2 at t=+2s (within 5s window) -> must be deduplicated
            fakeNow = fakeNow.AddSeconds(2);
            await senderUdp.SendAsync(pkt, pkt.Length, new IPEndPoint(IPAddress.Loopback, relayPort));
            _ = await udpSink.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3));

            await Task.Delay(100);
            lock (capturedLogs)
            {
                Assert.Single(capturedLogs);
                Assert.Equal(TrafficType.UDP, capturedLogs[0].Type);
                Assert.Equal($"127.0.0.1:{sinkPort}", capturedLogs[0].Host);
            }

            // Packet 3 at t=+6s (after 5s window) -> must log again
            fakeNow = fakeNow.AddSeconds(4);
            await senderUdp.SendAsync(pkt, pkt.Length, new IPEndPoint(IPAddress.Loopback, relayPort));
            _ = await udpSink.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3));

            await Task.Delay(100);
            lock (capturedLogs)
            {
                Assert.Equal(2, capturedLogs.Count);
            }

            lock (capturedMonitorItems)
            {
                Assert.Equal(2, capturedMonitorItems.Count(c => c.Type == TrafficType.UDP && c.Host == $"127.0.0.1:{sinkPort}"));
            }
        }
        finally
        {
            proxy.Stop();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task FirewallRuleEngine_BlockedEventsBufferCapacity_Is2000()
    {
        string fwExe = TestFirewallServiceLocator.LocateDebugExe();
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-t02-fwbuf-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string fakeHosts = Path.Combine(tempDir, "hosts");
        string stateDir = Path.Combine(tempDir, "state");
        File.WriteAllText(fakeHosts, "127.0.0.1 localhost\r\n");
        string pipe = $"ProxyControlNext.Test.T02.FwBuf.{Guid.NewGuid():N}";

        Process? proc = Process.Start(new ProcessStartInfo
        {
            FileName = fwExe,
            Arguments = $"--console --pipe {pipe} --hosts-path \"{fakeHosts}\" --state-dir \"{stateDir}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        });
        Assert.NotNull(proc);

        try
        {
            var client = new NamedPipeIpcClient(pipe, "TestT02", "4.0.0");
            bool healthy = false;
            for (int i = 0; i < 30; i++)
            {
                try
                {
                    IpcResponse h = await client.SendAsync(IpcCommands.GetHealth);
                    if (h.Success) { healthy = true; break; }
                }
                catch { await Task.Delay(100); }
            }
            Assert.True(healthy, "Firewall.Service did not start in time.");

            for (int i = 0; i < 2050; i++)
            {
                IpcResponse rec = await client.SendAsync(IpcCommands.FirewallRecordBlockedEvent, new BlockedConnectionEventDto
                {
                    TimestampUtc = DateTimeOffset.UtcNow,
                    AppId = $@"C:\Apps\app{i}.exe",
                    Destination = "203.0.113.10",
                    Port = 443,
                    Protocol = "TCP",
                    ReasonCode = "DefaultDeny"
                });
                Assert.True(rec.Success);
            }

            IpcResponse getResp = await client.SendAsync(IpcCommands.FirewallGetBlockedEvents);
            Assert.True(getResp.Success);
            List<BlockedConnectionEventDto>? events = JsonSerializer.Deserialize<List<BlockedConnectionEventDto>>(
                getResp.PayloadJson!,
                IpcFraming.JsonOptions);
            Assert.NotNull(events);
            Assert.Equal(2000, events!.Count);
        }
        finally
        {
            try { if (proc != null && !proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void NetEventSubscription_CallbackException_LogsToTraceAndInvokesErrorCallback()
    {
        string fwExe = TestFirewallServiceLocator.LocateDebugExe();
        string wfpDll = Path.Combine(Path.GetDirectoryName(fwExe)!, "ProxyControl.Firewall.Wfp.dll");
        Assembly asm = Assembly.LoadFrom(wfpDll);
        Type? subType = asm.GetType("pylorak.Windows.WFP.NetEventSubscription");
        Assert.NotNull(subType);

        MethodInfo? safeExec = subType!.GetMethod(
            "ExecuteCallbackSafely",
            BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public);
        Assert.NotNull(safeExec);

        var listener = new CapturingTraceListener();
        Trace.Listeners.Add(listener);
        try
        {
            Exception? capturedError = null;
            Action throwingCallback = () => throw new InvalidOperationException("boom-wfp-callback");
            Action<Exception> onError = ex => capturedError = ex;

            safeExec!.Invoke(null, new object?[] { throwingCallback, onError });

            Assert.NotNull(capturedError);
            Assert.IsType<InvalidOperationException>(capturedError);
            Assert.Contains(listener.Messages, m => m.Contains("boom-wfp-callback", StringComparison.Ordinal));
        }
        finally
        {
            Trace.Listeners.Remove(listener);
        }
    }
}
