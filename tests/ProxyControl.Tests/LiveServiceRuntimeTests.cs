using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Services;
using Xunit;

namespace ProxyControl.Tests;

public sealed class LiveServiceRuntimeTests
{
    [Fact]
    public async Task LiveNetworkServiceHost_Runs_LocalProxy_LocalDns_RecordsTraffic_And_ForwardsBlockedEvents()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"pcn-live-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        string dataDir = Path.Combine(tempRoot, "net-data");
        string fwStateDir = Path.Combine(tempRoot, "fw-state");
        string hostsFile = Path.Combine(tempRoot, "hosts");
        File.WriteAllText(hostsFile, "127.0.0.1 localhost\r\n");

        string netPipe = $"ProxyControlNext.Live.Net.{Guid.NewGuid():N}";
        string fwPipe = $"ProxyControlNext.Live.Fw.{Guid.NewGuid():N}";

        string fwExe = TestFirewallServiceLocator.LocateDebugExe();
        using var fwProcess = Process.Start(new ProcessStartInfo
        {
            FileName = fwExe,
            Arguments = $"--console --pipe {fwPipe} --hosts-path \"{hostsFile}\" --state-dir \"{fwStateDir}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        });
        Assert.NotNull(fwProcess);

        // Start a real loopback echo server to verify Direct tunneling + SQLite traffic stats
        using var echoListener = new TcpListener(IPAddress.Loopback, 0);
        echoListener.Start();
        int echoPort = ((IPEndPoint)echoListener.LocalEndpoint).Port;
        using var echoCts = new CancellationTokenSource();
        Task echoTask = Task.Run(async () =>
        {
            while (!echoCts.IsCancellationRequested)
            {
                try
                {
                    using TcpClient c = await echoListener.AcceptTcpClientAsync(echoCts.Token);
                    using NetworkStream ns = c.GetStream();
                    byte[] buf = new byte[1024];
                    int n = await ns.ReadAsync(buf, echoCts.Token);
                    if (n > 0)
                    {
                        await ns.WriteAsync(buf.AsMemory(0, n), echoCts.Token);
                    }
                }
                catch
                {
                    break;
                }
            }
        });

        using var netHost = new NetworkServiceHost(
            netPipe,
            fwPipe,
            dataDir,
            localProxyPort: 8000,
            localDnsPort: 53,
            coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
        netHost.Start();

        var monitor = new TrafficMonitorService(Path.Combine(tempRoot, "traffic"));
        var tcpProxy = new TcpProxyService(monitor)
        {
            BindAddress = IPAddress.Loopback,
            LocalPort = 0,
            EnableSystemProxyManagement = false,
            AllowHeaderAppOverride = true
        };
        tcpProxy.AttachCoordinator(netHost.Coordinator);
        tcpProxy.Start();

        var dnsProxy = new DnsProxyService(monitor)
        {
            LocalDnsPort = 0,
            EnableSystemDnsConfiguration = false
        };
        dnsProxy.AttachCoordinator(netHost.Coordinator);
        dnsProxy.UpdateConfig(new AppConfig
        {
            DisableIpv6Dns = true,
            EnableDoh = false,
            CurrentMode = RuleMode.WhiteList
        }, new List<ProxyItem>());
        dnsProxy.Start();

        try
        {
            await Task.Delay(500);
            var ui = new NamedPipeIpcClient(netPipe, "ProxyControl.App.LiveTest", "4.0.0");

            // 1. Verify status reports default v3.5.0 ports (8000/53) and unified 4.0.0.x version
            IpcResponse statusResp = await ui.SendAsync(IpcCommands.GetStatus);
            Assert.True(statusResp.Success, statusResp.ErrorMessage);
            var status = JsonSerializer.Deserialize<NetworkServiceStatusDto>(statusResp.PayloadJson!, IpcFraming.JsonOptions)!;
            Assert.Equal(AppVersionInfo.Current, status.NetworkService.ComponentVersion);
            Assert.Equal(8000, status.NetworkService.LocalProxyPort);
            Assert.Equal(53, status.NetworkService.LocalDnsPort);
            Assert.True(status.FirewallReachable);

            int proxyPort = tcpProxy.ListeningPort;
            int dnsPort = dnsProxy.ListeningPort;

            // 2. Save & Apply policy: KPP 1 FireWall Allow for testapp.exe, KPP 2 Direct to 127.0.0.1 and Global Block for blocked.local
            var policy = PolicyDocument.CreateEmpty() with
            {
                FirewallRules = new[]
                {
                    new PolicyRule("fw-allow-testapp", RuleScopeKind.App, "testapp.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
                },
                ProxyRules = new[]
                {
                    new PolicyRule("r-direct-loop", RuleScopeKind.App, "testapp.exe", DestinationMatchKind.ExactIp, "127.0.0.1", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy),
                    new PolicyRule("r-block-dom", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "blocked.local", new RouteDecision(RouteAction.Block), Origin: PolicyRuleOrigin.Proxy)
                }
            };
            IpcResponse saveResp = await ui.SendAsync(IpcCommands.PolicySaveDraft, new PolicySaveRequestDto
            {
                PolicyJson = JsonSerializer.Serialize(policy, PolicyStore.JsonOptions)
            });
            Assert.True(saveResp.Success, saveResp.ErrorMessage);

            IpcResponse applyResp = await ui.SendAsync(IpcCommands.PolicyApplyRestart, new PolicyApplyRestartRequestDto());
            Assert.True(applyResp.Success, applyResp.ErrorMessage);

            // 3. Real HTTP CONNECT to blocked.local -> 403 Forbidden + forwarded to Firewall blocked log
            using (var blockedClient = new TcpClient())
            {
                await blockedClient.ConnectAsync(IPAddress.Loopback, proxyPort);
                using NetworkStream ns = blockedClient.GetStream();
                byte[] req = Encoding.ASCII.GetBytes("CONNECT blocked.local:443 HTTP/1.1\r\nHost: blocked.local:443\r\nX-ProxyControl-App: testapp.exe\r\n\r\n");
                await ns.WriteAsync(req);
                byte[] respBuf = new byte[1024];
                int r = await ns.ReadAsync(respBuf);
                string respText = Encoding.ASCII.GetString(respBuf, 0, r);
                Assert.Contains("403 Forbidden", respText);
            }

            // Give async blocked-event IPC forward a moment
            await Task.Delay(250);
            IpcResponse blockedEventsResp = await ui.SendAsync(IpcCommands.FirewallGetBlockedEvents);
            Assert.True(blockedEventsResp.Success, blockedEventsResp.ErrorMessage);
            var blockedEvents = JsonSerializer.Deserialize<List<BlockedConnectionEventDto>>(blockedEventsResp.PayloadJson!, IpcFraming.JsonOptions)!;
            Assert.Contains(blockedEvents, e => e.Destination == "blocked.local" && e.AppId == "testapp.exe");

            // 4. Real HTTP CONNECT Direct tunnel to echo server -> 200 Established + payload echoed
            using (var okClient = new TcpClient())
            {
                await okClient.ConnectAsync(IPAddress.Loopback, proxyPort);
                using NetworkStream ns = okClient.GetStream();
                byte[] req = Encoding.ASCII.GetBytes($"CONNECT 127.0.0.1:{echoPort} HTTP/1.1\r\nHost: 127.0.0.1:{echoPort}\r\nX-ProxyControl-App: testapp.exe\r\n\r\n");
                await ns.WriteAsync(req);
                byte[] respBuf = new byte[1024];
                int r = await ns.ReadAsync(respBuf);
                string respText = Encoding.ASCII.GetString(respBuf, 0, r);
                Assert.Contains("200 Connection Established", respText);

                byte[] payload = Encoding.UTF8.GetBytes("HELLO_PROXYCONTROL_NEXT");
                await ns.WriteAsync(payload);
                byte[] echoBuf = new byte[payload.Length];
                int er = await ns.ReadAsync(echoBuf);
                Assert.Equal("HELLO_PROXYCONTROL_NEXT", Encoding.UTF8.GetString(echoBuf, 0, er));
            }

            // 5. Real UDP DNS query to v3.5.0 DnsProxyService attached to INetworkCoordinator:
            //    a) blocked.local A -> NXDOMAIN (RCODE 3)
            //    b) allowed.local AAAA -> fast IPv4-only empty NOERROR (RCODE 0)
            using (var udp = new UdpClient())
            {
                byte[] blockedQuery = BuildDnsQuery(0x1122, "blocked.local", qtype: 1);
                await udp.SendAsync(blockedQuery, blockedQuery.Length, new IPEndPoint(IPAddress.Loopback, dnsPort));
                UdpReceiveResult blockedRes = await udp.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(2));
                Assert.Equal(3, blockedRes.Buffer[3] & 0x0F); // NXDOMAIN

                byte[] aaaaQuery = BuildDnsQuery(0x3344, "allowed.local", qtype: 28);
                await udp.SendAsync(aaaaQuery, aaaaQuery.Length, new IPEndPoint(IPAddress.Loopback, dnsPort));
                UdpReceiveResult aaaaRes = await udp.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(2));
                Assert.Equal(0, aaaaRes.Buffer[3] & 0x0F); // NOERROR
                Assert.Equal(0, (aaaaRes.Buffer[6] << 8) | aaaaRes.Buffer[7]); // ANCOUNT=0
            }
        }
        finally
        {
            tcpProxy.Stop();
            dnsProxy.Stop();
            echoCts.Cancel();
            echoListener.Stop();
            await netHost.StopAsync();
            try { if (!fwProcess.HasExited) fwProcess.Kill(entireProcessTree: true); } catch { }
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public void MultiProfile_SingBoxConfig_Generates_Distinct_Outbounds_And_AuthUser_Rules()
    {
        var p1 = new ProxyProfile("p1", "Server-VLESS", ProfileProtocol.VLess, "vless.example.invalid", 443, Password: "00000000-0000-0000-0000-000000000001", Security: new StreamSecuritySettings(StreamSecurityKind.Tls, ServerName: "vless.example.invalid"));
        var p2 = new ProxyProfile("p2", "Server-Trojan", ProfileProtocol.Trojan, "trojan.example.invalid", 443, Password: "secret-password", Security: new StreamSecuritySettings(StreamSecurityKind.Tls, ServerName: "trojan.example.invalid"));

        var policy = PolicyDocument.CreateEmpty() with
        {
            Profiles = new[] { p1, p2 },
            FirewallRules = new[]
            {
                new PolicyRule("fw-appA", RuleScopeKind.App, "appA.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-appB", RuleScopeKind.App, "appB.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("r1", RuleScopeKind.App, "appA.exe", DestinationMatchKind.ExactDomain, "a.test", new RouteDecision(RouteAction.Proxy, "p1"), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r2", RuleScopeKind.App, "appB.exe", DestinationMatchKind.ExactDomain, "b.test", new RouteDecision(RouteAction.Proxy, "p2"), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        string json = SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(
            new[] { p1, p2 },
            new SingBoxRuntimeOptions(TransportMode: TransportMode.Mixed, LocalMixedPort: 10809),
            policy,
            defaultProfileId: "p1");

        JsonObject root = JsonNode.Parse(json)!.AsObject();
        JsonArray outbounds = root["outbounds"]!.AsArray();
        Assert.Contains(outbounds, o => o!["tag"]?.GetValue<string>() == "proxy" && o["type"]?.GetValue<string>() == "vless");
        Assert.Contains(outbounds, o => o!["tag"]?.GetValue<string>() == "proxy-p2" && o["type"]?.GetValue<string>() == "trojan");

        JsonArray inbounds = root["inbounds"]!.AsArray();
        JsonObject mixedIn = inbounds.First(i => i!["tag"]?.GetValue<string>() == "mixed-in")!.AsObject();
        Assert.Equal(2, mixedIn["users"]!.AsArray().Count);

        JsonArray rules = root["route"]!["rules"]!.AsArray();
        Assert.Contains(rules, r => r!["auth_user"]?.AsArray().Any(u => u?.GetValue<string>() == "p2") == true && r["outbound"]?.GetValue<string>() == "proxy-p2");
        Assert.Contains(rules, r => r!["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "b.test") == true && r["outbound"]?.GetValue<string>() == "proxy-p2");
    }

    [Fact]
    public async Task RealSingBox114_CliCheck_Accepts_Generated_ProxyOnly_And_Mixed_MultiProfile_Configs()
    {
        string singBoxExe = LocateBundledSingBoxExe();
        if (!File.Exists(singBoxExe)) return;

        var p1 = new ProxyProfile("p1", "Server-VLESS", ProfileProtocol.VLess, "vless.example.invalid", 443, Password: "00000000-0000-0000-0000-000000000001", Security: new StreamSecuritySettings(StreamSecurityKind.Tls, ServerName: "vless.example.invalid"));
        var p2 = new ProxyProfile("p2", "Server-Trojan", ProfileProtocol.Trojan, "trojan.example.invalid", 443, Password: "secret-password", Security: new StreamSecuritySettings(StreamSecurityKind.Tls, ServerName: "trojan.example.invalid"));
        var p3 = new ProxyProfile("p3", "Server-SS", ProfileProtocol.Shadowsocks, "ss.example.invalid", 8388, Password: "ss-password", Encryption: "aes-256-gcm");

        var policy = PolicyDocument.CreateEmpty() with
        {
            Profiles = new[] { p1, p2, p3 },
            BlockOverlays = new[]
            {
                new BlockOverlayEntry("ov-1", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "ads.invalid", DateTimeOffset.UtcNow, "Immediate block")
            },
            Rules = new[]
            {
                new PolicyRule("r1", RuleScopeKind.App, "appA.exe", DestinationMatchKind.ExactDomain, "a.test", new RouteDecision(RouteAction.Proxy, "p1")),
                new PolicyRule("r2", RuleScopeKind.App, "appB.exe", DestinationMatchKind.ExactDomain, "b.test", new RouteDecision(RouteAction.Proxy, "p2")),
                new PolicyRule("r3", RuleScopeKind.App, "appC.exe", DestinationMatchKind.ExactDomain, "c.test", new RouteDecision(RouteAction.Direct))
            }
        };

        var diag = new ProxyControl.Diagnostics.InMemoryDiagnosticSink();
        using var mgr = new CoreProcessManager(diag);

        foreach (TransportMode mode in new[] { TransportMode.ProxyOnly, TransportMode.Mixed })
        {
            string json = SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(
                new[] { p1, p2, p3 },
                new SingBoxRuntimeOptions(TransportMode: mode, LocalMixedPort: 10809),
                policy,
                defaultProfileId: "p1");

            CliConfigValidationResult res = await mgr.ValidateConfigViaCliAsync(
                CoreEngineKind.SingBox,
                singBoxExe,
                json,
                $"test-{mode}");

            Assert.True(res.IsValid, $"sing-box check failed for {mode} (exit {res.ExitCode}): {res.SanitizedOutput}");
        }
    }

    [Fact]
    public async Task ProfileTestLatency_Over_Ipc_Measures_Real_Loopback_Tcp_Latency_And_Bom_Subscription()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"pcn-lat-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        string netPipe = $"ProxyControlNext.Lat.Net.{Guid.NewGuid():N}";
        string fwPipe = $"ProxyControlNext.Lat.Fw.{Guid.NewGuid():N}";

        using var liveServer = new TcpListener(IPAddress.Loopback, 0);
        liveServer.Start();
        int livePort = ((IPEndPoint)liveServer.LocalEndpoint).Port;

        using var netHost = new NetworkServiceHost(
            netPipe,
            fwPipe,
            tempRoot,
            localProxyPort: 0,
            localDnsPort: 0,
            enableLocalListeners: false,
            coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
        netHost.Start();

        try
        {
            var ui = new NamedPipeIpcClient(netPipe, "ProxyControl.App.LatTest", "4.0.0");

            // Test UTF-8 BOM + mixed valid/unsupported subscription payload
            string bomPayload = "\uFEFF" +
                $"trojan://pass@127.0.0.1:{livePort}#LiveLocal\n" +
                "hysteria2://unsupported@example.invalid:443#IgnoredUnsupported\n";
            IpcResponse subResp = await ui.SendAsync(IpcCommands.SubscriptionImport, new ImportSubscriptionRequestDto
            {
                SubscriptionId = "sub-bom",
                RawPayload = bomPayload
            });
            Assert.True(subResp.Success, subResp.ErrorMessage);

            IpcResponse latResp = await ui.SendAsync(IpcCommands.ProfileTestLatency, new ProfileLatencyRequestDto { TimeoutMs = 1500 });
            Assert.True(latResp.Success, latResp.ErrorMessage);
            var lat = JsonSerializer.Deserialize<ProfileLatencyResultDto>(latResp.PayloadJson!, IpcFraming.JsonOptions)!;
            Assert.Single(lat.Results);
            Assert.True(lat.Results[0].Reachable);
            Assert.True(lat.Results[0].LatencyMs >= 1);
        }
        finally
        {
            liveServer.Stop();
            await netHost.StopAsync();
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    private static byte[] BuildDnsQuery(ushort id, string domain, ushort qtype)
    {
        using var ms = new MemoryStream();
        ms.WriteByte((byte)(id >> 8));
        ms.WriteByte((byte)(id & 0xFF));
        ms.Write(new byte[] { 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 });
        foreach (string label in domain.Split('.'))
        {
            byte[] bytes = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes);
        }
        ms.WriteByte(0);
        ms.WriteByte((byte)(qtype >> 8));
        ms.WriteByte((byte)(qtype & 0xFF));
        ms.WriteByte(0);
        ms.WriteByte(1); // IN
        return ms.ToArray();
    }

    private static string LocateBundledSingBoxExe()
    {
        DirectoryInfo? dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "ProxyControl.Next.sln")))
        {
            dir = dir.Parent;
        }
        if (dir == null) return string.Empty;

        string[] candidates =
        {
            Path.Combine(dir.FullName, "artifacts", "cores", "sing-box.exe"),
            Path.Combine(dir.FullName, "artifacts", "portable-release", "cores", "sing-box.exe")
        };

        foreach (string candidate in candidates)
        {
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        return candidates[0];
    }
}
