using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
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
using ProxyControl.Policy;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class LanOnlyFullSupportTests
{
    [Fact]
    public void WfpCompiler_LanOnly_EmitsPrivateLoopbackAndMulticastBroadcast_RespectingRuleDirection()
    {
        var plan = new FirewallPlanDto
        {
            Generation = 1,
            PolicyId = "pol-12c-wfp-dir",
            ProtectionMode = FirewallMode.Normal,
            Rules = new List<FirewallRuleEntryDto>
            {
                new FirewallRuleEntryDto
                {
                    RuleId = "lan-out",
                    Action = FirewallRuleAction.Allow,
                    Direction = TrafficDirection.Outbound,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = @"C:\Apps\mdns-out.exe",
                    DestinationPattern = "*",
                    NetworkZone = FirewallNetworkZone.Lan,
                    Reason = "LAN Outbound"
                },
                new FirewallRuleEntryDto
                {
                    RuleId = "lan-in",
                    Action = FirewallRuleAction.Allow,
                    Direction = TrafficDirection.Inbound,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = @"C:\Apps\mdns-in.exe",
                    DestinationPattern = "*",
                    NetworkZone = FirewallNetworkZone.Lan,
                    Reason = "LAN Inbound"
                },
                new FirewallRuleEntryDto
                {
                    RuleId = "lan-both",
                    Action = FirewallRuleAction.Allow,
                    Direction = TrafficDirection.Both,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = @"C:\Apps\mdns-both.exe",
                    DestinationPattern = "*",
                    NetworkZone = FirewallNetworkZone.Lan,
                    Reason = "LAN Both"
                },
                new FirewallRuleEntryDto
                {
                    RuleId = "lan-explicit-multicast",
                    Action = FirewallRuleAction.Allow,
                    Direction = TrafficDirection.Both,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = @"C:\Apps\ssdp.exe",
                    DestinationPattern = "224.0.0.251",
                    NetworkZone = FirewallNetworkZone.Lan,
                    Reason = "Explicit mDNS multicast"
                },
                new FirewallRuleEntryDto
                {
                    RuleId = "lan-explicit-supernet-bad",
                    Action = FirewallRuleAction.Allow,
                    Direction = TrafficDirection.Outbound,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = @"C:\Apps\ssdp.exe",
                    DestinationPattern = "10.0.0.0/1",
                    NetworkZone = FirewallNetworkZone.Lan,
                    Reason = "Broad supernet must be rejected"
                }
            }
        };

        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);

        // Outbound-only LanOnly app: ONLY Connect V4/V6, never RecvAccept
        var outFilters = compiled.Filters
            .Where(f => string.Equals(f.AppPath, @"C:\Apps\mdns-out.exe", StringComparison.OrdinalIgnoreCase))
            .ToList();
        Assert.DoesNotContain(outFilters, f => f.Layer is WfpLayerKind.AleAuthRecvAcceptV4 or WfpLayerKind.AleAuthRecvAcceptV6);
        Assert.Contains(outFilters, f => f.Layer == WfpLayerKind.AleAuthConnectV4 && f.RemoteAddress == "127.0.0.0" && f.RemotePrefixLength == 8);
        Assert.Contains(outFilters, f => f.Layer == WfpLayerKind.AleAuthConnectV4 && f.RemoteAddress == "224.0.0.0" && f.RemotePrefixLength == 4);
        Assert.Contains(outFilters, f => f.Layer == WfpLayerKind.AleAuthConnectV4 && f.RemoteAddress == "255.255.255.255" && f.RemotePrefixLength == 32);
        Assert.Contains(outFilters, f => f.Layer == WfpLayerKind.AleAuthConnectV6 && f.RemoteAddress == "::1" && f.RemotePrefixLength == 128);
        Assert.Contains(outFilters, f => f.Layer == WfpLayerKind.AleAuthConnectV6 && f.RemoteAddress == "ff02::" && f.RemotePrefixLength == 16);

        // Inbound-only LanOnly app: ONLY RecvAccept V4/V6, never Connect
        var inFilters = compiled.Filters
            .Where(f => string.Equals(f.AppPath, @"C:\Apps\mdns-in.exe", StringComparison.OrdinalIgnoreCase))
            .ToList();
        Assert.DoesNotContain(inFilters, f => f.Layer is WfpLayerKind.AleAuthConnectV4 or WfpLayerKind.AleAuthConnectV6);
        Assert.Contains(inFilters, f => f.Layer == WfpLayerKind.AleAuthRecvAcceptV4 && f.RemoteAddress == "192.168.0.0" && f.RemotePrefixLength == 16);
        Assert.Contains(inFilters, f => f.Layer == WfpLayerKind.AleAuthRecvAcceptV4 && f.RemoteAddress == "224.0.0.0" && f.RemotePrefixLength == 4);
        Assert.Contains(inFilters, f => f.Layer == WfpLayerKind.AleAuthRecvAcceptV4 && f.RemoteAddress == "255.255.255.255" && f.RemotePrefixLength == 32);
        Assert.Contains(inFilters, f => f.Layer == WfpLayerKind.AleAuthRecvAcceptV6 && f.RemoteAddress == "::1" && f.RemotePrefixLength == 128);
        Assert.Contains(inFilters, f => f.Layer == WfpLayerKind.AleAuthRecvAcceptV6 && f.RemoteAddress == "ff02::" && f.RemotePrefixLength == 16);

        // Both-direction LanOnly app: 7 IPv4 + 4 IPv6 per direction = 22 filters
        var bothFilters = compiled.Filters
            .Where(f => string.Equals(f.AppPath, @"C:\Apps\mdns-both.exe", StringComparison.OrdinalIgnoreCase))
            .ToList();
        Assert.Equal(22, bothFilters.Count);

        // Explicit multicast allowed, broad supernet rejected
        var ssdpFilters = compiled.Filters
            .Where(f => string.Equals(f.AppPath, @"C:\Apps\ssdp.exe", StringComparison.OrdinalIgnoreCase))
            .ToList();
        Assert.Equal(2, ssdpFilters.Count);
        Assert.All(ssdpFilters, f => Assert.Equal("224.0.0.251", f.RemoteAddress));
        Assert.Contains(compiled.Diagnostics, d => d.RuleId == "lan-explicit-supernet-bad" && d.Code == "LanOnlyNonLanDestinationRejected");
    }

    [Fact]
    public void PolicyEvaluator_LanOnly_AlwaysRoutesDirect_ForLanAndLoopback_EvenWhenDecisionSpecifiesProxy()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            GlobalTransportMode = TransportMode.ProxyOnly,
            Profiles = new[]
            {
                new ProxyProfile("p1", "DisabledProxy", ProfileProtocol.Socks5, "203.0.113.10", 1080, IsEnabled: false)
            },
            FirewallRules = new[]
            {
                new PolicyRule("fw-printer", RuleScopeKind.App, @"C:\Apps\printer.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct, LanOnly: true), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-scanner", RuleScopeKind.App, @"C:\Apps\scanner.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct, LanOnly: true), Origin: PolicyRuleOrigin.Firewall)
            },
            Apps = new[]
            {
                new AppPolicyEntry(
                    @"C:\Apps\printer.exe",
                    "Printer",
                    Array.Empty<string>(),
                    DefaultRoute: new RouteDecision(RouteAction.Proxy, "p1", LanOnly: true),
                    SupportsProxyProtocol: false)
            },
            ProxyRules = new[]
            {
                new PolicyRule(
                    "r-lan-proxy-rule",
                    RuleScopeKind.App,
                    @"C:\Apps\scanner.exe",
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Proxy, "p1", LanOnly: true),
                    Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule(
                    "r-lan-block-rule",
                    RuleScopeKind.App,
                    @"C:\Apps\blocked.exe",
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Block, LanOnly: true),
                    Origin: PolicyRuleOrigin.Proxy)
            }
        };

        var evaluator = new PolicyEvaluator(policy);
        Assert.False(evaluator.Validate().HasConflicts);

        PolicyEvaluationResult printerLan = evaluator.Evaluate(new ConnectionQuery(
            @"C:\Apps\printer.exe",
            "192.168.1.50",
            NetworkZone.Lan,
            ViaLocalProxyEndpoint: true));
        Assert.Equal(RouteAction.Direct, printerLan.Action);
        Assert.Null(printerLan.ProfileId);
        Assert.True(printerLan.IsLanOnly);

        PolicyEvaluationResult scannerLoopback = evaluator.Evaluate(new ConnectionQuery(
            @"C:\Apps\scanner.exe",
            "127.0.0.1",
            NetworkZone.Loopback,
            ViaLocalProxyEndpoint: true));
        Assert.Equal(RouteAction.Direct, scannerLoopback.Action);
        Assert.Null(scannerLoopback.ProfileId);
        Assert.True(scannerLoopback.IsLanOnly);

        PolicyEvaluationResult printerInternet = evaluator.Evaluate(new ConnectionQuery(
            @"C:\Apps\printer.exe",
            "1.1.1.1",
            NetworkZone.Internet,
            ViaLocalProxyEndpoint: true));
        Assert.Equal(RouteAction.Block, printerInternet.Action);
        Assert.Equal("LanOnlyInternetBlocked", printerInternet.ReasonCode);
        Assert.True(printerInternet.IsLanOnly);

        PolicyEvaluationResult blockedLan = evaluator.Evaluate(new ConnectionQuery(
            @"C:\Apps\blocked.exe",
            "192.168.1.50",
            NetworkZone.Lan));
        Assert.Equal(RouteAction.Block, blockedLan.Action);
    }

    [Fact]
    public void SingBox_And_Xray_LanOnly_ForcesDirectOutbound_AndEvaluatesBeforeAuthUser()
    {
        var profile = new ProxyProfile(
            "p1",
            "TestVless",
            ProfileProtocol.VLess,
            "203.0.113.10",
            443,
            Password: "11111111-1111-1111-1111-111111111111",
            Encryption: "none");

        var policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.Mixed,
            Profiles = new[] { profile },
            Apps = new[]
            {
                new AppPolicyEntry("lan-default.exe", "LanDefaultApp", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "p1", LanOnly: true))
            },
            FirewallRules = new[]
            {
                new PolicyRule("fw-lan-default", RuleScopeKind.App, "lan-default.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-special", RuleScopeKind.App, "special.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule(
                    "r-app-override",
                    RuleScopeKind.App,
                    "special.exe",
                    DestinationMatchKind.ExactDomain,
                    "allowed.example",
                    new RouteDecision(RouteAction.Proxy, "p1", LanOnly: false),
                    Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule(
                    "r-lan-proxy",
                    RuleScopeKind.Global,
                    null,
                    DestinationMatchKind.ExactDomain,
                    "nas.local",
                    new RouteDecision(RouteAction.Proxy, "p1", LanOnly: true),
                    Origin: PolicyRuleOrigin.Proxy)
            }
        };

        string sbJson = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(TransportMode: TransportMode.Mixed, InternalAuthPassword: "secret"),
            policy);
        JsonArray sbRules = JsonNode.Parse(sbJson)!["route"]!["rules"]!.AsArray();

        int appOverrideIdx = -1;
        int appDefaultLanIdx = -1;
        int directLanIdx = -1;
        int blockNonLanIdx = -1;
        int authUserIdx = -1;
        for (int i = 0; i < sbRules.Count; i++)
        {
            JsonObject rule = sbRules[i]!.AsObject();
            if (rule["process_name"]?.AsArray().Any(p => p?.GetValue<string>() == "special.exe") == true
                && rule["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "allowed.example") == true)
            {
                appOverrideIdx = i;
            }
            if (rule["process_name"]?.AsArray().Any(p => p?.GetValue<string>() == "lan-default.exe") == true
                && rule["ip_is_private"]?.GetValue<bool>() == true)
            {
                Assert.Equal("direct", rule["outbound"]?.GetValue<string>());
                appDefaultLanIdx = i;
            }
            bool isNasDomain = rule["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "nas.local") == true;
            if (isNasDomain && rule["ip_is_private"]?.GetValue<bool>() == true)
            {
                Assert.Equal("direct", rule["outbound"]?.GetValue<string>());
                directLanIdx = i;
            }
            if (isNasDomain && rule["ip_is_private"]?.GetValue<bool>() == false)
            {
                Assert.Equal("block", rule["outbound"]?.GetValue<string>());
                blockNonLanIdx = i;
            }
            if (authUserIdx < 0 && rule["auth_user"] != null)
            {
                authUserIdx = i;
            }
        }

        Assert.True(appOverrideIdx >= 0, "Expected App override rule");
        Assert.True(appDefaultLanIdx >= 0, "Expected direct rule for AppPolicyEntry.DefaultRoute LanOnly");
        Assert.True(directLanIdx >= 0, "Expected direct rule for nas.local");
        Assert.True(blockNonLanIdx >= 0, "Expected non-private block rule for nas.local");
        Assert.True(authUserIdx >= 0, "Expected mixed-in auth_user rule");
        Assert.True(appOverrideIdx < directLanIdx, "App rule must precede Global LanOnly rule.");
        Assert.True(appDefaultLanIdx < authUserIdx, "App DefaultRoute LanOnly rule must precede auth_user.");
        Assert.True(directLanIdx < authUserIdx, "LanOnly direct rule must precede mixed-in auth_user rule.");
        Assert.True(blockNonLanIdx < authUserIdx, "LanOnly block rule must precede mixed-in auth_user rule.");
        Assert.DoesNotContain(sbRules, r =>
            r?["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "nas.local") == true
            && r["outbound"]?.GetValue<string>() is "proxy" or "proxy-p1");

        string xrayJson = XrayConfigGenerator.GenerateTransportConfig(
            profile,
            new XrayRuntimeOptions(TransportMode: TransportMode.Mixed, InternalAuthPassword: "secret"),
            policy);
        JsonArray xrayRules = JsonNode.Parse(xrayJson)!["routing"]!["rules"]!.AsArray();
        JsonNode? xrayLanRule = xrayRules.FirstOrDefault(r =>
            r?["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "full:nas.local") == true);
        Assert.NotNull(xrayLanRule);
        Assert.Equal("direct", xrayLanRule!["outboundTag"]?.GetValue<string>());
    }

    [Fact]
    public async Task Coordinator_LanOnlyAppRule_OverridesProxyAndBlocksInternet()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12c-rn-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var doc = PolicyDocument.CreateEmpty() with
            {
                Generation = 1,
                Profiles = new[] { new ProxyProfile("p1", "P1", ProfileProtocol.Socks5, "203.0.113.10", 1080) },
                FirewallRules = new[]
                {
                    new PolicyRule("fw-chrome-lan", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct, null, LanOnly: true), Origin: PolicyRuleOrigin.Firewall)
                },
                Apps = new[]
                {
                    new AppPolicyEntry("chrome.exe", "Chrome", Array.Empty<string>(), new RouteDecision(RouteAction.Direct, null, LanOnly: true))
                }
            };
            var store = new PolicyStore(tempDir);
            store.SaveEffective(doc);

            using var coord = new PolicyCoordinator(
                store,
                new NamedPipeIpcClient($"pcn-unused-{Guid.NewGuid():N}", "Test", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            await coord.InitializeAsync();

            var vm = new RulesNextViewModel(coord)
            {
                SimulatorAppId = "chrome.exe",
                SimulatorDestination = "192.168.1.10",
                SimulatorZone = "LAN",
                SimulatorViaLocalProxyEndpoint = false
            };
            vm.RunSimulation();
            Assert.Equal("Direct", vm.SimulationResult!.Action);

            vm.SimulatorDestination = "1.1.1.1";
            vm.SimulatorZone = "Internet";
            vm.RunSimulation();
            Assert.Equal("Block", vm.SimulationResult!.Action);
            Assert.True(vm.SimulationResult.IsLanOnly);
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    [Fact]
    public async Task TcpProxyService_LanOnly_PreResolvesLocalDomain_AllowsDirectWhenAllIpsLocal_AndFailsClosedOtherwise()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12c-proxy-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        using var backend = new TcpListener(IPAddress.Loopback, 0);
        backend.Start();
        int backendPort = ((IPEndPoint)backend.LocalEndpoint).Port;
        using var backendCts = new CancellationTokenSource();
        Task backendTask = Task.Run(async () =>
        {
            while (!backendCts.Token.IsCancellationRequested)
            {
                try
                {
                    using TcpClient c = await backend.AcceptTcpClientAsync(backendCts.Token);
                    using NetworkStream s = c.GetStream();
                    byte[] reqBuf = new byte[1024];
                    _ = await s.ReadAsync(reqBuf, backendCts.Token);
                    byte[] body = Encoding.UTF8.GetBytes("HELLO_LOCAL_DOMAIN");
                    byte[] resp = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
                    await s.WriteAsync(resp, backendCts.Token);
                    await s.WriteAsync(body, backendCts.Token);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
            }
        });

        try
        {
            var policy = PolicyDocument.CreateEmpty() with
            {
                Generation = 1,
                Profiles = new[]
                {
                    new ProxyProfile("p1", "DeadProxy", ProfileProtocol.Socks5, "203.0.113.10", 1, IsEnabled: true, HealthPolicy: ProxyHealthPolicy.ForceUse)
                },
                FirewallRules = new[]
                {
                    new PolicyRule(
                        "fw-lan-app",
                        RuleScopeKind.App,
                        @"C:\Apps\lanclient.exe",
                        DestinationMatchKind.Any,
                        "*",
                        new RouteDecision(RouteAction.Direct, LanOnly: true),
                        Origin: PolicyRuleOrigin.Firewall)
                },
                ProxyRules = new[]
                {
                    new PolicyRule(
                        "r-lan-app",
                        RuleScopeKind.App,
                        @"C:\Apps\lanclient.exe",
                        DestinationMatchKind.Any,
                        "*",
                        new RouteDecision(RouteAction.Proxy, "p1", LanOnly: true),
                        Origin: PolicyRuleOrigin.Proxy)
                }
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
            var proxy = new TcpProxyService(monitor)
            {
                BindAddress = IPAddress.Loopback,
                LocalPort = 0,
                EnableSystemProxyManagement = false,
                PidLookupOverride = _ => Task.FromResult(4242),
                ProcessIdentityOverride = _ => ("lanclient.exe", @"C:\Apps\lanclient.exe"),
                DnsLookupOverride = (host, _) => host.ToLowerInvariant() switch
                {
                    "nas.local" => Task.FromResult(new[] { IPAddress.Loopback }),
                    "public-disguise.local" => Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") }),
                    "mixed-dns.local" => Task.FromResult(new[] { IPAddress.Loopback, IPAddress.Parse("8.8.8.8") }),
                    "empty-dns.local" => Task.FromResult(Array.Empty<IPAddress>()),
                    "broken-dns.local" => Task.FromException<IPAddress[]>(new SocketException((int)SocketError.HostNotFound)),
                    _ => Task.FromException<IPAddress[]>(new SocketException((int)SocketError.HostNotFound))
                }
            };
            proxy.AttachCoordinator(coordinator);
            proxy.UpdateConfig(new AppConfig { LocalProxyPort = 0, IsSystemProxyEnabled = false }, new List<ProxyItem>());
            proxy.Start();

            try
            {
                // 1. HTTP to local domain resolving only to local/loopback IP -> Direct 200 OK
                string okResp = await SendRawHttpAsync(
                    proxy.ListeningPort,
                    $"GET http://nas.local:{backendPort}/ping HTTP/1.1\r\nHost: nas.local:{backendPort}\r\nConnection: close\r\n\r\n");
                Assert.Contains("200 OK", okResp);
                Assert.Contains("HELLO_LOCAL_DOMAIN", okResp);

                // 2. HTTP CONNECT to domain resolving to public IP -> 403 Forbidden (LanOnlyInternetBlocked)
                string publicResp = await SendRawHttpAsync(
                    proxy.ListeningPort,
                    "CONNECT public-disguise.local:443 HTTP/1.1\r\nHost: public-disguise.local:443\r\n\r\n");
                Assert.Contains("403 Forbidden", publicResp);
                Assert.Contains("LanOnlyInternetBlocked", publicResp);

                // 3. Domain resolving to both LAN/Loopback AND public IP -> fail-closed 403 Forbidden
                string mixedResp = await SendRawHttpAsync(
                    proxy.ListeningPort,
                    "CONNECT mixed-dns.local:443 HTTP/1.1\r\nHost: mixed-dns.local:443\r\n\r\n");
                Assert.Contains("403 Forbidden", mixedResp);
                Assert.Contains("LanOnlyInternetBlocked", mixedResp);

                // 4. DNS error / empty result -> fail-closed 403 Forbidden
                string brokenResp = await SendRawHttpAsync(
                    proxy.ListeningPort,
                    "CONNECT broken-dns.local:443 HTTP/1.1\r\nHost: broken-dns.local:443\r\n\r\n");
                Assert.Contains("403 Forbidden", brokenResp);
                Assert.Contains("LanOnlyInternetBlocked", brokenResp);

                string emptyResp = await SendRawHttpAsync(
                    proxy.ListeningPort,
                    "CONNECT empty-dns.local:443 HTTP/1.1\r\nHost: empty-dns.local:443\r\n\r\n");
                Assert.Contains("403 Forbidden", emptyResp);
                Assert.Contains("LanOnlyInternetBlocked", emptyResp);

                // 5. Loopback relay to ProxyControl's own listening port -> blocked fail-closed
                string selfLoopResp = await SendRawHttpAsync(
                    proxy.ListeningPort,
                    $"CONNECT 127.0.0.1:{proxy.ListeningPort} HTTP/1.1\r\nHost: 127.0.0.1:{proxy.ListeningPort}\r\n\r\n");
                Assert.Contains("403 Forbidden", selfLoopResp);

                // 6. SOCKS5 CONNECT with domain: nas.local -> 0x00 + HTTP data; public-disguise.local -> 0x02
                byte[] okSocksReply = await SendSocks5DomainConnectAsync(
                    proxy.ListeningPort,
                    "nas.local",
                    backendPort,
                    $"GET /socks HTTP/1.1\r\nHost: nas.local:{backendPort}\r\nConnection: close\r\n\r\n");
                string okSocksText = Encoding.UTF8.GetString(okSocksReply);
                Assert.Equal(0x00, okSocksReply[1]);
                Assert.Contains("HELLO_LOCAL_DOMAIN", okSocksText);

                byte[] blockedSocksReply = await SendSocks5DomainConnectAsync(
                    proxy.ListeningPort,
                    "public-disguise.local",
                    443,
                    payload: null);
                Assert.Equal(0x02, blockedSocksReply[1]);
            }
            finally
            {
                proxy.Stop();
            }
        }
        finally
        {
            backendCts.Cancel();
            backend.Stop();
            try
            {
                await backendTask;
            }
            catch (OperationCanceledException)
            {
                // Expected when backend listener stops.
            }
            CleanupTempDir(tempDir);
        }
    }

    private static async Task<string> SendRawHttpAsync(int port, string rawRequest)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        using NetworkStream stream = client.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes(rawRequest));
        byte[] bytes = await ReadAvailableBytesAsync(stream);
        return Encoding.UTF8.GetString(bytes);
    }

    private static async Task<byte[]> SendSocks5DomainConnectAsync(int port, string domain, int targetPort, string? payload)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        using NetworkStream stream = client.GetStream();

        await stream.WriteAsync(new byte[] { 0x05, 0x01, 0x00 });
        byte[] greeting = new byte[2];
        int gr = await stream.ReadAsync(greeting);
        Assert.Equal(2, gr);
        Assert.Equal(0x00, greeting[1]);

        byte[] domainBytes = Encoding.ASCII.GetBytes(domain);
        var req = new List<byte> { 0x05, 0x01, 0x00, 0x03, (byte)domainBytes.Length };
        req.AddRange(domainBytes);
        req.Add((byte)(targetPort >> 8));
        req.Add((byte)(targetPort & 0xFF));
        await stream.WriteAsync(req.ToArray());

        byte[] replyHeader = new byte[10];
        int repRead = await stream.ReadAsync(replyHeader);
        Assert.True(repRead >= 2);

        if (payload == null || replyHeader[1] != 0x00)
        {
            return replyHeader[..repRead];
        }

        await stream.WriteAsync(Encoding.ASCII.GetBytes(payload));
        byte[] bodyBytes = await ReadAvailableBytesAsync(stream);
        byte[] combined = new byte[repRead + bodyBytes.Length];
        Buffer.BlockCopy(replyHeader, 0, combined, 0, repRead);
        Buffer.BlockCopy(bodyBytes, 0, combined, repRead, bodyBytes.Length);
        return combined;
    }

    private static async Task<byte[]> ReadAvailableBytesAsync(NetworkStream stream)
    {
        using var ms = new MemoryStream();
        byte[] buf = new byte[4096];
        using var readCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            int n;
            while ((n = await stream.ReadAsync(buf, readCts.Token)) > 0)
            {
                ms.Write(buf, 0, n);
            }
        }
        catch (OperationCanceledException)
        {
            // Read window elapsed cleanly.
        }
        catch (IOException)
        {
            // Peer closed or reset the socket after sending the response.
        }
        return ms.ToArray();
    }

    private static void CleanupTempDir(string tempDir)
    {
        if (!Directory.Exists(tempDir)) return;
        try
        {
            Directory.Delete(tempDir, recursive: true);
        }
        catch (IOException)
        {
            // Best-effort temp directory cleanup in test teardown.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort temp directory cleanup in test teardown.
        }
    }

    private sealed class StubModalLifecycleOps : ILifecycleSystemOperations
    {
        public bool IsAdministrator => true;
        public void DisableSafetyNet() { }
        public void RestoreSystemProxy() { }
        public void RestoreSystemDnsIfManagedByProxyControl() { }
        public void FlushSystemDnsCache() { }
        public void StopOrphanedManagedProcesses() { }
        public Task CleanupFirewallServiceAndWfpAsync() => Task.CompletedTask;
        public Task RemoveTunAdaptersAsync() => Task.CompletedTask;
        public bool RestoreHostsBaselineFallback() => true;
        public Task<ExitWfpPromptResult> ShowWfpExitPromptAsync(CancellationToken cancellationToken = default) => Task.FromResult(new ExitWfpPromptResult(ExitWfpChoice.DisableWfpAndExit));
        public Task<bool> ShowWfpCleanupFailurePromptAsync(string sanitizedError, CancellationToken cancellationToken = default) => Task.FromResult(false);
        public void ShutdownApplication() { }
        public bool RestartAsAdmin() => true;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default) => Task.FromResult("Running");
    }

    [Fact]
    public async Task FirewallModal_LanOnly_PreservesSpecificLocalSubnetAndDomain_AndRejectsExplicitPublicIp()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12c-modal-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"pcn-fw-12c-{Guid.NewGuid():N}";
        using var fwServer = new NamedPipeIpcServer(
            pipeName,
            (req, _) => Task.FromResult(IpcResponse.Ok(req.CorrelationId, JsonSerializer.Serialize(new FirewallApplyResultDto
            {
                Applied = true,
                DryRunMode = true
            }, IpcFraming.JsonOptions))));
        fwServer.Start();
        try
        {
            using var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient(pipeName, "Test", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            await coord.InitializeAsync();

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new StubModalLifecycleOps(), skipStartupSideEffects: true);
            var notifications = new List<(string Title, string Message)>();
            vm.RequestShowNotification += (title, msg, _) => notifications.Add((title, msg));
            try
            {
                // 1. Specific local subnet + Outbound direction must be preserved (not overwritten to '*')
                vm.OpenRuleModalCommand.Execute(null);
                vm.ModalSaveAsFirewallOnly = true;
                vm.ModalProcessName = @"C:\Apps\subnet-client.exe";
                vm.ModalHost = "192.168.50.0/24";
                vm.ModalFirewallAction = "LanOnly";
                vm.ModalBlockDirection = BlockDirection.Outbound;

                await vm.SaveRuleFromModalAsync();

                var state = await ((INetworkCoordinator)coord).GetPolicyStateAsync();
                var doc = JsonSerializer.Deserialize<PolicyDocument>(state.ActivePolicyJson!, PolicyStore.JsonOptions)!;
                PolicyRule subnetRule = Assert.Single(doc.FirewallRules!, r => string.Equals(r.ScopeId, @"C:\Apps\subnet-client.exe", StringComparison.OrdinalIgnoreCase));
                Assert.Equal(DestinationMatchKind.Cidr, subnetRule.MatchKind);
                Assert.Equal("192.168.50.0/24", subnetRule.DestinationPattern);
                Assert.True(subnetRule.Decision.LanOnly);
                Assert.Equal(RouteAction.Direct, subnetRule.Decision.Action);
                Assert.Equal(TrafficDirection.Outbound, subnetRule.Direction);

                // Reopening preserves the specific subnet and LanOnly selection
                await vm.FirewallMonitorVm.LoadActiveRulesAsync();
                ActiveRuleItem activeRule = Assert.Single(vm.FirewallMonitorVm.ActiveRules, r => r.RuleId == subnetRule.RuleId);
                vm.FirewallMonitorVm.EditRuleCommand.Execute(activeRule);
                Assert.Equal("LanOnly", vm.ModalFirewallAction);
                Assert.Equal("192.168.50.0/24", vm.ModalHost);

                // Policy & WFP enforce only 192.168.50.0/24 Outbound
                FirewallPlanDto plan = PolicyCoordinator.CompileFirewallPlan(doc, simulateFailure: false);
                WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);
                var appFilters = compiled.Filters
                    .Where(f => string.Equals(f.AppPath, @"C:\Apps\subnet-client.exe", StringComparison.OrdinalIgnoreCase))
                    .ToList();
                WfpFilterSpec onlyFilter = Assert.Single(appFilters);
                Assert.Equal(WfpLayerKind.AleAuthConnectV4, onlyFilter.Layer);
                Assert.Equal("192.168.50.0", onlyFilter.RemoteAddress);
                Assert.Equal((byte)24, onlyFilter.RemotePrefixLength);

                // 2. Local domain name is also preserved
                vm.OpenRuleModalCommand.Execute(null);
                vm.ModalSaveAsFirewallOnly = true;
                vm.ModalProcessName = @"C:\Apps\domain-client.exe";
                vm.ModalFirewallAction = "LanOnly";
                vm.ModalHost = "nas.local";
                await vm.SaveRuleFromModalAsync();

                state = await ((INetworkCoordinator)coord).GetPolicyStateAsync();
                doc = JsonSerializer.Deserialize<PolicyDocument>(state.ActivePolicyJson!, PolicyStore.JsonOptions)!;
                PolicyRule domainRule = Assert.Single(doc.FirewallRules!, r => string.Equals(r.ScopeId, @"C:\Apps\domain-client.exe", StringComparison.OrdinalIgnoreCase));
                Assert.Equal(DestinationMatchKind.ExactDomain, domainRule.MatchKind);
                Assert.Equal("nas.local", domainRule.DestinationPattern);
                Assert.True(domainRule.Decision.LanOnly);

                // 3. Explicit public IP entered while LanOnly is selected is rejected with notification and NOT saved
                vm.OpenRuleModalCommand.Execute(null);
                vm.ModalSaveAsFirewallOnly = true;
                vm.ModalProcessName = @"C:\Apps\bad-lanonly.exe";
                vm.ModalFirewallAction = "LanOnly";
                vm.ModalHost = "8.8.8.8";
                await vm.SaveRuleFromModalAsync();

                Assert.NotEmpty(notifications);
                state = await ((INetworkCoordinator)coord).GetPolicyStateAsync();
                doc = JsonSerializer.Deserialize<PolicyDocument>(state.ActivePolicyJson!, PolicyStore.JsonOptions)!;
                Assert.DoesNotContain(doc.FirewallRules!, r => string.Equals(r.ScopeId, @"C:\Apps\bad-lanonly.exe", StringComparison.OrdinalIgnoreCase));
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            await fwServer.StopAsync();
            CleanupTempDir(tempDir);
        }
    }
}
