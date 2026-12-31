using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Text.Json.Nodes;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Services;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Task02ProxyCoresDnsFixesTests
{
    private static ProxyProfile CreateTestProfile(string id = "p1", string name = "TestNode") => new(
        ProfileId: id,
        Name: name,
        Protocol: ProfileProtocol.VLess,
        Host: "proxy.example.com",
        Port: 443,
        Password: "11111111-1111-1111-1111-111111111111",
        UseTls: true,
        IsEnabled: true);

    [Fact]
    public void R06_SingBox_HijackDns_RestrictedToTunIn()
    {
        ProxyProfile profile = CreateTestProfile();
        string json = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(
                TransportMode: TransportMode.Mixed,
                EnableLocalDnsProxy: true,
                LocalDnsPort: 5353,
                DnsManagementMode: DnsManagementMode.ProxyControl));

        JsonNode root = JsonNode.Parse(json)!;
        JsonNode? hijackRule = root["route"]!["rules"]!.AsArray()
            .FirstOrDefault(r => r?["action"]?.GetValue<string>() == "hijack-dns");

        Assert.NotNull(hijackRule);
        JsonArray? inbounds = hijackRule!["inbound"]?.AsArray();
        Assert.NotNull(inbounds);
        Assert.Single(inbounds!);
        Assert.Equal("tun-in", inbounds![0]?.GetValue<string>());
    }

    [Fact]
    public void R07_SingBox_DohAndRemoteDns_UseProxyDetour_BootstrapStaysDirect()
    {
        ProxyProfile profile = CreateTestProfile();

        string dohJson = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(
                TransportMode: TransportMode.TunOnly,
                BootstrapDnsServer: "1.1.1.1",
                EnableLocalDnsProxy: false,
                EnableDoh: true,
                DohEndpoint: "https://dns.google/dns-query",
                DnsManagementMode: DnsManagementMode.ActiveEngine));

        JsonNode dohRoot = JsonNode.Parse(dohJson)!;
        JsonArray dohServers = dohRoot["dns"]!["servers"]!.AsArray();
        JsonNode? bootstrap = dohServers.FirstOrDefault(s => s?["tag"]?.GetValue<string>() == "bootstrap-dns");
        JsonNode? doh = dohServers.FirstOrDefault(s => s?["tag"]?.GetValue<string>() == "doh-dns");

        Assert.NotNull(bootstrap);
        Assert.Equal("direct", bootstrap!["detour"]?.GetValue<string>());
        Assert.NotNull(doh);
        Assert.Equal("proxy", doh!["detour"]?.GetValue<string>());

        string plainJson = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(
                TransportMode: TransportMode.TunOnly,
                BootstrapDnsServer: "1.1.1.1",
                EnableLocalDnsProxy: false,
                EnableDoh: false,
                DnsManagementMode: DnsManagementMode.ActiveEngine));

        JsonNode plainRoot = JsonNode.Parse(plainJson)!;
        string? finalTag = plainRoot["dns"]!["final"]?.GetValue<string>();
        Assert.NotNull(finalTag);
        Assert.NotEqual("bootstrap-dns", finalTag);
        JsonNode? finalServer = plainRoot["dns"]!["servers"]!.AsArray()
            .FirstOrDefault(s => s?["tag"]?.GetValue<string>() == finalTag);
        Assert.NotNull(finalServer);
        Assert.Equal("proxy", finalServer!["detour"]?.GetValue<string>());
    }

    [Fact]
    public void R07_Xray_TunMode_HasDnsOutboundAndPort53_853RoutingRule()
    {
        ProxyProfile profile = CreateTestProfile();
        string json = XrayConfigGenerator.GenerateTransportConfig(
            profile,
            new XrayRuntimeOptions(
                TransportMode: TransportMode.TunOnly,
                BootstrapDnsServer: "1.1.1.1",
                EnableDoh: true,
                DohEndpoint: "https://dns.google/dns-query",
                DnsManagementMode: DnsManagementMode.ActiveEngine));

        JsonNode root = JsonNode.Parse(json)!;
        JsonNode? dnsOutbound = root["outbounds"]!.AsArray()
            .FirstOrDefault(o => o?["protocol"]?.GetValue<string>() == "dns");
        Assert.NotNull(dnsOutbound);
        string dnsTag = dnsOutbound!["tag"]!.GetValue<string>();

        JsonNode? dnsRule = root["routing"]!["rules"]!.AsArray()
            .FirstOrDefault(r => r?["outboundTag"]?.GetValue<string>() == dnsTag);
        Assert.NotNull(dnsRule);
        Assert.Contains("tun-in", dnsRule!["inboundTag"]!.AsArray().Select(n => n?.GetValue<string>()));
        string? portSpec = dnsRule["port"]?.GetValue<string>();
        Assert.NotNull(portSpec);
        Assert.Contains("53", portSpec!);
        Assert.Contains("853", portSpec!);
    }

    [Fact]
    public void R09_PolicyCoordinator_HasCoreOrTunnelDiff_DetectsProtectionModeChangeInTunOrMixed()
    {
        MethodInfo? method = typeof(PolicyCoordinator).GetMethod(
            "HasCoreOrTunnelDiff",
            BindingFlags.NonPublic | BindingFlags.Static);
        Assert.NotNull(method);

        var activeTun = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            GlobalTransportMode = TransportMode.TunOnly,
            ProtectionMode = FirewallProtectionMode.Normal
        };
        var proposedTun = activeTun with { ProtectionMode = FirewallProtectionMode.AllowOutgoing };

        bool tunDiff = (bool)method!.Invoke(null, new object[] { activeTun, proposedTun })!;
        Assert.True(tunDiff);

        var activeMixed = activeTun with { GlobalTransportMode = TransportMode.Mixed };
        var proposedMixed = activeMixed with { ProtectionMode = FirewallProtectionMode.Minimal };
        bool mixedDiff = (bool)method.Invoke(null, new object[] { activeMixed, proposedMixed })!;
        Assert.True(mixedDiff);
    }

    [Fact]
    public void R10_AllowLocalTraffic_GeneratesLanDirectRulesInBothCores_AndTriggersCoreDiff()
    {
        ProxyProfile profile = CreateTestProfile();
        var policyAllowLan = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            GlobalTransportMode = TransportMode.TunOnly,
            ProtectionMode = FirewallProtectionMode.Normal,
            AllowLocalTraffic = true,
            DefaultProxyProfileId = profile.ProfileId
        };

        string sbJson = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(TransportMode: TransportMode.TunOnly),
            policyAllowLan);
        JsonNode sbRoot = JsonNode.Parse(sbJson)!;
        Assert.Contains(sbRoot["route"]!["rules"]!.AsArray(), r =>
            r?["ip_is_private"]?.GetValue<bool>() == true
            && r["outbound"]?.GetValue<string>() == "direct");

        string xrayJson = XrayConfigGenerator.GenerateTransportConfig(
            profile,
            new XrayRuntimeOptions(TransportMode: TransportMode.TunOnly),
            policyAllowLan);
        JsonNode xrayRoot = JsonNode.Parse(xrayJson)!;
        Assert.Contains(xrayRoot["routing"]!["rules"]!.AsArray(), r =>
            r?["outboundTag"]?.GetValue<string>() == "direct"
            && r["ip"]?.AsArray().Any(ip => ip?.GetValue<string>() == "192.168.0.0/16") == true);

        PolicyDocument policyBlockAll = policyAllowLan with { ProtectionMode = FirewallProtectionMode.BlockAll };
        string sbBlockAll = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(TransportMode: TransportMode.TunOnly),
            policyBlockAll);
        Assert.DoesNotContain(JsonNode.Parse(sbBlockAll)!["route"]!["rules"]!.AsArray(), r =>
            r?["ip_is_private"]?.GetValue<bool>() == true && r["outbound"]?.GetValue<string>() == "direct");

        MethodInfo? diffMethod = typeof(PolicyCoordinator).GetMethod(
            "HasCoreOrTunnelDiff",
            BindingFlags.NonPublic | BindingFlags.Static);
        var activeNoLan = policyAllowLan with { AllowLocalTraffic = false };
        Assert.True((bool)diffMethod!.Invoke(null, new object[] { activeNoLan, policyAllowLan })!);
    }

    [Fact]
    public async Task R11_TcpProxyService_PartialBlock_Returns403WithoutOpeningTargetConnection()
    {
        bool targetAcceptedConnection = false;
        using var targetListener = new TcpListener(IPAddress.Loopback, 0);
        targetListener.Start();
        int targetPort = ((IPEndPoint)targetListener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        Task acceptTask = Task.Run(async () =>
        {
            try
            {
                using TcpClient accepted = await targetListener.AcceptTcpClientAsync(cts.Token);
                targetAcceptedConnection = true;
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
        });

        int proxyPort = TestPortAllocator.AllocateConsecutiveCoreBasePort();
        var config = new AppConfig
        {
            LocalProxyPort = proxyPort,
            CurrentMode = RuleMode.WhiteList,
            WhiteListRules = new List<TrafficRule>
            {
                new()
                {
                    TargetHosts = new List<string> { "127.0.0.1" },
                    Action = RuleAction.Block,
                    BlockDirection = BlockDirection.Outbound,
                    IsEnabled = true
                }
            }
        };

        var trafficMonitor = new TrafficMonitorService();
        var proxy = new TcpProxyService(trafficMonitor)
        {
            BindAddress = IPAddress.Loopback,
            LocalPort = proxyPort,
            EnableSystemProxyManagement = false
        };
        proxy.UpdateConfig(config, new List<ProxyItem>());
        proxy.Start();

        try
        {
            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, proxyPort);
            NetworkStream ns = client.GetStream();
            string req = $"CONNECT 127.0.0.1:{targetPort} HTTP/1.1\r\nHost: 127.0.0.1:{targetPort}\r\n\r\n";
            byte[] reqBytes = Encoding.ASCII.GetBytes(req);
            await ns.WriteAsync(reqBytes);

            byte[] buf = new byte[1024];
            ns.ReadTimeout = 2000;
            int read = await ns.ReadAsync(buf);
            string response = Encoding.ASCII.GetString(buf, 0, read);

            Assert.Contains("403", response);
            Assert.False(targetAcceptedConnection, "Partial Block (Outbound) must NOT open a direct connection to target.");
        }
        finally
        {
            cts.Cancel();
            proxy.Stop();
            targetListener.Stop();
            await acceptTask;
        }
    }
}
