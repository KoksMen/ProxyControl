using System;
using System.IO;
using System.Text.Json;
using System.Threading.Tasks;
using ProxyControl.Contracts;
using ProxyControl.Domain;
using ProxyControl.Network.Service;
using Xunit;

namespace ProxyControl.Tests;

public sealed class LanOnlyProxyIntegrationTests : IDisposable
{
    private readonly string _tempDir;

    public LanOnlyProxyIntegrationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "ProxyControl_LanOnlyTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public async Task LanOnlyApp_CannotReachInternet_ViaLocalProxyEndpoint()
    {
        using var coordinator = new PolicyCoordinator(_tempDir);
        await coordinator.InitializeAsync();

        var doc = new PolicyDocument(
            SchemaVersion: 1,
            Generation: 1,
            PolicyId: "pol-lanonly",
            ProtectionMode: FirewallProtectionMode.Enforcing,
            GlobalTransportMode: TransportMode.ProxyOnly,
            GlobalDefaultRoute: new RouteDecision(RouteAction.Proxy, "p1"),
            Profiles: new[]
            {
                new ProxyProfile("p1", "TestProxy", ProfileProtocol.Socks5, "127.0.0.1", 1080)
            },
            Groups: Array.Empty<PolicyGroup>(),
            Apps: new[]
            {
                new AppPolicyEntry(
                    AppId: "lanapp.exe",
                    DisplayName: "LAN App",
                    PoliticalParentGroupIds: Array.Empty<string>(),
                    DefaultRoute: new RouteDecision(RouteAction.Proxy, "p1", LanOnly: true))
            },
            Rules: Array.Empty<PolicyRule>(),
            BlockOverlays: Array.Empty<BlockOverlayEntry>());

        await coordinator.SaveDraftAsync(new PolicySaveRequestDto
        {
            PolicyJson = JsonSerializer.Serialize(doc)
        });
        var applyResult = await coordinator.ApplyAndRestartAsync();
        Assert.True(applyResult.Success);

        // Internet via local proxy endpoint must be blocked for LAN-only app
        var internetResult = coordinator.EvaluateConnection(new PolicySimulateRequestDto
        {
            AppId = "lanapp.exe",
            Destination = "1.1.1.1",
            Zone = "Internet",
            ViaLocalProxyEndpoint = true
        });

        Assert.Equal("Block", internetResult.Action);
        Assert.True(internetResult.IsLanOnly);

        // LAN destination should not be blocked by LAN-only Internet restriction
        var lanResult = coordinator.EvaluateConnection(new PolicySimulateRequestDto
        {
            AppId = "lanapp.exe",
            Destination = "192.168.1.10",
            Zone = "LAN",
            ViaLocalProxyEndpoint = true
        });

        Assert.NotEqual("LanOnlyBlocked", lanResult.ReasonCode);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
                Directory.Delete(_tempDir, recursive: true);
        }
        catch
        {
            // Ignore cleanup errors
        }
    }
}
