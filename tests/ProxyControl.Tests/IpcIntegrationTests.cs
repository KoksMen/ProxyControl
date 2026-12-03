using System.Diagnostics;
using System.Text.Json;
using ProxyControl.Contracts;
using ProxyControl.Network.Service;
using Xunit;

namespace ProxyControl.Tests;

public sealed class IpcIntegrationTests
{
    [Fact]
    public async Task NetworkService_And_Net48_FirewallService_Coordinate_Health_And_Ping_With_CorrelationId()
    {
        string netPipe = $"ProxyControlNext.Test.Net.{Guid.NewGuid():N}";
        string fwPipe = $"ProxyControlNext.Test.Fw.{Guid.NewGuid():N}";

        string fwExe = LocateFirewallServiceExe();
        using var fwProcess = Process.Start(new ProcessStartInfo
        {
            FileName = fwExe,
            Arguments = $"--console --pipe {fwPipe}",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        });
        Assert.NotNull(fwProcess);

        using var netHost = new NetworkServiceHost(netPipe, fwPipe);
        netHost.Start();

        try
        {
            // Give net48 process a brief moment to open the pipe
            await Task.Delay(500);

            var uiClient = new NamedPipeIpcClient(netPipe, "ProxyControl.App.Test", "4.0.0-alpha.1");
            string corrId = $"corr-{Guid.NewGuid():N}";

            // 1. GetStatus (UI -> Network.Service -> net48 Firewall.Service)
            IpcResponse statusResp = await uiClient.SendAsync(IpcCommands.GetStatus, correlationId: corrId);
            Assert.True(statusResp.Success, statusResp.ErrorMessage);
            Assert.Equal(corrId, statusResp.CorrelationId);
            Assert.NotNull(statusResp.PayloadJson);

            var status = JsonSerializer.Deserialize<NetworkServiceStatusDto>(statusResp.PayloadJson!, IpcFraming.JsonOptions);
            Assert.NotNull(status);
            Assert.True(status!.NetworkService.IsHealthy);
            Assert.False(status.NetworkService.WfpModified);
            Assert.False(status.NetworkService.TunActive);
            Assert.True(status.FirewallReachable, status.FirewallError);
            Assert.NotNull(status.FirewallService);
            Assert.True(status.FirewallService!.IsHealthy);
            Assert.False(status.FirewallService.WfpModified);
            Assert.Contains(".NET Framework", status.FirewallService.RuntimeFramework, StringComparison.OrdinalIgnoreCase);

            // 2. CoordinateFirewallPing (end-to-end correlation ID echo)
            IpcResponse pingResp = await uiClient.SendAsync(IpcCommands.CoordinateFirewallPing, correlationId: corrId);
            Assert.True(pingResp.Success, pingResp.ErrorMessage);
            var ping = JsonSerializer.Deserialize<FirewallPingResultDto>(pingResp.PayloadJson!, IpcFraming.JsonOptions);
            Assert.NotNull(ping);
            Assert.Equal(corrId, ping!.EchoCorrelationId);
            Assert.True(ping.WfpUntouched);

            // 3. GetDiagnostics
            IpcResponse diagResp = await uiClient.SendAsync(IpcCommands.GetDiagnostics, correlationId: corrId);
            Assert.True(diagResp.Success);
            var diag = JsonSerializer.Deserialize<DiagnosticsSnapshotDto>(diagResp.PayloadJson!, IpcFraming.JsonOptions);
            Assert.NotNull(diag);
            Assert.Contains(corrId, diag!.SanitizedReport);
        }
        finally
        {
            await netHost.StopAsync();
            if (!fwProcess!.HasExited)
            {
                fwProcess.Kill(entireProcessTree: true);
                fwProcess.WaitForExit(3000);
            }
        }
    }

    [Fact]
    public async Task IpcServer_Rejects_Incompatible_ProtocolVersion()
    {
        string pipe = $"ProxyControlNext.Test.Ver.{Guid.NewGuid():N}";
        using var netHost = new NetworkServiceHost(pipe, $"unused-{Guid.NewGuid():N}");
        netHost.Start();

        try
        {
            var client = new NamedPipeIpcClient(pipe, "TestClient", "4.0.0");
            IpcResponse resp = await client.SendAsync(IpcCommands.GetHealth, protocolVersionOverride: "2.0");

            Assert.False(resp.Success);
            Assert.Equal(IpcErrorCode.VersionMismatch, resp.ErrorCode);
        }
        finally
        {
            await netHost.StopAsync();
        }
    }

    [Fact]
    public async Task IpcClient_Rejects_Message_Exceeding_MaxSize()
    {
        string pipe = $"ProxyControlNext.Test.Size.{Guid.NewGuid():N}";
        using var netHost = new NetworkServiceHost(pipe, $"unused-{Guid.NewGuid():N}", maxMessageBytes: 256);
        netHost.Start();

        try
        {
            var client = new NamedPipeIpcClient(pipe, "TestClient", "4.0.0", maxMessageBytes: 256);
            IpcResponse resp = await client.SendAsync(IpcCommands.GetHealth, payload: new { blob = new string('A', 512) });

            Assert.False(resp.Success);
            Assert.Equal(IpcErrorCode.MessageTooLarge, resp.ErrorCode);
        }
        finally
        {
            await netHost.StopAsync();
        }
    }

    [Fact]
    public async Task NetworkService_Reports_FirewallUnavailable_Cleanly_Without_Crashing()
    {
        string netPipe = $"ProxyControlNext.Test.NoFw.{Guid.NewGuid():N}";
        string missingFwPipe = $"ProxyControlNext.Test.Missing.{Guid.NewGuid():N}";
        using var netHost = new NetworkServiceHost(netPipe, missingFwPipe);
        netHost.Start();

        try
        {
            var client = new NamedPipeIpcClient(netPipe, "TestClient", "4.0.0");
            IpcResponse resp = await client.SendAsync(IpcCommands.GetStatus);

            Assert.True(resp.Success);
            var status = JsonSerializer.Deserialize<NetworkServiceStatusDto>(resp.PayloadJson!, IpcFraming.JsonOptions);
            Assert.NotNull(status);
            Assert.True(status!.NetworkService.IsHealthy);
            Assert.False(status.FirewallReachable);
            Assert.False(string.IsNullOrWhiteSpace(status.FirewallError));
        }
        finally
        {
            await netHost.StopAsync();
        }
    }

    private static string LocateFirewallServiceExe()
    {
        string? dir = AppContext.BaseDirectory;
        while (!string.IsNullOrEmpty(dir))
        {
            string releasePath = Path.Combine(dir, "src", "ProxyControl.Firewall.Service", "bin", "Release", "net48", "ProxyControl.Firewall.Service.exe");
            if (File.Exists(releasePath)) return releasePath;

            string debugPath = Path.Combine(dir, "src", "ProxyControl.Firewall.Service", "bin", "Debug", "net48", "ProxyControl.Firewall.Service.exe");
            if (File.Exists(debugPath)) return debugPath;

            dir = Directory.GetParent(dir)?.FullName;
        }

        throw new FileNotFoundException("Could not locate compiled ProxyControl.Firewall.Service.exe (net48).");
    }
}
