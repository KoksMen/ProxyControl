using ProxyControl.Contracts;
using ProxyControl.Diagnostics;
using ProxyControl.Network.Service;

namespace ProxyControl.Services;

/// <summary>
/// Composition root factory that hides the concrete in-process PolicyCoordinator behind INetworkCoordinator (ADR 0005).
/// Replacing this factory with an IPC-backed client allows moving the coordinator into a 3rd process without changing UI code.
/// </summary>
public static class NetworkCoordinatorFactory
{
    public static INetworkCoordinator CreateInProcess(string? dataDirectory = null, string? firewallPipeName = null)
    {
        var store = new PolicyStore(dataDirectory);
        var diagnostics = new InMemoryDiagnosticSink();
        var fwClient = new NamedPipeIpcClient(
            string.IsNullOrWhiteSpace(firewallPipeName) ? IpcConstants.FirewallServicePipeName : firewallPipeName!,
            "ProxyControl",
            AppVersionInfo.GetAssemblyVersion(typeof(NetworkCoordinatorFactory).Assembly));
        return new PolicyCoordinator(
            store,
            fwClient,
            diagnostics,
            firewallAuditLogger: AppLoggerService.Instance.FirewallFileLogger,
            onBlockedEventRecorded: AppLoggerService.Instance.RecordFirewallBlockedEvent);
    }
}
