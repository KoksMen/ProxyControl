using System;
using System.Collections.Generic;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using ProxyControl.Contracts;
using ProxyControl.Diagnostics;

namespace ProxyControl.Firewall.Service;

public sealed class FirewallServiceHost : IDisposable
{
    public const string ComponentName = "ProxyControl.Firewall.Service";
    public const string ComponentVersion = "4.0.0";

    private readonly string _pipeName;
    private readonly InMemoryDiagnosticSink _diagnostics;
    private readonly FirewallRuleEngine _ruleEngine;
    private readonly HostsProtectionEngine _hostsEngine;
    private readonly NamedPipeIpcServer _ipcServer;
    private bool _disposed;

    public FirewallServiceHost(
        string? pipeName = null,
        string? hostsFilePath = null,
        string? stateDirectory = null,
        bool dryRunWfp = true,
        int maxMessageBytes = IpcConstants.MaxMessageBytes)
    {
        _pipeName = string.IsNullOrWhiteSpace(pipeName)
            ? IpcConstants.FirewallServicePipeName
            : pipeName!;

        _diagnostics = new InMemoryDiagnosticSink();
        _ruleEngine = new FirewallRuleEngine(dryRunMode: dryRunWfp);
        _hostsEngine = new HostsProtectionEngine(hostsFilePath, stateDirectory);
        _ipcServer = new NamedPipeIpcServer(
            _pipeName,
            HandleRequestAsync,
            CreateSecuredPipe,
            maxMessageBytes,
            msg => _diagnostics.Record("Warning", ComponentName, "server", msg));
    }

    public void Start()
    {
        _diagnostics.Record("Info", ComponentName, "startup", $"Starting Firewall Service IPC (net48, {RuntimeInformation.ProcessArchitecture}, Provider={WfpNextIds.ProviderKey}) on pipe '{_pipeName}'.");
        _hostsEngine.StartMonitoring();
        _ipcServer.Start();
    }

    public Task StopAsync() => StopAsync(cleanupWfpObjects: false);

    public async Task StopAsync(bool cleanupWfpObjects)
    {
        _diagnostics.Record("Info", ComponentName, "shutdown", $"Stopping Firewall Service IPC (cleanupWfpObjects={cleanupWfpObjects}).");
        await _ipcServer.StopAsync().ConfigureAwait(false);
        if (cleanupWfpObjects)
        {
            try
            {
                _ruleEngine.Cleanup();
                _diagnostics.Record("Info", ComponentName, "shutdown", $"Cleaned up WFP objects for provider {WfpNextIds.ProviderKey} during stop.");
            }
            catch (Exception ex)
            {
                _diagnostics.Record("Warning", ComponentName, "shutdown", SecretSanitizer.Sanitize($"WFP cleanup during service stop failed: {ex.Message}"));
            }
        }
    }

    private Task<IpcResponse> HandleRequestAsync(IpcRequest request, CancellationToken cancellationToken)
    {
        string corrId = string.IsNullOrWhiteSpace(request.CorrelationId)
            ? Guid.NewGuid().ToString("N")
            : request.CorrelationId;

        _diagnostics.Record("Info", ComponentName, corrId, $"Received IPC command '{request.Command}' from '{request.CallerName}' v{request.CallerVersion}.");

        try
        {
            IpcResponse response;
            switch (request.Command)
            {
                case IpcCommands.GetHealth:
                    response = HandleHealth(corrId);
                    break;
                case IpcCommands.CoordinateFirewallPing:
                    response = HandlePing(corrId);
                    break;
                case IpcCommands.GetDiagnostics:
                    response = HandleDiagnostics(corrId);
                    break;
                case IpcCommands.FirewallApplyPlan:
                    response = HandleApplyPlan(corrId, request.PayloadJson);
                    break;
                case IpcCommands.FirewallApplyBlockOverlay:
                    response = HandleApplyBlockOverlay(corrId, request.PayloadJson);
                    break;
                case IpcCommands.FirewallGetBlockedEvents:
                    response = IpcResponse.Ok(corrId, JsonSerializer.Serialize(_ruleEngine.GetBlockedEvents(), IpcFraming.JsonOptions));
                    break;
                case IpcCommands.FirewallRecordBlockedEvent:
                    response = HandleRecordBlockedEvent(corrId, request.PayloadJson);
                    break;
                case IpcCommands.FirewallCleanup:
                    response = IpcResponse.Ok(corrId, JsonSerializer.Serialize(_ruleEngine.Cleanup(), IpcFraming.JsonOptions));
                    break;
                case IpcCommands.HostsGetStatus:
                    response = IpcResponse.Ok(corrId, JsonSerializer.Serialize(_hostsEngine.GetStatus(), IpcFraming.JsonOptions));
                    break;
                case IpcCommands.HostsApproveBaseline:
                    response = IpcResponse.Ok(corrId, JsonSerializer.Serialize(_hostsEngine.ApproveBaseline(), IpcFraming.JsonOptions));
                    break;
                case IpcCommands.HostsSetPolicy:
                    response = HandleSetHostsPolicy(corrId, request.PayloadJson);
                    break;
                case IpcCommands.HostsRestoreBaseline:
                    response = IpcResponse.Ok(corrId, JsonSerializer.Serialize(_hostsEngine.RestoreBaseline(), IpcFraming.JsonOptions));
                    break;
                case IpcCommands.HostsTemporaryUnlock:
                    response = IpcResponse.Ok(corrId, JsonSerializer.Serialize(_hostsEngine.TemporaryUnlock(), IpcFraming.JsonOptions));
                    break;
                case IpcCommands.HostsRelock:
                    response = IpcResponse.Ok(corrId, JsonSerializer.Serialize(_hostsEngine.Relock(), IpcFraming.JsonOptions));
                    break;
                default:
                    response = IpcResponse.Fail(corrId, IpcErrorCode.UnknownCommand, $"Unknown firewall command '{request.Command}'.");
                    break;
            }

            return Task.FromResult(response);
        }
        catch (Exception ex)
        {
            _diagnostics.Record("Error", ComponentName, corrId, $"Error executing '{request.Command}': {ex.Message}");
            return Task.FromResult(IpcResponse.Fail(corrId, IpcErrorCode.InternalError, SecretSanitizer.Sanitize(ex.Message)));
        }
    }

    private IpcResponse HandleHealth(string correlationId)
    {
        var dto = new ComponentHealthDto
        {
            ComponentName = ComponentName,
            ComponentVersion = ComponentVersion,
            RuntimeFramework = $"{RuntimeInformation.FrameworkDescription} ({RuntimeInformation.ProcessArchitecture})",
            ProtocolVersion = IpcConstants.ProtocolVersion,
            IsHealthy = true,
            WfpModified = _ruleEngine.WfpModified,
            TunActive = false,
            ActiveRoutingGeneration = _ruleEngine.ActiveGeneration,
            HasPendingRestart = false,
            ActiveBlockOverlayCount = _ruleEngine.ActiveBlockOverlayCount,
            TimestampUtc = DateTimeOffset.UtcNow,
            CorrelationId = correlationId
        };

        return IpcResponse.Ok(correlationId, JsonSerializer.Serialize(dto, IpcFraming.JsonOptions));
    }

    private IpcResponse HandlePing(string correlationId)
    {
        var dto = new FirewallPingResultDto
        {
            FirewallComponent = ComponentName,
            FirewallVersion = ComponentVersion,
            FirewallRuntime = $"{RuntimeInformation.FrameworkDescription} ({RuntimeInformation.ProcessArchitecture})",
            EchoCorrelationId = correlationId,
            WfpUntouched = !_ruleEngine.WfpModified,
            RespondedAtUtc = DateTimeOffset.UtcNow
        };

        return IpcResponse.Ok(correlationId, JsonSerializer.Serialize(dto, IpcFraming.JsonOptions));
    }

    private IpcResponse HandleApplyPlan(string correlationId, string? payloadJson)
    {
        if (string.IsNullOrWhiteSpace(payloadJson))
        {
            return IpcResponse.Fail(correlationId, IpcErrorCode.InvalidFrame, "Missing FirewallPlanDto payload.");
        }

        FirewallPlanDto? plan = JsonSerializer.Deserialize<FirewallPlanDto>(payloadJson!, IpcFraming.JsonOptions);
        if (plan == null)
        {
            return IpcResponse.Fail(correlationId, IpcErrorCode.InvalidFrame, "Invalid FirewallPlanDto payload.");
        }

        FirewallApplyResultDto result = _ruleEngine.ApplyPlan(plan);
        _diagnostics.Record(result.Applied ? "Info" : "Warning", ComponentName, correlationId,
            $"ApplyPlan gen={plan.Generation}: applied={result.Applied}, rules={result.AppliedRuleCount}, overlays={result.ActiveBlockOverlayCount}, compiledFilters={result.CompiledFilterCount}, rejectedCoreRules={result.RejectedCoreRuleCount}");
        foreach (string diag in result.Diagnostics)
        {
            _diagnostics.Record("Warning", ComponentName, correlationId, diag);
        }

        return result.Applied
            ? IpcResponse.Ok(correlationId, JsonSerializer.Serialize(result, IpcFraming.JsonOptions))
            : IpcResponse.Fail(correlationId, IpcErrorCode.ApplyFailedRolledBack, result.ErrorMessage ?? "Firewall plan apply failed.");
    }

    private IpcResponse HandleApplyBlockOverlay(string correlationId, string? payloadJson)
    {
        List<FirewallRuleEntryDto> overlays = string.IsNullOrWhiteSpace(payloadJson)
            ? new List<FirewallRuleEntryDto>()
            : (JsonSerializer.Deserialize<List<FirewallRuleEntryDto>>(payloadJson!, IpcFraming.JsonOptions) ?? new List<FirewallRuleEntryDto>());

        FirewallApplyResultDto result = _ruleEngine.ApplyBlockOverlay(overlays);
        _diagnostics.Record("Info", ComponentName, correlationId, $"Immediate BlockOverlay applied: {result.ActiveBlockOverlayCount} rules.");
        return IpcResponse.Ok(correlationId, JsonSerializer.Serialize(result, IpcFraming.JsonOptions));
    }

    private IpcResponse HandleRecordBlockedEvent(string correlationId, string? payloadJson)
    {
        if (!string.IsNullOrWhiteSpace(payloadJson))
        {
            BlockedConnectionEventDto? ev = JsonSerializer.Deserialize<BlockedConnectionEventDto>(payloadJson!, IpcFraming.JsonOptions);
            if (ev != null) _ruleEngine.RecordBlockedEvent(ev);
        }

        return IpcResponse.Ok(correlationId);
    }

    private IpcResponse HandleSetHostsPolicy(string correlationId, string? payloadJson)
    {
        SetHostsPolicyRequestDto? req = string.IsNullOrWhiteSpace(payloadJson)
            ? null
            : JsonSerializer.Deserialize<SetHostsPolicyRequestDto>(payloadJson!, IpcFraming.JsonOptions);
        HostsStatusDto status = _hostsEngine.SetPolicy(req?.Policy ?? HostsProtectionPolicy.NotifyOnly);
        return IpcResponse.Ok(correlationId, JsonSerializer.Serialize(status, IpcFraming.JsonOptions));
    }

    private IpcResponse HandleDiagnostics(string correlationId)
    {
        var dto = new DiagnosticsSnapshotDto
        {
            CorrelationId = correlationId,
            SanitizedReport = _diagnostics.ExportSanitizedText(correlationId),
            EntryCount = _diagnostics.Snapshot().Count
        };
        return IpcResponse.Ok(correlationId, JsonSerializer.Serialize(dto, IpcFraming.JsonOptions));
    }

    private static NamedPipeServerStream CreateSecuredPipe(string pipeName)
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));

        using (WindowsIdentity current = WindowsIdentity.GetCurrent())
        {
            if (current.User != null)
            {
                security.AddAccessRule(new PipeAccessRule(
                    current.User,
                    PipeAccessRights.ReadWrite,
                    AccessControlType.Allow));
            }
        }

        return new NamedPipeServerStream(
            pipeName,
            PipeDirection.InOut,
            NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous,
            inBufferSize: 0,
            outBufferSize: 0,
            pipeSecurity: security);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _ipcServer.Dispose();
        _hostsEngine.Dispose();
        _ruleEngine.Dispose();
    }
}
