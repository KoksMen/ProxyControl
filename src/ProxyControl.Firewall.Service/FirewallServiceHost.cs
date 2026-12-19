using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Linq;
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
    public static string ComponentVersion => AppVersionInfo.GetAssemblyVersion(typeof(FirewallServiceHost).Assembly);

    private readonly string _pipeName;
    private readonly InMemoryDiagnosticSink _diagnostics;
    private readonly DailyRotatingFileLogger? _firewallLogger;
    private readonly FirewallRuleEngine _ruleEngine;
    private readonly HostsProtectionEngine _hostsEngine;
    private readonly NamedPipeIpcServer _ipcServer;
    private bool _disposed;

    public string LogsDirectory => _firewallLogger?.LogsDirectory ?? string.Empty;

    public FirewallServiceHost(
        string? pipeName = null,
        string? hostsFilePath = null,
        string? stateDirectory = null,
        bool dryRunWfp = true,
        int maxMessageBytes = IpcConstants.MaxMessageBytes,
        string? logsDirectory = null,
        Func<DateTimeOffset>? clock = null)
    {
        _pipeName = string.IsNullOrWhiteSpace(pipeName)
            ? IpcConstants.FirewallServicePipeName
            : pipeName!;

        _diagnostics = new InMemoryDiagnosticSink();
        _firewallLogger = CreateResilientFirewallLogger(logsDirectory, clock, _diagnostics);
        _ruleEngine = new FirewallRuleEngine(
            dryRunMode: dryRunWfp,
            onBlockedEventRecorded: OnBlockedEventRecorded,
            onDiagnosticLog: msg => _firewallLogger?.Log("Warning", "WfpEnforcer", msg));
        _hostsEngine = new HostsProtectionEngine(hostsFilePath, stateDirectory, OnHostsHistoryRecorded);
        _ipcServer = new NamedPipeIpcServer(
            _pipeName,
            HandleRequestAsync,
            CreateSecuredPipe,
            maxMessageBytes,
            msg =>
            {
                _diagnostics.Record("Warning", ComponentName, "server", msg);
                _firewallLogger?.Log("Warning", "IpcServer", msg);
            });
    }

    private static DailyRotatingFileLogger? CreateResilientFirewallLogger(
        string? explicitLogsDirectory,
        Func<DateTimeOffset>? clock,
        InMemoryDiagnosticSink diagnostics)
    {
        var candidates = new List<string>();
        if (!string.IsNullOrWhiteSpace(explicitLogsDirectory))
        {
            candidates.Add(explicitLogsDirectory!);
        }
        else
        {
            candidates.Add(GetDefaultLogsDir());
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrWhiteSpace(localAppData))
            {
                candidates.Add(Path.Combine(localAppData, "ProxyControlNext", "logs"));
            }
            candidates.Add(Path.Combine(Path.GetTempPath(), "ProxyControlNext", "logs"));
        }

        foreach (string candidate in candidates)
        {
            try
            {
                return new DailyRotatingFileLogger(candidate, filePrefix: "firewall", retentionDays: 30, nowProvider: clock);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                diagnostics.Record("Warning", ComponentName, "startup",
                    SecretSanitizer.Sanitize($"Firewall file logger init skipped '{candidate}': {ex.Message}"));
            }
        }

        return null;
    }

    private static string GetDefaultLogsDir() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ProxyControlNext", "logs");

    private void OnBlockedEventRecorded(BlockedConnectionEventDto ev)
    {
        string category = FirewallHistoryLogFormatter.GetBlockedEventCategory(ev);
        _firewallLogger?.Log("Info", category, FirewallHistoryLogFormatter.FormatBlockedEvent(ev), ev.TimestampUtc);
    }

    private void OnHostsHistoryRecorded(HostsChangeRecordDto rec)
    {
        string level = FirewallHistoryLogFormatter.IsWarningHostsAction(rec.Action)
            ? "Warning"
            : "Info";
        _firewallLogger?.Log(level, "Hosts", $"{rec.Action}: {rec.Details}", rec.TimestampUtc);
    }

    public void Start()
    {
        string startMsg = $"Starting Firewall Service v{ComponentVersion} IPC (net48, {RuntimeInformation.ProcessArchitecture}, Provider={WfpNextIds.ProviderKey}) on pipe '{_pipeName}'.";
        _diagnostics.Record("Info", ComponentName, "startup", startMsg);
        _firewallLogger?.Log("Info", "Service", startMsg);
        _hostsEngine.StartMonitoring();
        _ipcServer.Start();
    }

    public Task StopAsync() => StopAsync(cleanupWfpObjects: false);

    public async Task StopAsync(bool cleanupWfpObjects)
    {
        string stopMsg = $"Stopping Firewall Service IPC (cleanupWfpObjects={cleanupWfpObjects}).";
        _diagnostics.Record("Info", ComponentName, "shutdown", stopMsg);
        _firewallLogger?.Log("Info", "Service", stopMsg);
        await _ipcServer.StopAsync().ConfigureAwait(false);
        if (cleanupWfpObjects)
        {
            try
            {
                _ruleEngine.Cleanup();
                string cleanupMsg = $"Cleaned up WFP objects for provider {WfpNextIds.ProviderKey} during stop.";
                _diagnostics.Record("Info", ComponentName, "shutdown", cleanupMsg);
                _firewallLogger?.Log("Info", "FirewallCleanup", cleanupMsg);
            }
            catch (Exception ex)
            {
                string errMsg = SecretSanitizer.Sanitize($"WFP cleanup during service stop failed: {ex.Message}");
                _diagnostics.Record("Warning", ComponentName, "shutdown", errMsg);
                _firewallLogger?.Log("Warning", "FirewallCleanup", errMsg);
            }
        }

        _firewallLogger?.Flush();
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
                    FirewallApplyResultDto cleanupRes = _ruleEngine.Cleanup();
                    _firewallLogger?.Log("Info", "FirewallCleanup", $"FirewallCleanup executed (corr={corrId}, dryRun={cleanupRes.DryRunMode}).");
                    response = IpcResponse.Ok(corrId, JsonSerializer.Serialize(cleanupRes, IpcFraming.JsonOptions));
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
        string summary = $"ApplyPlan gen={plan.Generation} mode={plan.ProtectionMode}: applied={result.Applied}, rules={result.AppliedRuleCount}, overlays={result.ActiveBlockOverlayCount}, compiledFilters={result.CompiledFilterCount}, rejectedCoreRules={result.RejectedCoreRuleCount}, dryRun={result.DryRunMode}";
        _diagnostics.Record(result.Applied ? "Info" : "Warning", ComponentName, correlationId, summary);
        _firewallLogger?.Log(result.Applied ? "Info" : "Warning", "ApplyPlan", $"{summary}{(string.IsNullOrWhiteSpace(result.ErrorMessage) ? string.Empty : $", error={result.ErrorMessage}")}");
        foreach (string diag in result.Diagnostics)
        {
            _diagnostics.Record("Warning", ComponentName, correlationId, diag);
            _firewallLogger?.Log("Warning", "ApplyPlan", diag);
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
        string overlayDetails = overlays.Count == 0
            ? "none"
            : string.Join("; ", overlays.Take(10).Select(o => $"{o.RuleId}:{o.DestinationPattern}({o.Direction})[{o.Reason}]"));
        string overlayMsg = $"Immediate BlockOverlay: applied={result.Applied}, count={result.ActiveBlockOverlayCount}, compiledFilters={result.CompiledFilterCount}, rules=[{overlayDetails}]{(string.IsNullOrWhiteSpace(result.ErrorMessage) ? string.Empty : $", error={result.ErrorMessage}")}";
        _diagnostics.Record(result.Applied ? "Info" : "Warning", ComponentName, correlationId, overlayMsg);
        _firewallLogger?.Log(result.Applied ? "Info" : "Warning", "ApplyBlockOverlay", overlayMsg);
        return result.Applied
            ? IpcResponse.Ok(correlationId, JsonSerializer.Serialize(result, IpcFraming.JsonOptions))
            : IpcResponse.Fail(correlationId, IpcErrorCode.ApplyFailedRolledBack, result.ErrorMessage ?? "Firewall block overlay apply failed.");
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
        _firewallLogger?.Dispose();
    }
}
