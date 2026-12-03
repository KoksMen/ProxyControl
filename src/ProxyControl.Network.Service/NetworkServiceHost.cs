using System.Diagnostics;
using System.IO.Pipes;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using ProxyControl.Contracts;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Migrations;

namespace ProxyControl.Network.Service;

public sealed class NetworkServiceHost : IDisposable
{
    public const string ComponentName = "ProxyControl.Network.Service";
    public const string ComponentVersion = "4.0.0";

    private readonly string _networkPipeName;
    private readonly string _firewallPipeName;
    private readonly InMemoryDiagnosticSink _diagnostics;
    private readonly NamedPipeIpcClient _firewallClient;
    private readonly PolicyStore _policyStore;
    private readonly TrafficHistoryStore _trafficStore;
    private readonly PolicyCoordinator _coordinator;
    private readonly LocalPolicyProxyServer? _localProxy;
    private readonly LocalDnsProxyService? _localDns;
    private readonly int _requestedDnsPort;
    private readonly NamedPipeIpcServer _ipcServer;
    private bool _systemProxyEnabled;
    private bool _disposed;

    public int LocalProxyPort => _localProxy?.IsRunning == true ? _localProxy.ListeningPort : 0;
    public int LocalDnsPort => _localDns?.ListeningPort ?? 0;

    public NetworkServiceHost(
        string? networkPipeName = null,
        string? firewallPipeName = null,
        string? dataDirectory = null,
        int maxMessageBytes = IpcConstants.MaxMessageBytes,
        int localProxyPort = 10808,
        int localDnsPort = 5353,
        bool enableLocalListeners = true,
        bool allowHeaderAppOverride = false)
    {
        _networkPipeName = string.IsNullOrWhiteSpace(networkPipeName)
            ? IpcConstants.NetworkServicePipeName
            : networkPipeName!;
        _firewallPipeName = string.IsNullOrWhiteSpace(firewallPipeName)
            ? IpcConstants.FirewallServicePipeName
            : firewallPipeName!;
        _requestedDnsPort = localDnsPort;

        _diagnostics = new InMemoryDiagnosticSink();
        _firewallClient = new NamedPipeIpcClient(
            _firewallPipeName,
            ComponentName,
            ComponentVersion,
            maxMessageBytes);

        _policyStore = new PolicyStore(dataDirectory);
        _trafficStore = new TrafficHistoryStore(_policyStore.DataDirectory);
        _trafficStore.PruneOlderThanDays(30);
        _coordinator = new PolicyCoordinator(_policyStore, _firewallClient, _diagnostics);

        if (enableLocalListeners)
        {
            _localProxy = new LocalPolicyProxyServer(
                query => _coordinator.Simulate(query),
                _diagnostics,
                profileId => _coordinator.FindProfile(profileId),
                () => _coordinator.GetActiveCoreSocksPort(),
                ev => _ = ForwardBlockedEventSafeAsync(ev),
                info => _trafficStore.Record(info),
                port: localProxyPort,
                allowHeaderAppOverride: allowHeaderAppOverride);

            _localDns = new LocalDnsProxyService(domain => _coordinator.EvaluateDomainAction(domain));
            _coordinator.PolicyChanged += () => _localDns.InvalidateCache();
        }

        _ipcServer = new NamedPipeIpcServer(
            _networkPipeName,
            HandleRequestAsync,
            CreateSecuredPipe,
            maxMessageBytes,
            msg => _diagnostics.Record("Warning", ComponentName, "server", msg));
    }

    public void Start()
    {
        _diagnostics.Record("Info", ComponentName, "startup", $"Starting Network Service IPC on pipe '{_networkPipeName}' (Firewall pipe: '{_firewallPipeName}', DataDir: '{_policyStore.DataDirectory}').");
        _ipcServer.Start();

        if (_localProxy != null)
        {
            try
            {
                _localProxy.Start();
            }
            catch (Exception ex)
            {
                _diagnostics.Record("Warning", ComponentName, "startup", $"Local proxy bind warning: {SecretSanitizer.Sanitize(ex.Message)}");
            }
        }

        if (_localDns != null)
        {
            try
            {
                _localDns.Start(_requestedDnsPort);
                _diagnostics.Record("Info", ComponentName, "startup", $"Local DNS proxy listening on 127.0.0.1:{_localDns.ListeningPort}.");
            }
            catch (Exception ex)
            {
                try
                {
                    _localDns.Start(0);
                    _diagnostics.Record("Info", ComponentName, "startup", $"Local DNS proxy fallback listening on 127.0.0.1:{_localDns.ListeningPort}.");
                }
                catch
                {
                    _diagnostics.Record("Warning", ComponentName, "startup", $"Local DNS bind warning: {SecretSanitizer.Sanitize(ex.Message)}");
                }
            }
        }
    }

    public async Task StopAsync()
    {
        _diagnostics.Record("Info", ComponentName, "shutdown", "Stopping Network Service IPC and local listeners.");
        if (_systemProxyEnabled)
        {
            try { WinInetProxyManager.RestorePreviousProxy(); } catch { }
            _systemProxyEnabled = false;
        }
        if (_localProxy != null) await _localProxy.StopAsync().ConfigureAwait(false);
        if (_localDns != null) await _localDns.StopAsync().ConfigureAwait(false);
        await _ipcServer.StopAsync().ConfigureAwait(false);
    }

    private async Task ForwardBlockedEventSafeAsync(BlockedConnectionEventDto ev)
    {
        try
        {
            await _firewallClient.SendAsync(
                IpcCommands.FirewallRecordBlockedEvent,
                ev,
                connectTimeout: TimeSpan.FromSeconds(1),
                requestTimeout: TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private async Task<IpcResponse> HandleRequestAsync(IpcRequest request, CancellationToken cancellationToken)
    {
        string corrId = string.IsNullOrWhiteSpace(request.CorrelationId)
            ? Guid.NewGuid().ToString("N")
            : request.CorrelationId;

        _diagnostics.Record("Info", ComponentName, corrId, $"Received IPC command '{request.Command}' from '{request.CallerName}' v{request.CallerVersion}.");

        try
        {
            return request.Command switch
            {
                IpcCommands.GetHealth => HandleHealth(corrId),
                IpcCommands.GetStatus => await HandleStatusAsync(corrId, cancellationToken).ConfigureAwait(false),
                IpcCommands.CoordinateFirewallPing => await HandleFirewallPingAsync(corrId, request.CallerName, cancellationToken).ConfigureAwait(false),
                IpcCommands.GetDiagnostics => HandleDiagnostics(corrId),

                // Policy & Profiles & Subscriptions
                IpcCommands.PolicyGetState => IpcResponse.Ok(corrId, JsonSerializer.Serialize(_coordinator.GetStateEnvelope(), IpcFraming.JsonOptions)),
                IpcCommands.PolicySaveDraft => await HandlePolicySaveAsync(corrId, request.PayloadJson, cancellationToken).ConfigureAwait(false),
                IpcCommands.PolicyApplyRestart => await HandlePolicyApplyRestartAsync(corrId, request.PayloadJson, cancellationToken).ConfigureAwait(false),
                IpcCommands.PolicySimulate => HandlePolicySimulate(corrId, request.PayloadJson),
                IpcCommands.ProfileImportUri => await HandleImportUriAsync(corrId, request.PayloadJson, cancellationToken).ConfigureAwait(false),
                IpcCommands.SubscriptionImport => await HandleImportSubscriptionAsync(corrId, request.PayloadJson, cancellationToken).ConfigureAwait(false),
                IpcCommands.SubscriptionAddUrl => await HandleAddSubscriptionUrlAsync(corrId, request.PayloadJson, cancellationToken).ConfigureAwait(false),
                IpcCommands.SubscriptionRefreshAll => await HandleRefreshAllSubscriptionsAsync(corrId, cancellationToken).ConfigureAwait(false),
                IpcCommands.MigrationDryRun => HandleMigrationDryRun(corrId, request.PayloadJson),
                IpcCommands.MigrationCommit => await HandleMigrationCommitAsync(corrId, request.PayloadJson, cancellationToken).ConfigureAwait(false),
                IpcCommands.ProtectionStop => await HandleProtectionStopAsync(corrId, request.PayloadJson, cancellationToken).ConfigureAwait(false),
                IpcCommands.TrafficGetStats => IpcResponse.Ok(corrId, JsonSerializer.Serialize(_trafficStore.GetSnapshot(), IpcFraming.JsonOptions)),
                IpcCommands.ProfileTestLatency => await HandleProfileTestLatencyAsync(corrId, request.PayloadJson, cancellationToken).ConfigureAwait(false),
                IpcCommands.SystemProxySet => HandleSystemProxySet(corrId, request.PayloadJson),

                // Forwarded Firewall & Hosts queries (single coordinator pattern per ADR 0001)
                IpcCommands.FirewallGetBlockedEvents or
                IpcCommands.FirewallRecordBlockedEvent or
                IpcCommands.HostsGetStatus or
                IpcCommands.HostsApproveBaseline or
                IpcCommands.HostsSetPolicy or
                IpcCommands.HostsRestoreBaseline => await ForwardToFirewallAsync(request.Command, request.PayloadJson, corrId, cancellationToken).ConfigureAwait(false),

                _ => IpcResponse.Fail(corrId, IpcErrorCode.UnknownCommand, $"Unknown command '{request.Command}'.")
            };
        }
        catch (Exception ex)
        {
            string safeErr = SecretSanitizer.Sanitize(ex.Message);
            _diagnostics.Record("Error", ComponentName, corrId, $"Command '{request.Command}' failed: {safeErr}");
            return IpcResponse.Fail(corrId, IpcErrorCode.InternalError, safeErr);
        }
    }

    private IpcResponse HandleHealth(string correlationId) =>
        IpcResponse.Ok(correlationId, JsonSerializer.Serialize(CreateSelfHealth(correlationId), IpcFraming.JsonOptions));

    private async Task<IpcResponse> HandleStatusAsync(string correlationId, CancellationToken cancellationToken)
    {
        var status = new NetworkServiceStatusDto
        {
            NetworkService = CreateSelfHealth(correlationId),
            CorrelationId = correlationId
        };

        IpcResponse fwResponse = await _firewallClient.SendAsync(
            IpcCommands.GetHealth,
            correlationId: correlationId,
            connectTimeout: TimeSpan.FromSeconds(2),
            requestTimeout: TimeSpan.FromSeconds(4),
            cancellationToken: cancellationToken).ConfigureAwait(false);

        if (fwResponse.Success && !string.IsNullOrWhiteSpace(fwResponse.PayloadJson))
        {
            status.FirewallService = JsonSerializer.Deserialize<ComponentHealthDto>(fwResponse.PayloadJson!, IpcFraming.JsonOptions);
            status.FirewallReachable = status.FirewallService != null;
        }
        else
        {
            status.FirewallReachable = false;
            status.FirewallError = SecretSanitizer.Sanitize(fwResponse.ErrorMessage ?? fwResponse.ErrorCode.ToString());
        }

        return IpcResponse.Ok(correlationId, JsonSerializer.Serialize(status, IpcFraming.JsonOptions));
    }

    private async Task<IpcResponse> HandleFirewallPingAsync(string correlationId, string callerName, CancellationToken cancellationToken)
    {
        var ping = new FirewallPingPayload { RequestSource = string.IsNullOrWhiteSpace(callerName) ? ComponentName : callerName };
        IpcResponse fwResponse = await _firewallClient.SendAsync(IpcCommands.CoordinateFirewallPing, ping, correlationId, cancellationToken: cancellationToken).ConfigureAwait(false);
        return fwResponse.Success
            ? IpcResponse.Ok(correlationId, fwResponse.PayloadJson)
            : IpcResponse.Fail(correlationId, fwResponse.ErrorCode == IpcErrorCode.None ? IpcErrorCode.DependencyUnavailable : fwResponse.ErrorCode, fwResponse.ErrorMessage ?? "Firewall Service unavailable.");
    }

    private async Task<IpcResponse> HandlePolicySaveAsync(string correlationId, string? payloadJson, CancellationToken cancellationToken)
    {
        PolicySaveRequestDto? req = string.IsNullOrWhiteSpace(payloadJson)
            ? null
            : JsonSerializer.Deserialize<PolicySaveRequestDto>(payloadJson!, IpcFraming.JsonOptions);
        PolicyDocument? policy = string.IsNullOrWhiteSpace(req?.PolicyJson)
            ? null
            : JsonSerializer.Deserialize<PolicyDocument>(req!.PolicyJson, PolicyStore.JsonOptions);

        if (policy == null)
        {
            return IpcResponse.Fail(correlationId, IpcErrorCode.ValidationFailed, "Invalid PolicyDocument JSON.");
        }

        PolicyStateEnvelopeDto state = await _coordinator.SaveDraftAsync(policy, correlationId, cancellationToken).ConfigureAwait(false);
        return IpcResponse.Ok(correlationId, JsonSerializer.Serialize(state, IpcFraming.JsonOptions));
    }

    private async Task<IpcResponse> HandlePolicyApplyRestartAsync(string correlationId, string? payloadJson, CancellationToken cancellationToken)
    {
        PolicyApplyRestartRequestDto? req = string.IsNullOrWhiteSpace(payloadJson)
            ? null
            : JsonSerializer.Deserialize<PolicyApplyRestartRequestDto>(payloadJson!, IpcFraming.JsonOptions);

        var (success, code, error, state) = await _coordinator.ApplyAndRestartAsync(
            correlationId,
            req?.SimulateFirewallFailure ?? false,
            cancellationToken).ConfigureAwait(false);

        string stateJson = JsonSerializer.Serialize(state, IpcFraming.JsonOptions);
        return success
            ? IpcResponse.Ok(correlationId, stateJson)
            : new IpcResponse
            {
                ProtocolVersion = IpcConstants.ProtocolVersion,
                CorrelationId = correlationId,
                Success = false,
                ErrorCode = code,
                ErrorMessage = error,
                PayloadJson = stateJson
            };
    }

    private IpcResponse HandlePolicySimulate(string correlationId, string? payloadJson)
    {
        PolicySimulateRequestDto? req = string.IsNullOrWhiteSpace(payloadJson)
            ? null
            : JsonSerializer.Deserialize<PolicySimulateRequestDto>(payloadJson!, IpcFraming.JsonOptions);

        if (req == null || string.IsNullOrWhiteSpace(req.AppId))
        {
            return IpcResponse.Fail(correlationId, IpcErrorCode.ValidationFailed, "AppId is required for policy simulation.");
        }

        NetworkZone zone = Enum.TryParse<NetworkZone>(req.Zone, true, out NetworkZone parsedZone) ? parsedZone : NetworkZone.Internet;
        PolicyEvaluationResult result = _coordinator.Simulate(new ConnectionQuery(req.AppId, req.Destination, zone, req.ViaLocalProxyEndpoint));
        return IpcResponse.Ok(correlationId, JsonSerializer.Serialize(result, PolicyStore.JsonOptions));
    }

    private async Task<IpcResponse> HandleImportUriAsync(string correlationId, string? payloadJson, CancellationToken cancellationToken)
    {
        ImportUriRequestDto? req = string.IsNullOrWhiteSpace(payloadJson)
            ? null
            : JsonSerializer.Deserialize<ImportUriRequestDto>(payloadJson!, IpcFraming.JsonOptions);

        var (success, error, state) = await _coordinator.ImportShareUriAsync(req?.Uri ?? string.Empty, correlationId, cancellationToken).ConfigureAwait(false);
        return success
            ? IpcResponse.Ok(correlationId, JsonSerializer.Serialize(state, IpcFraming.JsonOptions))
            : IpcResponse.Fail(correlationId, IpcErrorCode.ValidationFailed, error ?? "Invalid share URI.");
    }

    private async Task<IpcResponse> HandleImportSubscriptionAsync(string correlationId, string? payloadJson, CancellationToken cancellationToken)
    {
        ImportSubscriptionRequestDto? req = string.IsNullOrWhiteSpace(payloadJson)
            ? null
            : JsonSerializer.Deserialize<ImportSubscriptionRequestDto>(payloadJson!, IpcFraming.JsonOptions);

        if (req == null || string.IsNullOrWhiteSpace(req.SubscriptionId))
        {
            return IpcResponse.Fail(correlationId, IpcErrorCode.ValidationFailed, "SubscriptionId is required.");
        }

        var (result, state) = await _coordinator.ImportSubscriptionAsync(req.SubscriptionId, req.RawPayload, correlationId, cancellationToken).ConfigureAwait(false);
        return result.Success
            ? IpcResponse.Ok(correlationId, JsonSerializer.Serialize(state, IpcFraming.JsonOptions))
            : IpcResponse.Fail(correlationId, IpcErrorCode.ValidationFailed, result.Error ?? "Subscription import failed.");
    }

    private async Task<IpcResponse> HandleAddSubscriptionUrlAsync(string correlationId, string? payloadJson, CancellationToken cancellationToken)
    {
        AddSubscriptionUrlRequestDto? req = string.IsNullOrWhiteSpace(payloadJson)
            ? null
            : JsonSerializer.Deserialize<AddSubscriptionUrlRequestDto>(payloadJson!, IpcFraming.JsonOptions);

        if (req == null || string.IsNullOrWhiteSpace(req.Url))
        {
            return IpcResponse.Fail(correlationId, IpcErrorCode.ValidationFailed, "Subscription URL is required.");
        }

        var (success, error, state) = await _coordinator.AddAndFetchSubscriptionUrlAsync(req.Name, req.Url, correlationId, cancellationToken: cancellationToken).ConfigureAwait(false);
        return success
            ? IpcResponse.Ok(correlationId, JsonSerializer.Serialize(state, IpcFraming.JsonOptions))
            : IpcResponse.Fail(correlationId, IpcErrorCode.ValidationFailed, error ?? "Subscription URL fetch failed.");
    }

    private async Task<IpcResponse> HandleRefreshAllSubscriptionsAsync(string correlationId, CancellationToken cancellationToken)
    {
        var (_, errors, state) = await _coordinator.RefreshAllSubscriptionsAsync(correlationId, cancellationToken: cancellationToken).ConfigureAwait(false);
        return errors.Count == 0
            ? IpcResponse.Ok(correlationId, JsonSerializer.Serialize(state, IpcFraming.JsonOptions))
            : new IpcResponse
            {
                ProtocolVersion = IpcConstants.ProtocolVersion,
                CorrelationId = correlationId,
                Success = false,
                ErrorCode = IpcErrorCode.DependencyUnavailable,
                ErrorMessage = SecretSanitizer.Sanitize(string.Join("; ", errors)),
                PayloadJson = JsonSerializer.Serialize(state, IpcFraming.JsonOptions)
            };
    }

    private IpcResponse HandleMigrationDryRun(string correlationId, string? payloadJson)
    {
        MigrationRequestDto? req = string.IsNullOrWhiteSpace(payloadJson)
            ? null
            : JsonSerializer.Deserialize<MigrationRequestDto>(payloadJson!, IpcFraming.JsonOptions);

        string sourcePath = string.IsNullOrWhiteSpace(req?.PrimarySettingsPath)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ProxyManagerApp", "settings.json")
            : req!.PrimarySettingsPath;
        string backupDir = string.IsNullOrWhiteSpace(req?.BackupDirectory)
            ? Path.Combine(_policyStore.DataDirectory, "migration-backups")
            : req!.BackupDirectory;

        MigrationDryRunReport report = ProxyControlMigrator.DryRun(sourcePath, backupDir);
        return IpcResponse.Ok(correlationId, JsonSerializer.Serialize(report, PolicyStore.JsonOptions));
    }

    private async Task<IpcResponse> HandleMigrationCommitAsync(string correlationId, string? payloadJson, CancellationToken cancellationToken)
    {
        MigrationRequestDto? req = string.IsNullOrWhiteSpace(payloadJson)
            ? null
            : JsonSerializer.Deserialize<MigrationRequestDto>(payloadJson!, IpcFraming.JsonOptions);

        string sourcePath = string.IsNullOrWhiteSpace(req?.PrimarySettingsPath)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ProxyManagerApp", "settings.json")
            : req!.PrimarySettingsPath;
        string backupDir = string.IsNullOrWhiteSpace(req?.BackupDirectory)
            ? Path.Combine(_policyStore.DataDirectory, "migration-backups")
            : req!.BackupDirectory;

        MigrationDryRunReport report = ProxyControlMigrator.DryRun(sourcePath, backupDir);
        PolicyDocument migrated = report.ProposedPolicy with
        {
            ManualConflictWinners = req?.ApprovedConflictWinners ?? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        };

        PolicyStateEnvelopeDto state = await _coordinator.SaveDraftAsync(migrated, correlationId, cancellationToken).ConfigureAwait(false);
        return IpcResponse.Ok(correlationId, JsonSerializer.Serialize(state, IpcFraming.JsonOptions));
    }

    private async Task<IpcResponse> HandleProtectionStopAsync(string correlationId, string? payloadJson, CancellationToken cancellationToken)
    {
        ProtectionStopRequestDto? req = string.IsNullOrWhiteSpace(payloadJson)
            ? null
            : JsonSerializer.Deserialize<ProtectionStopRequestDto>(payloadJson!, IpcFraming.JsonOptions);

        if (_systemProxyEnabled)
        {
            try { WinInetProxyManager.RestorePreviousProxy(); } catch { }
            _systemProxyEnabled = false;
        }

        PolicyStateEnvelopeDto state = await _coordinator.StopProtectionAsync(
            req?.KeepWfpPolicy ?? true,
            req?.FullCleanup ?? false,
            correlationId,
            cancellationToken).ConfigureAwait(false);

        return IpcResponse.Ok(correlationId, JsonSerializer.Serialize(state, IpcFraming.JsonOptions));
    }

    private async Task<IpcResponse> HandleProfileTestLatencyAsync(string correlationId, string? payloadJson, CancellationToken cancellationToken)
    {
        ProfileLatencyRequestDto? req = string.IsNullOrWhiteSpace(payloadJson)
            ? null
            : JsonSerializer.Deserialize<ProfileLatencyRequestDto>(payloadJson!, IpcFraming.JsonOptions);

        int timeoutMs = Math.Clamp(req?.TimeoutMs ?? 3000, 300, 10000);
        IReadOnlyList<ProxyProfile> all = _coordinator.GetAllProfiles();
        List<ProxyProfile> targets = string.IsNullOrWhiteSpace(req?.ProfileId)
            ? all.ToList()
            : all.Where(p => string.Equals(p.ProfileId, req!.ProfileId, StringComparison.OrdinalIgnoreCase)).ToList();

        Task<ProfileLatencyItemDto>[] tasks = targets.Select(p => ProbeTcpLatencyAsync(p, timeoutMs, cancellationToken)).ToArray();
        ProfileLatencyItemDto[] results = await Task.WhenAll(tasks).ConfigureAwait(false);

        var dto = new ProfileLatencyResultDto { Results = results.ToList() };
        return IpcResponse.Ok(correlationId, JsonSerializer.Serialize(dto, IpcFraming.JsonOptions));
    }

    private static async Task<ProfileLatencyItemDto> ProbeTcpLatencyAsync(ProxyProfile profile, int timeoutMs, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            using var tcp = new TcpClient();
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(timeoutMs);
            await tcp.ConnectAsync(profile.Host, profile.Port, timeoutCts.Token).ConfigureAwait(false);
            sw.Stop();
            return new ProfileLatencyItemDto
            {
                ProfileId = profile.ProfileId,
                Reachable = true,
                LatencyMs = Math.Max(1, sw.ElapsedMilliseconds)
            };
        }
        catch (OperationCanceledException)
        {
            return new ProfileLatencyItemDto
            {
                ProfileId = profile.ProfileId,
                Reachable = false,
                LatencyMs = -1,
                Error = "Timeout"
            };
        }
        catch (Exception ex)
        {
            return new ProfileLatencyItemDto
            {
                ProfileId = profile.ProfileId,
                Reachable = false,
                LatencyMs = -1,
                Error = SecretSanitizer.Sanitize(ex.Message)
            };
        }
    }

    private IpcResponse HandleSystemProxySet(string correlationId, string? payloadJson)
    {
        SystemProxyRequestDto? req = string.IsNullOrWhiteSpace(payloadJson)
            ? null
            : JsonSerializer.Deserialize<SystemProxyRequestDto>(payloadJson!, IpcFraming.JsonOptions);

        bool enable = req?.Enable ?? false;
        if (enable)
        {
            int port = LocalProxyPort;
            if (port <= 0)
            {
                return IpcResponse.Fail(correlationId, IpcErrorCode.DependencyUnavailable, "Local proxy listener is not running.");
            }

            string endpoint = $"127.0.0.1:{port}";
            WinInetProxyManager.EnableLocalProxy(endpoint);
            _systemProxyEnabled = true;
            _diagnostics.Record("Info", ComponentName, correlationId, $"WinINet system proxy enabled -> {endpoint}.");
            return IpcResponse.Ok(correlationId, JsonSerializer.Serialize(new SystemProxyStatusDto { Enabled = true, Endpoint = endpoint }, IpcFraming.JsonOptions));
        }

        WinInetProxyManager.RestorePreviousProxy();
        _systemProxyEnabled = false;
        _diagnostics.Record("Info", ComponentName, correlationId, "WinINet system proxy restored.");
        return IpcResponse.Ok(correlationId, JsonSerializer.Serialize(new SystemProxyStatusDto { Enabled = false }, IpcFraming.JsonOptions));
    }

    private async Task<IpcResponse> ForwardToFirewallAsync(string command, string? payloadJson, string correlationId, CancellationToken cancellationToken)
    {
        object? payload = string.IsNullOrWhiteSpace(payloadJson)
            ? null
            : JsonSerializer.Deserialize<JsonElement>(payloadJson!, IpcFraming.JsonOptions);

        return await _firewallClient.SendAsync(command, payload, correlationId, cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    private IpcResponse HandleDiagnostics(string correlationId)
    {
        var snapshot = new DiagnosticsSnapshotDto
        {
            CorrelationId = correlationId,
            SanitizedReport = _diagnostics.ExportSanitizedText(correlationId),
            EntryCount = _diagnostics.Snapshot().Count
        };
        return IpcResponse.Ok(correlationId, JsonSerializer.Serialize(snapshot, IpcFraming.JsonOptions));
    }

    private ComponentHealthDto CreateSelfHealth(string correlationId) => new()
    {
        ComponentName = ComponentName,
        ComponentVersion = ComponentVersion,
        RuntimeFramework = RuntimeInformation.FrameworkDescription,
        ProtocolVersion = IpcConstants.ProtocolVersion,
        IsHealthy = true,
        WfpModified = false,
        TunActive = _coordinator.IsCoreRunning && _coordinator.ActiveTransportMode is TransportMode.TunOnly or TransportMode.Mixed,
        ActiveRoutingGeneration = _coordinator.ActiveGeneration,
        HasPendingRestart = _coordinator.HasPendingRestart,
        ActiveBlockOverlayCount = _coordinator.ActiveBlockOverlayCount,
        LocalProxyPort = LocalProxyPort,
        LocalDnsPort = LocalDnsPort,
        CoreRunning = _coordinator.IsCoreRunning,
        SystemProxyEnabled = _systemProxyEnabled,
        TimestampUtc = DateTimeOffset.UtcNow,
        CorrelationId = correlationId
    };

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

        using WindowsIdentity current = WindowsIdentity.GetCurrent();
        if (current.User != null)
        {
            security.AddAccessRule(new PipeAccessRule(
                current.User,
                PipeAccessRights.ReadWrite,
                AccessControlType.Allow));
        }

        return NamedPipeServerStreamAcl.Create(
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
        _localProxy?.Dispose();
        _localDns?.Dispose();
        _ipcServer.Dispose();
        _coordinator.Dispose();
        _trafficStore.Dispose();
    }
}
