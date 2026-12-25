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
    public static string ComponentVersion => AppVersionInfo.GetAssemblyVersion(typeof(NetworkServiceHost).Assembly);

    private readonly string _networkPipeName;
    private readonly string _firewallPipeName;
    private readonly InMemoryDiagnosticSink _diagnostics;
    private readonly NamedPipeIpcClient _firewallClient;
    private readonly PolicyStore _policyStore;
    private readonly TrafficHistoryStore _trafficStore;
    private readonly PolicyCoordinator _coordinator;
    private readonly NamedPipeIpcServer _ipcServer;
    private bool _disposed;

    public int LocalProxyPort => _coordinator.LocalProxyPort;
    public int LocalDnsPort => _coordinator.LocalDnsPort;
    public INetworkCoordinator Coordinator => _coordinator;

    public NetworkServiceHost(
        string? networkPipeName = null,
        string? firewallPipeName = null,
        string? dataDirectory = null,
        int maxMessageBytes = IpcConstants.MaxMessageBytes,
        int localProxyPort = PolicyCoordinator.DefaultLocalProxyPort,
        int localDnsPort = PolicyCoordinator.DefaultLocalDnsPort,
        bool enableLocalListeners = false,
        bool allowHeaderAppOverride = false,
        int coreInternalMixedPort = PolicyCoordinator.CoreInternalMixedPort)
    {
        _ = localDnsPort;
        _ = enableLocalListeners;
        _ = allowHeaderAppOverride;

        _networkPipeName = string.IsNullOrWhiteSpace(networkPipeName)
            ? IpcConstants.NetworkServicePipeName
            : networkPipeName!;
        _firewallPipeName = string.IsNullOrWhiteSpace(firewallPipeName)
            ? IpcConstants.FirewallServicePipeName
            : firewallPipeName!;

        _diagnostics = new InMemoryDiagnosticSink();
        _firewallClient = new NamedPipeIpcClient(
            _firewallPipeName,
            ComponentName,
            ComponentVersion,
            maxMessageBytes);

        _policyStore = new PolicyStore(dataDirectory);
        _trafficStore = new TrafficHistoryStore(_policyStore.DataDirectory);
        _trafficStore.PruneOlderThanDays(30);
        _coordinator = new PolicyCoordinator(_policyStore, _firewallClient, _diagnostics, coreInternalMixedPort)
        {
            LocalProxyPort = localProxyPort
        };

        _ipcServer = new NamedPipeIpcServer(
            _networkPipeName,
            HandleRequestAsync,
            CreateSecuredPipe,
            maxMessageBytes,
            msg => _diagnostics.Record("Warning", ComponentName, "server", msg),
            clientValidator: ValidateClientPipe);
    }

    public void Start()
    {
        _diagnostics.Record("Info", ComponentName, "startup", $"Starting Network Service IPC on pipe '{_networkPipeName}' (Firewall pipe: '{_firewallPipeName}', DataDir: '{_policyStore.DataDirectory}').");
        _ipcServer.Start();
    }

    public async Task StopAsync()
    {
        _diagnostics.Record("Info", ComponentName, "shutdown", "Stopping Network Service IPC.");
        await _ipcServer.StopAsync().ConfigureAwait(false);
    }

    private async Task ForwardBlockedEventSafeAsync(BlockedConnectionEventDto ev, CancellationToken cancellationToken = default)
    {
        try
        {
            await _firewallClient.SendAsync(
                IpcCommands.FirewallRecordBlockedEvent,
                ev,
                connectTimeout: TimeSpan.FromSeconds(1),
                requestTimeout: TimeSpan.FromSeconds(2),
                cancellationToken: cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            _diagnostics.Record("Debug", ComponentName, "firewall-forward", "Blocked event forward cancelled.");
        }
        catch (Exception ex)
        {
            _diagnostics.Record("Warning", ComponentName, "firewall-forward", SecretSanitizer.Sanitize($"Blocked event forward skipped: {ex.Message}"));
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
                IpcCommands.NetworkGetCoreConnectionLogs => HandleGetCoreConnectionLogs(corrId, request.PayloadJson),

                // Forwarded Firewall & Hosts queries (single coordinator pattern per ADR 0001)
                IpcCommands.FirewallGetBlockedEvents or
                IpcCommands.FirewallRecordBlockedEvent or
                IpcCommands.HostsGetStatus or
                IpcCommands.HostsApproveBaseline or
                IpcCommands.HostsSetPolicy or
                IpcCommands.HostsRestoreBaseline or
                IpcCommands.HostsTemporaryUnlock or
                IpcCommands.HostsRelock => await ForwardToFirewallAsync(request.Command, request.PayloadJson, corrId, cancellationToken).ConfigureAwait(false),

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

        policy = PolicyDocumentSchemaMigrator.Normalize(policy);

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

        if (!TryResolveSafeMigrationPaths(req, out string sourcePath, out string backupDir, out string? error))
        {
            return IpcResponse.Fail(correlationId, IpcErrorCode.Unauthorized, error ?? "Invalid migration path.");
        }

        MigrationDryRunReport report = ProxyControlMigrator.DryRun(sourcePath, backupDir);
        return IpcResponse.Ok(correlationId, JsonSerializer.Serialize(report, PolicyStore.JsonOptions));
    }

    private async Task<IpcResponse> HandleMigrationCommitAsync(string correlationId, string? payloadJson, CancellationToken cancellationToken)
    {
        MigrationRequestDto? req = string.IsNullOrWhiteSpace(payloadJson)
            ? null
            : JsonSerializer.Deserialize<MigrationRequestDto>(payloadJson!, IpcFraming.JsonOptions);

        if (!TryResolveSafeMigrationPaths(req, out string sourcePath, out string backupDir, out string? error))
        {
            return IpcResponse.Fail(correlationId, IpcErrorCode.Unauthorized, error ?? "Invalid migration path.");
        }

        MigrationDryRunReport report = ProxyControlMigrator.DryRun(sourcePath, backupDir);
        PolicyDocument migrated = report.ProposedPolicy with
        {
            ManualConflictWinners = req?.ApprovedConflictWinners ?? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        };

        PolicyStateEnvelopeDto state = await _coordinator.SaveDraftAsync(migrated, correlationId, cancellationToken).ConfigureAwait(false);
        return IpcResponse.Ok(correlationId, JsonSerializer.Serialize(state, IpcFraming.JsonOptions));
    }

    private bool TryResolveSafeMigrationPaths(MigrationRequestDto? req, out string sourcePath, out string backupDir, out string? error)
    {
        error = null;
        string defaultSource = Path.GetFullPath(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ProxyManagerApp",
            "settings.json"));
        string dataDirRoot = Path.GetFullPath(_policyStore.DataDirectory);
        if (!dataDirRoot.EndsWith(Path.DirectorySeparatorChar))
        {
            dataDirRoot += Path.DirectorySeparatorChar;
        }
        string localAppDataRoot = Path.GetFullPath(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ProxyManagerApp"));
        if (!localAppDataRoot.EndsWith(Path.DirectorySeparatorChar))
        {
            localAppDataRoot += Path.DirectorySeparatorChar;
        }

        sourcePath = string.IsNullOrWhiteSpace(req?.PrimarySettingsPath)
            ? defaultSource
            : Path.GetFullPath(req!.PrimarySettingsPath);

        if (!string.Equals(sourcePath, defaultSource, StringComparison.OrdinalIgnoreCase)
            && !sourcePath.StartsWith(localAppDataRoot, StringComparison.OrdinalIgnoreCase)
            && !sourcePath.StartsWith(dataDirRoot, StringComparison.OrdinalIgnoreCase))
        {
            backupDir = string.Empty;
            error = "Migration sourcePath is outside approved directories.";
            return false;
        }

        string defaultBackupDir = Path.GetFullPath(Path.Combine(_policyStore.DataDirectory, "migration-backups"));
        backupDir = string.IsNullOrWhiteSpace(req?.BackupDirectory)
            ? defaultBackupDir
            : Path.GetFullPath(req!.BackupDirectory);

        string backupWithSep = backupDir.EndsWith(Path.DirectorySeparatorChar) ? backupDir : backupDir + Path.DirectorySeparatorChar;
        if (!backupWithSep.StartsWith(dataDirRoot, StringComparison.OrdinalIgnoreCase))
        {
            error = "Migration backupDirectory must be inside the service data directory.";
            return false;
        }

        return true;
    }

    private async Task<IpcResponse> HandleProtectionStopAsync(string correlationId, string? payloadJson, CancellationToken cancellationToken)
    {
        ProtectionStopRequestDto? req = string.IsNullOrWhiteSpace(payloadJson)
            ? null
            : JsonSerializer.Deserialize<ProtectionStopRequestDto>(payloadJson!, IpcFraming.JsonOptions);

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

    private IpcResponse HandleGetCoreConnectionLogs(string correlationId, string? payloadJson)
    {
        CoreConnectionLogsRequestDto? req = string.IsNullOrWhiteSpace(payloadJson)
            ? null
            : JsonSerializer.Deserialize<CoreConnectionLogsRequestDto>(payloadJson!, IpcFraming.JsonOptions);

        IReadOnlyList<CoreConnectionLogDto> logs = _coordinator.GetRecentCoreConnectionLogs(
            req?.AfterSequence ?? 0,
            req?.SinceUtc);
        return IpcResponse.Ok(correlationId, JsonSerializer.Serialize(logs, IpcFraming.JsonOptions));
    }

    private IpcResponse HandleSystemProxySet(string correlationId, string? payloadJson)
    {
        // WinINet is managed in the active user session by ProxyControl (SystemProxyHelper), not in a LocalSystem service (ADR 0005 / spec).
        _ = payloadJson;
        return IpcResponse.Fail(
            correlationId,
            IpcErrorCode.ValidationFailed,
            "WinINet system proxy is managed in the active user process (ProxyControl) via SystemProxyHelper.");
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
        SystemProxyEnabled = false,
        TimestampUtc = DateTimeOffset.UtcNow,
        CorrelationId = correlationId
    };

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientProcessId(IntPtr pipe, out uint clientProcessId);

    public static bool TryGetClientProcessId(NamedPipeServerStream? pipe, out uint clientProcessId)
    {
        clientProcessId = 0;
        if (pipe == null || !pipe.IsConnected)
        {
            return false;
        }

        var handle = pipe.SafePipeHandle;
        if (handle == null || handle.IsInvalid || handle.IsClosed)
        {
            return false;
        }

        bool refAdded = false;
        try
        {
            handle.DangerousAddRef(ref refAdded);
            if (!GetNamedPipeClientProcessId(handle.DangerousGetHandle(), out uint pid) || pid == 0)
            {
                return false;
            }

            clientProcessId = pid;
            return true;
        }
        catch
        {
            clientProcessId = 0;
            return false;
        }
        finally
        {
            if (refAdded)
            {
                handle.DangerousRelease();
            }
        }
    }

    private bool ValidateClientPipe(NamedPipeServerStream pipe)
    {
        if (!TryGetClientProcessId(pipe, out uint clientProcessId) || clientProcessId == 0)
        {
            _diagnostics.Record(
                "Warning",
                ComponentName,
                "ipc-auth",
                $"Rejected IPC client on pipe '{_networkPipeName}': unable to verify caller PID (GetNamedPipeClientProcessId failed or returned 0).");
            return false;
        }

        return true;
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
        _ipcServer.Dispose();
        _coordinator.Dispose();
        _trafficStore.Dispose();
    }
}
