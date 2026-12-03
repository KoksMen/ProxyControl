using System.Text.Json;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Policy;

namespace ProxyControl.Network.Service;

/// <summary>
/// Single policy coordinator (ADR 0001 / 0002 / 0003).
/// Owns active routing generation, PendingRestart, immediate BlockOverlay,
/// transactional apply/rollback with recovery journal, and FirewallPlan compilation.
/// </summary>
public sealed class PolicyCoordinator : IDisposable
{
    public const int CoreInternalMixedPort = 10809;

    private readonly PolicyStore _store;
    private readonly NamedPipeIpcClient _firewallClient;
    private readonly InMemoryDiagnosticSink _diagnostics;
    private readonly CoreProcessManager _coreManager;
    private readonly SemaphoreSlim _gate = new(1, 1);

    private PolicyDocument _activePolicy;
    private PolicyDocument _draftPolicy;
    private PolicyGenerationStatus _status;
    private bool _isInitialSetupRequired;
    private bool _hasPendingRestart;
    private List<string> _pendingRestartReasons = new();
    private string? _lastError;
    private bool _disposed;

    public event Action? PolicyChanged;

    public PolicyCoordinator(
        PolicyStore store,
        NamedPipeIpcClient firewallClient,
        InMemoryDiagnosticSink diagnostics)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _firewallClient = firewallClient ?? throw new ArgumentNullException(nameof(firewallClient));
        _diagnostics = diagnostics ?? throw new ArgumentNullException(nameof(diagnostics));
        _coreManager = new CoreProcessManager(_diagnostics);

        var loaded = _store.LoadEffective();
        _activePolicy = loaded.Policy;
        _draftPolicy = _store.LoadDraft() ?? _activePolicy;
        _isInitialSetupRequired = loaded.IsFirstRun;
        _status = loaded.IsDegraded ? PolicyGenerationStatus.Degraded : PolicyGenerationStatus.Active;
        _lastError = loaded.Error;

        if (!string.IsNullOrWhiteSpace(loaded.Error))
        {
            _diagnostics.Record(loaded.IsDegraded ? "Error" : "Warning", "PolicyCoordinator", "startup", loaded.Error!);
        }
    }

    public long ActiveGeneration => _activePolicy.Generation;
    public bool HasPendingRestart => _hasPendingRestart;
    public int ActiveBlockOverlayCount => _activePolicy.BlockOverlays.Count;
    public bool IsCoreRunning => _coreManager.IsRunning;
    public TransportMode ActiveTransportMode => _activePolicy.GlobalTransportMode;

    public int? GetActiveCoreSocksPort() => _coreManager.IsRunning ? CoreInternalMixedPort : null;

    public ProxyProfile? FindProfile(string profileId)
    {
        if (string.IsNullOrWhiteSpace(profileId)) return null;
        return _activePolicy.Profiles.FirstOrDefault(p =>
            string.Equals(p.ProfileId, profileId, StringComparison.OrdinalIgnoreCase));
    }

    public IReadOnlyList<ProxyProfile> GetAllProfiles() => _draftPolicy.Profiles;

    public RouteAction EvaluateDomainAction(string domain)
    {
        if (string.IsNullOrWhiteSpace(domain)) return RouteAction.Direct;

        // DNS proxy operates without per-app attribution, so only explicit Global Block / Global BlockOverlay
        // rules should synthesize NXDOMAIN; app-scoped rules still need DNS resolution to succeed.
        foreach (BlockOverlayEntry overlay in _activePolicy.BlockOverlays)
        {
            if (overlay.ScopeKind == RuleScopeKind.Global &&
                DestinationMatcher.Matches(overlay.MatchKind, overlay.DestinationPattern, domain))
            {
                return RouteAction.Block;
            }
        }

        foreach (PolicyRule rule in _activePolicy.Rules)
        {
            if (rule.IsEnabled &&
                rule.ScopeKind == RuleScopeKind.Global &&
                rule.Decision.Action == RouteAction.Block &&
                DestinationMatcher.Matches(rule.MatchKind, rule.DestinationPattern, domain))
            {
                return RouteAction.Block;
            }
        }

        return RouteAction.Direct;
    }

    public PolicyStateEnvelopeDto GetStateEnvelope()
    {
        var validation = new PolicyEvaluator(_draftPolicy).Validate();
        return new PolicyStateEnvelopeDto
        {
            ActivePolicyJson = JsonSerializer.Serialize(_activePolicy, PolicyStore.JsonOptions),
            DraftPolicyJson = JsonSerializer.Serialize(_draftPolicy, PolicyStore.JsonOptions),
            ActiveGeneration = _activePolicy.Generation,
            GenerationStatus = _status.ToString(),
            IsInitialSetupRequired = _isInitialSetupRequired,
            HasPendingRestart = _hasPendingRestart,
            PendingRestartReasons = new List<string>(_pendingRestartReasons),
            ActiveBlockOverlayCount = _activePolicy.BlockOverlays.Count,
            ConflictCount = validation.Conflicts.Count,
            LastError = _lastError
        };
    }

    public PolicyEvaluationResult Simulate(ConnectionQuery query)
    {
        var evaluator = new PolicyEvaluator(_activePolicy);
        return evaluator.Evaluate(query, _hasPendingRestart);
    }

    public async Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicyDocument proposed, string correlationId, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            PolicyChangeClassification diff = PolicyEvaluator.ClassifyChanges(_activePolicy, proposed);

            // 1. Reconcile immediate BlockOverlays: add newly added/changed Block rules, AND remove overlays whose Block rule was deleted/disabled/changed to non-Block!
            var proposedBlockOverlayIds = new HashSet<string>(
                proposed.Rules
                    .Where(r => r.IsEnabled && r.Decision.Action == RouteAction.Block)
                    .Select(r => $"overlay-{r.RuleId}"),
                StringComparer.OrdinalIgnoreCase);

            List<BlockOverlayEntry> reconciledOverlays = _activePolicy.BlockOverlays
                .Where(o => proposedBlockOverlayIds.Contains(o.OverlayId))
                .Concat(diff.ImmediateBlockChanges)
                .GroupBy(o => o.OverlayId, StringComparer.OrdinalIgnoreCase)
                .Select(g => g.Last())
                .ToList();

            bool overlaysChanged = reconciledOverlays.Count != _activePolicy.BlockOverlays.Count
                || !reconciledOverlays.Select(o => o.OverlayId).SequenceEqual(_activePolicy.BlockOverlays.Select(o => o.OverlayId), StringComparer.OrdinalIgnoreCase)
                || diff.ImmediateBlockChanges.Count > 0;

            if (overlaysChanged)
            {
                _activePolicy = _activePolicy with { BlockOverlays = reconciledOverlays };
                if (!_isInitialSetupRequired)
                {
                    _store.SaveEffective(_activePolicy);
                }

                List<FirewallRuleEntryDto> overlayDtos = CompileBlockOverlays(reconciledOverlays);
                IpcResponse fwResp = await _firewallClient.SendAsync(
                    IpcCommands.FirewallApplyBlockOverlay,
                    overlayDtos,
                    correlationId: correlationId,
                    cancellationToken: cancellationToken).ConfigureAwait(false);

                _diagnostics.Record(fwResp.Success ? "Info" : "Warning", "PolicyCoordinator", correlationId,
                    $"BlockOverlay reconciled ({overlayDtos.Count} rules): success={fwResp.Success}");
                PolicyChanged?.Invoke();
            }

            // 2. Direct/Proxy/Transport/Delete changes become PendingRestart
            _draftPolicy = proposed with { BlockOverlays = _activePolicy.BlockOverlays };
            _store.SaveDraft(_draftPolicy);

            if (diff.RequiresTunnelRestart || _isInitialSetupRequired)
            {
                _hasPendingRestart = true;
                _pendingRestartReasons = diff.PendingRestartReasons.Count > 0
                    ? diff.PendingRestartReasons.ToList()
                    : new List<string> { "Initial protection activation or routing update requires tunnel restart." };
                _status = PolicyGenerationStatus.PendingRestart;
            }
            else
            {
                _hasPendingRestart = false;
                _pendingRestartReasons.Clear();
                _status = PolicyGenerationStatus.Active;
            }

            return GetStateEnvelope();
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<(bool Success, IpcErrorCode ErrorCode, string? ErrorMessage, PolicyStateEnvelopeDto State)> ApplyAndRestartAsync(
        string correlationId,
        bool simulateFirewallFailure,
        CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            long prevGen = _activePolicy.Generation;
            long targetGen = prevGen + 1;
            // Promote draft rules into active generation; once active, Block rules are enforced natively so pending overlays clear cleanly
            PolicyDocument candidate = _draftPolicy with
            {
                Generation = targetGen,
                BlockOverlays = Array.Empty<BlockOverlayEntry>()
            };

            // Step 1: Write recovery journal BEFORE touching subsystems
            _store.WriteJournal(new RecoveryJournalEntry(
                DateTimeOffset.UtcNow,
                correlationId,
                "Applying",
                prevGen,
                targetGen,
                candidate.BlockOverlays.Count,
                "Starting transactional routing generation apply."));

            // Step 2: Compile staged multi-outbound core config (sing-box for TUN/Mixed/ProxyOnly) to verify validity
            List<ProxyProfile> enabledProfiles = candidate.Profiles.Where(p => p.IsEnabled).ToList();
            string? stagedConfigPath = null;
            string? singBoxExe = null;
            if (enabledProfiles.Count > 0)
            {
                try
                {
                    var sbOptions = new SingBoxRuntimeOptions(
                        TransportMode: candidate.GlobalTransportMode,
                        LocalMixedPort: CoreInternalMixedPort);
                    string generatedJson = SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(
                        enabledProfiles,
                        sbOptions,
                        candidate,
                        candidate.GlobalDefaultRoute?.ProfileId);
                    string genDir = Path.Combine(_store.DataDirectory, "generated");
                    Directory.CreateDirectory(genDir);
                    stagedConfigPath = Path.Combine(genDir, "sing-box.staging.json");
                    File.WriteAllText(stagedConfigPath, generatedJson, new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

                    // If sing-box.exe exists in sibling cores\ folder, run real CLI config validation before activation
                    singBoxExe = FindCoreExecutable("sing-box.exe");
                    if (singBoxExe != null)
                    {
                        CliConfigValidationResult cliRes = await _coreManager.ValidateConfigViaCliAsync(
                            CoreEngineKind.SingBox, singBoxExe, generatedJson, correlationId, cancellationToken).ConfigureAwait(false);
                        if (!cliRes.IsValid)
                        {
                            throw new InvalidOperationException($"sing-box check failed (exit {cliRes.ExitCode}): {cliRes.SanitizedOutput}");
                        }
                    }
                }
                catch (Exception ex)
                {
                    string err = SecretSanitizer.Sanitize($"Core config compilation/validation failed: {ex.Message}");
                    _lastError = err;
                    _status = PolicyGenerationStatus.RolledBack;
                    _store.WriteJournal(new RecoveryJournalEntry(
                        DateTimeOffset.UtcNow, correlationId, "RolledBack", prevGen, targetGen, _activePolicy.BlockOverlays.Count, err));
                    return (false, IpcErrorCode.ApplyFailedRolledBack, err, GetStateEnvelope());
                }
            }

            // Step 3: Compile WFP FirewallPlanDto (explicit narrow core rules, loopback rules, LAN-only, BlockOverlay)
            string? resolvedCoreExe = singBoxExe ?? FindCoreExecutable("sing-box.exe");
            FirewallPlanDto fwPlan = CompileFirewallPlan(candidate, simulateFirewallFailure, resolvedCoreExe);

            IpcResponse fwResp = await _firewallClient.SendAsync(
                IpcCommands.FirewallApplyPlan,
                fwPlan,
                correlationId: correlationId,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            if (!fwResp.Success)
            {
                // Roll back routing to previous active generation while PRESERVING BlockOverlay!
                string err = SecretSanitizer.Sanitize($"Firewall apply failed (rolled back to gen {prevGen}, Block overlay preserved): {fwResp.ErrorMessage ?? fwResp.ErrorCode.ToString()}");
                _lastError = err;
                _status = PolicyGenerationStatus.RolledBack;
                _diagnostics.Record("Warning", "PolicyCoordinator", correlationId, err);

                _store.WriteJournal(new RecoveryJournalEntry(
                    DateTimeOffset.UtcNow, correlationId, "RolledBack", prevGen, targetGen, _activePolicy.BlockOverlays.Count, err));

                return (false, IpcErrorCode.ApplyFailedRolledBack, err, GetStateEnvelope());
            }

            if (!string.IsNullOrWhiteSpace(fwResp.PayloadJson))
            {
                FirewallApplyResultDto? fwResult = JsonSerializer.Deserialize<FirewallApplyResultDto>(fwResp.PayloadJson!, IpcFraming.JsonOptions);
                if (fwResult != null && (fwResult.RejectedCoreRuleCount > 0 || fwResult.Diagnostics.Count > 0))
                {
                    foreach (string diag in fwResult.Diagnostics)
                    {
                        _diagnostics.Record("Warning", "PolicyCoordinator", correlationId, $"Firewall plan diagnostic: {diag}");
                    }
                }
            }

            // Step 4: Promote staging config to sing-box.active.json and start/restart managed core if binary + config are present
            if (singBoxExe != null && stagedConfigPath != null)
            {
                string activeConfigPath = Path.Combine(Path.GetDirectoryName(stagedConfigPath)!, "sing-box.active.json");
                File.Copy(stagedConfigPath, activeConfigPath, overwrite: true);
                try
                {
                    await _coreManager.StartAsync(CoreEngineKind.SingBox, singBoxExe, activeConfigPath, correlationId, cancellationToken).ConfigureAwait(false);
                    _diagnostics.Record("Info", "PolicyCoordinator", correlationId, $"Managed sing-box core started on 127.0.0.1:{CoreInternalMixedPort}.");
                }
                catch (Exception ex)
                {
                    _diagnostics.Record("Warning", "PolicyCoordinator", correlationId, SecretSanitizer.Sanitize($"Managed core start warning: {ex.Message}"));
                }
            }
            else if (enabledProfiles.Count == 0)
            {
                _coreManager.Stop();
            }

            // Step 5: Promote generation to Active, clear PendingRestart, persist effective snapshot
            _activePolicy = candidate;
            _draftPolicy = candidate;
            _isInitialSetupRequired = false;
            _hasPendingRestart = false;
            _pendingRestartReasons.Clear();
            _status = PolicyGenerationStatus.Active;
            _lastError = null;

            _store.SaveEffective(_activePolicy);
            _store.SaveDraft(_draftPolicy);
            _store.WriteJournal(new RecoveryJournalEntry(
                DateTimeOffset.UtcNow, correlationId, "Committed", prevGen, targetGen, _activePolicy.BlockOverlays.Count, "Generation active."));

            PolicyChanged?.Invoke();
            _diagnostics.Record("Info", "PolicyCoordinator", correlationId, $"Policy generation {targetGen} is now Active.");
            return (true, IpcErrorCode.None, null, GetStateEnvelope());
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<(bool Success, string? Error, PolicyStateEnvelopeDto State)> ImportShareUriAsync(
        string uri,
        string correlationId,
        CancellationToken cancellationToken)
    {
        ShareLinkParseResult parsed = ShareLinkParser.Parse(uri);
        if (!parsed.Success || parsed.Profile == null)
        {
            return (false, parsed.Error ?? "Failed to parse share URI.", GetStateEnvelope());
        }

        var updatedProfiles = _draftPolicy.Profiles.Append(parsed.Profile).ToList();
        PolicyStateEnvelopeDto state = await SaveDraftAsync(_draftPolicy with { Profiles = updatedProfiles }, correlationId, cancellationToken).ConfigureAwait(false);
        return (true, null, state);
    }

    public async Task<(SubscriptionImportResult Result, PolicyStateEnvelopeDto State)> ImportSubscriptionAsync(
        string subscriptionId,
        string rawPayload,
        string correlationId,
        CancellationToken cancellationToken)
    {
        SubscriptionImportResult result = SubscriptionImporter.ApplySubscriptionPayload(_draftPolicy, subscriptionId, rawPayload);
        if (!result.Success)
        {
            return (result, GetStateEnvelope());
        }

        PolicyStateEnvelopeDto state = await SaveDraftAsync(result.ResultingPolicy, correlationId, cancellationToken).ConfigureAwait(false);
        return (result, state);
    }

    public async Task<(bool Success, string? Error, PolicyStateEnvelopeDto State)> AddAndFetchSubscriptionUrlAsync(
        string name,
        string url,
        string correlationId,
        HttpMessageHandler? httpHandler = null,
        CancellationToken cancellationToken = default)
    {
        SubscriptionFetchResult fetched = await SubscriptionFetcher.FetchAsync(url, httpHandler, cancellationToken: cancellationToken).ConfigureAwait(false);
        if (!fetched.Success || string.IsNullOrWhiteSpace(fetched.Payload))
        {
            _diagnostics.Record("Warning", "PolicyCoordinator", correlationId, fetched.SanitizedError ?? "Subscription fetch failed.");
            return (false, fetched.SanitizedError ?? "Subscription fetch failed.", GetStateEnvelope());
        }

        string subName = string.IsNullOrWhiteSpace(name) ? "Subscription" : name.Trim();
        List<SubscriptionSource> subs = (_draftPolicy.Subscriptions ?? Array.Empty<SubscriptionSource>()).ToList();
        SubscriptionSource? existing = subs.FirstOrDefault(s => string.Equals(s.Url, url.Trim(), StringComparison.OrdinalIgnoreCase));
        string subId = existing?.SubscriptionId ?? $"sub-{Guid.NewGuid().ToString("N")[..8]}";

        SubscriptionImportResult importRes = SubscriptionImporter.ApplySubscriptionPayload(_draftPolicy, subId, fetched.Payload!);
        if (!importRes.Success)
        {
            return (false, importRes.Error ?? "Failed to parse subscription servers.", GetStateEnvelope());
        }

        var updatedSource = new SubscriptionSource(
            SubscriptionId: subId,
            Name: subName,
            Url: url.Trim(),
            AutoUpdateEnabled: true,
            LastSuccessfulUpdateUtc: DateTimeOffset.UtcNow,
            LastError: null);

        subs.RemoveAll(s => string.Equals(s.SubscriptionId, subId, StringComparison.OrdinalIgnoreCase));
        subs.Add(updatedSource);

        PolicyDocument nextPolicy = importRes.ResultingPolicy with { Subscriptions = subs };
        PolicyStateEnvelopeDto state = await SaveDraftAsync(nextPolicy, correlationId, cancellationToken).ConfigureAwait(false);
        _diagnostics.Record("Info", "PolicyCoordinator", correlationId, $"Subscription '{subName}' ({subId}) imported {importRes.ImportedCount} servers.");
        return (true, null, state);
    }

    public async Task<(int UpdatedCount, List<string> Errors, PolicyStateEnvelopeDto State)> RefreshAllSubscriptionsAsync(
        string correlationId,
        HttpMessageHandler? httpHandler = null,
        CancellationToken cancellationToken = default)
    {
        List<SubscriptionSource> subs = (_draftPolicy.Subscriptions ?? Array.Empty<SubscriptionSource>()).ToList();
        var errors = new List<string>();
        int updated = 0;

        foreach (SubscriptionSource sub in subs.ToList())
        {
            var (ok, err, _) = await AddAndFetchSubscriptionUrlAsync(sub.Name, sub.Url, correlationId, httpHandler, cancellationToken).ConfigureAwait(false);
            if (ok) updated++;
            else errors.Add($"{sub.Name}: {err}");
        }

        return (updated, errors, GetStateEnvelope());
    }

    public async Task<PolicyStateEnvelopeDto> StopProtectionAsync(bool keepWfpPolicy, bool fullCleanup, string correlationId, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            _coreManager.Stop();

            if (fullCleanup || !keepWfpPolicy)
            {
                await _firewallClient.SendAsync(IpcCommands.FirewallCleanup, correlationId: correlationId, cancellationToken: cancellationToken).ConfigureAwait(false);
            }

            if (fullCleanup)
            {
                _store.ClearAllState();
                _activePolicy = PolicyDocument.CreateEmpty();
                _draftPolicy = _activePolicy;
                _isInitialSetupRequired = true;
                _hasPendingRestart = false;
                _pendingRestartReasons.Clear();
                _status = PolicyGenerationStatus.Active;
                _diagnostics.Record("Info", "PolicyCoordinator", correlationId, "Full cleanup executed.");
            }
            else
            {
                _diagnostics.Record("Info", "PolicyCoordinator", correlationId, $"Protection stopped (keepWfpPolicy={keepWfpPolicy}).");
            }

            PolicyChanged?.Invoke();
            return GetStateEnvelope();
        }
        finally
        {
            _gate.Release();
        }
    }

    public static FirewallPlanDto CompileFirewallPlan(
        PolicyDocument policy,
        bool simulateFailure,
        string? activeCoreExePath = null,
        IReadOnlyList<SystemExceptionKind>? enabledSystemExceptions = null)
    {
        var rules = new List<FirewallRuleEntryDto>();
        string coreAppPath = !string.IsNullOrWhiteSpace(activeCoreExePath)
            ? activeCoreExePath!
            : (FindCoreExecutable("sing-box.exe") ?? Path.Combine(AppContext.BaseDirectory, "cores", "sing-box.exe"));

        // Explicit narrow rules for own cores to enabled proxy upstream endpoints ONLY (Section 10.6 — no hidden allow-all!)
        foreach (ProxyProfile profile in policy.Profiles.Where(p => p.IsEnabled && !string.IsNullOrWhiteSpace(p.Host)))
        {
            string destination = FormatCoreUpstreamDestination(profile.Host, profile.Port);
            rules.Add(new FirewallRuleEntryDto
            {
                RuleId = $"core-upstream-{profile.ProfileId}",
                Action = FirewallRuleAction.Allow,
                ScopeKind = FirewallRuleScopeKind.App,
                AppPathOrId = coreAppPath,
                DestinationPattern = destination,
                NetworkZone = FirewallNetworkZone.Internet,
                IsCoreBootstrapRule = true,
                Reason = $"Explicit narrow upstream allow for profile '{profile.Name}'"
            });
        }

        // Explicit narrow loopback proxy & DNS endpoint rules (replaces TinyWall blanket IS_LOOPBACK bypass)
        rules.Add(new FirewallRuleEntryDto
        {
            RuleId = "loopback-local-proxy",
            Action = FirewallRuleAction.Allow,
            ScopeKind = FirewallRuleScopeKind.Global,
            DestinationPattern = "127.0.0.1:10808",
            NetworkZone = FirewallNetworkZone.Loopback,
            IsLoopbackProxyRule = true,
            Reason = "Local proxy endpoint (app + final destination re-validated by Network.Service)"
        });
        rules.Add(new FirewallRuleEntryDto
        {
            RuleId = "loopback-local-dns",
            Action = FirewallRuleAction.Allow,
            ScopeKind = FirewallRuleScopeKind.Global,
            DestinationPattern = "127.0.0.1:5353",
            NetworkZone = FirewallNetworkZone.Loopback,
            IsLoopbackProxyRule = true,
            Reason = "Local DNS proxy endpoint"
        });

        // User policy rules
        foreach (PolicyRule r in policy.Rules.Where(r => r.IsEnabled))
        {
            rules.Add(new FirewallRuleEntryDto
            {
                RuleId = r.RuleId,
                Action = r.Decision.Action == RouteAction.Block ? FirewallRuleAction.Block : FirewallRuleAction.Allow,
                ScopeKind = MapScopeKind(r.ScopeKind),
                AppPathOrId = r.ScopeId,
                DestinationPattern = r.DestinationPattern,
                NetworkZone = r.Decision.LanOnly ? FirewallNetworkZone.Lan : FirewallNetworkZone.Any,
                Reason = $"User rule {r.RuleId} ({r.Decision.Action})"
            });
        }

        List<SystemExceptionKind> resolvedExceptions = enabledSystemExceptions != null
            ? new List<SystemExceptionKind>(enabledSystemExceptions)
            : (policy.EnabledSystemExceptions?.Select(MapSystemException).ToList() ?? new List<SystemExceptionKind>());

        return new FirewallPlanDto
        {
            Generation = policy.Generation,
            PolicyId = policy.PolicyId,
            ProtectionMode = MapProtectionMode(policy.ProtectionMode),
            SimulateFailureForTest = simulateFailure,
            EnabledSystemExceptions = resolvedExceptions,
            Rules = rules,
            BlockOverlayRules = CompileBlockOverlays(policy.BlockOverlays)
        };
    }

    private static SystemExceptionKind MapSystemException(FirewallSystemException ex) => ex switch
    {
        FirewallSystemException.Dhcp => SystemExceptionKind.Dhcp,
        FirewallSystemException.Dns => SystemExceptionKind.Dns,
        _ => SystemExceptionKind.Dhcp
    };

    private static string FormatCoreUpstreamDestination(string host, int port)
    {
        string trimmed = host.Trim();
        if (trimmed.Contains('/') && port > 0 && !trimmed.EndsWith($":{port}", StringComparison.Ordinal))
        {
            if (trimmed.Contains(':') && !trimmed.StartsWith("[", StringComparison.Ordinal))
            {
                return $"[{trimmed}]:{port}";
            }
            return $"{trimmed}:{port}";
        }

        if (System.Net.IPAddress.TryParse(trimmed, out System.Net.IPAddress? ip)
            && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            return port > 0 ? $"[{ip}]:{port}" : ip.ToString();
        }

        return port > 0 ? $"{trimmed}:{port}" : trimmed;
    }

    private static FirewallMode MapProtectionMode(FirewallProtectionMode mode) => mode switch
    {
        FirewallProtectionMode.Normal => FirewallMode.Normal,
        FirewallProtectionMode.BlockAll => FirewallMode.BlockAll,
        FirewallProtectionMode.AllowOutgoing => FirewallMode.AllowOutgoing,
        FirewallProtectionMode.Disabled => FirewallMode.Disabled,
        _ => FirewallMode.Normal
    };

    private static FirewallRuleScopeKind MapScopeKind(RuleScopeKind kind) => kind switch
    {
        RuleScopeKind.Global => FirewallRuleScopeKind.Global,
        RuleScopeKind.Group => FirewallRuleScopeKind.Group,
        RuleScopeKind.App => FirewallRuleScopeKind.App,
        _ => FirewallRuleScopeKind.Global
    };

    private static List<FirewallRuleEntryDto> CompileBlockOverlays(IReadOnlyList<BlockOverlayEntry> overlays) =>
        overlays.Select(o => new FirewallRuleEntryDto
        {
            RuleId = o.OverlayId,
            Action = FirewallRuleAction.Block,
            ScopeKind = MapScopeKind(o.ScopeKind),
            AppPathOrId = o.ScopeId,
            DestinationPattern = o.DestinationPattern,
            NetworkZone = FirewallNetworkZone.Any,
            IsBlockOverlay = true,
            Reason = o.Reason
        }).ToList();

    private static string? FindCoreExecutable(string exeName)
    {
        string baseDir = AppContext.BaseDirectory;
        string direct = Path.Combine(baseDir, "cores", exeName);
        if (File.Exists(direct)) return direct;

        string? parent = Directory.GetParent(baseDir.TrimEnd(Path.DirectorySeparatorChar))?.FullName;
        if (parent != null)
        {
            string sibling = Path.Combine(parent, "cores", exeName);
            if (File.Exists(sibling)) return sibling;
        }
        return null;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _coreManager.Dispose();
        _gate.Dispose();
    }
}
