using System.Runtime.InteropServices;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text.Json;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Policy;

[assembly: InternalsVisibleTo("ProxyControl.Tests")]

namespace ProxyControl.Network.Service;

/// <summary>
/// Single policy coordinator (ADR 0001 / 0002 / 0003 / 0005 / 0007).
/// Owns active routing generation, PendingRestart vs ImmediateV350, immediate BlockOverlay,
/// transactional apply/rollback with recovery journal, startup auto-restore, and FirewallPlan compilation.
/// </summary>
public sealed class PolicyCoordinator : INetworkCoordinator
{
    public const int CoreInternalMixedPort = 10809;
    public const int DefaultLocalProxyPort = 8000;
    public const int DefaultLocalDnsPort = 53;

    private readonly PolicyStore _store;
    private readonly NamedPipeIpcClient _firewallClient;
    private readonly InMemoryDiagnosticSink _diagnostics;
    private readonly DailyRotatingFileLogger? _firewallAuditLogger;
    private readonly Action<BlockedConnectionEventDto>? _onBlockedEventRecorded;
    private readonly CoreProcessManager _coreManager;
    private readonly int _coreInternalMixedPort;
    private readonly string _coreInternalAuthPassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
    private readonly SemaphoreSlim _gate = new(1, 1);
    private int _activeCoreSocksPort;

    private PolicyDocument _activePolicy;
    private PolicyDocument _draftPolicy;
    private PolicyGenerationStatus _status;
    private bool _isInitialSetupRequired;
    private bool _hasPendingRestart;
    private bool _coreNeedsRestart;
    private bool _autoRestoredOnStartup;
    private RuleApplicationMode _ruleApplicationMode;
    private int _localProxyPort;
    private List<string> _pendingRestartReasons = new();
    private string? _lastError;
    private bool _disposed;

    public event Action? PolicyChanged;

    public PolicyCoordinator(
        PolicyStore store,
        NamedPipeIpcClient firewallClient,
        InMemoryDiagnosticSink diagnostics,
        int coreInternalMixedPort = CoreInternalMixedPort,
        DailyRotatingFileLogger? firewallAuditLogger = null,
        Action<BlockedConnectionEventDto>? onBlockedEventRecorded = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _firewallClient = firewallClient ?? throw new ArgumentNullException(nameof(firewallClient));
        _diagnostics = diagnostics ?? throw new ArgumentNullException(nameof(diagnostics));
        _firewallAuditLogger = firewallAuditLogger;
        _onBlockedEventRecorded = onBlockedEventRecorded;
        _coreInternalMixedPort = NormalizePort(coreInternalMixedPort, CoreInternalMixedPort);
        _activeCoreSocksPort = _coreInternalMixedPort;
        _coreManager = new CoreProcessManager(_diagnostics);

        var loaded = _store.LoadEffective();
        _activePolicy = loaded.Policy;
        _draftPolicy = _store.LoadDraft() ?? _activePolicy;
        _isInitialSetupRequired = loaded.IsFirstRun;
        _lastError = loaded.Error;
        _ruleApplicationMode = _activePolicy.RuleApplicationMode;
        _localProxyPort = NormalizePort(_activePolicy.LocalProxyPort, DefaultLocalProxyPort);

        if (!_isInitialSetupRequired && !loaded.IsDegraded)
        {
            PolicyChangeClassification startupDiff = PolicyEvaluator.ClassifyChanges(_activePolicy, _draftPolicy);
            _hasPendingRestart = startupDiff.RequiresTunnelRestart;
            _coreNeedsRestart = startupDiff.RequiresTunnelRestart;
            _pendingRestartReasons = startupDiff.PendingRestartReasons.ToList();
        }
        else
        {
            _hasPendingRestart = false;
            _coreNeedsRestart = false;
            _pendingRestartReasons = new List<string>();
        }

        _status = loaded.IsDegraded
            ? PolicyGenerationStatus.Degraded
            : (_hasPendingRestart ? PolicyGenerationStatus.PendingRestart : PolicyGenerationStatus.Active);

        if (!string.IsNullOrWhiteSpace(loaded.Error))
        {
            _diagnostics.Record(loaded.IsDegraded ? "Error" : "Warning", "PolicyCoordinator", "startup", loaded.Error!);
        }
    }

    public long ActiveGeneration => _activePolicy.Generation;
    public bool HasPendingRestart => _hasPendingRestart;
    public int ActiveBlockOverlayCount => _activePolicy.BlockOverlays.Count;
    public bool HasActivePolicy => !_isInitialSetupRequired || _activePolicy.Generation > 0 || _activePolicy.BlockOverlays.Count > 0;
    public FirewallMode ActiveProtectionMode => MapProtectionMode(_activePolicy.ProtectionMode);
    public bool IsCoreRunning => _coreManager.IsRunning;
    public TransportMode ActiveTransportMode => _activePolicy.GlobalTransportMode;
    public bool AutoRestoredOnStartup => _autoRestoredOnStartup;

    public int LocalProxyPort
    {
        get => _localProxyPort;
        set => _localProxyPort = NormalizePort(value, DefaultLocalProxyPort);
    }

    public int LocalDnsPort => DefaultLocalDnsPort;

    public RuleApplicationMode RuleApplicationMode
    {
        get => _ruleApplicationMode;
        set => _ruleApplicationMode = value;
    }

    private static int NormalizePort(int port, int fallback) =>
        port is >= 1 and <= 65535 ? port : fallback;

    public async Task<PolicyStateEnvelopeDto> InitializeAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!_isInitialSetupRequired && _status != PolicyGenerationStatus.Degraded && _activePolicy.Generation > 0)
            {
                _localProxyPort = NormalizePort(_activePolicy.LocalProxyPort, DefaultLocalProxyPort);
                _ruleApplicationMode = _activePolicy.RuleApplicationMode;
                _autoRestoredOnStartup = true;

                try
                {
                    FirewallPlanDto fwPlan = CompileFirewallPlan(_activePolicy, simulateFailure: false, coreInternalMixedPort: _coreInternalMixedPort);
                    IpcResponse fwResp = await _firewallClient.SendAsync(
                        IpcCommands.FirewallApplyPlan,
                        fwPlan,
                        correlationId: "startup-restore",
                        connectTimeout: TimeSpan.FromMilliseconds(500),
                        requestTimeout: TimeSpan.FromSeconds(2),
                        cancellationToken: cancellationToken).ConfigureAwait(false);

                    _diagnostics.Record(
                        fwResp.Success ? "Info" : "Warning",
                        "PolicyCoordinator",
                        "startup-restore",
                        $"Auto-restored valid policy generation {_activePolicy.Generation} on startup (firewallSync={fwResp.Success}).");
                    LogFirewallAudit(
                        fwResp.Success ? "Info" : "Warning",
                        "ApplyPlan",
                        $"Startup-restore ApplyPlan gen={_activePolicy.Generation} mode={_activePolicy.ProtectionMode} rules={fwPlan.Rules.Count} overlays={fwPlan.BlockOverlayRules.Count} success={fwResp.Success}");
                }
                catch (Exception ex)
                {
                    string safeMsg = SecretSanitizer.Sanitize($"Auto-restored policy gen {_activePolicy.Generation} locally; firewall sync skipped: {ex.Message}");
                    _diagnostics.Record("Warning", "PolicyCoordinator", "startup-restore", safeMsg);
                    LogFirewallAudit("Warning", "ApplyPlan", safeMsg);
                }

                // Restore managed core if active policy has enabled profiles and a bundled core binary is present
                List<ProxyProfile> enabledProfiles = _activePolicy.Profiles.Where(p => p.IsEnabled).ToList();
                CoreEngineKind activeCore = _activePolicy.ActiveCore;
                string coreExeName = activeCore == CoreEngineKind.Xray ? "xray.exe" : "sing-box.exe";
                string? coreExe = enabledProfiles.Count > 0 ? EssentialRuleConventions.FindCoreExecutable(coreExeName) : null;
                if (coreExe != null)
                {
                    try
                    {
                        string generatedJson = GenerateCoreConfig(_activePolicy, enabledProfiles, _coreInternalMixedPort, _coreInternalAuthPassword);
                        string genDir = Path.Combine(_store.DataDirectory, "generated");
                        Directory.CreateDirectory(genDir);
                        string activeConfigName = activeCore == CoreEngineKind.Xray ? "xray.active.json" : "sing-box.active.json";
                        string activeConfigPath = Path.Combine(genDir, activeConfigName);
                        File.WriteAllText(activeConfigPath, generatedJson, new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

                        CliConfigValidationResult cliRes = await _coreManager.ValidateConfigViaCliAsync(
                            activeCore, coreExe, generatedJson, "startup-restore", cancellationToken).ConfigureAwait(false);
                        if (cliRes.IsValid)
                        {
                            await StartCoreWithTrackingAsync(_activePolicy, activeCore, coreExe, activeConfigPath, "startup-restore", "Auto-restored managed", cancellationToken).ConfigureAwait(false);
                            _coreNeedsRestart = false;
                        }
                        else
                        {
                            _coreManager.Stop();
                            _coreNeedsRestart = true;
                            _diagnostics.Record("Warning", "PolicyCoordinator", "startup-restore",
                                SecretSanitizer.Sanitize($"Skipped core auto-restore due to CLI check failure: {cliRes.SanitizedOutput}"));
                        }
                    }
                    catch (Exception ex)
                    {
                        _coreManager.Stop();
                        _coreNeedsRestart = true;
                        _diagnostics.Record("Warning", "PolicyCoordinator", "startup-restore",
                            SecretSanitizer.Sanitize($"Managed core auto-restore warning: {ex.Message}"));
                    }
                }

                PolicyChanged?.Invoke();
            }

            return GetStateEnvelope();
        }
        finally
        {
            _gate.Release();
        }
    }

    public int? GetActiveCoreSocksPort() => _coreManager.IsRunning ? _activeCoreSocksPort : null;
    public string? GetActiveCoreAuthPassword() => _coreManager.IsRunning ? _coreInternalAuthPassword : null;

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

        DateTimeOffset effectiveNow = DateTimeOffset.Now;

        // DNS proxy operates without per-app attribution, so only explicit Global Block / Global BlockOverlay
        // rules that apply to outbound traffic should synthesize NXDOMAIN; app-scoped or Inbound-only rules
        // still need outbound DNS resolution to succeed.
        foreach (BlockOverlayEntry overlay in _activePolicy.BlockOverlays)
        {
            if (overlay.ExpiresAtUtc.HasValue && effectiveNow >= overlay.ExpiresAtUtc.Value) continue;
            if (overlay.Direction != TrafficDirection.Inbound &&
                overlay.ScopeKind == RuleScopeKind.Global &&
                DestinationMatcher.Matches(overlay.MatchKind, overlay.DestinationPattern, domain))
            {
                return RouteAction.Block;
            }
        }

        foreach (PolicyRule rule in _activePolicy.Rules)
        {
            if (PolicyRuleSchedule.IsActiveAt(rule, effectiveNow) &&
                rule.Direction != TrafficDirection.Inbound &&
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
            RuleApplicationMode = _ruleApplicationMode,
            LocalProxyPort = _localProxyPort,
            AutoRestoredOnStartup = _autoRestoredOnStartup,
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
            DateTimeOffset effectiveNow = DateTimeOffset.Now;
            PolicyChangeClassification diff = PolicyEvaluator.ClassifyChanges(_activePolicy, proposed, effectiveNow);

            // 1. Reconcile immediate BlockOverlays: add newly added/changed Block rules, AND remove overlays whose Block rule was deleted/disabled/scheduled/expired/changed to non-Block!
            var proposedBlockOverlayIds = new HashSet<string>(
                proposed.Rules
                    .Where(r => PolicyEvaluator.IsEligibleForBlockOverlay(r, effectiveNow))
                    .Select(r => $"overlay-{r.RuleId}"),
                StringComparer.OrdinalIgnoreCase);

            List<BlockOverlayEntry> reconciledOverlays = _activePolicy.BlockOverlays
                .Where(o => proposedBlockOverlayIds.Contains(o.OverlayId)
                    && (!o.ExpiresAtUtc.HasValue || effectiveNow < o.ExpiresAtUtc.Value))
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

                List<FirewallRuleEntryDto> overlayDtos = CompileBlockOverlays(_activePolicy);
                try
                {
                    IpcResponse fwResp = await _firewallClient.SendAsync(
                        IpcCommands.FirewallApplyBlockOverlay,
                        overlayDtos,
                        correlationId: correlationId,
                        connectTimeout: TimeSpan.FromMilliseconds(500),
                        requestTimeout: TimeSpan.FromSeconds(2),
                        cancellationToken: cancellationToken).ConfigureAwait(false);

                    string overlayMsg = $"BlockOverlay reconciled ({overlayDtos.Count} rules): success={fwResp.Success}";
                    _diagnostics.Record(fwResp.Success ? "Info" : "Warning", "PolicyCoordinator", correlationId, overlayMsg);
                    LogFirewallAudit(fwResp.Success ? "Info" : "Warning", "ApplyBlockOverlay", $"{overlayMsg} corr={correlationId}");
                }
                catch (Exception ex)
                {
                    string safeMsg = SecretSanitizer.Sanitize($"BlockOverlay applied locally; firewall sync skipped: {ex.Message}");
                    _diagnostics.Record("Warning", "PolicyCoordinator", correlationId, safeMsg);
                    LogFirewallAudit("Warning", "ApplyBlockOverlay", safeMsg);
                }

                PolicyChanged?.Invoke();
            }

            // 2. Apply mode: honor proposed.RuleApplicationMode so switching PendingRestart <-> ImmediateV350 works in both directions
            RuleApplicationMode effectiveApplyMode = proposed.RuleApplicationMode;
            _ruleApplicationMode = effectiveApplyMode;
            _localProxyPort = NormalizePort(proposed.LocalProxyPort, _localProxyPort);

            if (effectiveApplyMode == RuleApplicationMode.ImmediateV350)
            {
                long nextGen = diff.RequiresTunnelRestart || _isInitialSetupRequired
                    ? _activePolicy.Generation + 1
                    : _activePolicy.Generation;
                PolicyDocument promoted = proposed with
                {
                    Generation = nextGen,
                    RuleApplicationMode = RuleApplicationMode.ImmediateV350,
                    LocalProxyPort = _localProxyPort,
                    BlockOverlays = Array.Empty<BlockOverlayEntry>()
                };

                _activePolicy = promoted;
                _draftPolicy = promoted;
                _isInitialSetupRequired = false;
                _hasPendingRestart = false;
                _pendingRestartReasons.Clear();
                _status = PolicyGenerationStatus.Active;
                _store.SaveEffective(_activePolicy);
                _store.SaveDraft(_draftPolicy);

                string? coreError = null;
                if (diff.RequiresTunnelRestart || _isInitialSetupRequired || !_coreManager.IsRunning)
                {
                    List<ProxyProfile> enabledProfiles = promoted.Profiles.Where(p => p.IsEnabled).ToList();
                    CoreEngineKind activeCore = promoted.ActiveCore;
                    string coreExeName = activeCore == CoreEngineKind.Xray ? "xray.exe" : "sing-box.exe";
                    string? coreExe = CoreExecutableOverrideForTest
                        ?? (enabledProfiles.Count > 0 ? EssentialRuleConventions.FindCoreExecutable(coreExeName) : null);
                    if (coreExe != null)
                    {
                        try
                        {
                            string generatedJson = GenerateCoreConfig(promoted, enabledProfiles, _coreInternalMixedPort, _coreInternalAuthPassword);
                            string genDir = Path.Combine(_store.DataDirectory, "generated");
                            Directory.CreateDirectory(genDir);
                            string activeConfigName = activeCore == CoreEngineKind.Xray ? "xray.active.json" : "sing-box.active.json";
                            string activeConfigPath = Path.Combine(genDir, activeConfigName);
                            File.WriteAllText(activeConfigPath, generatedJson, new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

                            CliConfigValidationResult cliRes = SkipCoreCliValidationForTest
                                ? new CliConfigValidationResult(true, 0, string.Empty)
                                : await _coreManager.ValidateConfigViaCliAsync(
                                    activeCore, coreExe, generatedJson, correlationId, cancellationToken).ConfigureAwait(false);
                            if (cliRes.IsValid)
                            {
                                await StartCoreWithTrackingAsync(promoted, activeCore, coreExe, activeConfigPath, correlationId, "ImmediateV350 restarted managed", cancellationToken).ConfigureAwait(false);
                                _coreNeedsRestart = false;
                                _lastError = null;
                            }
                            else
                            {
                                _coreManager.Stop();
                                _coreNeedsRestart = true;
                                coreError = SecretSanitizer.Sanitize($"ImmediateV350 core validation failed: {cliRes.SanitizedOutput}");
                                _lastError = coreError;
                                _diagnostics.Record("Warning", "PolicyCoordinator", correlationId, coreError);
                            }
                        }
                        catch (Exception ex)
                        {
                            _coreManager.Stop();
                            _coreNeedsRestart = true;
                            coreError = SecretSanitizer.Sanitize($"ImmediateV350 core restart failed: {ex.Message}");
                            _lastError = coreError;
                            _diagnostics.Record("Warning", "PolicyCoordinator", correlationId, coreError);
                        }
                    }
                    else
                    {
                        _coreManager.Stop();
                        _coreNeedsRestart = false;
                    }
                }

                try
                {
                    FirewallPlanDto fwPlan = CompileFirewallPlan(_activePolicy, simulateFailure: false, coreInternalMixedPort: _coreInternalMixedPort);
                    IpcResponse fwResp = await _firewallClient.SendAsync(
                        IpcCommands.FirewallApplyPlan,
                        fwPlan,
                        correlationId: correlationId,
                        connectTimeout: TimeSpan.FromMilliseconds(500),
                        requestTimeout: TimeSpan.FromSeconds(2),
                        cancellationToken: cancellationToken).ConfigureAwait(false);
                    if (!fwResp.Success)
                    {
                        string fwErr = SecretSanitizer.Sanitize($"ImmediateV350 firewall sync returned error: {fwResp.ErrorMessage ?? fwResp.ErrorCode.ToString()}");
                        _lastError = coreError != null ? $"{coreError}; {fwErr}" : fwErr;
                        _diagnostics.Record("Warning", "PolicyCoordinator", correlationId, fwErr);
                        LogFirewallAudit("Warning", "ApplyPlan", $"ImmediateV350 ApplyPlan gen={_activePolicy.Generation} mode={_activePolicy.ProtectionMode} failed: {fwErr}");
                    }
                    else
                    {
                        _lastError = coreError;
                        LogFirewallAudit("Info", "ApplyPlan", $"ImmediateV350 ApplyPlan gen={_activePolicy.Generation} mode={_activePolicy.ProtectionMode} rules={fwPlan.Rules.Count} overlays={fwPlan.BlockOverlayRules.Count} success=True");
                    }
                }
                catch (Exception ex)
                {
                    string fwErr = SecretSanitizer.Sanitize($"ImmediateV350 applied locally; firewall sync failed: {ex.Message}");
                    _lastError = fwErr;
                    _diagnostics.Record("Warning", "PolicyCoordinator", correlationId, fwErr);
                    LogFirewallAudit("Warning", "ApplyPlan", fwErr);
                }

                PolicyChanged?.Invoke();
                return GetStateEnvelope();
            }

            // PendingRestart mode (ADR 0002 default): Direct/Proxy/Transport/Delete changes wait for tunnel restart
            _draftPolicy = proposed with
            {
                RuleApplicationMode = RuleApplicationMode.PendingRestart,
                LocalProxyPort = _localProxyPort,
                BlockOverlays = _activePolicy.BlockOverlays
            };
            _store.SaveDraft(_draftPolicy);

            if (diff.RequiresTunnelRestart || _isInitialSetupRequired)
            {
                _hasPendingRestart = true;
                if (_isInitialSetupRequired || HasCoreOrTunnelDiff(_activePolicy, proposed))
                {
                    _coreNeedsRestart = true;
                }
                _pendingRestartReasons = diff.PendingRestartReasons.Count > 0
                    ? diff.PendingRestartReasons.ToList()
                    : new List<string> { "Initial protection activation or routing update requires tunnel restart." };
                _status = PolicyGenerationStatus.PendingRestart;
            }
            else
            {
                _hasPendingRestart = _coreNeedsRestart;
                if (!_hasPendingRestart)
                {
                    _pendingRestartReasons.Clear();
                    _status = PolicyGenerationStatus.Active;
                }
                else
                {
                    _status = PolicyGenerationStatus.PendingRestart;
                }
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

            // Step 2: Compile staged multi-outbound core config for the active core (sing-box or Xray) to verify validity
            List<ProxyProfile> enabledProfiles = candidate.Profiles.Where(p => p.IsEnabled).ToList();
            CoreEngineKind activeCore = candidate.ActiveCore;
            string coreExeName = activeCore == CoreEngineKind.Xray ? "xray.exe" : "sing-box.exe";
            string? stagedConfigPath = null;
            string? coreExe = null;
            if (enabledProfiles.Count > 0)
            {
                try
                {
                    string generatedJson = GenerateCoreConfig(candidate, enabledProfiles, _coreInternalMixedPort, _coreInternalAuthPassword);
                    string genDir = Path.Combine(_store.DataDirectory, "generated");
                    Directory.CreateDirectory(genDir);
                    string stagingConfigName = activeCore == CoreEngineKind.Xray ? "xray.staging.json" : "sing-box.staging.json";
                    stagedConfigPath = Path.Combine(genDir, stagingConfigName);
                    File.WriteAllText(stagedConfigPath, generatedJson, new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

                    // If core binary exists in sibling cores\ folder, run real CLI config validation before activation
                    coreExe = CoreExecutableOverrideForTest ?? EssentialRuleConventions.FindCoreExecutable(coreExeName);
                    if (coreExe != null)
                    {
                        CliConfigValidationResult cliRes = SkipCoreCliValidationForTest
                            ? new CliConfigValidationResult(true, 0, string.Empty)
                            : await _coreManager.ValidateConfigViaCliAsync(
                                activeCore, coreExe, generatedJson, correlationId, cancellationToken).ConfigureAwait(false);
                        if (!cliRes.IsValid)
                        {
                            throw new InvalidOperationException($"{activeCore} check failed (exit {cliRes.ExitCode}): {cliRes.SanitizedOutput}");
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
            string? resolvedCoreExe = coreExe ?? EssentialRuleConventions.FindCoreExecutable(coreExeName);
            FirewallPlanDto fwPlan = CompileFirewallPlan(
                candidate,
                simulateFirewallFailure,
                resolvedCoreExe,
                coreInternalMixedPort: _coreInternalMixedPort);

            IpcResponse fwResp = await _firewallClient.SendAsync(
                IpcCommands.FirewallApplyPlan,
                fwPlan,
                correlationId: correlationId,
                connectTimeout: TimeSpan.FromSeconds(2),
                requestTimeout: TimeSpan.FromSeconds(10),
                cancellationToken: cancellationToken).ConfigureAwait(false);

            bool fwOffline = !simulateFirewallFailure && (fwResp.ErrorCode == IpcErrorCode.DependencyUnavailable || fwResp.ErrorCode == IpcErrorCode.Timeout);
            if (!fwResp.Success)
            {
                // Roll back routing to previous active generation while PRESERVING BlockOverlay!
                string err = fwOffline
                    ? SecretSanitizer.Sanitize($"Firewall service is unavailable ({fwResp.ErrorCode}); policy apply rolled back to gen {prevGen}, Block overlay preserved: {fwResp.ErrorMessage ?? fwResp.ErrorCode.ToString()}")
                    : SecretSanitizer.Sanitize($"Firewall apply failed (rolled back to gen {prevGen}, Block overlay preserved): {fwResp.ErrorMessage ?? fwResp.ErrorCode.ToString()}");
                _lastError = err;
                _status = PolicyGenerationStatus.RolledBack;
                _diagnostics.Record("Warning", "PolicyCoordinator", correlationId, err);
                LogFirewallAudit("Warning", "ApplyPlan", $"ApplyPlan gen={targetGen} mode={candidate.ProtectionMode} failed: {err}");

                _store.WriteJournal(new RecoveryJournalEntry(
                    DateTimeOffset.UtcNow, correlationId, "RolledBack", prevGen, targetGen, _activePolicy.BlockOverlays.Count, err));

                return (false, fwOffline ? fwResp.ErrorCode : IpcErrorCode.ApplyFailedRolledBack, err, GetStateEnvelope());
            }

            string applyMsg = $"Applying gen={targetGen} ProtectionMode={candidate.ProtectionMode} ListMode={candidate.ListMode} Transport={candidate.GlobalTransportMode} Core={activeCore} Apps={candidate.Apps.Count} Rules={candidate.Rules.Count} Overlays={fwPlan.BlockOverlayRules.Count} FwSuccess={fwResp.Success} FwError={fwResp.ErrorCode}";
            _diagnostics.Record("Info", "PolicyCoordinator", correlationId, applyMsg);
            LogFirewallAudit("Info", "ApplyPlan", applyMsg);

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

            // Step 4: Guaranteed stop of previous core (releasing TUN and ports) before starting selected core
            _coreManager.Stop();
            if (coreExe != null && stagedConfigPath != null)
            {
                string activeConfigName = activeCore == CoreEngineKind.Xray ? "xray.active.json" : "sing-box.active.json";
                string activeConfigPath = Path.Combine(Path.GetDirectoryName(stagedConfigPath)!, activeConfigName);
                File.Copy(stagedConfigPath, activeConfigPath, overwrite: true);
                try
                {
                    await StartCoreWithTrackingAsync(candidate, activeCore, coreExe, activeConfigPath, correlationId, "Managed", cancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    _coreManager.Stop();
                    _coreNeedsRestart = true;
                    string err = SecretSanitizer.Sanitize($"Managed {activeCore} core failed to start (fail-closed): {ex.Message}");
                    try
                    {
                        string rollbackCoreExeName = _activePolicy.ActiveCore == CoreEngineKind.Xray ? "xray.exe" : "sing-box.exe";
                        string? rollbackCoreExe = CoreExecutableOverrideForTest ?? EssentialRuleConventions.FindCoreExecutable(rollbackCoreExeName);
                        FirewallPlanDto rollbackPlan = CompileFirewallPlan(
                            _activePolicy,
                            simulateFailure: false,
                            rollbackCoreExe,
                            coreInternalMixedPort: _coreInternalMixedPort);
                        IpcResponse rollbackResp = await _firewallClient.SendAsync(
                            IpcCommands.FirewallApplyPlan,
                            rollbackPlan,
                            correlationId: correlationId,
                            connectTimeout: TimeSpan.FromSeconds(2),
                            requestTimeout: TimeSpan.FromSeconds(5),
                            cancellationToken: CancellationToken.None).ConfigureAwait(false);
                        if (!rollbackResp.Success)
                        {
                            err = SecretSanitizer.Sanitize($"{err}; WFP rollback warning: {rollbackResp.ErrorMessage ?? rollbackResp.ErrorCode.ToString()}");
                        }
                        else
                        {
                            LogFirewallAudit("Warning", "RollbackPlan", $"WFP rolled back to gen={prevGen} mode={_activePolicy.ProtectionMode} after core start failure.");
                        }
                    }
                    catch (Exception rollbackEx)
                    {
                        err = SecretSanitizer.Sanitize($"{err}; WFP rollback error: {rollbackEx.Message}");
                    }
                    _lastError = err;
                    _status = PolicyGenerationStatus.RolledBack;
                    _diagnostics.Record("Error", "PolicyCoordinator", correlationId, err);
                    _store.WriteJournal(new RecoveryJournalEntry(
                        DateTimeOffset.UtcNow, correlationId, "RolledBack", prevGen, targetGen, _activePolicy.BlockOverlays.Count, err));
                    return (false, IpcErrorCode.ApplyFailedRolledBack, err, GetStateEnvelope());
                }
            }

            // Step 5: Promote generation to Active, clear PendingRestart, persist effective snapshot
            _activePolicy = candidate;
            _draftPolicy = candidate;
            _isInitialSetupRequired = false;
            _hasPendingRestart = false;
            _coreNeedsRestart = false;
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

    /// <summary>
    /// Applies only the Windows WFP FirewallPlan without stopping or restarting the proxy core.
    /// Used for 1-click monitor rules and Allow Essentials so active proxy sessions are not disrupted.
    /// </summary>
    public async Task<(bool Success, IpcErrorCode ErrorCode, string? ErrorMessage, PolicyStateEnvelopeDto State)> ApplyFirewallOnlyAsync(
        string correlationId,
        bool simulateFirewallFailure = false,
        CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            long prevGen = _activePolicy.Generation;
            long targetGen = prevGen + 1;

            List<PolicyRule> draftFirewallRules = _draftPolicy.Rules
                .Where(r => IsFirewallScopedRuleId(r.RuleId))
                .ToList();
            var promotedOverlayIds = new HashSet<string>(
                draftFirewallRules
                    .Where(r => r.IsEnabled && r.Decision.Action == RouteAction.Block)
                    .Select(r => $"overlay-{r.RuleId}"),
                StringComparer.OrdinalIgnoreCase);

            List<PolicyRule> mergedRules = _activePolicy.Rules
                .Where(r => !IsFirewallScopedRuleId(r.RuleId))
                .Concat(draftFirewallRules)
                .ToList();

            List<BlockOverlayEntry> remainingOverlays = _activePolicy.BlockOverlays
                .Where(o => !promotedOverlayIds.Contains(o.OverlayId))
                .ToList();

            PolicyDocument candidate = _activePolicy with
            {
                Generation = targetGen,
                ProtectionMode = _draftPolicy.ProtectionMode,
                EnabledSystemExceptions = _draftPolicy.EnabledSystemExceptions,
                Rules = mergedRules,
                BlockOverlays = remainingOverlays
            };

            _store.WriteJournal(new RecoveryJournalEntry(
                DateTimeOffset.UtcNow,
                correlationId,
                "Applying",
                prevGen,
                targetGen,
                candidate.BlockOverlays.Count,
                "Starting transactional firewall-only apply."));

            CoreEngineKind activeCore = candidate.ActiveCore;
            string coreExeName = activeCore == CoreEngineKind.Xray ? "xray.exe" : "sing-box.exe";
            string? resolvedCoreExe = EssentialRuleConventions.FindCoreExecutable(coreExeName);
            FirewallPlanDto fwPlan = CompileFirewallPlan(
                candidate,
                simulateFirewallFailure,
                resolvedCoreExe,
                coreInternalMixedPort: _coreInternalMixedPort);

            IpcResponse fwResp = await _firewallClient.SendAsync(
                IpcCommands.FirewallApplyPlan,
                fwPlan,
                correlationId: correlationId,
                connectTimeout: TimeSpan.FromSeconds(2),
                requestTimeout: TimeSpan.FromSeconds(10),
                cancellationToken: cancellationToken).ConfigureAwait(false);

            bool fwOffline = !simulateFirewallFailure && (fwResp.ErrorCode == IpcErrorCode.DependencyUnavailable || fwResp.ErrorCode == IpcErrorCode.Timeout);
            if (!fwResp.Success)
            {
                IpcErrorCode resultCode = fwOffline || fwResp.ErrorCode == IpcErrorCode.Unauthorized
                    ? fwResp.ErrorCode
                    : IpcErrorCode.ApplyFailedRolledBack;
                string err = SecretSanitizer.Sanitize(fwOffline
                    ? $"Firewall.Service is unavailable ({fwResp.ErrorCode}; rolled back to gen {prevGen}, Block overlay preserved): {fwResp.ErrorMessage ?? "service offline"}"
                    : $"Firewall apply failed (rolled back to gen {prevGen}, Block overlay preserved): {fwResp.ErrorMessage ?? fwResp.ErrorCode.ToString()}");
                _lastError = err;
                _status = PolicyGenerationStatus.RolledBack;
                _diagnostics.Record("Warning", "PolicyCoordinator", correlationId, err);
                LogFirewallAudit("Warning", "ApplyPlan", $"ApplyPlan (firewall-only) gen={targetGen} mode={candidate.ProtectionMode} failed: {err}");

                _store.WriteJournal(new RecoveryJournalEntry(
                    DateTimeOffset.UtcNow, correlationId, "RolledBack", prevGen, targetGen, _activePolicy.BlockOverlays.Count, err));

                return (false, resultCode, err, GetStateEnvelope());
            }

            string fwOnlyMsg = $"Applying firewall-only gen={targetGen} ProtectionMode={candidate.ProtectionMode} Apps={candidate.Apps.Count} Rules={candidate.Rules.Count} Overlays={fwPlan.BlockOverlayRules.Count} FwSuccess={fwResp.Success} FwError={fwResp.ErrorCode}";
            _diagnostics.Record("Info", "PolicyCoordinator", correlationId, fwOnlyMsg);
            LogFirewallAudit("Info", "ApplyPlan", fwOnlyMsg);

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

            _activePolicy = candidate;
            PolicyChangeClassification remainingDiff = PolicyEvaluator.ClassifyChanges(candidate, _draftPolicy);
            if (_isInitialSetupRequired && candidate.Profiles.Any(p => p.IsEnabled) && !_coreManager.IsRunning)
            {
                _coreNeedsRestart = true;
            }
            _isInitialSetupRequired = false;
            _lastError = null;

            bool stillPending = remainingDiff.RequiresTunnelRestart || _coreNeedsRestart;
            if (stillPending)
            {
                _hasPendingRestart = true;
                _pendingRestartReasons = remainingDiff.PendingRestartReasons.Count > 0
                    ? remainingDiff.PendingRestartReasons.ToList()
                    : (_pendingRestartReasons.Count > 0
                        ? _pendingRestartReasons
                        : new List<string> { "Core tunnel restart is still required." });
                _status = PolicyGenerationStatus.PendingRestart;
            }
            else
            {
                _hasPendingRestart = false;
                _pendingRestartReasons.Clear();
                _status = PolicyGenerationStatus.Active;
            }

            // Always preserve _draftPolicy rules/settings (e.g. staged non-firewall Block rules) until ApplyAndRestartAsync
            _draftPolicy = _draftPolicy with
            {
                Generation = targetGen,
                BlockOverlays = candidate.BlockOverlays
            };

            _store.SaveEffective(_activePolicy);
            _store.SaveDraft(_draftPolicy);
            _store.WriteJournal(new RecoveryJournalEntry(
                DateTimeOffset.UtcNow, correlationId, "Committed", prevGen, targetGen, _activePolicy.BlockOverlays.Count, "Generation active (firewall-only)."));

            PolicyChanged?.Invoke();
            _diagnostics.Record("Info", "PolicyCoordinator", correlationId, $"Policy generation {targetGen} is now Active (firewall-only).");
            return (true, IpcErrorCode.None, null, GetStateEnvelope());
        }
        finally
        {
            _gate.Release();
        }
    }

    private static bool IsFirewallScopedRuleId(string? ruleId) =>
        !string.IsNullOrWhiteSpace(ruleId)
        && (ruleId.StartsWith("fw-", StringComparison.OrdinalIgnoreCase)
            || ruleId.StartsWith("monitor-", StringComparison.OrdinalIgnoreCase)
            || EssentialRuleConventions.IsEssentialRuleId(ruleId));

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
        try
        {
            SubscriptionFetchResult fetched = await SubscriptionFetcher.FetchAsync(url, httpHandler, cancellationToken: cancellationToken).ConfigureAwait(false);
            if (!fetched.Success || string.IsNullOrWhiteSpace(fetched.Payload))
            {
                string safeFetchError = SecretSanitizer.Sanitize(fetched.SanitizedError ?? "Subscription fetch failed.", new[] { url });
                _diagnostics.Record("Warning", "PolicyCoordinator", correlationId, safeFetchError);
                return (false, safeFetchError, GetStateEnvelope());
            }

            string subName = !string.IsNullOrWhiteSpace(name)
                ? name.Trim()
                : (!string.IsNullOrWhiteSpace(fetched.ProfileTitle)
                    ? fetched.ProfileTitle!
                    : (Uri.TryCreate(url.Trim(), UriKind.Absolute, out Uri? parsedUri) && !string.IsNullOrWhiteSpace(parsedUri.Host)
                        ? parsedUri.Host
                        : "Subscription"));
            List<SubscriptionSource> subs = (_draftPolicy.Subscriptions ?? Array.Empty<SubscriptionSource>()).ToList();
            SubscriptionSource? existing = subs.FirstOrDefault(s => string.Equals(s.Url, url.Trim(), StringComparison.OrdinalIgnoreCase));
            string subId = existing?.SubscriptionId ?? $"sub-{Guid.NewGuid().ToString("N")[..8]}";

            SubscriptionImportResult importRes = SubscriptionImporter.ApplySubscriptionPayload(_draftPolicy, subId, fetched.Payload!);
            if (!importRes.Success)
            {
                string safeImportError = SecretSanitizer.Sanitize(importRes.Error ?? "Failed to parse subscription servers.", new[] { url });
                _diagnostics.Record("Warning", "PolicyCoordinator", correlationId, safeImportError);
                return (false, safeImportError, GetStateEnvelope());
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
            var previousSubProfileIds = _draftPolicy.Profiles
                .Where(p => string.Equals(p.SubscriptionId, subId, StringComparison.OrdinalIgnoreCase))
                .Select(p => p.ProfileId)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            var nextSubProfileIds = nextPolicy.Profiles
                .Where(p => string.Equals(p.SubscriptionId, subId, StringComparison.OrdinalIgnoreCase))
                .Select(p => p.ProfileId)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            var disappearedIds = previousSubProfileIds.Where(id => !nextSubProfileIds.Contains(id)).ToList();
            if (!string.IsNullOrWhiteSpace(nextPolicy.DefaultProxyProfileId)
                && !nextPolicy.Profiles.Any(p => string.Equals(p.ProfileId, nextPolicy.DefaultProxyProfileId, StringComparison.OrdinalIgnoreCase)))
            {
                disappearedIds.Add(nextPolicy.DefaultProxyProfileId);
            }
            if (disappearedIds.Count > 0)
            {
                nextPolicy = PolicyEvaluator.TransitionReferencingRulesToConflictBlock(nextPolicy, disappearedIds, out _);
            }
            PolicyStateEnvelopeDto state = await SaveDraftAsync(nextPolicy, correlationId, cancellationToken).ConfigureAwait(false);
            _diagnostics.Record("Info", "PolicyCoordinator", correlationId, $"Subscription '{subName}' ({subId}) imported {importRes.ImportedCount} servers.");
            return (true, null, state);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            string safeError = SecretSanitizer.Sanitize($"Failed to process subscription: {ex.Message}", new[] { url });
            _diagnostics.Record("Warning", "PolicyCoordinator", correlationId, safeError);
            return (false, safeError, GetStateEnvelope());
        }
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
            else errors.Add(SecretSanitizer.Sanitize($"{sub.Name}: {err}", new[] { sub.Url }));
        }

        return (updated, errors, GetStateEnvelope());
    }

    public async Task<PolicyStateEnvelopeDto> StopProtectionAsync(bool keepWfpPolicy, bool fullCleanup, string correlationId, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            _lastError = null;
            bool cleanupSucceeded = true;

            if (fullCleanup || !keepWfpPolicy)
            {
                try
                {
                    IpcResponse cleanupResp = await _firewallClient.SendAsync(IpcCommands.FirewallCleanup, correlationId: correlationId, cancellationToken: cancellationToken).ConfigureAwait(false);
                    if (!cleanupResp.Success)
                    {
                        cleanupSucceeded = false;
                        string err = SecretSanitizer.Sanitize($"Failed to remove WFP rules from Firewall Service: {cleanupResp.ErrorMessage ?? cleanupResp.ErrorCode.ToString()}");
                        _lastError = err;
                        _diagnostics.Record("Warning", "PolicyCoordinator", correlationId, err);
                    }
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    cleanupSucceeded = false;
                    string err = SecretSanitizer.Sanitize($"Failed to remove WFP rules from Firewall Service: {ex.Message}");
                    _lastError = err;
                    _diagnostics.Record("Warning", "PolicyCoordinator", correlationId, err);
                }
            }

            if (fullCleanup || keepWfpPolicy || cleanupSucceeded)
            {
                _coreManager.Stop();
            }

            LogFirewallAudit(
                cleanupSucceeded ? "Info" : "Warning",
                "StopProtection",
                $"StopProtection keepWfpPolicy={keepWfpPolicy} fullCleanup={fullCleanup} cleanupSucceeded={cleanupSucceeded}");

            if (fullCleanup)
            {
                _store.ClearAllState();
                _activePolicy = PolicyDocument.CreateEmpty();
                _draftPolicy = _activePolicy;
                _isInitialSetupRequired = true;
                _hasPendingRestart = false;
                _coreNeedsRestart = false;
                _pendingRestartReasons.Clear();
                _status = PolicyGenerationStatus.Active;
                _diagnostics.Record("Info", "PolicyCoordinator", correlationId, "Full cleanup executed.");
            }
            else
            {
                _coreNeedsRestart = true;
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
        IReadOnlyList<SystemExceptionKind>? enabledSystemExceptions = null,
        int? coreInternalMixedPort = null,
        string? proxyControlExePath = null,
        Func<string, System.Net.IPAddress[]>? hostResolver = null,
        DateTimeOffset? now = null)
    {
        DateTimeOffset effectiveNow = now ?? DateTimeOffset.Now;
        var rules = new List<FirewallRuleEntryDto>();
        string activeCoreExeName = policy.ActiveCore == CoreEngineKind.Xray ? "xray.exe" : "sing-box.exe";
        string coreAppPath = !string.IsNullOrWhiteSpace(activeCoreExePath)
            ? activeCoreExePath!
            : (EssentialRuleConventions.FindCoreExecutable(activeCoreExeName) ?? Path.Combine(AppContext.BaseDirectory, "cores", activeCoreExeName));

        // Explicit narrow rules for the ACTIVE core to enabled proxy upstream endpoints ONLY (Section 10.6 — no hidden allow-all!)
        bool hasDomainUpstream = false;
        foreach (ProxyProfile profile in policy.Profiles.Where(p => p.IsEnabled && !string.IsNullOrWhiteSpace(p.Host)))
        {
            string host = profile.Host.Trim();
            if (WfpFilterPlanCompiler.TryParseEndpointOrCidr(host, out _, out byte? parsedPrefix, out ushort? parsedPort))
            {
                string destination = parsedPort.HasValue
                    ? host
                    : (parsedPrefix.HasValue ? $"{host}:{profile.Port}" : FormatCoreUpstreamDestination(host, profile.Port));
                rules.Add(new FirewallRuleEntryDto
                {
                    RuleId = $"core-upstream-{profile.ProfileId}",
                    Action = FirewallRuleAction.Allow,
                    Direction = TrafficDirection.Outbound,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = coreAppPath,
                    DestinationPattern = destination,
                    NetworkZone = FirewallNetworkZone.Internet,
                    IsCoreBootstrapRule = true,
                    Reason = $"Explicit narrow upstream allow for profile '{profile.Name}' (Outbound)"
                });
            }
            else
            {
                hasDomainUpstream = true;
                System.Net.IPAddress[] resolvedIps = ResolveHostAddressesSafe(host, hostResolver);
                if (resolvedIps.Length > 0)
                {
                    for (int i = 0; i < resolvedIps.Length; i++)
                    {
                        string ipDest = FormatCoreUpstreamDestination(resolvedIps[i].ToString(), profile.Port);
                        rules.Add(new FirewallRuleEntryDto
                        {
                            RuleId = i == 0 ? $"core-upstream-{profile.ProfileId}" : $"core-upstream-{profile.ProfileId}-{i}",
                            Action = FirewallRuleAction.Allow,
                            Direction = TrafficDirection.Outbound,
                            ScopeKind = FirewallRuleScopeKind.App,
                            AppPathOrId = coreAppPath,
                            DestinationPattern = ipDest,
                            NetworkZone = FirewallNetworkZone.Internet,
                            IsCoreBootstrapRule = true,
                            Reason = $"Resolved upstream IP allow for profile '{profile.Name}' ({host}, Outbound)"
                        });
                    }
                }
            }
        }

        // Explicit narrow loopback proxy & DNS endpoint rules (replaces TinyWall blanket IS_LOOPBACK bypass)
        int localProxyPort = policy.LocalProxyPort is >= 1 and <= 65535
            ? policy.LocalProxyPort
            : DefaultLocalProxyPort;
        rules.Add(new FirewallRuleEntryDto
        {
            RuleId = "loopback-local-proxy",
            Action = FirewallRuleAction.Allow,
            Direction = TrafficDirection.Outbound,
            ScopeKind = FirewallRuleScopeKind.Global,
            DestinationPattern = $"127.0.0.1:{localProxyPort}",
            NetworkZone = FirewallNetworkZone.Loopback,
            IsLoopbackProxyRule = true,
            Reason = "Local proxy endpoint (app + final destination re-validated by Network Coordinator, Outbound)"
        });
        int localDnsPort = NormalizePort(policy.LocalDnsPort, DefaultLocalDnsPort);
        rules.Add(new FirewallRuleEntryDto
        {
            RuleId = "loopback-local-dns",
            Action = FirewallRuleAction.Allow,
            Direction = TrafficDirection.Outbound,
            ScopeKind = FirewallRuleScopeKind.Global,
            DestinationPattern = $"127.0.0.1:{localDnsPort}",
            NetworkZone = FirewallNetworkZone.Loopback,
            IsLoopbackProxyRule = true,
            Reason = "Local DNS proxy endpoint (Outbound)"
        });

        string? resolvedProxyControlExe = !string.IsNullOrWhiteSpace(proxyControlExePath)
            ? proxyControlExePath
            : Environment.ProcessPath;
        bool preferCurrentRuntimePaths = !string.IsNullOrWhiteSpace(proxyControlExePath)
            || IsProxyControlProcessExecutable(resolvedProxyControlExe);
        bool hasExplicitProxyControlEssential = policy.Rules.Any(r =>
            r.IsEnabled && string.Equals(r.RuleId, EssentialRuleConventions.ProxyControlRuleId, StringComparison.OrdinalIgnoreCase));
        bool hasExplicitActiveCoreEssential = policy.Rules.Any(r =>
            r.IsEnabled
            && EssentialRuleConventions.TryGetCoreTarget(r.RuleId, r.ScopeId, r.ScopeKind == RuleScopeKind.App, out CoreEngineKind ec)
            && ec == policy.ActiveCore);

        if (policy.ProtectionMode == FirewallProtectionMode.Normal)
        {
            if (!hasExplicitProxyControlEssential && !string.IsNullOrWhiteSpace(resolvedProxyControlExe) && Path.IsPathRooted(resolvedProxyControlExe))
            {
                rules.Add(new FirewallRuleEntryDto
                {
                    RuleId = "auto-essential-proxycontrol",
                    Action = FirewallRuleAction.Allow,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = resolvedProxyControlExe,
                    DestinationPattern = "*",
                    NetworkZone = FirewallNetworkZone.Any,
                    Reason = "Auto-essential ProxyControl in Default Deny mode (Both)"
                });
            }

            // If user hasn't added an explicit essential rule for the active core, allow active core outbound only when an enabled upstream uses a domain.
            if (!hasExplicitActiveCoreEssential && hasDomainUpstream && !string.IsNullOrWhiteSpace(coreAppPath) && Path.IsPathRooted(coreAppPath))
            {
                rules.Add(new FirewallRuleEntryDto
                {
                    RuleId = "auto-essential-active-core",
                    Action = FirewallRuleAction.Allow,
                    Direction = TrafficDirection.Outbound,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = coreAppPath,
                    DestinationPattern = "*",
                    NetworkZone = FirewallNetworkZone.Any,
                    Reason = "Auto-essential active core outbound for domain upstream in Default Deny mode (Outbound)"
                });
            }
        }

        if (coreInternalMixedPort is >= 1 and <= 65535)
        {
            var (effectiveSocksPort, effectiveHttpPort) = ResolveEffectiveCorePorts(policy, coreInternalMixedPort.Value);
            var protectedCorePorts = new List<int> { effectiveSocksPort };
            if (policy.ActiveCore == CoreEngineKind.Xray && effectiveHttpPort != effectiveSocksPort)
            {
                protectedCorePorts.Add(effectiveHttpPort);
            }

            foreach (int corePort in protectedCorePorts)
            {
                string portSuffix = corePort == coreInternalMixedPort.Value ? string.Empty : $"-{corePort}";

                // Block all processes from directly reaching the core's internal loopback port (WeightBlockRule > WeightSystemException)
                rules.Add(new FirewallRuleEntryDto
                {
                    RuleId = $"loopback-core-block-v4{portSuffix}",
                    Action = FirewallRuleAction.Block,
                    Direction = TrafficDirection.Outbound,
                    ScopeKind = FirewallRuleScopeKind.Global,
                    DestinationPattern = $"127.0.0.1:{corePort}",
                    NetworkZone = FirewallNetworkZone.Loopback,
                    IsLoopbackProxyRule = true,
                    Reason = "Block third-party access to internal core loopback port (IPv4, Outbound)"
                });
                rules.Add(new FirewallRuleEntryDto
                {
                    RuleId = $"loopback-core-block-v6{portSuffix}",
                    Action = FirewallRuleAction.Block,
                    Direction = TrafficDirection.Outbound,
                    ScopeKind = FirewallRuleScopeKind.Global,
                    DestinationPattern = $"[::1]:{corePort}",
                    NetworkZone = FirewallNetworkZone.Loopback,
                    IsLoopbackProxyRule = true,
                    Reason = "Block third-party access to internal core loopback port (IPv6, Outbound)"
                });

                // Allow ONLY ProxyControl.exe to connect to the core's internal loopback port (WeightCoreLoopbackAllow > WeightBlockRule)
                if (!string.IsNullOrWhiteSpace(resolvedProxyControlExe) && Path.IsPathRooted(resolvedProxyControlExe))
                {
                    rules.Add(new FirewallRuleEntryDto
                    {
                        RuleId = $"loopback-core-mixed{portSuffix}",
                        Action = FirewallRuleAction.Allow,
                        Direction = TrafficDirection.Outbound,
                        ScopeKind = FirewallRuleScopeKind.App,
                        AppPathOrId = resolvedProxyControlExe,
                        DestinationPattern = $"127.0.0.1:{corePort}",
                        NetworkZone = FirewallNetworkZone.Loopback,
                        IsLoopbackProxyRule = true,
                        Reason = "ProxyControl local forwarding to managed core port (IPv4, Outbound)"
                    });
                    rules.Add(new FirewallRuleEntryDto
                    {
                        RuleId = $"loopback-core-mixed-v6{portSuffix}",
                        Action = FirewallRuleAction.Allow,
                        Direction = TrafficDirection.Outbound,
                        ScopeKind = FirewallRuleScopeKind.App,
                        AppPathOrId = resolvedProxyControlExe,
                        DestinationPattern = $"[::1]:{corePort}",
                        NetworkZone = FirewallNetworkZone.Loopback,
                        IsLoopbackProxyRule = true,
                        Reason = "ProxyControl local forwarding to managed core port (IPv6, Outbound)"
                    });
                }
            }
        }

        Dictionary<string, PolicyGroup> groupsById = policy.Groups
            .GroupBy(g => g.GroupId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var evaluator = new PolicyEvaluator(policy, new FixedTimeProvider(effectiveNow));
        var actionContext = new FirewallActionContext(evaluator, policy.ProtectionMode);
        var loserRuleIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var unresolvedConflictRuleIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        IReadOnlyList<PolicyConflict> conflicts = evaluator.Validate().Conflicts;
        foreach (PolicyConflict conflict in conflicts)
        {
            if (!string.Equals(conflict.Code, "DuplicateRuleDifferentDecision", StringComparison.Ordinal)) continue;
            if (!string.IsNullOrWhiteSpace(conflict.ManualWinnerRuleId))
            {
                foreach (string id in conflict.ConflictingRuleIds)
                {
                    if (!string.Equals(id, conflict.ManualWinnerRuleId, StringComparison.OrdinalIgnoreCase))
                    {
                        loserRuleIds.Add(id);
                    }
                }
            }
            else
            {
                foreach (string id in conflict.ConflictingRuleIds)
                {
                    unresolvedConflictRuleIds.Add(id);
                }
            }
        }

        // User policy rules
        foreach (PolicyRule r in policy.Rules.Where(r => PolicyRuleSchedule.IsActiveAt(r, effectiveNow)))
        {
            if (loserRuleIds.Contains(r.RuleId)) continue;

            if (r.ScopeKind == RuleScopeKind.Group)
            {
                if (string.IsNullOrWhiteSpace(r.ScopeId)) continue;
                bool includeMultiParent = r.Decision.Action == RouteAction.Block;
                foreach (AppPolicyEntry app in ExpandGroupApps(r.ScopeId!, policy, includeMultiParent))
                {
                    TransportMode appTransport = evaluator.ResolveEffectiveTransport(app);
                    if (!TryMapDecisionToFirewallAction(
                        r.Decision,
                        appTransport,
                        app.SupportsProxyProtocol,
                        actionContext,
                        isUnresolvedConflict: unresolvedConflictRuleIds.Contains(r.RuleId),
                        out FirewallRuleAction fwAction,
                        out bool isProxyOnlyBypassBlock))
                    {
                        continue;
                    }

                    string appTarget = ResolveRuleAppPath(app.AppId, policy) ?? app.AppId;
                    rules.Add(new FirewallRuleEntryDto
                    {
                        RuleId = $"{r.RuleId}@{app.AppId}",
                        Action = fwAction,
                        Direction = r.Direction,
                        ScopeKind = FirewallRuleScopeKind.App,
                        AppPathOrId = appTarget,
                        DestinationPattern = r.DestinationPattern,
                        NetworkZone = r.Decision.LanOnly ? FirewallNetworkZone.Lan : FirewallNetworkZone.Any,
                        IsProxyOnlyBypassBlock = isProxyOnlyBypassBlock,
                        Reason = $"User group rule {r.RuleId} ({r.Decision.Action}, {r.Direction})"
                    });
                }
                continue;
            }

            TransportMode effectiveTransport = r.ScopeKind == RuleScopeKind.App
                ? evaluator.ResolveEffectiveTransport(r.ScopeId)
                : policy.GlobalTransportMode;
            bool supportsProxy = r.ScopeKind != RuleScopeKind.App || evaluator.AppSupportsProxyProtocol(r.ScopeId);

            if (!TryMapDecisionToFirewallAction(
                r.Decision,
                effectiveTransport,
                supportsProxy,
                actionContext,
                isUnresolvedConflict: unresolvedConflictRuleIds.Contains(r.RuleId),
                out FirewallRuleAction ruleFwAction,
                out bool ruleProxyOnlyBypassBlock))
            {
                continue;
            }

            string? scopeAppPath = r.ScopeKind == RuleScopeKind.App
                ? (ResolveEssentialAppPath(r.RuleId, r.ScopeId, policy.ActiveCore, resolvedProxyControlExe, activeCoreExePath, preferCurrentRuntimePaths)
                    ?? ResolveRuleAppPath(r.ScopeId, policy))
                : r.ScopeId;

            rules.Add(new FirewallRuleEntryDto
            {
                RuleId = r.RuleId,
                Action = ruleFwAction,
                Direction = r.Direction,
                ScopeKind = MapScopeKind(r.ScopeKind),
                AppPathOrId = scopeAppPath,
                DestinationPattern = r.DestinationPattern,
                NetworkZone = r.Decision.LanOnly ? FirewallNetworkZone.Lan : FirewallNetworkZone.Any,
                IsProxyOnlyBypassBlock = ruleProxyOnlyBypassBlock,
                Reason = $"User rule {r.RuleId} ({r.Decision.Action}, {r.Direction})"
            });
        }

        // AppPolicyEntry.DefaultRoute & recursive PolicyGroup.DefaultRoute (Level 5 > Level 7)
        foreach (AppPolicyEntry app in policy.Apps)
        {
            TransportMode appTransport = evaluator.ResolveEffectiveTransport(app);
            string appTarget = ResolveRuleAppPath(app.AppId, policy) ?? app.AppId;

            foreach (var (defaultRoute, direction, reason, ruleId) in FindEffectiveDefaultRoutes(app, groupsById))
            {
                if (!TryMapDecisionToFirewallAction(
                    defaultRoute,
                    appTransport,
                    app.SupportsProxyProtocol,
                    actionContext,
                    isUnresolvedConflict: false,
                    out FirewallRuleAction defaultFwAction,
                    out bool defaultProxyOnlyBypassBlock))
                {
                    continue;
                }

                rules.Add(new FirewallRuleEntryDto
                {
                    RuleId = ruleId,
                    Action = defaultFwAction,
                    Direction = direction,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = appTarget,
                    DestinationPattern = "*",
                    NetworkZone = defaultRoute.LanOnly ? FirewallNetworkZone.Lan : FirewallNetworkZone.Any,
                    IsProxyOnlyBypassBlock = defaultProxyOnlyBypassBlock,
                    Reason = reason
                });
            }
        }

        List<SystemExceptionKind> resolvedExceptions = enabledSystemExceptions != null
            ? new List<SystemExceptionKind>(enabledSystemExceptions)
            : (policy.EnabledSystemExceptions?.Select(MapSystemException).ToList() ?? new List<SystemExceptionKind>());

        if (policy.ProtectionMode == FirewallProtectionMode.Normal)
        {
            if (!resolvedExceptions.Contains(SystemExceptionKind.Dns))
            {
                resolvedExceptions.Add(SystemExceptionKind.Dns);
            }
            if (!resolvedExceptions.Contains(SystemExceptionKind.Dhcp))
            {
                resolvedExceptions.Add(SystemExceptionKind.Dhcp);
            }
        }

        List<string> dnsAllowedAppPaths = CollectDnsAllowedAppPaths(
            policy,
            resolvedProxyControlExe,
            activeCoreExePath,
            preferCurrentRuntimePaths);

        return new FirewallPlanDto
        {
            Generation = policy.Generation,
            PolicyId = policy.PolicyId,
            ProtectionMode = MapProtectionMode(policy.ProtectionMode),
            SimulateFailureForTest = simulateFailure,
            EnabledSystemExceptions = resolvedExceptions,
            SvchostExePath = WfpFilterPlanCompiler.ResolveSystem32SvchostPath(),
            PingExePath = WfpFilterPlanCompiler.ResolveSystem32PingPath(),
            DnsAllowedAppPaths = dnsAllowedAppPaths,
            Rules = rules,
            BlockOverlayRules = CompileBlockOverlays(policy, effectiveNow)
        };
    }

    private static IEnumerable<AppPolicyEntry> ExpandGroupApps(
        string groupId,
        PolicyDocument policy,
        bool includeMultiParentApps)
    {
        if (string.IsNullOrWhiteSpace(groupId)) yield break;

        var descendantIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { groupId.Trim() };
        var queue = new Queue<string>();
        queue.Enqueue(groupId.Trim());

        while (queue.Count > 0)
        {
            string current = queue.Dequeue();
            foreach (PolicyGroup g in policy.Groups)
            {
                if (!string.IsNullOrWhiteSpace(g.ParentGroupId)
                    && string.Equals(g.ParentGroupId.Trim(), current, StringComparison.OrdinalIgnoreCase)
                    && descendantIds.Add(g.GroupId))
                {
                    queue.Enqueue(g.GroupId);
                }
            }
        }

        foreach (AppPolicyEntry app in policy.Apps)
        {
            if (includeMultiParentApps)
            {
                if (app.PoliticalParentGroupIds.Any(descendantIds.Contains))
                {
                    yield return app;
                }
            }
            else if (app.PoliticalParentGroupIds.Count == 1 && descendantIds.Contains(app.PoliticalParentGroupIds[0]))
            {
                yield return app;
            }
        }
    }

    private sealed class FixedTimeProvider(DateTimeOffset localNow) : TimeProvider
    {
        private readonly TimeZoneInfo _tz = TimeZoneInfo.CreateCustomTimeZone("Fixed", localNow.Offset, "Fixed", "Fixed");
        public override DateTimeOffset GetUtcNow() => localNow.ToUniversalTime();
        public override TimeZoneInfo LocalTimeZone => _tz;
    }

    private readonly record struct FirewallActionContext(PolicyEvaluator Evaluator, FirewallProtectionMode ProtectionMode);

    private static bool TryMapDecisionToFirewallAction(
        RouteDecision decision,
        TransportMode effectiveTransport,
        bool supportsProxyProtocol,
        FirewallActionContext context,
        bool isUnresolvedConflict,
        out FirewallRuleAction action,
        out bool isProxyOnlyBypassBlock)
    {
        isProxyOnlyBypassBlock = false;

        if (decision.Action == RouteAction.Block)
        {
            action = FirewallRuleAction.Block;
            return true;
        }

        if (isUnresolvedConflict)
        {
            action = FirewallRuleAction.Block;
            return true;
        }

        if (decision.LanOnly || decision.Action == RouteAction.Direct)
        {
            action = FirewallRuleAction.Allow;
            return true;
        }

        // RouteAction.Proxy (non-LanOnly):
        // 1. Missing/disabled/unpinned proxy profile is Conflict (Block) in policy -> emit explicit Block so lower-priority Group/Global Allows cannot bypass it.
        if (!context.Evaluator.IsProxyDecisionValid(decision))
        {
            action = FirewallRuleAction.Block;
            return true;
        }

        // 2. ProxyOnly mode routes via local proxy (127.0.0.1:LocalProxyPort) -> NEVER open direct Internet bypass in WFP.
        if (effectiveTransport == TransportMode.ProxyOnly)
        {
            if (!supportsProxyProtocol)
            {
                action = FirewallRuleAction.Block;
                return true;
            }

            if (context.ProtectionMode == FirewallProtectionMode.AllowOutgoing)
            {
                action = FirewallRuleAction.Block;
                isProxyOnlyBypassBlock = true;
                return true;
            }

            action = FirewallRuleAction.Block;
            return false;
        }

        action = FirewallRuleAction.Allow;
        return true;
    }

    private static IEnumerable<(RouteDecision Decision, TrafficDirection Direction, string Reason, string RuleId)> FindEffectiveDefaultRoutes(
        AppPolicyEntry app,
        IReadOnlyDictionary<string, PolicyGroup> groupsById)
    {
        if (app.PoliticalParentGroupIds.Count > 1)
        {
            yield break;
        }

        TrafficDirection? remainingDirection = TrafficDirection.Both;
        if (app.DefaultRoute != null)
        {
            yield return (
                app.DefaultRoute,
                app.DefaultRouteDirection,
                $"App default route {app.AppId} ({app.DefaultRoute.Action}, {app.DefaultRouteDirection})",
                $"app-default-{app.AppId}");

            if (app.DefaultRouteDirection == TrafficDirection.Both)
            {
                yield break;
            }

            remainingDirection = app.DefaultRouteDirection == TrafficDirection.Outbound
                ? TrafficDirection.Inbound
                : TrafficDirection.Outbound;
        }

        string? currentGroupId = app.PoliticalParentGroupIds.FirstOrDefault();
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        while (!string.IsNullOrWhiteSpace(currentGroupId) && visited.Add(currentGroupId!))
        {
            if (!groupsById.TryGetValue(currentGroupId!, out PolicyGroup? group))
            {
                break;
            }

            if (group.DefaultRoute != null
                && (group.DefaultRouteDirection == TrafficDirection.Both
                    || remainingDirection == TrafficDirection.Both
                    || group.DefaultRouteDirection == remainingDirection))
            {
                TrafficDirection effectiveDirection = remainingDirection == TrafficDirection.Both
                    ? group.DefaultRouteDirection
                    : remainingDirection!.Value;
                yield return (
                    group.DefaultRoute,
                    effectiveDirection,
                    $"Group default route {group.GroupId} ({group.DefaultRoute.Action}, {effectiveDirection}) for {app.AppId}",
                    $"group-default-{group.GroupId}@{app.AppId}");

                if (effectiveDirection == TrafficDirection.Both || remainingDirection != TrafficDirection.Both)
                {
                    yield break;
                }

                remainingDirection = effectiveDirection == TrafficDirection.Outbound
                    ? TrafficDirection.Inbound
                    : TrafficDirection.Outbound;
            }

            currentGroupId = group.ParentGroupId;
        }
    }

    private static System.Net.IPAddress[] ResolveHostAddressesSafe(string host, Func<string, System.Net.IPAddress[]>? resolver)
    {
        try
        {
            System.Net.IPAddress[] ips = resolver != null
                ? resolver(host)
                : System.Net.Dns.GetHostAddresses(host);
            return ips.Distinct().ToArray();
        }
        catch (Exception ex)
        {
            System.Diagnostics.Trace.WriteLine(SecretSanitizer.Sanitize($"[PolicyCoordinator] DNS resolution failed for '{host}': {ex.Message}"));
            return Array.Empty<System.Net.IPAddress>();
        }
    }

    private static string? ResolveRuleAppPath(string? scopeId, PolicyDocument policy)
    {
        if (string.IsNullOrWhiteSpace(scopeId)) return scopeId;
        string trimmed = scopeId.Trim();
        if (Path.IsPathRooted(trimmed)) return trimmed;

        string targetFileName = trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? trimmed
            : trimmed + ".exe";

        AppPolicyEntry? matchedApp = policy.Apps.FirstOrDefault(a =>
            Path.IsPathRooted(a.AppId) && string.Equals(Path.GetFileName(a.AppId), targetFileName, StringComparison.OrdinalIgnoreCase));
        if (matchedApp != null) return matchedApp.AppId;

        string baseCandidate = Path.Combine(AppContext.BaseDirectory, targetFileName);
        if (File.Exists(baseCandidate)) return baseCandidate;

        string coresCandidate = Path.Combine(AppContext.BaseDirectory, "cores", targetFileName);
        if (File.Exists(coresCandidate)) return coresCandidate;

        string? runningPath = ProcessExecutableLocator.TryFindRunningExecutablePath(
            targetFileName,
            msg => System.Diagnostics.Trace.WriteLine(SecretSanitizer.Sanitize($"[PolicyCoordinator] {msg}")));
        return !string.IsNullOrWhiteSpace(runningPath) ? runningPath : trimmed;
    }

    private static SystemExceptionKind MapSystemException(FirewallSystemException ex) => ex switch
    {
        FirewallSystemException.Dhcp => SystemExceptionKind.Dhcp,
        FirewallSystemException.Dns => SystemExceptionKind.Dns,
        FirewallSystemException.Icmp => SystemExceptionKind.Icmp,
        FirewallSystemException.Ncsi => SystemExceptionKind.Ncsi,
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

    private static List<FirewallRuleEntryDto> CompileBlockOverlays(PolicyDocument policy, DateTimeOffset? now = null)
    {
        DateTimeOffset effectiveNow = now ?? DateTimeOffset.Now;
        var compiled = new List<FirewallRuleEntryDto>();
        foreach (BlockOverlayEntry o in policy.BlockOverlays)
        {
            if (o.ExpiresAtUtc.HasValue && effectiveNow >= o.ExpiresAtUtc.Value) continue;
            if (o.ScopeKind == RuleScopeKind.Group)
            {
                if (string.IsNullOrWhiteSpace(o.ScopeId)) continue;
                foreach (AppPolicyEntry app in ExpandGroupApps(o.ScopeId!, policy, includeMultiParentApps: true))
                {
                    string appTarget = ResolveRuleAppPath(app.AppId, policy) ?? app.AppId;
                    compiled.Add(new FirewallRuleEntryDto
                    {
                        RuleId = $"{o.OverlayId}@{app.AppId}",
                        Action = FirewallRuleAction.Block,
                        Direction = o.Direction,
                        ScopeKind = FirewallRuleScopeKind.App,
                        AppPathOrId = appTarget,
                        DestinationPattern = o.DestinationPattern,
                        NetworkZone = FirewallNetworkZone.Any,
                        IsBlockOverlay = true,
                        Reason = WfpPathAndEndpointHelper.AppendDirectionToReason(o.Reason, o.Direction)
                    });
                }
                continue;
            }

            string? resolvedApp = o.ScopeKind == RuleScopeKind.App
                ? (ResolveRuleAppPath(o.ScopeId, policy) ?? o.ScopeId)
                : o.ScopeId;

            compiled.Add(new FirewallRuleEntryDto
            {
                RuleId = o.OverlayId,
                Action = FirewallRuleAction.Block,
                Direction = o.Direction,
                ScopeKind = MapScopeKind(o.ScopeKind),
                AppPathOrId = resolvedApp,
                DestinationPattern = o.DestinationPattern,
                NetworkZone = FirewallNetworkZone.Any,
                IsBlockOverlay = true,
                Reason = WfpPathAndEndpointHelper.AppendDirectionToReason(o.Reason, o.Direction)
            });
        }
        return compiled;
    }

    internal string? CoreExecutableOverrideForTest { get; set; }
    internal bool SkipCoreCliValidationForTest { get; set; }
    internal Func<CoreEngineKind, string, Task>? CoreStartHookForTest { get; set; }

    private static bool HasCoreOrTunnelDiff(PolicyDocument active, PolicyDocument proposed)
    {
        if (active.GlobalTransportMode != proposed.GlobalTransportMode
            || active.GlobalDefaultRoute != proposed.GlobalDefaultRoute
            || active.ListMode != proposed.ListMode
            || !string.Equals(active.DefaultProxyProfileId, proposed.DefaultProxyProfileId, StringComparison.OrdinalIgnoreCase)
            || active.LocalProxyPort != proposed.LocalProxyPort
            || active.ActiveCore != proposed.ActiveCore
            || active.DisableIpv6Dns != proposed.DisableIpv6Dns
            || !string.Equals(active.BootstrapDnsServer, proposed.BootstrapDnsServer, StringComparison.OrdinalIgnoreCase)
            || active.EnableDoh != proposed.EnableDoh
            || !string.Equals(active.DohEndpoint, proposed.DohEndpoint, StringComparison.OrdinalIgnoreCase)
            || active.EnableLocalDnsProxy != proposed.EnableLocalDnsProxy
            || active.LocalDnsPort != proposed.LocalDnsPort)
        {
            return true;
        }

        // Check if any non-firewall-scoped rule or profile/app/group changed
        var activeNonFwRules = active.Rules.Where(r => !IsFirewallScopedRuleId(r.RuleId)).ToList();
        var proposedNonFwRules = proposed.Rules.Where(r => !IsFirewallScopedRuleId(r.RuleId)).ToList();
        PolicyDocument activeNonFwDoc = active with { Rules = activeNonFwRules, ProtectionMode = proposed.ProtectionMode, EnabledSystemExceptions = proposed.EnabledSystemExceptions };
        PolicyDocument proposedNonFwDoc = proposed with { Rules = proposedNonFwRules };
        return PolicyEvaluator.ClassifyChanges(activeNonFwDoc, proposedNonFwDoc).RequiresTunnelRestart;
    }

    private async Task StartCoreWithTrackingAsync(
        PolicyDocument policy,
        CoreEngineKind activeCore,
        string coreExe,
        string activeConfigPath,
        string correlationId,
        string logPrefix,
        CancellationToken cancellationToken)
    {
        _coreManager.Stop();
        if (CoreStartHookForTest != null)
        {
            await CoreStartHookForTest(activeCore, coreExe).ConfigureAwait(false);
        }
        string? tunName = policy.GlobalTransportMode is TransportMode.TunOnly or TransportMode.Mixed
            ? "ProxyControlNextTUN"
            : null;
        await _coreManager.StartAsync(activeCore, coreExe, activeConfigPath, correlationId, cancellationToken, tunName).ConfigureAwait(false);
        _activeCoreSocksPort = ResolveEffectiveCorePorts(policy, _coreInternalMixedPort).SocksPort;
        _diagnostics.Record("Info", "PolicyCoordinator", correlationId, $"{logPrefix} {activeCore} core on 127.0.0.1:{_activeCoreSocksPort}.");
    }

    private static (int SocksPort, int HttpPort) ResolveEffectiveCorePorts(
        PolicyDocument doc,
        int baseCorePort)
    {
        int localProxyPort = NormalizePort(doc.LocalProxyPort, DefaultLocalProxyPort);
        int localDnsPort = NormalizePort(doc.LocalDnsPort, DefaultLocalDnsPort);
        int desiredHttpPort = baseCorePort >= 65535 ? 10809 : baseCorePort + 1;
        return CorePortResolver.ResolveRuntimePorts(baseCorePort, desiredHttpPort, localProxyPort, localDnsPort);
    }

    private static string GenerateCoreConfig(
        PolicyDocument doc,
        IReadOnlyList<ProxyProfile> enabledProfiles,
        int coreInternalMixedPort = CoreInternalMixedPort,
        string? coreInternalAuthPassword = null)
    {
        string? requestedDefaultId = !string.IsNullOrWhiteSpace(doc.DefaultProxyProfileId)
            ? doc.DefaultProxyProfileId
            : (doc.GlobalDefaultRoute?.Action == RouteAction.Proxy ? doc.GlobalDefaultRoute.ProfileId : null);
        ProxyProfile? defaultProfileObj = !string.IsNullOrWhiteSpace(requestedDefaultId)
            ? enabledProfiles.FirstOrDefault(p => string.Equals(p.ProfileId, requestedDefaultId, StringComparison.OrdinalIgnoreCase))
            : null;
        string? defaultProfileId = defaultProfileObj != null && (string.IsNullOrEmpty(defaultProfileObj.SubscriptionId) || defaultProfileObj.IsPinned)
            ? defaultProfileObj.ProfileId
            : null;
        int localProxyPort = NormalizePort(doc.LocalProxyPort, DefaultLocalProxyPort);
        int localDnsPort = NormalizePort(doc.LocalDnsPort, DefaultLocalDnsPort);
        var (effectiveSocksPort, effectiveHttpPort) = ResolveEffectiveCorePorts(doc, coreInternalMixedPort);
        string bootstrapDns = string.IsNullOrWhiteSpace(doc.BootstrapDnsServer) ? "1.1.1.1" : doc.BootstrapDnsServer.Trim();

        string? proxyControlExe = IsProxyControlProcessExecutable(Environment.ProcessPath)
            ? Environment.ProcessPath
            : doc.Rules.FirstOrDefault(r =>
                r.IsEnabled
                && r.ScopeKind == RuleScopeKind.App
                && string.Equals(r.RuleId, EssentialRuleConventions.ProxyControlRuleId, StringComparison.OrdinalIgnoreCase))?.ScopeId;
        string? singBoxExe = EssentialRuleConventions.FindCoreExecutable("sing-box.exe");
        string? xrayExe = EssentialRuleConventions.FindCoreExecutable("xray.exe");
        IReadOnlyList<string> bypassProcesses = CoreBypassProcessHelper.BuildCoreBypassProcesses(proxyControlExe, singBoxExe, xrayExe);

        if (doc.ActiveCore == CoreEngineKind.Xray)
        {
            var xrayOptions = new XrayRuntimeOptions(
                TransportMode: doc.GlobalTransportMode,
                LocalSocksPort: effectiveSocksPort,
                LocalHttpPort: effectiveHttpPort,
                InternalAuthPassword: coreInternalAuthPassword,
                Ipv4OnlyDns: doc.DisableIpv6Dns,
                CoreBypassProcessNames: bypassProcesses,
                LocalProxyPort: localProxyPort);
            return XrayConfigGenerator.GenerateMultiProfileTransportConfig(
                enabledProfiles,
                xrayOptions,
                doc,
                defaultProfileId);
        }

        var sbOptions = new SingBoxRuntimeOptions(
            TransportMode: doc.GlobalTransportMode,
            LocalMixedPort: effectiveSocksPort,
            Ipv4OnlyDns: doc.DisableIpv6Dns,
            BootstrapDnsServer: bootstrapDns,
            CoreBypassProcessNames: bypassProcesses,
            InternalAuthPassword: coreInternalAuthPassword,
            EnableLocalDnsProxy: doc.EnableLocalDnsProxy,
            LocalDnsPort: localDnsPort,
            EnableDoh: doc.EnableDoh,
            DohEndpoint: doc.DohEndpoint,
            LocalProxyPort: localProxyPort);
        return SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(
            enabledProfiles,
            sbOptions,
            doc,
            defaultProfileId);
    }

    private static List<string> CollectDnsAllowedAppPaths(
        PolicyDocument policy,
        string? resolvedProxyControlExe,
        string? activeCoreExePath,
        bool preferCurrentRuntimePaths)
    {
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void TryAdd(string? candidate)
        {
            if (!string.IsNullOrWhiteSpace(candidate) && Path.IsPathRooted(candidate) && seen.Add(candidate!.Trim()))
            {
                result.Add(candidate.Trim());
            }
        }

        string? explicitProxyControlRule = policy.Rules
            .FirstOrDefault(r => r.IsEnabled && string.Equals(r.RuleId, EssentialRuleConventions.ProxyControlRuleId, StringComparison.OrdinalIgnoreCase))
            ?.ScopeId;
        TryAdd(ResolveEssentialAppPath(
            EssentialRuleConventions.ProxyControlRuleId,
            explicitProxyControlRule,
            policy.ActiveCore,
            resolvedProxyControlExe,
            activeCoreExePath,
            preferCurrentRuntimePaths));
        TryAdd(resolvedProxyControlExe);

        foreach (CoreEngineKind core in new[] { CoreEngineKind.SingBox, CoreEngineKind.Xray })
        {
            string coreRuleId = EssentialRuleConventions.GetCoreRuleId(core);
            string? explicitCoreScope = policy.Rules
                .FirstOrDefault(r => r.IsEnabled
                    && EssentialRuleConventions.TryGetCoreTarget(r.RuleId, r.ScopeId, r.ScopeKind == RuleScopeKind.App, out CoreEngineKind target)
                    && target == core)
                ?.ScopeId;

            // Inactive core must only receive DNS exceptions if explicitly permitted in policy rules (e.g. Allow Essentials).
            if (core != policy.ActiveCore && string.IsNullOrWhiteSpace(explicitCoreScope))
            {
                continue;
            }

            string? resolved = ResolveEssentialAppPath(
                coreRuleId,
                explicitCoreScope,
                policy.ActiveCore,
                resolvedProxyControlExe,
                activeCoreExePath,
                preferCurrentRuntimePaths);
            TryAdd(resolved);
        }

        return result;
    }

    private static bool IsProxyControlProcessExecutable(string? exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath)) return false;
        string fileNameNoExt = Path.GetFileNameWithoutExtension(exePath);
        return string.Equals(fileNameNoExt, "ProxyControl", StringComparison.OrdinalIgnoreCase);
    }

    private static string? ResolveEssentialAppPath(
        string ruleId,
        string? ruleScopeId,
        CoreEngineKind activeCore,
        string? resolvedProxyControlExe,
        string? activeCoreExePath,
        bool preferCurrentRuntimePaths = false)
    {
        if (string.Equals(ruleId, EssentialRuleConventions.ProxyControlRuleId, StringComparison.OrdinalIgnoreCase))
        {
            if (!string.IsNullOrWhiteSpace(resolvedProxyControlExe)
                && Path.IsPathRooted(resolvedProxyControlExe)
                && (preferCurrentRuntimePaths || string.IsNullOrWhiteSpace(ruleScopeId) || !File.Exists(ruleScopeId)))
            {
                return resolvedProxyControlExe;
            }
            if (!string.IsNullOrWhiteSpace(ruleScopeId) && Path.IsPathRooted(ruleScopeId) && File.Exists(ruleScopeId))
            {
                return ruleScopeId;
            }
            if (!string.IsNullOrWhiteSpace(resolvedProxyControlExe) && Path.IsPathRooted(resolvedProxyControlExe))
            {
                return resolvedProxyControlExe;
            }
            return !string.IsNullOrWhiteSpace(ruleScopeId) && Path.IsPathRooted(ruleScopeId) ? ruleScopeId : null;
        }

        if (!EssentialRuleConventions.TryGetCoreTarget(ruleId, ruleScopeId, isAppScope: true, out CoreEngineKind targetCore))
        {
            return null;
        }

        string expectedExeName = EssentialRuleConventions.GetCoreExecutableName(targetCore);

        string? ResolveFromCurrentRuntime()
        {
            if (targetCore == activeCore
                && !string.IsNullOrWhiteSpace(activeCoreExePath)
                && Path.IsPathRooted(activeCoreExePath)
                && string.Equals(Path.GetFileName(activeCoreExePath), expectedExeName, StringComparison.OrdinalIgnoreCase))
            {
                return activeCoreExePath;
            }

            return FindSiblingCoreExecutable(activeCoreExePath, expectedExeName)
                ?? FindSiblingCoreExecutable(resolvedProxyControlExe, expectedExeName);
        }

        if (preferCurrentRuntimePaths)
        {
            string? runtimePath = ResolveFromCurrentRuntime();
            if (runtimePath != null)
            {
                return runtimePath;
            }
        }

        if (!string.IsNullOrWhiteSpace(ruleScopeId)
            && Path.IsPathRooted(ruleScopeId)
            && File.Exists(ruleScopeId))
        {
            return ruleScopeId;
        }

        string? fallbackRuntimePath = ResolveFromCurrentRuntime();
        if (fallbackRuntimePath != null)
        {
            return fallbackRuntimePath;
        }

        string? discovered = EssentialRuleConventions.FindCoreExecutable(expectedExeName);
        if (discovered != null)
        {
            return discovered;
        }

        return !string.IsNullOrWhiteSpace(ruleScopeId) && Path.IsPathRooted(ruleScopeId)
            ? ruleScopeId
            : null;
    }

    private static string? FindSiblingCoreExecutable(string? anchorExePath, string expectedExeName)
    {
        if (string.IsNullOrWhiteSpace(anchorExePath) || !Path.IsPathRooted(anchorExePath))
        {
            return null;
        }

        string? anchorDir = Path.GetDirectoryName(anchorExePath);
        if (string.IsNullOrWhiteSpace(anchorDir))
        {
            return null;
        }

        string direct = Path.Combine(anchorDir, expectedExeName);
        if (File.Exists(direct)) return direct;

        string coresSub = Path.Combine(anchorDir, "cores", expectedExeName);
        if (File.Exists(coresSub)) return coresSub;

        return null;
    }

    #region INetworkCoordinator implementation

    Task<PolicyStateEnvelopeDto> INetworkCoordinator.GetPolicyStateAsync(CancellationToken cancellationToken) =>
        Task.FromResult(GetStateEnvelope());

    async Task<PolicyStateEnvelopeDto> INetworkCoordinator.SaveDraftAsync(
        PolicySaveRequestDto request,
        string? correlationId,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        PolicyDocument? policy = string.IsNullOrWhiteSpace(request.PolicyJson)
            ? null
            : JsonSerializer.Deserialize<PolicyDocument>(request.PolicyJson, PolicyStore.JsonOptions);
        if (policy == null)
        {
            throw new ArgumentException("Invalid PolicyDocument JSON.", nameof(request));
        }

        string corrId = string.IsNullOrWhiteSpace(correlationId) ? Guid.NewGuid().ToString("N") : correlationId!;
        return await SaveDraftAsync(policy, corrId, cancellationToken).ConfigureAwait(false);
    }

    async Task<PolicyApplyResponseDto> INetworkCoordinator.ApplyAndRestartAsync(
        PolicyApplyRestartRequestDto? request,
        string? correlationId,
        CancellationToken cancellationToken)
    {
        string corrId = string.IsNullOrWhiteSpace(correlationId) ? Guid.NewGuid().ToString("N") : correlationId!;
        var (success, code, error, state) = await ApplyAndRestartAsync(
            corrId,
            request?.SimulateFirewallFailure ?? false,
            cancellationToken).ConfigureAwait(false);

        return new PolicyApplyResponseDto
        {
            Success = success,
            ErrorCode = code,
            ErrorMessage = error,
            State = state
        };
    }

    async Task<PolicyApplyResponseDto> INetworkCoordinator.ApplyFirewallOnlyAsync(
        PolicyApplyRestartRequestDto? request,
        string? correlationId,
        CancellationToken cancellationToken)
    {
        string corrId = string.IsNullOrWhiteSpace(correlationId) ? Guid.NewGuid().ToString("N") : correlationId!;
        var (success, code, error, state) = await ApplyFirewallOnlyAsync(
            corrId,
            request?.SimulateFirewallFailure ?? false,
            cancellationToken).ConfigureAwait(false);

        return new PolicyApplyResponseDto
        {
            Success = success,
            ErrorCode = code,
            ErrorMessage = error,
            State = state
        };
    }

    public CoordinatorSimulationResultDto EvaluateConnection(PolicySimulateRequestDto request)
    {
        ArgumentNullException.ThrowIfNull(request);
        NetworkZone zone = Enum.TryParse<NetworkZone>(request.Zone, ignoreCase: true, out NetworkZone parsedZone)
            ? parsedZone
            : NetworkZone.Internet;
        TrafficDirection direction = !string.IsNullOrWhiteSpace(request.Direction)
            && Enum.TryParse<TrafficDirection>(request.Direction, ignoreCase: true, out TrafficDirection parsedDirection)
            ? parsedDirection
            : TrafficDirection.Outbound;

        PolicyEvaluationResult result = Simulate(new ConnectionQuery(
            request.AppId ?? string.Empty,
            request.Destination ?? string.Empty,
            zone,
            request.ViaLocalProxyEndpoint,
            direction));

        return new CoordinatorSimulationResultDto
        {
            Action = result.Action.ToString(),
            ProfileId = result.ProfileId,
            EffectiveTransport = result.EffectiveTransport.ToString(),
            WinningLevel = (int)result.WinningLevel,
            WinningRuleId = result.WinningRuleId,
            ReasonCode = result.ReasonCode,
            Explanation = result.Explanation,
            ActiveGeneration = result.ActiveGeneration,
            AppliedFromBlockOverlay = result.AppliedFromBlockOverlay,
            HasPendingRestart = result.HasPendingRestart,
            IsLanOnly = result.IsLanOnly
        };
    }

    string INetworkCoordinator.EvaluateDomainAction(string domain) => EvaluateDomainAction(domain).ToString();

    async Task<CoordinatorActionResultDto> INetworkCoordinator.ImportShareUriAsync(
        ImportUriRequestDto request,
        string? correlationId,
        CancellationToken cancellationToken)
    {
        string corrId = string.IsNullOrWhiteSpace(correlationId) ? Guid.NewGuid().ToString("N") : correlationId!;
        var (success, error, state) = await ImportShareUriAsync(request?.Uri ?? string.Empty, corrId, cancellationToken).ConfigureAwait(false);
        return new CoordinatorActionResultDto { Success = success, ErrorMessage = error, State = state };
    }

    async Task<CoordinatorActionResultDto> INetworkCoordinator.ImportSubscriptionAsync(
        ImportSubscriptionRequestDto request,
        string? correlationId,
        CancellationToken cancellationToken)
    {
        string corrId = string.IsNullOrWhiteSpace(correlationId) ? Guid.NewGuid().ToString("N") : correlationId!;
        var (result, state) = await ImportSubscriptionAsync(request.SubscriptionId, request.RawPayload, corrId, cancellationToken).ConfigureAwait(false);
        return new CoordinatorActionResultDto { Success = result.Success, ErrorMessage = result.Error, State = state };
    }

    async Task<CoordinatorActionResultDto> INetworkCoordinator.AddAndFetchSubscriptionUrlAsync(
        AddSubscriptionUrlRequestDto request,
        string? correlationId,
        CancellationToken cancellationToken)
    {
        string corrId = string.IsNullOrWhiteSpace(correlationId) ? Guid.NewGuid().ToString("N") : correlationId!;
        var (success, error, state) = await AddAndFetchSubscriptionUrlAsync(request.Name, request.Url, corrId, cancellationToken: cancellationToken).ConfigureAwait(false);
        return new CoordinatorActionResultDto { Success = success, ErrorMessage = error, State = state };
    }

    async Task<CoordinatorActionResultDto> INetworkCoordinator.RefreshAllSubscriptionsAsync(
        string? correlationId,
        CancellationToken cancellationToken)
    {
        string corrId = string.IsNullOrWhiteSpace(correlationId) ? Guid.NewGuid().ToString("N") : correlationId!;
        var (_, errors, state) = await RefreshAllSubscriptionsAsync(corrId, cancellationToken: cancellationToken).ConfigureAwait(false);
        return new CoordinatorActionResultDto
        {
            Success = errors.Count == 0,
            ErrorMessage = errors.Count == 0
                ? null
                : SecretSanitizer.Sanitize(
                    string.Join("; ", errors),
                    (_draftPolicy.Subscriptions ?? Array.Empty<SubscriptionSource>()).Select(s => s.Url)),
            State = state
        };
    }

    async Task<PolicyStateEnvelopeDto> INetworkCoordinator.StopProtectionAsync(
        ProtectionStopRequestDto request,
        string? correlationId,
        CancellationToken cancellationToken)
    {
        string corrId = string.IsNullOrWhiteSpace(correlationId) ? Guid.NewGuid().ToString("N") : correlationId!;
        return await StopProtectionAsync(
            request?.KeepWfpPolicy ?? true,
            request?.FullCleanup ?? false,
            corrId,
            cancellationToken).ConfigureAwait(false);
    }

    async Task<NetworkServiceStatusDto> INetworkCoordinator.GetStatusAsync(
        string? correlationId,
        CancellationToken cancellationToken)
    {
        string corrId = string.IsNullOrWhiteSpace(correlationId) ? Guid.NewGuid().ToString("N") : correlationId!;
        var status = new NetworkServiceStatusDto
        {
            CorrelationId = corrId,
            NetworkService = new ComponentHealthDto
            {
                ComponentName = "ProxyControl.NetworkCoordinator",
                ComponentVersion = "4.0.0",
                RuntimeFramework = RuntimeInformation.FrameworkDescription,
                ProtocolVersion = IpcConstants.ProtocolVersion,
                IsHealthy = _status != PolicyGenerationStatus.Degraded,
                TunActive = IsCoreRunning && ActiveTransportMode is TransportMode.TunOnly or TransportMode.Mixed,
                ActiveRoutingGeneration = ActiveGeneration,
                HasPendingRestart = HasPendingRestart,
                ActiveBlockOverlayCount = ActiveBlockOverlayCount,
                LocalProxyPort = LocalProxyPort,
                LocalDnsPort = LocalDnsPort,
                CoreRunning = IsCoreRunning,
                TimestampUtc = DateTimeOffset.UtcNow,
                CorrelationId = corrId
            }
        };

        IpcResponse fwResp = await _firewallClient.SendAsync(
            IpcCommands.GetHealth,
            correlationId: corrId,
            connectTimeout: TimeSpan.FromSeconds(1),
            requestTimeout: TimeSpan.FromSeconds(2),
            cancellationToken: cancellationToken).ConfigureAwait(false);

        if (fwResp.Success && !string.IsNullOrWhiteSpace(fwResp.PayloadJson))
        {
            status.FirewallService = JsonSerializer.Deserialize<ComponentHealthDto>(fwResp.PayloadJson!, IpcFraming.JsonOptions);
            status.FirewallReachable = status.FirewallService != null;
        }
        else
        {
            status.FirewallReachable = false;
            status.FirewallError = SecretSanitizer.Sanitize(fwResp.ErrorMessage ?? fwResp.ErrorCode.ToString());
        }

        return status;
    }

    private static string EnsureCorrelationId(string? correlationId) =>
        string.IsNullOrWhiteSpace(correlationId) ? Guid.NewGuid().ToString("N") : correlationId!;

    async Task<IReadOnlyList<BlockedConnectionEventDto>> INetworkCoordinator.GetBlockedEventsAsync(CancellationToken cancellationToken)
    {
        string corrId = EnsureCorrelationId(null);
        IpcResponse resp = await _firewallClient.SendAsync(
            IpcCommands.FirewallGetBlockedEvents,
            correlationId: corrId,
            connectTimeout: TimeSpan.FromSeconds(1),
            requestTimeout: TimeSpan.FromSeconds(3),
            cancellationToken: cancellationToken).ConfigureAwait(false);
        if (!resp.Success || string.IsNullOrWhiteSpace(resp.PayloadJson))
        {
            return Array.Empty<BlockedConnectionEventDto>();
        }

        return JsonSerializer.Deserialize<List<BlockedConnectionEventDto>>(resp.PayloadJson!, IpcFraming.JsonOptions)
            ?? (IReadOnlyList<BlockedConnectionEventDto>)Array.Empty<BlockedConnectionEventDto>();
    }

    private void LogFirewallAudit(string level, string category, string message)
    {
        try
        {
            _firewallAuditLogger?.Log(level, category, message);
        }
        catch (Exception ex)
        {
            _diagnostics.Record("Warning", "PolicyCoordinator", "fw-audit", SecretSanitizer.Sanitize(ex.Message));
        }
    }

    async Task INetworkCoordinator.RecordBlockedEventAsync(BlockedConnectionEventDto blockedEvent, CancellationToken cancellationToken)
    {
        _onBlockedEventRecorded?.Invoke(blockedEvent);
        string corrId = EnsureCorrelationId(null);
        try
        {
            await _firewallClient.SendAsync(
                IpcCommands.FirewallRecordBlockedEvent,
                blockedEvent,
                correlationId: corrId,
                connectTimeout: TimeSpan.FromMilliseconds(500),
                requestTimeout: TimeSpan.FromSeconds(2),
                cancellationToken: cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _diagnostics.Record("Warning", "PolicyCoordinator", corrId,
                SecretSanitizer.Sanitize($"Failed to forward blocked event to Firewall.Service: {ex.Message}"));
        }
    }

    async Task<HostsStatusDto?> INetworkCoordinator.GetHostsStatusAsync(CancellationToken cancellationToken) =>
        await SendHostsCommandAsync(IpcCommands.HostsGetStatus, null, cancellationToken).ConfigureAwait(false);

    async Task<HostsStatusDto?> INetworkCoordinator.ApproveHostsBaselineAsync(CancellationToken cancellationToken) =>
        await SendHostsCommandAsync(IpcCommands.HostsApproveBaseline, null, cancellationToken).ConfigureAwait(false);

    async Task<HostsStatusDto?> INetworkCoordinator.SetHostsPolicyAsync(SetHostsPolicyRequestDto request, CancellationToken cancellationToken) =>
        await SendHostsCommandAsync(IpcCommands.HostsSetPolicy, request, cancellationToken).ConfigureAwait(false);

    async Task<HostsStatusDto?> INetworkCoordinator.RestoreHostsBaselineAsync(CancellationToken cancellationToken) =>
        await SendHostsCommandAsync(IpcCommands.HostsRestoreBaseline, null, cancellationToken).ConfigureAwait(false);

    async Task<HostsStatusDto?> INetworkCoordinator.TemporaryUnlockHostsAsync(CancellationToken cancellationToken) =>
        await SendHostsCommandAsync(IpcCommands.HostsTemporaryUnlock, null, cancellationToken).ConfigureAwait(false);

    async Task<HostsStatusDto?> INetworkCoordinator.RelockHostsAsync(CancellationToken cancellationToken) =>
        await SendHostsCommandAsync(IpcCommands.HostsRelock, null, cancellationToken).ConfigureAwait(false);

    private async Task<HostsStatusDto?> SendHostsCommandAsync(string command, object? payload, CancellationToken cancellationToken)
    {
        string corrId = EnsureCorrelationId(null);
        IpcResponse resp = await _firewallClient.SendAsync(
            command,
            payload,
            correlationId: corrId,
            connectTimeout: TimeSpan.FromSeconds(1),
            requestTimeout: TimeSpan.FromSeconds(3),
            cancellationToken: cancellationToken).ConfigureAwait(false);
        if (!resp.Success || string.IsNullOrWhiteSpace(resp.PayloadJson))
        {
            return null;
        }

        return JsonSerializer.Deserialize<HostsStatusDto>(resp.PayloadJson!, IpcFraming.JsonOptions);
    }

    #endregion

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _coreManager.Dispose();
        _gate.Dispose();
    }
}
