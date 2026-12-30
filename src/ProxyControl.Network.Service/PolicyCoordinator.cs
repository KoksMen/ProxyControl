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
    internal CoreProcessManager CoreManager => _coreManager;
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
    private readonly object _evaluatorCacheSync = new();
    private PolicyDocument? _cachedEvaluatorPolicy;
    private PolicyEvaluator? _cachedEvaluator;
    internal int EvaluatorBuildCountForTest { get; private set; }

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
        _coreInternalMixedPort = FirewallPlanBuilder.NormalizePort(coreInternalMixedPort, CoreInternalMixedPort);
        _activeCoreSocksPort = _coreInternalMixedPort;
        _coreManager = new CoreProcessManager(_diagnostics);

        var loaded = _store.LoadEffective();
        _activePolicy = loaded.Policy;
        _draftPolicy = _store.LoadDraft() ?? _activePolicy;
        _isInitialSetupRequired = loaded.IsFirstRun;
        _lastError = loaded.Error;
        _ruleApplicationMode = _activePolicy.RuleApplicationMode;
        _localProxyPort = FirewallPlanBuilder.NormalizePort(_activePolicy.LocalProxyPort, DefaultLocalProxyPort);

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
    public FirewallMode ActiveProtectionMode => FirewallPlanBuilder.MapProtectionMode(_activePolicy.ProtectionMode);
    public bool IsCoreRunning => _coreManager.IsRunning;
    public TransportMode ActiveTransportMode => _activePolicy.GlobalTransportMode;
    public bool AutoRestoredOnStartup => _autoRestoredOnStartup;

    public int LocalProxyPort
    {
        get => _localProxyPort;
        set => _localProxyPort = FirewallPlanBuilder.NormalizePort(value, DefaultLocalProxyPort);
    }

    public int LocalDnsPort => DefaultLocalDnsPort;

    public RuleApplicationMode RuleApplicationMode
    {
        get => _ruleApplicationMode;
        set => _ruleApplicationMode = value;
    }

    public async Task<PolicyStateEnvelopeDto> InitializeAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!_isInitialSetupRequired && _status != PolicyGenerationStatus.Degraded && _activePolicy.Generation > 0)
            {
                _localProxyPort = FirewallPlanBuilder.NormalizePort(_activePolicy.LocalProxyPort, DefaultLocalProxyPort);
                _ruleApplicationMode = _activePolicy.RuleApplicationMode;
                _autoRestoredOnStartup = true;

                try
                {
                    FirewallPlanDto fwPlan = CompileFirewallPlan(
                        _activePolicy,
                        simulateFailure: false,
                        coreInternalMixedPort: _coreInternalMixedPort,
                        systemDohEndpoints: DiscoverWindowsSystemDohEndpoints());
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
        PolicyDocument active = _activePolicy;
        if (active.ProtectionMode == FirewallProtectionMode.BlockAll) return RouteAction.Block;

        DateTimeOffset effectiveNow = DateTimeOffset.Now;
        bool isDisabled = active.ProtectionMode == FirewallProtectionMode.Disabled;

        // DNS proxy operates without per-app attribution, so only explicit Global Block / Global BlockOverlay
        // rules that apply to outbound traffic should synthesize NXDOMAIN; app-scoped or Inbound-only rules
        // still need outbound DNS resolution to succeed.
        foreach (BlockOverlayEntry overlay in active.BlockOverlays)
        {
            if (overlay.ExpiresAtUtc.HasValue && effectiveNow >= overlay.ExpiresAtUtc.Value) continue;
            if (isDisabled && PolicyRuleClassifier.IsFirewallOverlay(overlay)) continue;
            if (overlay.Direction != TrafficDirection.Inbound &&
                overlay.ScopeKind == RuleScopeKind.Global &&
                DestinationMatcher.Matches(overlay.MatchKind, overlay.DestinationPattern, domain))
            {
                return RouteAction.Block;
            }
        }

        PolicyDocument normalized = PolicyDocumentSchemaMigrator.Normalize(active);
        IReadOnlySet<string> loserRuleIds = PolicyEvaluator.GetManualConflictLoserRuleIds(normalized, effectiveNow);
        IReadOnlyList<PolicyConflict> conflicts = isDisabled
            ? ProxyEvaluator.DetectConflicts(normalized, effectiveNow)
            : PolicyEvaluator.DetectConflicts(normalized, effectiveNow);
        List<PolicyRule> effectiveRules = (isDisabled
                ? Enumerable.Empty<PolicyRule>()
                : PolicyDocumentSchemaMigrator.GetNormalizedFirewallRules(normalized))
            .Concat(normalized.ProxyRules ?? Array.Empty<PolicyRule>())
            .ToList();

        foreach (PolicyConflict conflict in conflicts)
        {
            if (string.Equals(conflict.Code, "DuplicateRuleDifferentDecision", StringComparison.Ordinal)
                && string.IsNullOrWhiteSpace(conflict.ManualWinnerRuleId)
                && conflict.ScopeKind == RuleScopeKind.Global
                && conflict.ConflictingRuleIds.Any(id =>
                {
                    PolicyRule? rule = effectiveRules.FirstOrDefault(r => string.Equals(r.RuleId, id, StringComparison.OrdinalIgnoreCase));
                    return rule != null
                        && rule.Direction != TrafficDirection.Inbound
                        && (!isDisabled || !PolicyRuleClassifier.IsFirewallScopedRule(rule))
                        && DestinationMatcher.Matches(rule.MatchKind, rule.DestinationPattern, domain);
                }))
            {
                return RouteAction.Block;
            }
        }

        foreach (PolicyRule rule in effectiveRules)
        {
            if (loserRuleIds.Contains(rule.RuleId)) continue;
            if (isDisabled && PolicyRuleClassifier.IsFirewallScopedRule(rule)) continue;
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

    private PolicyEvaluator GetOrCreateActiveEvaluator()
    {
        PolicyDocument active = Volatile.Read(ref _activePolicy);
        lock (_evaluatorCacheSync)
        {
            if (_cachedEvaluator != null && ReferenceEquals(_cachedEvaluatorPolicy, active))
            {
                return _cachedEvaluator;
            }

            _cachedEvaluator = new PolicyEvaluator(active);
            _cachedEvaluatorPolicy = active;
            EvaluatorBuildCountForTest++;
            return _cachedEvaluator;
        }
    }

    public PolicyEvaluationResult Simulate(ConnectionQuery query)
    {
        return GetOrCreateActiveEvaluator().Evaluate(query, _hasPendingRestart);
    }

    public async Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicyDocument proposed, string correlationId, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            proposed = PolicyDocumentSchemaMigrator.Normalize(proposed);
            DateTimeOffset effectiveNow = DateTimeOffset.Now;
            PolicyChangeClassification diff = PolicyEvaluator.ClassifyChanges(_activePolicy, proposed, effectiveNow);

            // 1. Reconcile immediate BlockOverlays: add newly added/changed Block rules, AND remove overlays whose Block rule was deleted/disabled/scheduled/expired/changed to non-Block!
            var proposedBlockOverlayIds = new HashSet<string>(
                PolicyDocumentSchemaMigrator.GetNormalizedFirewallRules(proposed)
                    .Concat(proposed.ProxyRules ?? Array.Empty<PolicyRule>())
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

                List<FirewallRuleEntryDto> overlayDtos = FirewallPlanBuilder.CompileBlockOverlays(_activePolicy);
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
            _localProxyPort = FirewallPlanBuilder.NormalizePort(proposed.LocalProxyPort, _localProxyPort);

            if (effectiveApplyMode == RuleApplicationMode.ImmediateV350)
            {
                bool wasInitialSetup = _isInitialSetupRequired;
                long nextGen = diff.RequiresTunnelRestart || wasInitialSetup
                    ? _activePolicy.Generation + 1
                    : _activePolicy.Generation;
                PolicyDocument promoted = proposed with
                {
                    Generation = nextGen,
                    RuleApplicationMode = RuleApplicationMode.ImmediateV350,
                    LocalProxyPort = _localProxyPort,
                    BlockOverlays = Array.Empty<BlockOverlayEntry>()
                };

                string? fwErr = null;
                FirewallPlanDto? fwPlan = null;
                try
                {
                    fwPlan = CompileFirewallPlan(
                        promoted,
                        simulateFailure: false,
                        coreInternalMixedPort: _coreInternalMixedPort,
                        systemDohEndpoints: DiscoverWindowsSystemDohEndpoints());
                    IpcResponse fwResp = await _firewallClient.SendAsync(
                        IpcCommands.FirewallApplyPlan,
                        fwPlan,
                        correlationId: correlationId,
                        connectTimeout: TimeSpan.FromMilliseconds(500),
                        requestTimeout: TimeSpan.FromSeconds(2),
                        cancellationToken: cancellationToken).ConfigureAwait(false);
                    if (!fwResp.Success)
                    {
                        fwErr = SecretSanitizer.Sanitize($"ImmediateV350 firewall sync returned error: {fwResp.ErrorMessage ?? fwResp.ErrorCode.ToString()}");
                    }
                }
                catch (Exception ex)
                {
                    fwErr = SecretSanitizer.Sanitize($"ImmediateV350 firewall sync failed: {ex.Message}");
                }

                if (fwErr != null)
                {
                    _draftPolicy = proposed with
                    {
                        RuleApplicationMode = RuleApplicationMode.ImmediateV350,
                        LocalProxyPort = _localProxyPort
                    };
                    _store.SaveDraft(_draftPolicy);
                    _lastError = fwErr;
                    _hasPendingRestart = true;
                    _pendingRestartReasons = new List<string> { fwErr };
                    _status = PolicyGenerationStatus.PendingRestart;
                    _diagnostics.Record("Warning", "PolicyCoordinator", correlationId, fwErr);
                    LogFirewallAudit("Warning", "ApplyPlan", $"ImmediateV350 ApplyPlan gen={promoted.Generation} mode={promoted.ProtectionMode} failed (rolled back): {fwErr}");
                    PolicyChanged?.Invoke();
                    return GetStateEnvelope();
                }

                _activePolicy = promoted;
                _draftPolicy = promoted;
                _isInitialSetupRequired = false;
                _hasPendingRestart = false;
                _pendingRestartReasons.Clear();
                _status = PolicyGenerationStatus.Active;
                _store.SaveEffective(_activePolicy);
                _store.SaveDraft(_draftPolicy);

                string? coreError = null;
                if (diff.RequiresTunnelRestart || wasInitialSetup || !_coreManager.IsRunning)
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

                _lastError = coreError;
                LogFirewallAudit("Info", "ApplyPlan", $"ImmediateV350 ApplyPlan gen={_activePolicy.Generation} mode={_activePolicy.ProtectionMode} rules={fwPlan?.Rules.Count ?? 0} overlays={fwPlan?.BlockOverlayRules.Count ?? 0} success=True");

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
            PolicyDocument candidate = PolicyDocumentSchemaMigrator.Normalize(_draftPolicy) with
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
                coreInternalMixedPort: _coreInternalMixedPort,
                systemDohEndpoints: DiscoverWindowsSystemDohEndpoints());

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

            string applyMsg = $"Applying gen={targetGen} ProtectionMode={candidate.ProtectionMode} ListMode={candidate.ListMode} Transport={candidate.GlobalTransportMode} Core={activeCore} Apps={candidate.Apps.Count} FirewallRules={candidate.FirewallRules?.Count ?? 0} ProxyRules={candidate.ProxyRules?.Count ?? 0} Overlays={fwPlan.BlockOverlayRules.Count} FwSuccess={fwResp.Success} FwError={fwResp.ErrorCode}";
            _diagnostics.Record("Info", "PolicyCoordinator", correlationId, applyMsg);
            LogFirewallAudit("Info", "ApplyPlan", applyMsg);

            List<WfpRuleDiagnostic> fwDiagnostics = new List<WfpRuleDiagnostic>();
            if (!string.IsNullOrWhiteSpace(fwResp.PayloadJson))
            {
                FirewallApplyResultDto? fwResult = JsonSerializer.Deserialize<FirewallApplyResultDto>(fwResp.PayloadJson!, IpcFraming.JsonOptions);
                if (fwResult != null && (fwResult.RejectedCoreRuleCount > 0 || fwResult.Diagnostics.Count > 0))
                {
                    fwDiagnostics = ParseFirewallDiagnostics(fwResult.Diagnostics);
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
                    err = await TryRollbackWfpPlanAsync(_activePolicy, prevGen, correlationId, err).ConfigureAwait(false);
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
            PolicyStateEnvelopeDto state = GetStateEnvelope();
            state.FirewallDiagnostics = fwDiagnostics;
            return (true, IpcErrorCode.None, null, state);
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

            PolicyDocument normalizedActive = PolicyDocumentSchemaMigrator.Normalize(_activePolicy);
            PolicyDocument normalizedDraft = PolicyDocumentSchemaMigrator.Normalize(_draftPolicy);

            IReadOnlyList<PolicyRule> draftFirewallRules = normalizedDraft.FirewallRules ?? Array.Empty<PolicyRule>();
            IReadOnlyList<PolicyRule> activeProxyRules = normalizedActive.ProxyRules ?? Array.Empty<PolicyRule>();

            var promotedOverlayIds = new HashSet<string>(
                draftFirewallRules
                    .Where(r => r.IsEnabled && r.Decision.Action == RouteAction.Block)
                    .Select(r => $"overlay-{r.RuleId}"),
                StringComparer.OrdinalIgnoreCase);

            List<BlockOverlayEntry> remainingOverlays = _activePolicy.BlockOverlays
                .Where(o => !promotedOverlayIds.Contains(o.OverlayId))
                .ToList();

            PolicyDocument candidate = _activePolicy with
            {
                Generation = targetGen,
                ProtectionMode = _draftPolicy.ProtectionMode,
                AllowLocalTraffic = _draftPolicy.AllowLocalTraffic,
                AllowDirectRulesInProxyOnlyMode = _draftPolicy.AllowDirectRulesInProxyOnlyMode,
                EnabledSystemExceptions = _draftPolicy.EnabledSystemExceptions,
                Rules = Array.Empty<PolicyRule>(),
                FirewallRules = draftFirewallRules,
                ProxyRules = activeProxyRules,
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
                coreInternalMixedPort: _coreInternalMixedPort,
                systemDohEndpoints: DiscoverWindowsSystemDohEndpoints());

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

            string fwOnlyMsg = $"Applying firewall-only gen={targetGen} ProtectionMode={candidate.ProtectionMode} Apps={candidate.Apps.Count} FirewallRules={candidate.FirewallRules?.Count ?? 0} ProxyRules={candidate.ProxyRules?.Count ?? 0} Overlays={fwPlan.BlockOverlayRules.Count} FwSuccess={fwResp.Success} FwError={fwResp.ErrorCode}";
            _diagnostics.Record("Info", "PolicyCoordinator", correlationId, fwOnlyMsg);
            LogFirewallAudit("Info", "ApplyPlan", fwOnlyMsg);

            List<WfpRuleDiagnostic> fwDiagnostics = new List<WfpRuleDiagnostic>();
            if (!string.IsNullOrWhiteSpace(fwResp.PayloadJson))
            {
                FirewallApplyResultDto? fwResult = JsonSerializer.Deserialize<FirewallApplyResultDto>(fwResp.PayloadJson!, IpcFraming.JsonOptions);
                if (fwResult != null && (fwResult.RejectedCoreRuleCount > 0 || fwResult.Diagnostics.Count > 0))
                {
                    fwDiagnostics = ParseFirewallDiagnostics(fwResult.Diagnostics);
                    foreach (string diag in fwResult.Diagnostics)
                    {
                        _diagnostics.Record("Warning", "PolicyCoordinator", correlationId, $"Firewall plan diagnostic: {diag}");
                    }
                }
            }

            PolicyDocument previousActive = _activePolicy;
            bool firewallChangedTunnelConfig = candidate.GlobalTransportMode is TransportMode.TunOnly or TransportMode.Mixed
                && HasCoreOrTunnelDiff(previousActive, candidate);

            _activePolicy = candidate;
            PolicyChangeClassification remainingDiff = PolicyEvaluator.ClassifyChanges(candidate, _draftPolicy);
            if (!firewallChangedTunnelConfig && !HasCoreOrTunnelDiff(candidate, _draftPolicy) && !_isInitialSetupRequired)
            {
                _coreNeedsRestart = false;
            }
            if ((_isInitialSetupRequired || firewallChangedTunnelConfig)
                && (firewallChangedTunnelConfig || candidate.Profiles.Any(p => p.IsEnabled)))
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
                    : (firewallChangedTunnelConfig
                        ? new List<string> { "FireWall applied immediately; restart proxy to sync TUN/Mixed core." }
                        : (_pendingRestartReasons.Count > 0
                            ? _pendingRestartReasons
                            : new List<string> { "Core tunnel restart is still required." }));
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
            PolicyStateEnvelopeDto state = GetStateEnvelope();
            state.FirewallDiagnostics = fwDiagnostics;
            return (true, IpcErrorCode.None, null, state);
        }
        finally
        {
            _gate.Release();
        }
    }

    private static List<WfpRuleDiagnostic> ParseFirewallDiagnostics(IReadOnlyList<string>? rawDiagnostics)
    {
        var result = new List<WfpRuleDiagnostic>();
        if (rawDiagnostics == null || rawDiagnostics.Count == 0)
        {
            return result;
        }

        foreach (string raw in rawDiagnostics)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            string code = string.Empty;
            string message = raw.Trim();
            if (message.StartsWith("[", StringComparison.Ordinal))
            {
                int closeIdx = message.IndexOf(']');
                if (closeIdx > 1)
                {
                    code = message.Substring(1, closeIdx - 1).Trim();
                    message = message.Substring(closeIdx + 1).Trim();
                }
            }

            string ruleId = string.Empty;
            var match = System.Text.RegularExpressions.Regex.Match(
                message,
                @"rule\s+'([^']+)'",
                System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            if (match.Success)
            {
                ruleId = match.Groups[1].Value;
            }

            result.Add(new WfpRuleDiagnostic
            {
                RuleId = ruleId,
                Code = code,
                Message = message,
                IsError = code.StartsWith("CoreRule", StringComparison.OrdinalIgnoreCase)
            });
        }

        return result;
    }

    private async Task<string> TryRollbackWfpPlanAsync(
        PolicyDocument fallbackPolicy,
        long prevGen,
        string correlationId,
        string err)
    {
        try
        {
            string rollbackCoreExeName = fallbackPolicy.ActiveCore == CoreEngineKind.Xray ? "xray.exe" : "sing-box.exe";
            string? rollbackCoreExe = CoreExecutableOverrideForTest ?? EssentialRuleConventions.FindCoreExecutable(rollbackCoreExeName);
            FirewallPlanDto rollbackPlan = CompileFirewallPlan(
                fallbackPolicy,
                simulateFailure: false,
                rollbackCoreExe,
                coreInternalMixedPort: _coreInternalMixedPort,
                systemDohEndpoints: DiscoverWindowsSystemDohEndpoints());
            IpcResponse rollbackResp = await _firewallClient.SendAsync(
                IpcCommands.FirewallApplyPlan,
                rollbackPlan,
                correlationId: correlationId,
                connectTimeout: TimeSpan.FromSeconds(2),
                requestTimeout: TimeSpan.FromSeconds(5),
                cancellationToken: CancellationToken.None).ConfigureAwait(false);
            if (!rollbackResp.Success)
            {
                return SecretSanitizer.Sanitize($"{err}; WFP rollback warning: {rollbackResp.ErrorMessage ?? rollbackResp.ErrorCode.ToString()}");
            }

            LogFirewallAudit("Warning", "RollbackPlan", $"WFP rolled back to gen={prevGen} mode={fallbackPolicy.ProtectionMode} after core failure.");
            return err;
        }
        catch (Exception rollbackEx)
        {
            return SecretSanitizer.Sanitize($"{err}; WFP rollback error: {rollbackEx.Message}");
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
                Exception? lastCleanupEx = null;
                IpcResponse? cleanupResp = null;
                for (int attempt = 0; attempt < 2; attempt++)
                {
                    try
                    {
                        cleanupResp = await _firewallClient.SendAsync(IpcCommands.FirewallCleanup, correlationId: correlationId, cancellationToken: cancellationToken).ConfigureAwait(false);
                        lastCleanupEx = null;
                        if (attempt == 0
                            && !cleanupResp.Success
                            && (cleanupResp.ErrorCode == IpcErrorCode.DependencyUnavailable || cleanupResp.ErrorCode == IpcErrorCode.Timeout))
                        {
                            await Task.Delay(150, cancellationToken).ConfigureAwait(false);
                            continue;
                        }
                        break;
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (IOException ex) when (attempt == 0)
                    {
                        lastCleanupEx = ex;
                        await Task.Delay(150, cancellationToken).ConfigureAwait(false);
                    }
                    catch (Exception ex)
                    {
                        lastCleanupEx = ex;
                        break;
                    }
                }

                if (lastCleanupEx != null)
                {
                    cleanupSucceeded = false;
                    string err = SecretSanitizer.Sanitize($"Failed to remove WFP rules from Firewall Service: {lastCleanupEx.Message}");
                    _lastError = err;
                    _diagnostics.Record("Warning", "PolicyCoordinator", correlationId, err);
                }
                else if (cleanupResp != null && !cleanupResp.Success)
                {
                    cleanupSucceeded = false;
                    string err = SecretSanitizer.Sanitize($"Failed to remove WFP rules from Firewall Service: {cleanupResp.ErrorMessage ?? cleanupResp.ErrorCode.ToString()}");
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
        DateTimeOffset? now = null,
        IReadOnlyList<string>? systemDohEndpoints = null) =>
        FirewallPlanBuilder.Build(policy, new FirewallPlanBuildOptions
        {
            SimulateFailure = simulateFailure,
            ActiveCoreExePath = activeCoreExePath,
            EnabledSystemExceptions = enabledSystemExceptions,
            CoreInternalMixedPort = coreInternalMixedPort,
            ProxyControlExePath = proxyControlExePath,
            HostResolver = hostResolver,
            SystemDohEndpoints = systemDohEndpoints,
            Now = now
        });

    private static readonly object SystemDohCacheLock = new();
    private static DateTimeOffset _systemDohCacheExpiresUtc = DateTimeOffset.MinValue;
    private static IReadOnlyList<string> _cachedSystemDohEndpoints = Array.Empty<string>();

    private static IReadOnlyList<string> DiscoverWindowsSystemDohEndpoints()
    {
        if (!OperatingSystem.IsWindows())
        {
            return Array.Empty<string>();
        }

        lock (SystemDohCacheLock)
        {
            if (DateTimeOffset.UtcNow < _systemDohCacheExpiresUtc)
            {
                return _cachedSystemDohEndpoints;
            }

            var endpoints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using Microsoft.Win32.RegistryKey? ifaceRoot = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters");
                if (ifaceRoot != null)
                {
                    foreach (string ifaceName in ifaceRoot.GetSubKeyNames())
                    {
                        foreach (string familySubkey in new[] { @"DohInterfaceSettings\Doh", @"DohInterfaceSettings\Doh6" })
                        {
                            using Microsoft.Win32.RegistryKey? dohKey = ifaceRoot.OpenSubKey($@"{ifaceName}\{familySubkey}");
                            if (dohKey == null) continue;
                            foreach (string dnsIpKey in dohKey.GetSubKeyNames())
                            {
                                if (!System.Net.IPAddress.TryParse(dnsIpKey, out System.Net.IPAddress? parsedIp)) continue;
                                using Microsoft.Win32.RegistryKey? serverKey = dohKey.OpenSubKey(dnsIpKey);
                                object? flagsObj = serverKey?.GetValue("DohFlags");
                                long flags = flagsObj is int i ? i : (flagsObj is long l ? l : 0);
                                if (flags <= 0) continue;

                                string formatted = parsedIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                                    ? $"[{parsedIp}]:443"
                                    : $"{parsedIp}:443";
                                endpoints.Add(formatted);
                            }
                        }
                    }
                }
            }
            catch
            {
                // Best-effort registry inspection; ignore access/layout failures
            }

            _cachedSystemDohEndpoints = endpoints.ToArray();
            _systemDohCacheExpiresUtc = DateTimeOffset.UtcNow.AddSeconds(30);
            return _cachedSystemDohEndpoints;
        }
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
            || active.LocalDnsPort != proposed.LocalDnsPort
            || active.DnsManagementMode != proposed.DnsManagementMode
            || active.AllowLocalTraffic != proposed.AllowLocalTraffic)
        {
            return true;
        }

        bool usesTunOrMixed = active.GlobalTransportMode is TransportMode.TunOnly or TransportMode.Mixed
            || proposed.GlobalTransportMode is TransportMode.TunOnly or TransportMode.Mixed;
        if (usesTunOrMixed && active.ProtectionMode != proposed.ProtectionMode)
        {
            return true;
        }

        PolicyDocument normActive = PolicyDocumentSchemaMigrator.Normalize(active);
        PolicyDocument normProposed = PolicyDocumentSchemaMigrator.Normalize(proposed);

        // Check if any core/tunnel-relevant rule or setting changed
        IReadOnlyList<PolicyRule> activeFwForCore = usesTunOrMixed
            ? (normActive.FirewallRules ?? Array.Empty<PolicyRule>()).Where(r => !EssentialRuleConventions.IsEssentialRuleId(r.RuleId)).ToArray()
            : Array.Empty<PolicyRule>();
        IReadOnlyList<PolicyRule> proposedFwForCore = usesTunOrMixed
            ? (normProposed.FirewallRules ?? Array.Empty<PolicyRule>()).Where(r => !EssentialRuleConventions.IsEssentialRuleId(r.RuleId)).ToArray()
            : Array.Empty<PolicyRule>();

        PolicyDocument activeTunnelDoc = normActive with
        {
            Rules = Array.Empty<PolicyRule>(),
            FirewallRules = activeFwForCore,
            ProtectionMode = usesTunOrMixed ? normActive.ProtectionMode : normProposed.ProtectionMode,
            EnabledSystemExceptions = normProposed.EnabledSystemExceptions
        };
        PolicyDocument proposedTunnelDoc = normProposed with
        {
            Rules = Array.Empty<PolicyRule>(),
            FirewallRules = proposedFwForCore
        };
        return PolicyEvaluator.ClassifyChanges(activeTunnelDoc, proposedTunnelDoc).RequiresTunnelRestart;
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
        _activeCoreSocksPort = FirewallPlanBuilder.ResolveEffectiveCorePorts(policy, _coreInternalMixedPort).SocksPort;
        _diagnostics.Record("Info", "PolicyCoordinator", correlationId, $"{logPrefix} {activeCore} core on 127.0.0.1:{_activeCoreSocksPort}.");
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
        int localProxyPort = FirewallPlanBuilder.NormalizePort(doc.LocalProxyPort, DefaultLocalProxyPort);
        int localDnsPort = FirewallPlanBuilder.NormalizePort(doc.LocalDnsPort, DefaultLocalDnsPort);
        var (effectiveSocksPort, effectiveHttpPort) = FirewallPlanBuilder.ResolveEffectiveCorePorts(doc, coreInternalMixedPort);
        string bootstrapDns = string.IsNullOrWhiteSpace(doc.BootstrapDnsServer) ? "1.1.1.1" : doc.BootstrapDnsServer.Trim();
        DnsManagementMode effectiveDnsMode = doc.DnsManagementMode
            ?? (doc.EnableLocalDnsProxy
                ? DnsManagementMode.ProxyControl
                : (doc.EnableDoh ? DnsManagementMode.ActiveEngine : DnsManagementMode.System));

        string? proxyControlExe = FirewallPlanBuilder.IsProxyControlProcessExecutable(Environment.ProcessPath)
            ? Environment.ProcessPath
            : PolicyDocumentSchemaMigrator.GetNormalizedFirewallRules(doc).FirstOrDefault(r =>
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
                LocalProxyPort: localProxyPort,
                BootstrapDnsServer: bootstrapDns,
                EnableLocalDnsProxy: doc.EnableLocalDnsProxy,
                LocalDnsPort: localDnsPort,
                EnableDoh: doc.EnableDoh,
                DohEndpoint: doc.DohEndpoint,
                DnsManagementMode: effectiveDnsMode);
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
            LocalProxyPort: localProxyPort,
            DnsManagementMode: effectiveDnsMode);
        return SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(
            enabledProfiles,
            sbOptions,
            doc,
            defaultProfileId);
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
            IsLanOnly = result.IsLanOnly,
            FirewallAction = result.Checkpoint1?.Action.ToString() ?? (result.Action == RouteAction.Block ? "Block" : "Allow"),
            FirewallWinningRuleId = result.Checkpoint1?.WinningRuleId,
            FirewallReasonCode = result.Checkpoint1?.ReasonCode ?? string.Empty,
            FirewallExplanation = result.Checkpoint1?.Explanation ?? string.Empty,
            FirewallIsLanOnly = result.Checkpoint1?.IsLanOnly ?? false,
            ProxyEvaluated = result.Checkpoint2 != null,
            ProxyAction = result.Checkpoint2?.Action.ToString() ?? "Skipped",
            ProxyProfileId = result.Checkpoint2?.ProfileId,
            ProxyWinningRuleId = result.Checkpoint2?.WinningRuleId,
            ProxyReasonCode = result.Checkpoint2?.ReasonCode ?? string.Empty,
            ProxyExplanation = result.Checkpoint2?.Explanation ?? string.Empty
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
                ComponentVersion = AppVersionInfo.GetAssemblyVersion(typeof(PolicyCoordinator).Assembly),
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

    public IReadOnlyList<CoreConnectionLogDto> GetRecentCoreConnectionLogs(long afterSequence = 0, DateTimeOffset? sinceUtc = null)
    {
        IReadOnlyList<CoreConnectionLogEntry> entries = _coreManager.GetRecentConnectionLogs(afterSequence, sinceUtc);
        if (entries.Count == 0)
        {
            return Array.Empty<CoreConnectionLogDto>();
        }

        var result = new List<CoreConnectionLogDto>(entries.Count);
        foreach (CoreConnectionLogEntry entry in entries)
        {
            result.Add(new CoreConnectionLogDto
            {
                Sequence = entry.Sequence,
                TimestampUtc = entry.TimestampUtc,
                CoreName = entry.CoreName,
                Protocol = entry.Protocol,
                DestinationHost = entry.DestinationHost,
                DestinationPort = entry.DestinationPort,
                Action = entry.Action,
                RawLine = entry.RawLine
            });
        }
        return result;
    }

    Task<IReadOnlyList<CoreConnectionLogDto>> INetworkCoordinator.GetRecentCoreConnectionLogsAsync(
        long afterSequence,
        DateTimeOffset? sinceUtc,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(GetRecentCoreConnectionLogs(afterSequence, sinceUtc));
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
