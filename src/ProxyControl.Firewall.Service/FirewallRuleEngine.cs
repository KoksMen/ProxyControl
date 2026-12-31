using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using ProxyControl.Contracts;

namespace ProxyControl.Firewall.Service;

/// <summary>
/// Manages compiled WFP rule plans, persistent BlockOverlay rules, and blocked connection events.
/// Operates in dry-run (non-destructive) mode by default during dev/test so the host machine's WFP is never altered.
/// Real BFE/WFP filter installation is gated to elevated Windows Service VM runs.
/// </summary>
public sealed class FirewallRuleEngine : IDisposable
{
    private readonly object _sync = new object();
    private readonly bool _dryRunMode;
    private readonly RealWfpEnforcer? _wfpEnforcer;
    private readonly Action<BlockedConnectionEventDto>? _onBlockedEventRecorded;
    private readonly Action<string>? _onDiagnosticLog;
    private readonly List<FirewallRuleEntryDto> _explicitRules = new List<FirewallRuleEntryDto>();
    private readonly List<FirewallRuleEntryDto> _activeRules = new List<FirewallRuleEntryDto>();
    private readonly List<FirewallRuleEntryDto> _blockOverlayRules = new List<FirewallRuleEntryDto>();
    public const int MaxSeenChildInstances = 2048;
    private readonly HashSet<string> _inheritedRuleDedupeKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _seenChildInstances = new HashSet<string>(StringComparer.Ordinal);
    private readonly Queue<string> _seenChildInstanceOrder = new Queue<string>();
    private readonly List<FirewallRuleEntryDto> _pendingMissingBlockRules = new List<FirewallRuleEntryDto>();
    private readonly HashSet<string> _pendingMissingBlockPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    private readonly WindowsFirewallRuleSync _windowsFirewallSync = new WindowsFirewallRuleSync();
    private IDisposable? _processWatcher;
    private long _processWatcherGeneration;
    private bool _disposed;
    public const int MaxBlockedEventsCapacity = 2000;
    private readonly PerAppQuotaRingBuffer<BlockedConnectionEventDto> _blockedEvents =
        new PerAppQuotaRingBuffer<BlockedConnectionEventDto>(MaxBlockedEventsCapacity);
    private long _activeGeneration;
    private FirewallMode _protectionMode = FirewallMode.Normal;
    private FirewallPlanDto? _activePlanTemplate;

    public FirewallRuleEngine(
        bool dryRunMode = true,
        Action<BlockedConnectionEventDto>? onBlockedEventRecorded = null,
        Action<string>? onDiagnosticLog = null)
    {
        _dryRunMode = dryRunMode;
        _onBlockedEventRecorded = onBlockedEventRecorded;
        _onDiagnosticLog = onDiagnosticLog;
        if (!_dryRunMode)
        {
            _wfpEnforcer = new RealWfpEnforcer(RecordBlockedEvent, onDiagnosticLog);
        }
    }

    public long ActiveGeneration { get { lock (_sync) return _activeGeneration; } }
    public int ActiveBlockOverlayCount { get { lock (_sync) return _blockOverlayRules.Count; } }
    public FirewallMode ActiveProtectionMode { get { lock (_sync) return _protectionMode; } }
    public bool WfpModified => !_dryRunMode && System.Threading.Interlocked.Read(ref _activeGeneration) > 0;
    public IReadOnlyCollection<string> PendingMissingBlockPaths { get { lock (_sync) return new List<string>(_pendingMissingBlockPaths); } }

    public FirewallApplyResultDto ApplyPlan(FirewallPlanDto plan)
    {
        if (plan == null) throw new ArgumentNullException(nameof(plan));

        IDisposable? watcherToDispose;
        bool shouldStartWatcher;
        long watcherGeneration;
        List<string> missingBlockPathsLog;
        FirewallApplyResultDto result;

        lock (_sync)
        {
            if (plan.SimulateFailureForTest)
            {
                // Fault injection: reject routing plan, NEVER remove existing BlockOverlay!
                return new FirewallApplyResultDto
                {
                    Applied = false,
                    ActiveGeneration = _activeGeneration,
                    AppliedRuleCount = _activeRules.Count,
                    ActiveBlockOverlayCount = _blockOverlayRules.Count,
                    ActiveProtectionMode = _protectionMode,
                    DryRunMode = _dryRunMode,
                    ErrorMessage = "Simulated WFP apply failure (existing routing generation & Block overlay preserved)."
                };
            }

            List<FirewallRuleEntryDto> explicitSnapshot = plan.Rules != null
                ? new List<FirewallRuleEntryDto>(plan.Rules)
                : new List<FirewallRuleEntryDto>();
            List<FirewallRuleEntryDto> nextRules = new List<FirewallRuleEntryDto>(explicitSnapshot);
            var initialInheritedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            bool hasInheritableRules = explicitSnapshot.Exists(r => r != null && r.InheritToChildren);
            FirewallPlanDto effectivePlan = plan;
            if (hasInheritableRules)
            {
                List<FirewallRuleEntryDto> inheritedRules = ChildProcessInheritanceTracker.ResolveInheritedRules(nextRules);
                if (inheritedRules.Count > 0)
                {
                    foreach (FirewallRuleEntryDto ir in inheritedRules)
                    {
                        string pathKey = ChildProcessInheritanceTracker.NormalizePathKey(ir.AppPathOrId ?? string.Empty);
                        if (!string.IsNullOrEmpty(pathKey))
                        {
                            initialInheritedKeys.Add($"{ir.RuleId}|{pathKey}");
                        }
                    }

                    nextRules.AddRange(inheritedRules);
                    effectivePlan = ClonePlan(plan, nextRules, plan.BlockOverlayRules != null
                        ? new List<FirewallRuleEntryDto>(plan.BlockOverlayRules)
                        : new List<FirewallRuleEntryDto>(_blockOverlayRules));
                }
            }
            List<FirewallRuleEntryDto> nextOverlays = plan.BlockOverlayRules != null
                ? new List<FirewallRuleEntryDto>(plan.BlockOverlayRules)
                : new List<FirewallRuleEntryDto>(_blockOverlayRules);
            FirewallMode nextMode = plan.ProtectionMode;

            WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(effectivePlan, nextOverlays);
            var diagnosticMessages = new List<string>(compiled.Diagnostics.Count);
            foreach (WfpRuleDiagnostic diag in compiled.Diagnostics)
            {
                diagnosticMessages.Add($"[{diag.Code}] {diag.Message}");
            }

            // Apply to real WFP BEFORE mutating in-memory state so a WFP throw leaves state rolled back
            if (_wfpEnforcer != null)
            {
                try
                {
                    _wfpEnforcer.ApplyCompiledPlan(compiled);
                }
                catch (Exception ex)
                {
                    return CreateRollbackFailureResult($"WFP apply failed (rolled back): {ex.Message}", compiled, diagnosticMessages);
                }
            }

            _explicitRules.Clear();
            _explicitRules.AddRange(explicitSnapshot);
            _activeRules.Clear();
            _activeRules.AddRange(nextRules);
            _blockOverlayRules.Clear();
            _blockOverlayRules.AddRange(nextOverlays);
            _inheritedRuleDedupeKeys.Clear();
            foreach (string key in initialInheritedKeys)
            {
                _inheritedRuleDedupeKeys.Add(key);
            }
            _seenChildInstances.Clear();
            _seenChildInstanceOrder.Clear();
            RecordPendingMissingBlockRulesLocked(effectivePlan.Rules, nextOverlays, compiled.Diagnostics, out missingBlockPathsLog);
            _activeGeneration = plan.Generation;
            _protectionMode = nextMode;
            _activePlanTemplate = ClonePlan(plan, new List<FirewallRuleEntryDto>(), new List<FirewallRuleEntryDto>());
            _activePlanTemplate.SimulateFailureForTest = false;
            watcherToDispose = DetachProcessWatcherLocked(hasInheritableRules, out shouldStartWatcher, out watcherGeneration);

            result = new FirewallApplyResultDto
            {
                Applied = true,
                ActiveGeneration = _activeGeneration,
                AppliedRuleCount = _activeRules.Count,
                ActiveBlockOverlayCount = _blockOverlayRules.Count,
                CompiledFilterCount = compiled.Filters.Count,
                RejectedCoreRuleCount = compiled.RejectedCoreRuleCount,
                ActiveProtectionMode = _protectionMode,
                Diagnostics = diagnosticMessages,
                DryRunMode = _dryRunMode
            };
        }

        if (missingBlockPathsLog.Count > 0)
        {
            _onDiagnosticLog?.Invoke(
                $"[FirewallRuleEngine] Warning: {missingBlockPathsLog.Count} app-scoped Block/BlockOverlay rule path(s) were missing during ApplyPlan and are queued for re-compile when they reappear: {string.Join(", ", missingBlockPathsLog)}");
        }

        List<FirewallRuleEntryDto> rulesForWinFwSync;
        FirewallMode modeForWinFwSync;
        lock (_sync)
        {
            rulesForWinFwSync = new List<FirewallRuleEntryDto>(_activeRules);
            modeForWinFwSync = _protectionMode;
        }

        if (!_dryRunMode)
        {
            _windowsFirewallSync.SyncInboundAllowRules(rulesForWinFwSync, modeForWinFwSync, _onDiagnosticLog);
        }

        SyncProcessWatcherOutsideLock(watcherToDispose, shouldStartWatcher, watcherGeneration);
        return result;
    }

    public FirewallApplyResultDto ApplyBlockOverlay(List<FirewallRuleEntryDto> overlayRules)
    {
        lock (_sync)
        {
            List<FirewallRuleEntryDto> nextOverlays = overlayRules != null
                ? new List<FirewallRuleEntryDto>(overlayRules)
                : new List<FirewallRuleEntryDto>();

            WfpCompiledPlan compiled = (_protectionMode == FirewallMode.Disabled || _protectionMode == FirewallMode.BlockAll)
                ? new WfpCompiledPlan()
                : WfpFilterPlanCompiler.CompileOverlaysOnly(nextOverlays);

            if (_wfpEnforcer != null)
            {
                try
                {
                    _wfpEnforcer.ApplyCompiledOverlaysOnly(compiled);
                }
                catch (Exception ex)
                {
                    return CreateRollbackFailureResult($"WFP block overlay apply failed (rolled back): {ex.Message}", compiled);
                }
            }

            _blockOverlayRules.Clear();
            _blockOverlayRules.AddRange(nextOverlays);

            return new FirewallApplyResultDto
            {
                Applied = true,
                ActiveGeneration = _activeGeneration,
                AppliedRuleCount = _activeRules.Count,
                ActiveBlockOverlayCount = _blockOverlayRules.Count,
                CompiledFilterCount = compiled.Filters.Count,
                ActiveProtectionMode = _protectionMode,
                DryRunMode = _dryRunMode
            };
        }
    }

    private FirewallApplyResultDto CreateRollbackFailureResult(
        string errorMessage,
        WfpCompiledPlan compiled,
        List<string>? diagnostics = null) =>
        new FirewallApplyResultDto
        {
            Applied = false,
            ActiveGeneration = _activeGeneration,
            AppliedRuleCount = _activeRules.Count,
            ActiveBlockOverlayCount = _blockOverlayRules.Count,
            CompiledFilterCount = compiled.Filters.Count,
            RejectedCoreRuleCount = compiled.RejectedCoreRuleCount,
            ActiveProtectionMode = _protectionMode,
            Diagnostics = diagnostics ?? new List<string>(),
            DryRunMode = _dryRunMode,
            ErrorMessage = errorMessage
        };

    public void RecordBlockedEvent(BlockedConnectionEventDto ev)
    {
        if (ev == null) return;
        lock (_sync)
        {
            _blockedEvents.Add(ev.AppId, ev);
        }

        _onBlockedEventRecorded?.Invoke(ev);
    }

    public List<BlockedConnectionEventDto> GetBlockedEvents()
    {
        lock (_sync)
        {
            return _blockedEvents.ToListOldestFirst();
        }
    }

    public FirewallApplyResultDto Cleanup()
    {
        IDisposable? watcherToDispose;
        FirewallApplyResultDto result;

        lock (_sync)
        {
            if (_wfpEnforcer != null)
            {
                _wfpEnforcer.CleanupAllNextObjects();
            }

            _explicitRules.Clear();
            _activeRules.Clear();
            _blockOverlayRules.Clear();
            _inheritedRuleDedupeKeys.Clear();
            _seenChildInstances.Clear();
            _seenChildInstanceOrder.Clear();
            _pendingMissingBlockRules.Clear();
            _pendingMissingBlockPaths.Clear();
            _activeGeneration = 0;
            _protectionMode = FirewallMode.Disabled;
            _activePlanTemplate = null;
            watcherToDispose = DetachProcessWatcherLocked(enable: false, out _, out _);

            result = new FirewallApplyResultDto
            {
                Applied = true,
                ActiveGeneration = 0,
                AppliedRuleCount = 0,
                ActiveBlockOverlayCount = 0,
                CompiledFilterCount = 0,
                ActiveProtectionMode = FirewallMode.Disabled,
                DryRunMode = _dryRunMode
            };
        }

        if (watcherToDispose != null)
        {
            DisposeWatcherSafely(watcherToDispose);
        }

        if (!_dryRunMode)
        {
            _windowsFirewallSync.ClearAll(_onDiagnosticLog);
        }

        return result;
    }

    private IDisposable? DetachProcessWatcherLocked(bool enable, out bool shouldStart, out long startGeneration)
    {
        shouldStart = false;
        startGeneration = 0;

        if (enable && !_disposed)
        {
            if (_processWatcher == null)
            {
                shouldStart = true;
                startGeneration = ++_processWatcherGeneration;
            }
            return null;
        }

        _processWatcherGeneration++;
        IDisposable? watcher = _processWatcher;
        _processWatcher = null;
        return watcher;
    }

    private void SyncProcessWatcherOutsideLock(IDisposable? watcherToDispose, bool shouldStart, long startGeneration)
    {
        if (watcherToDispose != null)
        {
            DisposeWatcherSafely(watcherToDispose);
        }

        if (!shouldStart)
        {
            return;
        }

        _ = Task.Run(() =>
        {
            bool stillNeeded;
            lock (_sync)
            {
                stillNeeded = !_disposed && _processWatcherGeneration == startGeneration && _processWatcher == null;
            }

            if (!stillNeeded)
            {
                return;
            }

            IDisposable? newWatcher;
            try
            {
                newWatcher = ChildProcessInheritanceTracker.TryStartProcessWatcher(OnProcessStarted, _onDiagnosticLog);
            }
            catch (Exception ex)
            {
                _onDiagnosticLog?.Invoke($"[FirewallRuleEngine] Error starting process watcher in background: {ex.Message}");
                return;
            }

            if (newWatcher == null)
            {
                return;
            }

            bool installed = false;
            lock (_sync)
            {
                if (!_disposed && _processWatcherGeneration == startGeneration && _processWatcher == null)
                {
                    _processWatcher = newWatcher;
                    installed = true;
                }
            }

            if (!installed)
            {
                DisposeWatcherSafely(newWatcher);
            }
        });
    }

    private void DisposeWatcherSafely(IDisposable watcher)
    {
        try
        {
            watcher.Dispose();
        }
        catch (Exception ex)
        {
            _onDiagnosticLog?.Invoke($"[FirewallRuleEngine] Error disposing process watcher: {ex.Message}");
        }
    }

    private void OnProcessStarted(int pid, int parentPid)
    {
        bool shouldRecompileMissing;
        List<FirewallRuleEntryDto>? explicitSnapshot = null;
        long capturedGeneration;
        lock (_sync)
        {
            if (_disposed || _protectionMode == FirewallMode.Disabled)
            {
                return;
            }
            shouldRecompileMissing = _pendingMissingBlockRules.Count > 0;
            capturedGeneration = _activeGeneration;
            if (_explicitRules.Exists(r => r != null && r.InheritToChildren))
            {
                explicitSnapshot = new List<FirewallRuleEntryDto>(_explicitRules);
            }
        }

        if (shouldRecompileMissing)
        {
            RecompilePendingMissingBlockRules();
        }

        if (explicitSnapshot == null)
        {
            return;
        }

        List<FirewallRuleEntryDto> inherited = ChildProcessInheritanceTracker.ResolveInheritedRulesForProcess(
            pid,
            explicitSnapshot,
            out string childPathKey,
            out long childCreationTime,
            hintParentPid: parentPid);

        if (inherited.Count == 0 || string.IsNullOrEmpty(childPathKey))
        {
            return;
        }

        lock (_sync)
        {
            if (_disposed || _protectionMode == FirewallMode.Disabled || _activeGeneration != capturedGeneration)
            {
                return;
            }

            string? childInstanceKey = childCreationTime > 0 ? $"{pid}|{childCreationTime}" : null;
            if (childInstanceKey != null && _seenChildInstances.Contains(childInstanceKey))
            {
                return;
            }

            var newRules = new List<FirewallRuleEntryDto>();
            var normalNewRules = new List<FirewallRuleEntryDto>();
            var overlayNewRules = new List<FirewallRuleEntryDto>();
            var newKeys = new List<string>();
            foreach (FirewallRuleEntryDto rule in inherited)
            {
                string dedupeKey = $"{rule.RuleId}|{childPathKey}";
                if (_inheritedRuleDedupeKeys.Contains(dedupeKey)) continue;
                newRules.Add(rule);
                newKeys.Add(dedupeKey);
                if (rule.IsBlockOverlay)
                {
                    overlayNewRules.Add(rule);
                }
                else
                {
                    normalNewRules.Add(rule);
                }
            }

            if (newRules.Count == 0)
            {
                return;
            }

            var additionalFilters = new List<WfpFilterSpec>();
            if (normalNewRules.Count > 0)
            {
                var emptyPlan = new FirewallPlanDto
                {
                    Generation = _activeGeneration,
                    ProtectionMode = _protectionMode,
                    AllowLocalTraffic = false,
                    EnabledSystemExceptions = new List<SystemExceptionKind>(),
                    DnsAllowedAppPaths = new List<string>(),
                    Rules = new List<FirewallRuleEntryDto>(),
                    BlockOverlayRules = new List<FirewallRuleEntryDto>()
                };
                var emptyOverlays = new List<FirewallRuleEntryDto>();
                WfpCompiledPlan baseline = WfpFilterPlanCompiler.Compile(emptyPlan, emptyOverlays);

                var incrementalPlan = new FirewallPlanDto
                {
                    Generation = _activeGeneration,
                    ProtectionMode = _protectionMode,
                    AllowLocalTraffic = false,
                    EnabledSystemExceptions = new List<SystemExceptionKind>(),
                    DnsAllowedAppPaths = new List<string>(),
                    Rules = normalNewRules,
                    BlockOverlayRules = emptyOverlays
                };
                WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(incrementalPlan, emptyOverlays);
                for (int i = baseline.Filters.Count; i < compiled.Filters.Count; i++)
                {
                    WfpFilterSpec spec = compiled.Filters[i];
                    if (!spec.IsOverlay)
                    {
                        additionalFilters.Add(spec);
                    }
                }
            }

            if (overlayNewRules.Count > 0 && _protectionMode != FirewallMode.Disabled)
            {
                WfpCompiledPlan compiledOverlays = WfpFilterPlanCompiler.CompileOverlaysOnly(overlayNewRules);
                additionalFilters.AddRange(compiledOverlays.Filters);
            }

            if (_wfpEnforcer != null && additionalFilters.Count > 0)
            {
                try
                {
                    _wfpEnforcer.ApplyAdditionalFilters(additionalFilters);
                }
                catch (Exception ex)
                {
                    _onDiagnosticLog?.Invoke($"[FirewallRuleEngine] Failed to apply inherited WFP filters for PID {pid}: {ex.Message}");
                    return;
                }
            }

            if (childInstanceKey != null)
            {
                RecordSeenChildInstanceLocked(childInstanceKey);
            }

            _activeRules.AddRange(newRules);
            foreach (string key in newKeys)
            {
                _inheritedRuleDedupeKeys.Add(key);
            }

            _onDiagnosticLog?.Invoke($"[FirewallRuleEngine] Added {newRules.Count} inherited WFP rule(s) ({additionalFilters.Count} filter(s)) for child PID {pid} ({childPathKey}).");
        }
    }

    public int RecompilePendingMissingBlockRules(Func<string, bool>? fileExists = null)
    {
        Func<string, bool> exists = fileExists ?? File.Exists;
        int recompiledCount = 0;

        lock (_sync)
        {
            if (_disposed || _protectionMode == FirewallMode.Disabled || _pendingMissingBlockRules.Count == 0)
            {
                return 0;
            }

            var readyNormal = new List<FirewallRuleEntryDto>();
            var readyOverlay = new List<FirewallRuleEntryDto>();
            var remaining = new List<FirewallRuleEntryDto>();

            foreach (FirewallRuleEntryDto rule in _pendingMissingBlockRules)
            {
                string path = (rule.AppPathOrId ?? string.Empty).Trim();
                if (path.Length > 0 && Path.IsPathRooted(path) && exists(path))
                {
                    if (rule.IsBlockOverlay)
                    {
                        readyOverlay.Add(rule);
                    }
                    else
                    {
                        readyNormal.Add(rule);
                    }
                }
                else
                {
                    remaining.Add(rule);
                }
            }

            if (readyNormal.Count == 0 && readyOverlay.Count == 0)
            {
                return 0;
            }

            var additionalFilters = new List<WfpFilterSpec>();
            if (readyNormal.Count > 0)
            {
                var emptyOverlays = new List<FirewallRuleEntryDto>();
                var emptyPlan = new FirewallPlanDto
                {
                    Generation = _activeGeneration,
                    ProtectionMode = _protectionMode,
                    AllowLocalTraffic = false,
                    EnabledSystemExceptions = new List<SystemExceptionKind>(),
                    DnsAllowedAppPaths = new List<string>(),
                    Rules = new List<FirewallRuleEntryDto>(),
                    BlockOverlayRules = emptyOverlays
                };
                WfpCompiledPlan baseline = WfpFilterPlanCompiler.Compile(emptyPlan, emptyOverlays);

                var incrementalPlan = new FirewallPlanDto
                {
                    Generation = _activeGeneration,
                    ProtectionMode = _protectionMode,
                    AllowLocalTraffic = false,
                    EnabledSystemExceptions = new List<SystemExceptionKind>(),
                    DnsAllowedAppPaths = new List<string>(),
                    Rules = readyNormal,
                    BlockOverlayRules = emptyOverlays
                };
                WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(incrementalPlan, emptyOverlays);
                for (int i = baseline.Filters.Count; i < compiled.Filters.Count; i++)
                {
                    WfpFilterSpec spec = compiled.Filters[i];
                    if (!spec.IsOverlay)
                    {
                        additionalFilters.Add(spec);
                    }
                }
            }

            if (readyOverlay.Count > 0 && _protectionMode != FirewallMode.Disabled)
            {
                WfpCompiledPlan compiledOverlays = WfpFilterPlanCompiler.CompileOverlaysOnly(readyOverlay);
                additionalFilters.AddRange(compiledOverlays.Filters);
            }

            if (_wfpEnforcer != null && additionalFilters.Count > 0)
            {
                try
                {
                    _wfpEnforcer.ApplyAdditionalFilters(additionalFilters);
                }
                catch (Exception ex)
                {
                    _onDiagnosticLog?.Invoke($"[FirewallRuleEngine] Failed to apply recompiled missing block rule(s): {ex.Message}");
                    return 0;
                }
            }

            _pendingMissingBlockRules.Clear();
            _pendingMissingBlockRules.AddRange(remaining);
            _pendingMissingBlockPaths.Clear();
            foreach (FirewallRuleEntryDto r in remaining)
            {
                string p = (r.AppPathOrId ?? string.Empty).Trim();
                if (p.Length > 0) _pendingMissingBlockPaths.Add(p);
            }

            recompiledCount = readyNormal.Count + readyOverlay.Count;
        }

        if (recompiledCount > 0)
        {
            _onDiagnosticLog?.Invoke($"[FirewallRuleEngine] Recompiled {recompiledCount} previously missing app-scoped Block/BlockOverlay rule(s).");
        }

        return recompiledCount;
    }

    private void RecordPendingMissingBlockRulesLocked(
        IReadOnlyList<FirewallRuleEntryDto>? rules,
        IReadOnlyList<FirewallRuleEntryDto>? overlays,
        IReadOnlyList<WfpRuleDiagnostic>? diagnostics,
        out List<string> loggedPaths)
    {
        _pendingMissingBlockRules.Clear();
        _pendingMissingBlockPaths.Clear();
        var paths = new List<string>();
        loggedPaths = paths;

        if (diagnostics == null || diagnostics.Count == 0)
        {
            return;
        }

        var skippedRuleIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (WfpRuleDiagnostic diag in diagnostics)
        {
            if (diag != null
                && string.Equals(diag.Code, "UserAppRuleSkippedInvalidPath", StringComparison.OrdinalIgnoreCase)
                && !string.IsNullOrWhiteSpace(diag.RuleId))
            {
                skippedRuleIds.Add(diag.RuleId!);
            }
        }

        if (skippedRuleIds.Count == 0)
        {
            return;
        }

        void Collect(IReadOnlyList<FirewallRuleEntryDto>? source, bool forceOverlay)
        {
            if (source == null) return;
            foreach (FirewallRuleEntryDto rule in source)
            {
                if (rule == null || rule.ScopeKind != FirewallRuleScopeKind.App) continue;
                bool isBlockOrOverlay = forceOverlay || rule.IsBlockOverlay || rule.Action == FirewallRuleAction.Block;
                if (!isBlockOrOverlay) continue;
                if (string.IsNullOrWhiteSpace(rule.RuleId) || !skippedRuleIds.Contains(rule.RuleId)) continue;

                string path = (rule.AppPathOrId ?? string.Empty).Trim();
                if (path.Length == 0 || path.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase) || !Path.IsPathRooted(path))
                {
                    continue;
                }

                _pendingMissingBlockRules.Add(forceOverlay && !rule.IsBlockOverlay
                    ? new FirewallRuleEntryDto
                    {
                        RuleId = rule.RuleId,
                        Action = FirewallRuleAction.Block,
                        Direction = rule.Direction,
                        ScopeKind = rule.ScopeKind,
                        AppPathOrId = rule.AppPathOrId,
                        DestinationPattern = rule.DestinationPattern,
                        NetworkZone = rule.NetworkZone,
                        IsProxyOnlyBypassBlock = rule.IsProxyOnlyBypassBlock,
                        IsBlockOverlay = true,
                        Reason = rule.Reason,
                        ExpectedFileHashSha256 = rule.ExpectedFileHashSha256,
                        InheritToChildren = rule.InheritToChildren,
                        ExpirationMode = rule.ExpirationMode,
                        ExpiresAtUtc = rule.ExpiresAtUtc
                    }
                    : rule);

                if (_pendingMissingBlockPaths.Add(path))
                {
                    paths.Add(path);
                }
            }
        }

        Collect(rules, forceOverlay: false);
        Collect(overlays, forceOverlay: true);
    }

    private void RecordSeenChildInstanceLocked(string key)
    {
        if (!_seenChildInstances.Add(key)) return;
        _seenChildInstanceOrder.Enqueue(key);
        while (_seenChildInstances.Count > MaxSeenChildInstances && _seenChildInstanceOrder.Count > 0)
        {
            string oldest = _seenChildInstanceOrder.Dequeue();
            _seenChildInstances.Remove(oldest);
        }
    }

    private static FirewallPlanDto ClonePlan(
        FirewallPlanDto source,
        List<FirewallRuleEntryDto> rules,
        List<FirewallRuleEntryDto> blockOverlayRules) =>
        new FirewallPlanDto
        {
            Generation = source.Generation,
            PolicyId = source.PolicyId,
            ProtectionMode = source.ProtectionMode,
            AllowLocalTraffic = source.AllowLocalTraffic,
            SimulateFailureForTest = source.SimulateFailureForTest,
            EnabledSystemExceptions = source.EnabledSystemExceptions != null
                ? new List<SystemExceptionKind>(source.EnabledSystemExceptions)
                : new List<SystemExceptionKind>(),
            SvchostExePath = source.SvchostExePath,
            PingExePath = source.PingExePath,
            DnsAllowedAppPaths = source.DnsAllowedAppPaths != null
                ? new List<string>(source.DnsAllowedAppPaths)
                : new List<string>(),
            AllowedDohEndpoints = source.AllowedDohEndpoints != null
                ? new List<string>(source.AllowedDohEndpoints)
                : new List<string>(),
            Rules = rules,
            BlockOverlayRules = blockOverlayRules
        };

    public void Dispose()
    {
        IDisposable? watcherToDispose;
        lock (_sync)
        {
            _disposed = true;
            watcherToDispose = DetachProcessWatcherLocked(enable: false, out _, out _);
        }
        if (watcherToDispose != null)
        {
            DisposeWatcherSafely(watcherToDispose);
        }
        _wfpEnforcer?.Dispose();
    }
}
