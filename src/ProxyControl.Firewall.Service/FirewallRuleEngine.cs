using System;
using System.Collections.Generic;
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
    private readonly List<FirewallRuleEntryDto> _activeRules = new List<FirewallRuleEntryDto>();
    private readonly List<FirewallRuleEntryDto> _blockOverlayRules = new List<FirewallRuleEntryDto>();
    public const int MaxBlockedEventsCapacity = 2000;
    private readonly PerAppQuotaRingBuffer<BlockedConnectionEventDto> _blockedEvents =
        new PerAppQuotaRingBuffer<BlockedConnectionEventDto>(MaxBlockedEventsCapacity);
    private long _activeGeneration;
    private FirewallMode _protectionMode = FirewallMode.Normal;

    public FirewallRuleEngine(
        bool dryRunMode = true,
        Action<BlockedConnectionEventDto>? onBlockedEventRecorded = null,
        Action<string>? onDiagnosticLog = null)
    {
        _dryRunMode = dryRunMode;
        _onBlockedEventRecorded = onBlockedEventRecorded;
        if (!_dryRunMode)
        {
            _wfpEnforcer = new RealWfpEnforcer(RecordBlockedEvent, onDiagnosticLog);
        }
    }

    public long ActiveGeneration { get { lock (_sync) return _activeGeneration; } }
    public int ActiveBlockOverlayCount { get { lock (_sync) return _blockOverlayRules.Count; } }
    public FirewallMode ActiveProtectionMode { get { lock (_sync) return _protectionMode; } }
    public bool WfpModified => !_dryRunMode && _activeGeneration > 0;

    public FirewallApplyResultDto ApplyPlan(FirewallPlanDto plan)
    {
        if (plan == null) throw new ArgumentNullException(nameof(plan));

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

            List<FirewallRuleEntryDto> nextRules = plan.Rules != null
                ? new List<FirewallRuleEntryDto>(plan.Rules)
                : new List<FirewallRuleEntryDto>();
            FirewallPlanDto effectivePlan = plan;
            if (nextRules.Exists(r => r != null && r.InheritToChildren))
            {
                List<FirewallRuleEntryDto> inheritedRules = ChildProcessInheritanceTracker.ResolveInheritedRules(nextRules);
                if (inheritedRules.Count > 0)
                {
                    nextRules.AddRange(inheritedRules);
                    effectivePlan = new FirewallPlanDto
                    {
                        Generation = plan.Generation,
                        ProtectionMode = plan.ProtectionMode,
                        Rules = nextRules,
                        BlockOverlayRules = plan.BlockOverlayRules,
                        AllowLocalTraffic = plan.AllowLocalTraffic,
                        SimulateFailureForTest = plan.SimulateFailureForTest
                    };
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

            _activeRules.Clear();
            _activeRules.AddRange(nextRules);
            _blockOverlayRules.Clear();
            _blockOverlayRules.AddRange(nextOverlays);
            _activeGeneration = plan.Generation;
            _protectionMode = nextMode;

            return new FirewallApplyResultDto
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
        lock (_sync)
        {
            if (_wfpEnforcer != null)
            {
                _wfpEnforcer.CleanupAllNextObjects();
            }

            _activeRules.Clear();
            _blockOverlayRules.Clear();
            _activeGeneration = 0;
            _protectionMode = FirewallMode.Disabled;

            return new FirewallApplyResultDto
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
    }

    public void Dispose()
    {
        _wfpEnforcer?.Dispose();
    }
}
