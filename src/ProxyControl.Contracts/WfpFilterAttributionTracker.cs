using System;
using System.Collections.Generic;

namespace ProxyControl.Contracts;

/// <summary>
/// Tracks active and retired WFP filter IDs across plan generations so delayed
/// FWPM_NET_EVENT_TYPE_CLASSIFY_DROP notifications keep accurate attribution
/// without evicting active-plan filters.
/// </summary>
public sealed class WfpFilterAttributionTracker
{
    public const string ExternalOrUnknownReason = "ExternalOrUnknownWfpFilter";
    public const string DefaultDenyReason = "DefaultDeny";

    private readonly int _maxRetiredEntries;
    private readonly object _sync = new object();
    private readonly Dictionary<ulong, (string Reason, WfpLayerKind Layer)> _activeFilters =
        new Dictionary<ulong, (string Reason, WfpLayerKind Layer)>();
    private readonly Dictionary<ulong, (string Reason, WfpLayerKind Layer)> _retiredFilters =
        new Dictionary<ulong, (string Reason, WfpLayerKind Layer)>();
    private readonly Queue<ulong> _retiredOrder = new Queue<ulong>();
    private volatile bool _isFirewallDisabled;

    public WfpFilterAttributionTracker(int maxRetiredEntries = 4096)
    {
        _maxRetiredEntries = maxRetiredEntries > 0 ? maxRetiredEntries : 4096;
    }

    public bool IsFirewallDisabled => _isFirewallDisabled;

    /// <summary>
    /// Atomically promotes a committed WFP plan's filter registrations and retires the previous generation.
    /// Call only after the WFP transaction commits.
    /// </summary>
    public void CommitPlan(
        bool isFirewallDisabled,
        IEnumerable<(ulong FilterId, string Reason, WfpLayerKind Layer)>? activeFilters = null)
    {
        lock (_sync)
        {
            foreach (KeyValuePair<ulong, (string Reason, WfpLayerKind Layer)> kvp in _activeFilters)
            {
                RetireEntryLocked(kvp.Key, kvp.Value);
            }

            _activeFilters.Clear();

            if (activeFilters != null)
            {
                foreach ((ulong filterId, string reason, WfpLayerKind layer) in activeFilters)
                {
                    if (filterId == 0) continue;
                    string safeReason = string.IsNullOrWhiteSpace(reason) ? DefaultDenyReason : reason;
                    _activeFilters[filterId] = (safeReason, layer);
                    _retiredFilters.Remove(filterId);
                }
            }

            _isFirewallDisabled = isFirewallDisabled;
        }
    }

    public void AddActiveFilters(IEnumerable<(ulong FilterId, string Reason, WfpLayerKind Layer)> activeFilters)
    {
        if (activeFilters == null) return;

        lock (_sync)
        {
            AddActiveFiltersLocked(activeFilters);
        }
    }

    /// <summary>
    /// Atomically retires the specified active filter IDs into the archive and registers newly added active filters.
    /// Used when replacing overlay filters without replacing the full WFP plan.
    /// </summary>
    public void ReplaceActiveFilters(
        IEnumerable<ulong>? retiredFilterIds,
        IEnumerable<(ulong FilterId, string Reason, WfpLayerKind Layer)>? activeFilters)
    {
        lock (_sync)
        {
            if (retiredFilterIds != null)
            {
                foreach (ulong filterId in retiredFilterIds)
                {
                    if (filterId == 0) continue;
                    if (_activeFilters.TryGetValue(filterId, out (string Reason, WfpLayerKind Layer) entry))
                    {
                        _activeFilters.Remove(filterId);
                        RetireEntryLocked(filterId, entry);
                    }
                }
            }

            if (activeFilters != null)
            {
                AddActiveFiltersLocked(activeFilters);
            }
        }
    }

    private void AddActiveFiltersLocked(IEnumerable<(ulong FilterId, string Reason, WfpLayerKind Layer)> activeFilters)
    {
        foreach ((ulong filterId, string reason, WfpLayerKind layer) in activeFilters)
        {
            if (filterId == 0) continue;
            string safeReason = string.IsNullOrWhiteSpace(reason) ? DefaultDenyReason : reason;
            _activeFilters[filterId] = (safeReason, layer);
            _retiredFilters.Remove(filterId);
        }
    }

    public bool TryResolveBlockedEvent(ulong filterId, out string reason, out WfpLayerKind? layer)
    {
        if (filterId != 0)
        {
            lock (_sync)
            {
                if (_activeFilters.TryGetValue(filterId, out (string Reason, WfpLayerKind Layer) activeEntry))
                {
                    reason = activeEntry.Reason;
                    layer = activeEntry.Layer;
                    return true;
                }

                if (_retiredFilters.TryGetValue(filterId, out (string Reason, WfpLayerKind Layer) retiredEntry))
                {
                    reason = retiredEntry.Reason;
                    layer = retiredEntry.Layer;
                    return true;
                }
            }
        }

        if (_isFirewallDisabled)
        {
            reason = string.Empty;
            layer = null;
            return false;
        }

        reason = ExternalOrUnknownReason;
        layer = null;
        return true;
    }

    private void RetireEntryLocked(ulong filterId, (string Reason, WfpLayerKind Layer) entry)
    {
        if (filterId == 0) return;

        if (!_retiredFilters.ContainsKey(filterId))
        {
            _retiredOrder.Enqueue(filterId);
        }

        _retiredFilters[filterId] = entry;

        while (_retiredFilters.Count > _maxRetiredEntries && _retiredOrder.Count > 0)
        {
            ulong oldest = _retiredOrder.Dequeue();
            _retiredFilters.Remove(oldest);
        }
    }
}
