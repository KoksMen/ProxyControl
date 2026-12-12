using System;
using System.Collections.Generic;
using System.Globalization;

namespace ProxyControl.Contracts;

/// <summary>
/// Formats blocked connection events into consistent single-line diagnostic records.
/// </summary>
public static class FirewallHistoryLogFormatter
{
    public static string GetBlockedEventCategory(BlockedConnectionEventDto? ev) =>
        ev != null && string.Equals(ev.Transport, "WFP", StringComparison.OrdinalIgnoreCase)
            ? "WfpBlocked"
            : "FirewallBlocked";

    public static bool IsWarningHostsAction(string? action) =>
        action is "Error"
            or "ConflictDetected"
            or "LockConflict"
            or "ReadConflict"
            or "SecurityBlocked"
            or "Detected"
            or "Restored";

    public static string FormatBlockedEvent(BlockedConnectionEventDto ev)
    {
        if (ev == null) throw new ArgumentNullException(nameof(ev));

        string app = string.IsNullOrWhiteSpace(ev.AppId) ? "unknown" : ev.AppId.Trim();
        string endpoint = WfpPathAndEndpointHelper.FormatEndpoint(ev.Destination, ev.Port);
        if (string.IsNullOrWhiteSpace(endpoint)) endpoint = "*";
        string protocol = string.IsNullOrWhiteSpace(ev.Protocol) ? "IP" : ev.Protocol.Trim();
        string direction = string.IsNullOrWhiteSpace(ev.Direction) ? "Outbound" : ev.Direction.Trim();
        string transport = string.IsNullOrWhiteSpace(ev.Transport) ? "WFP" : ev.Transport.Trim();
        string reason = string.IsNullOrWhiteSpace(ev.ReasonCode) ? "Unknown" : ev.ReasonCode.Trim();
        string explanation = string.IsNullOrWhiteSpace(ev.Explanation) ? string.Empty : ev.Explanation.Trim();

        return string.Format(
            CultureInfo.InvariantCulture,
            "BLOCKED app=\"{0}\" dst=\"{1}\" proto={2} dir={3} transport={4} reason=\"{5}\" detail=\"{6}\"",
            app,
            endpoint,
            protocol,
            direction,
            transport,
            reason,
            explanation);
    }
}

/// <summary>
/// Tracks already-logged BlockedConnectionEventDto entries across periodic 500-item snapshot polls
/// and direct in-process proxy block notifications so no event is logged twice.
/// </summary>
public sealed class FirewallEventDeltaTracker
{
    private const int MaxPendingDirectEntries = 4096;

    private readonly object _sync = new object();
    private Dictionary<string, int> _lastSnapshotCounts = new Dictionary<string, int>(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _pendingDirectCounts = new Dictionary<string, int>(StringComparer.Ordinal);
    private readonly Queue<string> _pendingDirectOrder = new Queue<string>();

    public static string BuildEventKey(BlockedConnectionEventDto ev)
    {
        if (ev == null) return string.Empty;

        return string.Format(
            CultureInfo.InvariantCulture,
            "{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}",
            ev.TimestampUtc.UtcTicks,
            (ev.AppId ?? string.Empty).Trim(),
            (ev.Destination ?? string.Empty).Trim(),
            ev.Port,
            (ev.Protocol ?? string.Empty).Trim(),
            (ev.Transport ?? string.Empty).Trim(),
            (ev.Direction ?? string.Empty).Trim(),
            (ev.ReasonCode ?? string.Empty).Trim(),
            (ev.Explanation ?? string.Empty).Trim());
    }

    /// <summary>
    /// Marks a directly captured event (e.g. from PolicyCoordinator.RecordBlockedEventAsync) as already logged
    /// so a subsequent snapshot poll containing the same event will not emit a duplicate log line.
    /// </summary>
    public bool MarkDirectRecorded(BlockedConnectionEventDto ev)
    {
        if (ev == null) return false;

        string key = BuildEventKey(ev);
        lock (_sync)
        {
            _pendingDirectCounts[key] = _pendingDirectCounts.TryGetValue(key, out int existing)
                ? existing + 1
                : 1;
            _pendingDirectOrder.Enqueue(key);

            while (_pendingDirectOrder.Count > MaxPendingDirectEntries)
            {
                string oldest = _pendingDirectOrder.Dequeue();
                if (_pendingDirectCounts.TryGetValue(oldest, out int count))
                {
                    if (count <= 1) _pendingDirectCounts.Remove(oldest);
                    else _pendingDirectCounts[oldest] = count - 1;
                }
            }

            return true;
        }
    }

    /// <summary>
    /// Exports currently remembered event keys so a restarted client can restore cross-restart deduplication state.
    /// </summary>
    public List<string> ExportRememberedKeys()
    {
        lock (_sync)
        {
            var keys = new List<string>(_lastSnapshotCounts.Count + _pendingDirectCounts.Count);
            foreach (KeyValuePair<string, int> kvp in _lastSnapshotCounts)
            {
                for (int i = 0; i < kvp.Value; i++)
                {
                    keys.Add(kvp.Key);
                }
            }

            foreach (KeyValuePair<string, int> kvp in _pendingDirectCounts)
            {
                for (int i = 0; i < kvp.Value; i++)
                {
                    keys.Add(kvp.Key);
                }
            }

            return keys;
        }
    }

    /// <summary>
    /// Restores previously persisted event keys into the snapshot multiset on startup.
    /// </summary>
    public void RestoreRememberedKeys(IEnumerable<string>? keys)
    {
        if (keys == null) return;

        lock (_sync)
        {
            foreach (string raw in keys)
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;
                string key = raw.Trim();
                _lastSnapshotCounts[key] = _lastSnapshotCounts.TryGetValue(key, out int existing)
                    ? existing + 1
                    : 1;
            }
        }
    }

    /// <summary>
    /// Returns only the newly observed events from a chronological snapshot, updating the previous-snapshot multiset.
    /// </summary>
    public List<BlockedConnectionEventDto> CollectNewEvents(IEnumerable<BlockedConnectionEventDto>? chronologicalSnapshot)
    {
        var result = new List<BlockedConnectionEventDto>();
        if (chronologicalSnapshot == null)
        {
            return result;
        }

        lock (_sync)
        {
            var nextSnapshotCounts = new Dictionary<string, int>(StringComparer.Ordinal);
            var seenInCurrentSnapshot = new Dictionary<string, int>(StringComparer.Ordinal);

            foreach (BlockedConnectionEventDto ev in chronologicalSnapshot)
            {
                if (ev == null) continue;

                string key = BuildEventKey(ev);
                int occIndex = seenInCurrentSnapshot.TryGetValue(key, out int count) ? count : 0;
                seenInCurrentSnapshot[key] = occIndex + 1;
                nextSnapshotCounts[key] = occIndex + 1;

                int prevCount = _lastSnapshotCounts.TryGetValue(key, out int p) ? p : 0;
                if (occIndex < prevCount)
                {
                    // Present in previous snapshot -> already processed
                    continue;
                }

                if (_pendingDirectCounts.TryGetValue(key, out int directCount) && directCount > 0)
                {
                    // Already logged directly in-process before arriving in snapshot poll
                    if (directCount <= 1) _pendingDirectCounts.Remove(key);
                    else _pendingDirectCounts[key] = directCount - 1;
                    continue;
                }

                result.Add(ev);
            }

            _lastSnapshotCounts = nextSnapshotCounts;
            return result;
        }
    }
}
