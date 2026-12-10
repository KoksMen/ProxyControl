using System;
using System.Collections.Generic;

namespace ProxyControl.Contracts;

/// <summary>
/// Bounded ring buffer with per-app fair-share eviction so a single noisy process
/// cannot evict entries belonging to quieter processes.
/// </summary>
public sealed class PerAppQuotaRingBuffer<T>
{
    private readonly int _capacity;
    private readonly LinkedList<Entry> _chronological = new LinkedList<Entry>();
    private readonly Dictionary<string, LinkedList<LinkedListNode<Entry>>> _byApp =
        new Dictionary<string, LinkedList<LinkedListNode<Entry>>>(StringComparer.OrdinalIgnoreCase);
    private long _nextSequence;

    private readonly struct Entry
    {
        public Entry(string appKey, T value, long sequence)
        {
            AppKey = appKey;
            Value = value;
            Sequence = sequence;
        }

        public string AppKey { get; }
        public T Value { get; }
        public long Sequence { get; }
    }

    public PerAppQuotaRingBuffer(int capacity)
    {
        if (capacity <= 0)
            throw new ArgumentOutOfRangeException(nameof(capacity), "Capacity must be positive.");

        _capacity = capacity;
    }

    public int Capacity => _capacity;
    public int Count => _chronological.Count;

    public static string NormalizeAppKey(string? appKey) =>
        string.IsNullOrWhiteSpace(appKey) ? "System" : appKey!.Trim();

    public void Add(string? appKey, T item) => Add(appKey, item, out _, out _);

    public void Add(string? appKey, T item, out bool evicted, out T? evictedItem)
    {
        string normalized = NormalizeAppKey(appKey);
        evicted = false;
        evictedItem = default;

        if (_chronological.Count >= _capacity)
        {
            evicted = TryEvictFromNoisiestApp(out evictedItem);
        }

        var node = _chronological.AddLast(new Entry(normalized, item, _nextSequence++));
        if (!_byApp.TryGetValue(normalized, out var appNodes))
        {
            appNodes = new LinkedList<LinkedListNode<Entry>>();
            _byApp[normalized] = appNodes;
        }

        appNodes.AddLast(node);
    }

    public bool PromoteToNewest(string? appKey, T item)
    {
        string normalized = NormalizeAppKey(appKey);
        if (!_byApp.TryGetValue(normalized, out var appNodes))
            return false;

        var comparer = EqualityComparer<T>.Default;
        for (var appNode = appNodes.First; appNode != null; appNode = appNode.Next)
        {
            var chronoNode = appNode.Value;
            if (!comparer.Equals(chronoNode.Value.Value, item))
                continue;

            if (ReferenceEquals(chronoNode, _chronological.Last))
                return true;

            _chronological.Remove(chronoNode);
            appNodes.Remove(appNode);

            var updated = _chronological.AddLast(new Entry(normalized, item, _nextSequence++));
            appNodes.AddLast(updated);
            return true;
        }

        return false;
    }

    public int RemoveWhere(Func<T, bool> predicate)
    {
        if (predicate == null) throw new ArgumentNullException(nameof(predicate));

        int removed = 0;
        var current = _chronological.First;
        while (current != null)
        {
            var next = current.Next;
            if (predicate(current.Value.Value))
            {
                RemoveChronologicalNode(current);
                removed++;
            }
            current = next;
        }

        return removed;
    }

    public void Clear()
    {
        _chronological.Clear();
        _byApp.Clear();
    }

    public List<T> ToListOldestFirst()
    {
        var result = new List<T>(_chronological.Count);
        for (var node = _chronological.First; node != null; node = node.Next)
        {
            result.Add(node.Value.Value);
        }
        return result;
    }

    public List<T> ToListNewestFirst()
    {
        var result = new List<T>(_chronological.Count);
        for (var node = _chronological.Last; node != null; node = node.Previous)
        {
            result.Add(node.Value.Value);
        }
        return result;
    }

    private bool TryEvictFromNoisiestApp(out T? evictedItem)
    {
        string? victimApp = null;
        LinkedList<LinkedListNode<Entry>>? victimNodes = null;
        int maxCount = -1;
        long oldestSequence = long.MaxValue;

        foreach (var kvp in _byApp)
        {
            var nodes = kvp.Value;
            if (nodes.Count == 0 || nodes.First == null)
                continue;

            long firstSeq = nodes.First.Value.Value.Sequence;
            if (nodes.Count > maxCount || (nodes.Count == maxCount && firstSeq < oldestSequence))
            {
                maxCount = nodes.Count;
                oldestSequence = firstSeq;
                victimApp = kvp.Key;
                victimNodes = nodes;
            }
        }

        if (victimApp == null || victimNodes == null || victimNodes.First == null)
        {
            evictedItem = default;
            return false;
        }

        var victimChronoNode = victimNodes.First.Value;
        evictedItem = victimChronoNode.Value.Value;
        victimNodes.RemoveFirst();
        _chronological.Remove(victimChronoNode);
        if (victimNodes.Count == 0)
        {
            _byApp.Remove(victimApp);
        }

        return true;
    }

    private void RemoveChronologicalNode(LinkedListNode<Entry> chronoNode)
    {
        string appKey = chronoNode.Value.AppKey;
        _chronological.Remove(chronoNode);
        if (_byApp.TryGetValue(appKey, out var appNodes))
        {
            for (var n = appNodes.First; n != null; n = n.Next)
            {
                if (ReferenceEquals(n.Value, chronoNode))
                {
                    appNodes.Remove(n);
                    break;
                }
            }
            if (appNodes.Count == 0)
            {
                _byApp.Remove(appKey);
            }
        }
    }
}
