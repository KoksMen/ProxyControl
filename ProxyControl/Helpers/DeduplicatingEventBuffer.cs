using System;
using System.Collections.Generic;
using ProxyControl.Contracts;

namespace ProxyControl.Helpers;

/// <summary>
/// Dual-mode bounded event buffer holding both a per-app-quota raw ring buffer
/// and a deduplicated aggregate view keyed by <typeparamref name="TKey"/>.
/// </summary>
internal sealed class DeduplicatingEventBuffer<TEvent, TKey>
    where TEvent : class
    where TKey : notnull
{
    private readonly PerAppQuotaRingBuffer<TEvent> _raw;
    private readonly PerAppQuotaRingBuffer<TEvent> _aggregated;
    private readonly Dictionary<TKey, TEvent> _aggregatedIndex;
    private readonly Func<TEvent, string?> _appKeySelector;
    private readonly Func<TEvent, TKey> _keySelector;
    private readonly Func<TEvent, TEvent> _cloneForAggregation;
    private readonly Action<TEvent, TEvent> _mergeIntoAggregate;

    public DeduplicatingEventBuffer(
        int capacity,
        Func<TEvent, string?> appKeySelector,
        Func<TEvent, TKey> keySelector,
        IEqualityComparer<TKey> keyComparer,
        Func<TEvent, TEvent> cloneForAggregation,
        Action<TEvent, TEvent> mergeIntoAggregate)
    {
        _raw = new PerAppQuotaRingBuffer<TEvent>(capacity);
        _aggregated = new PerAppQuotaRingBuffer<TEvent>(capacity);
        _aggregatedIndex = new Dictionary<TKey, TEvent>(keyComparer);
        _appKeySelector = appKeySelector ?? throw new ArgumentNullException(nameof(appKeySelector));
        _keySelector = keySelector ?? throw new ArgumentNullException(nameof(keySelector));
        _cloneForAggregation = cloneForAggregation ?? throw new ArgumentNullException(nameof(cloneForAggregation));
        _mergeIntoAggregate = mergeIntoAggregate ?? throw new ArgumentNullException(nameof(mergeIntoAggregate));
    }

    public void Add(TEvent item)
    {
        string? appKey = _appKeySelector(item);
        _raw.Add(appKey, item);

        TKey key = _keySelector(item);
        if (_aggregatedIndex.TryGetValue(key, out TEvent? existing))
        {
            _mergeIntoAggregate(existing, item);
            _aggregated.PromoteToNewest(_appKeySelector(existing), existing);
            return;
        }

        TEvent aggregated = _cloneForAggregation(item);
        _aggregatedIndex[key] = aggregated;
        _aggregated.Add(_appKeySelector(aggregated), aggregated, out bool evicted, out TEvent? evictedItem);
        if (evicted && evictedItem != null)
        {
            _aggregatedIndex.Remove(_keySelector(evictedItem));
        }
    }

    public bool TryGetAggregated(TKey key, out TEvent? item) =>
        _aggregatedIndex.TryGetValue(key, out item);

    public List<TEvent> GetRawOldestFirst() => _raw.ToListOldestFirst();
    public List<TEvent> GetRawNewestFirst() => _raw.ToListNewestFirst();
    public List<TEvent> GetAggregatedOldestFirst() => _aggregated.ToListOldestFirst();
    public List<TEvent> GetAggregatedNewestFirst() => _aggregated.ToListNewestFirst();

    public void Clear()
    {
        _raw.Clear();
        _aggregated.Clear();
        _aggregatedIndex.Clear();
    }
}
