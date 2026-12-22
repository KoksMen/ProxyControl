using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;

namespace ProxyControl.Helpers;

/// <summary>
/// ObservableCollection that supports atomic batch updates with a single Reset notification
/// instead of emitting per-item CollectionChanged events.
/// </summary>
public sealed class BatchObservableCollection<T> : ObservableCollection<T>
{
    public void ReplaceAll(IEnumerable<T> items)
    {
        ArgumentNullException.ThrowIfNull(items);
        CheckReentrancy();

        Items.Clear();
        foreach (T item in items)
        {
            Items.Add(item);
        }

        RaiseReset();
    }

    public void PrependBatchAndTrim(IReadOnlyList<T> newestFirstItems, int maxCount)
    {
        ArgumentNullException.ThrowIfNull(newestFirstItems);
        if (newestFirstItems.Count == 0 && Items.Count <= maxCount)
            return;

        CheckReentrancy();

        if (newestFirstItems.Count > 0)
        {
            if (Items is List<T> list)
            {
                list.InsertRange(0, newestFirstItems);
            }
            else
            {
                for (int i = newestFirstItems.Count - 1; i >= 0; i--)
                {
                    Items.Insert(0, newestFirstItems[i]);
                }
            }
        }

        if (maxCount >= 0 && Items.Count > maxCount)
        {
            if (Items is List<T> list)
            {
                list.RemoveRange(maxCount, list.Count - maxCount);
            }
            else
            {
                while (Items.Count > maxCount)
                {
                    Items.RemoveAt(Items.Count - 1);
                }
            }
        }

        RaiseReset();
    }

    private void RaiseReset()
    {
        OnPropertyChanged(new PropertyChangedEventArgs(nameof(Count)));
        OnPropertyChanged(new PropertyChangedEventArgs("Item[]"));
        OnCollectionChanged(new NotifyCollectionChangedEventArgs(NotifyCollectionChangedAction.Reset));
    }
}
