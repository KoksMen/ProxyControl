using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;

namespace ProxyControl.Helpers;

public static class ScrollAndSelectionPreserver
{
    private const double TopThreshold = 4.0;

    public static readonly DependencyProperty PreserveScrollOnResetProperty =
        DependencyProperty.RegisterAttached(
            "PreserveScrollOnReset",
            typeof(bool),
            typeof(ScrollAndSelectionPreserver),
            new PropertyMetadata(false, OnPreserveScrollOnResetChanged));

    public static bool GetPreserveScrollOnReset(DependencyObject obj) =>
        (bool)obj.GetValue(PreserveScrollOnResetProperty);

    public static void SetPreserveScrollOnReset(DependencyObject obj, bool value) =>
        obj.SetValue(PreserveScrollOnResetProperty, value);

    private sealed class PreserverState
    {
        public ScrollViewer? ScrollViewer;
        public ScrollChangedEventHandler? ScrollHandler;
        public INotifyCollectionChanged? ObservableItems;
        public NotifyCollectionChangedEventHandler? CollectionChangedHandler;
        public double SavedVerticalOffset;
        public bool IsRestoring;
        public bool Hooked;
    }

    private static readonly DependencyProperty StateProperty =
        DependencyProperty.RegisterAttached(
            "PreserverState",
            typeof(PreserverState),
            typeof(ScrollAndSelectionPreserver),
            new PropertyMetadata(null));

    private static void OnPreserveScrollOnResetChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is not ItemsControl itemsControl) return;

        if ((bool)e.NewValue)
        {
            itemsControl.Loaded -= ItemsControl_Loaded;
            itemsControl.Unloaded -= ItemsControl_Unloaded;
            itemsControl.Loaded += ItemsControl_Loaded;
            itemsControl.Unloaded += ItemsControl_Unloaded;
            if (itemsControl.IsLoaded)
            {
                Attach(itemsControl);
            }
        }
        else
        {
            itemsControl.Loaded -= ItemsControl_Loaded;
            itemsControl.Unloaded -= ItemsControl_Unloaded;
            Detach(itemsControl);
        }
    }

    private static void ItemsControl_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is ItemsControl ic) Attach(ic);
    }

    private static void ItemsControl_Unloaded(object sender, RoutedEventArgs e)
    {
        if (sender is ItemsControl ic) Detach(ic);
    }

    private static void Attach(ItemsControl itemsControl)
    {
        var state = itemsControl.GetValue(StateProperty) as PreserverState;
        if (state == null)
        {
            state = new PreserverState();
            itemsControl.SetValue(StateProperty, state);
        }

        if (state.Hooked) return;
        state.Hooked = true;
        state.ScrollViewer = FindDescendantScrollViewer(itemsControl);
        if (state.ScrollViewer != null)
        {
            state.ScrollHandler = (_, args) => OnScrollChanged(state, args);
            state.ScrollViewer.ScrollChanged += state.ScrollHandler;
        }

        if (itemsControl.Items is INotifyCollectionChanged incc)
        {
            state.ObservableItems = incc;
            state.CollectionChangedHandler = (_, args) => OnCollectionChanged(itemsControl, state, args);
            incc.CollectionChanged += state.CollectionChangedHandler;
        }
    }

    private static void Detach(ItemsControl itemsControl)
    {
        if (itemsControl.GetValue(StateProperty) is PreserverState state)
        {
            if (state.ScrollViewer != null && state.ScrollHandler != null)
            {
                state.ScrollViewer.ScrollChanged -= state.ScrollHandler;
            }

            if (state.ObservableItems != null && state.CollectionChangedHandler != null)
            {
                state.ObservableItems.CollectionChanged -= state.CollectionChangedHandler;
            }

            state.ScrollViewer = null;
            state.ScrollHandler = null;
            state.ObservableItems = null;
            state.CollectionChangedHandler = null;
            state.Hooked = false;
        }

        itemsControl.ClearValue(StateProperty);
    }

    public static T? FindRestoredSelection<T>(
        IReadOnlyList<T> items,
        T? previousSelection,
        Func<T, T, bool> fallbackMatch,
        Func<T, T, bool>? idMatch = null) where T : class
    {
        if (previousSelection == null || items.Count == 0)
            return null;

        T? exact = items.FirstOrDefault(item => ReferenceEquals(item, previousSelection));
        if (exact != null)
            return exact;

        if (idMatch != null)
        {
            T? byId = items.FirstOrDefault(item => idMatch(item, previousSelection));
            if (byId != null)
                return byId;
        }

        return items.FirstOrDefault(item => fallbackMatch(item, previousSelection));
    }

    private static void OnScrollChanged(PreserverState state, ScrollChangedEventArgs e)
    {
        if (state.IsRestoring || state.ScrollViewer == null) return;
        if (Math.Abs(e.VerticalChange) > 0.01 || (e.ExtentHeightChange == 0 && e.ViewportHeightChange == 0))
        {
            state.SavedVerticalOffset = state.ScrollViewer.VerticalOffset <= TopThreshold
                ? 0
                : state.ScrollViewer.VerticalOffset;
        }
    }

    private static void OnCollectionChanged(ItemsControl itemsControl, PreserverState state, NotifyCollectionChangedEventArgs e)
    {
        if (e.Action != NotifyCollectionChangedAction.Reset) return;
        state.ScrollViewer ??= FindDescendantScrollViewer(itemsControl);
        if (state.ScrollViewer == null) return;

        double targetOffset = state.SavedVerticalOffset;
        if (targetOffset <= TopThreshold) return;

        itemsControl.Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(() =>
        {
            if (state.ScrollViewer == null || itemsControl.Items.Count == 0) return;
            state.IsRestoring = true;
            try
            {
                double clamped = Math.Min(targetOffset, state.ScrollViewer.ScrollableHeight);
                if (clamped > TopThreshold)
                {
                    state.ScrollViewer.ScrollToVerticalOffset(clamped);
                }
            }
            finally
            {
                state.IsRestoring = false;
            }
        }));
    }

    private static ScrollViewer? FindDescendantScrollViewer(DependencyObject root)
    {
        for (int i = 0, count = VisualTreeHelper.GetChildrenCount(root); i < count; i++)
        {
            DependencyObject child = VisualTreeHelper.GetChild(root, i);
            if (child is ScrollViewer sv) return sv;
            ScrollViewer? nested = FindDescendantScrollViewer(child);
            if (nested != null) return nested;
        }
        return null;
    }
}
