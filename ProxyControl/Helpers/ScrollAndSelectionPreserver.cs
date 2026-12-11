using System;
using System.Collections.Specialized;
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
            state.ScrollViewer.ScrollChanged += (_, args) => OnScrollChanged(state, args);
        }

        if (itemsControl.Items is INotifyCollectionChanged incc)
        {
            incc.CollectionChanged += (_, args) => OnCollectionChanged(itemsControl, state, args);
        }
    }

    private static void Detach(ItemsControl itemsControl)
    {
        itemsControl.ClearValue(StateProperty);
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
