using System;
using System.Collections.Specialized;
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;

namespace ProxyControl.Helpers;

/// <summary>
/// Caches TabItem visual trees inside a TabControl's PART_ItemsHolder panel
/// so switching tabs toggles Visibility instead of destroying and recreating controls.
/// </summary>
public static class TabContentCache
{
    private static readonly ConditionalWeakTable<ItemCollection, TabControl> ItemsOwners = new();

    public static readonly DependencyProperty IsCachedProperty =
        DependencyProperty.RegisterAttached(
            "IsCached",
            typeof(bool),
            typeof(TabContentCache),
            new PropertyMetadata(false, OnIsCachedChanged));

    public static bool GetIsCached(DependencyObject obj)
    {
        ArgumentNullException.ThrowIfNull(obj);
        return (bool)obj.GetValue(IsCachedProperty);
    }

    public static void SetIsCached(DependencyObject obj, bool value)
    {
        ArgumentNullException.ThrowIfNull(obj);
        obj.SetValue(IsCachedProperty, value);
    }

    private static void OnIsCachedChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is not TabControl tabControl)
            return;

        if ((bool)e.NewValue)
        {
            ItemsOwners.AddOrUpdate(tabControl.Items, tabControl);
            ApplyCachedTemplate(tabControl);
            tabControl.Loaded += OnTabControlLoaded;
            tabControl.SelectionChanged += OnTabControlSelectionChanged;
            ((INotifyCollectionChanged)tabControl.Items).CollectionChanged += OnTabItemsCollectionChanged;
        }
        else
        {
            tabControl.Loaded -= OnTabControlLoaded;
            tabControl.SelectionChanged -= OnTabControlSelectionChanged;
            ((INotifyCollectionChanged)tabControl.Items).CollectionChanged -= OnTabItemsCollectionChanged;
            ItemsOwners.Remove(tabControl.Items);

            if (tabControl.Template?.FindName("PART_ItemsHolder", tabControl) is Panel itemsHolder)
            {
                itemsHolder.Children.Clear();
            }
            tabControl.ClearValue(Control.TemplateProperty);
        }
    }

    private static void ApplyCachedTemplate(TabControl tabControl)
    {
        if (Application.Current?.TryFindResource("CachedTabControlTemplate") is ControlTemplate resourceTemplate)
        {
            tabControl.Template = resourceTemplate;
            return;
        }

        if (tabControl.TryFindResource("CachedTabControlTemplate") is ControlTemplate localTemplate)
        {
            tabControl.Template = localTemplate;
        }
    }

    private static void OnTabControlLoaded(object sender, RoutedEventArgs e)
    {
        if (sender is TabControl tabControl)
        {
            UpdateSelectedTabContent(tabControl);
        }
    }

    private static void OnTabControlSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (sender is TabControl tabControl && ReferenceEquals(e.OriginalSource, tabControl))
        {
            UpdateSelectedTabContent(tabControl);
        }
    }

    private static void OnTabItemsCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (sender is not ItemCollection items || !ItemsOwners.TryGetValue(items, out TabControl? tabControl))
            return;

        if (tabControl.Template?.FindName("PART_ItemsHolder", tabControl) is not Panel itemsHolder)
            return;

        if (e.Action == NotifyCollectionChangedAction.Reset)
        {
            itemsHolder.Children.Clear();
            UpdateSelectedTabContent(tabControl);
            return;
        }

        if (e.OldItems != null)
        {
            foreach (object? oldItem in e.OldItems)
            {
                RemoveCachedPresenter(itemsHolder, oldItem);
            }
        }

        UpdateSelectedTabContent(tabControl);
    }

    private static void RemoveCachedPresenter(Panel itemsHolder, object? item)
    {
        if (item == null) return;
        for (int i = itemsHolder.Children.Count - 1; i >= 0; i--)
        {
            if (itemsHolder.Children[i] is ContentPresenter cp && ReferenceEquals(cp.Tag, item))
            {
                itemsHolder.Children.RemoveAt(i);
            }
        }
    }

    private static void UpdateSelectedTabContent(TabControl tabControl)
    {
        if (tabControl.Template?.FindName("PART_ItemsHolder", tabControl) is not Panel itemsHolder)
            return;

        for (int i = itemsHolder.Children.Count - 1; i >= 0; i--)
        {
            if (itemsHolder.Children[i] is ContentPresenter cp && !tabControl.Items.Contains(cp.Tag))
            {
                itemsHolder.Children.RemoveAt(i);
            }
        }

        object? selectedItem = tabControl.SelectedItem;
        if (selectedItem != null)
        {
            ContentPresenter? existing = null;
            foreach (UIElement child in itemsHolder.Children)
            {
                if (child is ContentPresenter cp && ReferenceEquals(cp.Tag, selectedItem))
                {
                    existing = cp;
                    break;
                }
            }

            if (existing == null)
            {
                var presenter = new ContentPresenter
                {
                    Tag = selectedItem,
                    ContentTemplate = tabControl.SelectedContentTemplate,
                    ContentTemplateSelector = tabControl.SelectedContentTemplateSelector,
                    ContentStringFormat = tabControl.SelectedContentStringFormat
                };

                if (selectedItem is TabItem tabItem)
                {
                    presenter.SetBinding(
                        ContentPresenter.ContentProperty,
                        new Binding(nameof(TabItem.Content)) { Source = tabItem });
                }
                else
                {
                    presenter.Content = selectedItem;
                }

                itemsHolder.Children.Add(presenter);
            }
        }

        foreach (UIElement child in itemsHolder.Children)
        {
            if (child is ContentPresenter cp)
            {
                cp.Visibility = ReferenceEquals(cp.Tag, selectedItem)
                    ? Visibility.Visible
                    : Visibility.Collapsed;
            }
        }
    }
}
