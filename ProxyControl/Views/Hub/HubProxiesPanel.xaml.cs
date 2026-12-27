using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using ProxyControl.Models;

namespace ProxyControl.Views.Hub;

public partial class HubProxiesPanel : UserControl
{
    public static readonly DependencyProperty FocusedProxyProperty =
        DependencyProperty.Register(
            nameof(FocusedProxy),
            typeof(ProxyItem),
            typeof(HubProxiesPanel),
            new PropertyMetadata(null));

    public ProxyItem? FocusedProxy
    {
        get => (ProxyItem?)GetValue(FocusedProxyProperty);
        set => SetValue(FocusedProxyProperty, value);
    }

    public event Action? CloseRequested;

    public HubProxiesPanel()
    {
        InitializeComponent();
        IsVisibleChanged += OnIsVisibleChanged;
    }

    private void OnIsVisibleChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (IsVisible)
        {
            FocusedProxy = GetSelectedProxy();
            Dispatcher.BeginInvoke(() =>
            {
                if (IsVisible && !IsTextInputOrPopupElement(Keyboard.FocusedElement as DependencyObject))
                {
                    Focus();
                }
            });
        }
        else
        {
            FocusedProxy = null;
        }
    }

    private void CloseButton_Click(object sender, RoutedEventArgs e)
        => CloseRequested?.Invoke();

    private void OnPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape)
        {
            CloseRequested?.Invoke();
            e.Handled = true;
            return;
        }

        if (IsTextInputOrPopupElement(e.OriginalSource as DependencyObject) ||
            IsTextInputOrPopupElement(Keyboard.FocusedElement as DependencyObject))
        {
            return;
        }

        switch (e.Key)
        {
            case Key.Down:
                MoveFocusBy(1);
                e.Handled = true;
                break;

            case Key.Up:
                MoveFocusBy(-1);
                e.Handled = true;
                break;

            case Key.Home:
                MoveFocusToEdge(toEnd: false);
                e.Handled = true;
                break;

            case Key.End:
                MoveFocusToEdge(toEnd: true);
                e.Handled = true;
                break;

            case Key.Enter:
                if (e.OriginalSource is DependencyObject dep && IsInsideButton(dep))
                {
                    return;
                }

                if (ExecuteSelectForCurrentProxy())
                {
                    e.Handled = true;
                }
                break;
        }
    }

    private void MoveFocusBy(int delta)
    {
        var visible = GetVisibleProxies();
        if (visible.Count == 0)
        {
            FocusedProxy = null;
            return;
        }

        var current = GetCurrentProxyIndex(visible);
        int nextIndex;
        if (current < 0)
        {
            nextIndex = delta > 0 ? 0 : visible.Count - 1;
        }
        else
        {
            nextIndex = Math.Clamp(current + delta, 0, visible.Count - 1);
        }

        SetFocusedProxy(visible[nextIndex]);
    }

    private void MoveFocusToEdge(bool toEnd)
    {
        var visible = GetVisibleProxies();
        if (visible.Count == 0)
        {
            FocusedProxy = null;
            return;
        }

        var target = toEnd ? visible[^1] : visible[0];
        SetFocusedProxy(target);
    }

    private bool ExecuteSelectForCurrentProxy()
    {
        var visible = GetVisibleProxies();
        if (visible.Count == 0)
        {
            return false;
        }

        var currentIndex = GetCurrentProxyIndex(visible);
        if (currentIndex < 0)
        {
            return false;
        }

        var target = visible[currentIndex];
        SetFocusedProxy(target);
        ExecuteSelectProxyCommand(target);
        return true;
    }

    private void SetFocusedProxy(ProxyItem item)
    {
        FocusedProxy = item;
        var rowElement = FindRowBorder(ProxiesItemsControl, item);
        rowElement?.BringIntoView();
    }

    private int GetCurrentProxyIndex(List<ProxyItem> visible)
    {
        if (FocusedProxy is not null)
        {
            var focusedIndex = FindProxyIndex(visible, FocusedProxy);
            if (focusedIndex >= 0)
            {
                return focusedIndex;
            }
        }

        var selected = GetSelectedProxy();
        if (selected is not null)
        {
            return FindProxyIndex(visible, selected);
        }

        return -1;
    }

    private static int FindProxyIndex(List<ProxyItem> list, ProxyItem target)
    {
        for (var i = 0; i < list.Count; i++)
        {
            if (IsSameProxy(list[i], target))
            {
                return i;
            }
        }
        return -1;
    }

    private static bool IsSameProxy(ProxyItem a, ProxyItem b)
        => ReferenceEquals(a, b) ||
           (!string.IsNullOrEmpty(a.Id) && string.Equals(a.Id, b.Id, StringComparison.OrdinalIgnoreCase));

    private List<ProxyItem> GetVisibleProxies()
    {
        var result = new List<ProxyItem>();
        var proxiesProp = DataContext?.GetType().GetProperty("Proxies");
        if (proxiesProp?.GetValue(DataContext) is not IEnumerable enumerable)
        {
            return result;
        }

        foreach (var obj in enumerable)
        {
            if (obj is not ProxyItem item)
            {
                continue;
            }

            if (item.IsSubscription)
            {
                foreach (var server in item.VisibleSubscriptionServers)
                {
                    result.Add(server);
                }
            }
            else
            {
                result.Add(item);
            }
        }

        return result;
    }

    private ProxyItem? GetSelectedProxy()
    {
        var selectedProp = DataContext?.GetType().GetProperty("SelectedProxy");
        return selectedProp?.GetValue(DataContext) as ProxyItem;
    }

    private void ExecuteSelectProxyCommand(ProxyItem item)
    {
        var cmdProp = DataContext?.GetType().GetProperty("SelectProxyCommand");
        if (cmdProp?.GetValue(DataContext) is ICommand cmd && cmd.CanExecute(item))
        {
            cmd.Execute(item);
        }
    }

    private static Border? FindRowBorder(DependencyObject parent, ProxyItem target)
    {
        var count = VisualTreeHelper.GetChildrenCount(parent);
        for (var i = 0; i < count; i++)
        {
            var child = VisualTreeHelper.GetChild(parent, i);
            if (child is Border border &&
                border.Name == "RowBd" &&
                border.DataContext is ProxyItem item &&
                IsSameProxy(item, target))
            {
                return border;
            }

            var nested = FindRowBorder(child, target);
            if (nested is not null)
            {
                return nested;
            }
        }

        return null;
    }

    private void ProxyRow_MouseLeftButtonUp(object sender, MouseButtonEventArgs e)
    {
        if (e.OriginalSource is DependencyObject dep && IsInsideButton(dep))
        {
            return;
        }

        if (sender is FrameworkElement fe && fe.DataContext is ProxyItem item)
        {
            FocusedProxy = item;
            Focus();
            ExecuteSelectProxyCommand(item);
        }
    }

    private void SubscriptionHeader_MouseLeftButtonUp(object sender, MouseButtonEventArgs e)
    {
        if (e.OriginalSource is DependencyObject source && IsInsideButton(source))
        {
            return;
        }

        if (sender is FrameworkElement { DataContext: ProxyItem sub } && sub.IsSubscription)
        {
            sub.IsExpanded = !sub.IsExpanded;
            e.Handled = true;
        }
    }

    private void SubscriptionToggleMenuItem_Click(object sender, RoutedEventArgs e)
    {
        if (sender is MenuItem { CommandParameter: ProxyItem sub } && sub.IsSubscription)
        {
            sub.IsExpanded = !sub.IsExpanded;
        }
    }

    private static bool IsTextInputOrPopupElement(DependencyObject? element)
    {
        var current = element;
        while (current is not null)
        {
            if (current is TextBoxBase or PasswordBox or System.Windows.Controls.ContextMenu or Popup or MenuBase)
            {
                return true;
            }

            if (current is ComboBox { IsDropDownOpen: true })
            {
                return true;
            }

            current = current is Visual
                ? VisualTreeHelper.GetParent(current)
                : LogicalTreeHelper.GetParent(current);
        }

        return false;
    }

    private static bool IsInsideButton(DependencyObject element)
    {
        DependencyObject? current = element;
        while (current != null)
        {
            if (current is ButtonBase)
            {
                return true;
            }
            current = VisualTreeHelper.GetParent(current);
        }
        return false;
    }
}

public sealed class HubProxySelectedConverter : IMultiValueConverter
{
    public object Convert(object[] values, Type targetType, object parameter, CultureInfo culture)
    {
        if (values.Length < 2 || values[0] is not ProxyItem item || values[1] is not ProxyItem selected)
        {
            return false;
        }

        return ReferenceEquals(item, selected) ||
               (!string.IsNullOrEmpty(item.Id) && string.Equals(item.Id, selected.Id, StringComparison.OrdinalIgnoreCase));
    }

    public object[] ConvertBack(object value, Type[] targetTypes, object parameter, CultureInfo culture)
        => throw new NotSupportedException();
}
