using System;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using ProxyControl.Models;

namespace ProxyControl.Views.Smooth;

public partial class SmoothProxyDeck : UserControl
{
    public event Action? CloseRequested;

    public SmoothProxyDeck()
    {
        InitializeComponent();
    }

    private void CloseButton_Click(object sender, RoutedEventArgs e)
        => CloseRequested?.Invoke();

    private void OnPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape)
        {
            CloseRequested?.Invoke();
            e.Handled = true;
        }
    }

    private void NodeCard_MouseLeftButtonUp(object sender, MouseButtonEventArgs e)
    {
        if (e.OriginalSource is DependencyObject dep && IsInsideButton(dep))
        {
            return;
        }

        if (sender is FrameworkElement fe && fe.DataContext is ProxyItem item)
        {
            var cmdProp = DataContext?.GetType().GetProperty("SelectProxyCommand");
            if (cmdProp?.GetValue(DataContext) is ICommand cmd && cmd.CanExecute(item))
            {
                cmd.Execute(item);
            }
        }
    }

    private static bool IsInsideButton(DependencyObject element)
    {
        DependencyObject? current = element;
        while (current != null)
        {
            if (current is System.Windows.Controls.Primitives.ButtonBase)
            {
                return true;
            }
            current = System.Windows.Media.VisualTreeHelper.GetParent(current);
        }
        return false;
    }
}

public sealed class ProxyIsSelectedConverter : IMultiValueConverter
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
