using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;

namespace ProxyControl.Views.Hub;

public partial class HubActivityPanel : UserControl
{
    public event Action? CloseRequested;

    public HubActivityPanel()
    {
        InitializeComponent();
    }

    private void OnCloseClick(object sender, RoutedEventArgs e)
    {
        CloseRequested?.Invoke();
    }

    private void ConnectionListItem_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton != MouseButton.Left)
        {
            return;
        }

        if (e.OriginalSource is DependencyObject dep && IsInsideInteractiveControl(dep))
        {
            return;
        }

        if (sender is ListBoxItem { DataContext: { } item })
        {
            var cmdProp = DataContext?.GetType().GetProperty("OpenRuleModalCommand");
            if (cmdProp?.GetValue(DataContext) is ICommand cmd && cmd.CanExecute(item))
            {
                cmd.Execute(item);
                e.Handled = true;
            }
        }
    }

    private static bool IsInsideInteractiveControl(DependencyObject element)
    {
        DependencyObject? current = element;
        while (current != null)
        {
            if (current is ButtonBase or ComboBox or ComboBoxItem)
            {
                return true;
            }
            current = current is Visual or System.Windows.Media.Media3D.Visual3D
                ? VisualTreeHelper.GetParent(current)
                : LogicalTreeHelper.GetParent(current);
        }
        return false;
    }
}
