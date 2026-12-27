using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;

namespace ProxyControl.Views.Hub;

public partial class HubRulesPanel : UserControl
{
    public event Action? CloseRequested;

    public HubRulesPanel()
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

    private void OnSubTabChanged(object sender, RoutedEventArgs e)
    {
        if (RulesMainGrid == null || SimulatorPanel == null)
        {
            return;
        }

        bool showSimulator = TabSimulatorRadio?.IsChecked == true;
        RulesMainGrid.Visibility = showSimulator ? Visibility.Collapsed : Visibility.Visible;
        SimulatorPanel.Visibility = showSimulator ? Visibility.Visible : Visibility.Collapsed;
    }

    private void RuleListItem_PreviewMouseRightButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (sender is ListBoxItem item)
        {
            item.IsSelected = true;
        }
    }

    private void RuleListItem_MouseDoubleClick(object sender, MouseButtonEventArgs e)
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
            var cmdProp = DataContext?.GetType().GetProperty("EditRuleCommand");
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
