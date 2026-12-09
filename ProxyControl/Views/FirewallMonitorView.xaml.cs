using System;
using System.Windows.Controls;
using ProxyControl.ViewModels;

namespace ProxyControl.Views;

public partial class FirewallMonitorView : UserControl
{
    public FirewallMonitorView()
    {
        InitializeComponent();
    }

    private void ActiveRuleDirection_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (e.RemovedItems.Count == 0 || e.AddedItems.Count == 0 || sender is not ComboBox combo || !combo.IsLoaded)
            return;

        if (DataContext is FirewallMonitorViewModel vm &&
            combo.DataContext is ActiveRuleItem rule &&
            e.AddedItems[0] is string newDirection &&
            !string.Equals(newDirection, rule.Direction, StringComparison.OrdinalIgnoreCase))
        {
            _ = vm.UpdateRuleDirectionAsync(rule, newDirection);
        }
    }
}
