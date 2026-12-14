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

    private async void ActiveRuleDirection_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (e.AddedItems.Count == 0
            || sender is not ComboBox combo
            || !ShouldCommitSelection(
                combo.IsLoaded,
                combo.IsDropDownOpen,
                combo.IsKeyboardFocusWithin,
                e.RemovedItems.Count))
            return;

        if (DataContext is FirewallMonitorViewModel vm &&
            combo.DataContext is ActiveRuleItem rule &&
            e.AddedItems[0] is string newDirection &&
            !string.Equals(newDirection, rule.Direction, StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                await vm.UpdateRuleDirectionAsync(rule, newDirection);
            }
            catch (Exception ex)
            {
                ProxyControl.Services.AppLoggerService.Instance.Warning(
                    "FirewallMonitor",
                    ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"Failed to update rule direction ({rule.RuleId}): {ex.Message}"));
            }
        }
    }

    internal static bool ShouldCommitSelection(
        bool isLoaded,
        bool isDropDownOpen,
        bool isKeyboardFocusWithin,
        int removedItemsCount) =>
        isLoaded && removedItemsCount > 0 && (isDropDownOpen || isKeyboardFocusWithin);
}
