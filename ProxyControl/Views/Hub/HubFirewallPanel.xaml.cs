using System;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using ProxyControl.Contracts;
using ProxyControl.ViewModels;

namespace ProxyControl.Views.Hub;

public sealed class RuleExpirationConverter : IMultiValueConverter
{
    private static string GetLocalized(string key, string fallback)
        => Application.Current?.TryFindResource(key) as string ?? fallback;

    public object Convert(object[] values, Type targetType, object parameter, CultureInfo culture)
    {
        bool isTooltip = string.Equals(parameter as string, "tooltip", StringComparison.OrdinalIgnoreCase);

        RuleExpirationMode mode = values.Length > 0 && values[0] is RuleExpirationMode m
            ? m
            : RuleExpirationMode.Permanent;
        DateTimeOffset? expiresAtUtc = values.Length > 1 && values[1] is DateTimeOffset dto
            ? dto
            : null;

        if (expiresAtUtc.HasValue)
        {
            var localText = expiresAtUtc.Value.ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss", culture);
            var remaining = expiresAtUtc.Value - DateTimeOffset.UtcNow;

            if (isTooltip)
            {
                return remaining <= TimeSpan.Zero
                    ? string.Format(culture, GetLocalized("Hub_Fw_Exp_ExpiredAt", "Expired: {0}"), localText)
                    : string.Format(culture, GetLocalized("Hub_Fw_Exp_ValidUntil", "Valid until: {0}"), localText);
            }

            if (remaining <= TimeSpan.Zero)
            {
                return GetLocalized("Hub_Fw_Exp_Expired", "Expired");
            }

            if (remaining.TotalDays >= 1)
            {
                return string.Format(culture, GetLocalized("Hub_Fw_Exp_DaysHours", "Left: {0}d {1}h"), (int)remaining.TotalDays, remaining.Hours);
            }

            if (remaining.TotalHours >= 1)
            {
                return string.Format(culture, GetLocalized("Hub_Fw_Exp_HoursMinutes", "Left: {0}h {1}m"), (int)remaining.TotalHours, remaining.Minutes);
            }

            if (remaining.TotalMinutes >= 1)
            {
                return string.Format(culture, GetLocalized("Hub_Fw_Exp_Minutes", "Left: {0}m"), (int)remaining.TotalMinutes);
            }

            return string.Format(culture, GetLocalized("Hub_Fw_Exp_Seconds", "Left: {0}s"), Math.Max(1, (int)Math.Ceiling(remaining.TotalSeconds)));
        }

        return mode switch
        {
            RuleExpirationMode.UntilAppRestart => isTooltip
                ? GetLocalized("Hub_Fw_Exp_UntilRestartTip", "Valid until application restart")
                : GetLocalized("Hub_Fw_Exp_UntilRestart", "Until restart"),
            RuleExpirationMode.UntilSystemReboot => isTooltip
                ? GetLocalized("Hub_Fw_Exp_UntilRebootTip", "Valid until system reboot")
                : GetLocalized("Hub_Fw_Exp_UntilReboot", "Until reboot"),
            _ => isTooltip
                ? GetLocalized("Hub_Fw_Exp_PermanentTip", "No expiration limit")
                : GetLocalized("Hub_Fw_Exp_Permanent", "Permanent")
        };
    }

    public object[] ConvertBack(object value, Type[] targetTypes, object parameter, CultureInfo culture)
        => throw new NotSupportedException();
}

public partial class HubFirewallPanel : UserControl
{
    private bool _isUpdatingRuleAction;
    private bool _isUpdatingRuleEnabled;
    public event Action? CloseRequested;

    public HubFirewallPanel()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        App.LocalizationReloaded -= OnLocalizationReloaded;
        App.LocalizationReloaded += OnLocalizationReloaded;
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        App.LocalizationReloaded -= OnLocalizationReloaded;
    }

    private void OnLocalizationReloaded()
    {
        if (!Dispatcher.CheckAccess())
        {
            Dispatcher.Invoke(OnLocalizationReloaded);
            return;
        }

        // Refresh rule expiration MultiBindings so converter strings update immediately.
        if (RulesPanel != null)
        {
            RefreshRuleExpirationBindings(RulesPanel);
        }
    }

    private static void RefreshRuleExpirationBindings(DependencyObject root)
    {
        int count = VisualTreeHelper.GetChildrenCount(root);
        for (int i = 0; i < count; i++)
        {
            DependencyObject child = VisualTreeHelper.GetChild(root, i);
            if (child is TextBlock tb)
            {
                BindingOperations.GetMultiBindingExpression(tb, TextBlock.TextProperty)?.UpdateTarget();
            }
            else if (child is FrameworkElement fe)
            {
                BindingOperations.GetMultiBindingExpression(fe, FrameworkElement.ToolTipProperty)?.UpdateTarget();
            }

            RefreshRuleExpirationBindings(child);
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
        }
    }

    private void HiddenProcessesToggle_PreviewMouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (HiddenProcessesPopup.IsOpen)
        {
            HiddenProcessesPopup.IsOpen = false;
            e.Handled = true;
        }
    }

    private void OnSubTabChanged(object sender, RoutedEventArgs e)
    {
        if (EventsPanel == null || RulesPanel == null)
        {
            return;
        }

        bool showRules = TabRulesRadio?.IsChecked == true;
        EventsPanel.Visibility = showRules ? Visibility.Collapsed : Visibility.Visible;
        RulesPanel.Visibility = showRules ? Visibility.Visible : Visibility.Collapsed;
    }

    private async void AddRuleButton_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not FirewallMonitorViewModel vm)
        {
            return;
        }

        try
        {
            await vm.OpenPresetModalAsync(new FirewallMonitorEvent
            {
                ProcessName = string.Empty,
                Destination = string.Empty,
                Transport = MonitorTransport.Wfp,
                Direction = TrafficDirection.Both,
                Decision = MonitorDecision.BlockedWfp
            }, actionKind: null);
        }
        catch (Exception ex)
        {
            ProxyControl.Services.AppLoggerService.Instance.Warning(
                "FirewallMonitor",
                ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"Failed to open preset modal: {ex.Message}"));
        }
    }

    private void EventRuleMenuButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { ContextMenu: { } menu } btn)
        {
            menu.PlacementTarget = btn;
            menu.Placement = PlacementMode.Bottom;
            menu.HorizontalOffset = 0;
            menu.VerticalOffset = 4;
            menu.IsOpen = true;
            e.Handled = true;
        }
    }

    private async void ActiveRuleEnabled_Click(object sender, RoutedEventArgs e)
    {
        if (_isUpdatingRuleEnabled
            || sender is not CheckBox checkBox
            || !checkBox.IsLoaded)
        {
            return;
        }

        if (DataContext is FirewallMonitorViewModel vm
            && checkBox.DataContext is ActiveRuleItem rule)
        {
            bool targetEnabled = checkBox.IsChecked == true;
            _isUpdatingRuleEnabled = true;
            try
            {
                await vm.UpdateRuleEnabledAsync(rule.RuleId, targetEnabled);
            }
            catch (Exception ex)
            {
                ProxyControl.Services.AppLoggerService.Instance.Warning(
                    "FirewallMonitor",
                    ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"Failed to update rule state ({rule.RuleId}): {ex.Message}"));
            }
            finally
            {
                BindingOperations.GetBindingExpression(checkBox, ToggleButton.IsCheckedProperty)?.UpdateTarget();
                _isUpdatingRuleEnabled = false;
            }
        }
    }

    private async void ActiveRuleDirection_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (e.AddedItems.Count == 0
            || sender is not ComboBox combo
            || !combo.IsLoaded
            || e.RemovedItems.Count == 0
            || (!combo.IsDropDownOpen && !combo.IsKeyboardFocusWithin))
        {
            return;
        }

        if (DataContext is FirewallMonitorViewModel vm
            && combo.DataContext is ActiveRuleItem rule
            && e.AddedItems[0] is string newDirection
            && !string.Equals(newDirection, rule.Direction, StringComparison.OrdinalIgnoreCase))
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

    private async void ActiveRuleAction_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_isUpdatingRuleAction
            || e.AddedItems.Count == 0
            || sender is not ComboBox combo
            || !combo.IsLoaded
            || e.RemovedItems.Count == 0
            || (!combo.IsDropDownOpen && !combo.IsKeyboardFocusWithin))
        {
            return;
        }

        if (DataContext is FirewallMonitorViewModel vm
            && combo.DataContext is ActiveRuleItem rule
            && e.AddedItems[0] is string selectedAction
            && !string.Equals(selectedAction, rule.ActionDisplay, StringComparison.OrdinalIgnoreCase))
        {
            _isUpdatingRuleAction = true;
            try
            {
                await vm.UpdateRuleActionAsync(rule, selectedAction);
            }
            catch (Exception ex)
            {
                ProxyControl.Services.AppLoggerService.Instance.Warning(
                    "FirewallMonitor",
                    ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"Failed to update rule action ({rule.RuleId}): {ex.Message}"));
            }
            finally
            {
                _isUpdatingRuleAction = false;
            }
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

    private void EventListItem_MouseDoubleClick(object sender, MouseButtonEventArgs e)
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
            var cmdProp = DataContext?.GetType().GetProperty("ConfigureRuleCommand");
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
