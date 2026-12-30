using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using ProxyControl.Models;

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

    private void HiddenProcessesToggle_PreviewMouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (HiddenProcessesPopup.IsOpen)
        {
            HiddenProcessesPopup.IsOpen = false;
            e.Handled = true;
        }
    }

    private void ActivityInfoButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { DataContext: ConnectionHistoryItem item })
        {
            return;
        }

        string pathPart = string.IsNullOrWhiteSpace(item.ProcessPath) ? string.Empty : $" · {item.ProcessPath}";
        InfoWhatText.Text = $"{item.ProcessName} → {item.HostDisplay}";
        InfoMetaText.Text = $"{item.Type} · {item.TimeStr}{pathPart}";

        string rawReason = !string.IsNullOrWhiteSpace(item.Details) ? item.Details : item.Status;
        InfoStatusText.Text = string.IsNullOrWhiteSpace(rawReason) || string.Equals(rawReason, item.Status, StringComparison.Ordinal)
            ? item.Status
            : $"{item.Status} ({rawReason})";

        string why;
        string action;
        if (item.IsNetworkError)
        {
            why = string.Format(
                GetLocalized("Hub_Fw_BlockedInfo_Why_NetworkError", "This connection was NOT blocked by FireWall rules. It failed due to a network/DNS/proxy error ({0})."),
                rawReason);
            action = GetLocalized("Hub_Fw_BlockedInfo_Action_NetworkError", "Check whether the site is reachable, verify DNS resolution, or try another proxy node. No FireWall rule change is needed.");
        }
        else if (rawReason.Contains("DefaultDeny", StringComparison.OrdinalIgnoreCase)
            || item.Status.Contains("DefaultDeny", StringComparison.OrdinalIgnoreCase))
        {
            why = GetLocalized("Hub_Fw_BlockedInfo_Why_DefaultDeny", "FireWall is in strict mode and blocks connections without an explicit Allow rule.");
            action = GetLocalized("Hub_Fw_BlockedInfo_Action_DefaultDeny", "Create an explicit Allow rule to allow this app or domain.");
        }
        else
        {
            why = string.Format(
                GetLocalized("Hub_Fw_BlockedInfo_Why_UserRule", "An active FireWall rule explicitly blocks this traffic ({0})."),
                rawReason);
            action = GetLocalized("Hub_Fw_BlockedInfo_Action_UserRule", "Edit, disable, or delete that rule in the Rules tab.");
        }

        InfoWhyText.Text = why;
        InfoActionText.Text = action;
        InfoModalOverlay.Visibility = Visibility.Visible;
        e.Handled = true;
    }

    private void CloseInfoModal_Click(object sender, RoutedEventArgs e)
    {
        InfoModalOverlay.Visibility = Visibility.Collapsed;
    }

    private void InfoModalOverlay_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        InfoModalOverlay.Visibility = Visibility.Collapsed;
    }

    private void ModalCard_SwallowClick(object sender, MouseButtonEventArgs e)
    {
        e.Handled = true;
    }

    private string GetLocalized(string key, string fallback)
    {
        return TryFindResource(key) as string ?? fallback;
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
