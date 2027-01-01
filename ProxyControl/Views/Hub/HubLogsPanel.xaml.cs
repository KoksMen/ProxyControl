using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using ProxyControl.Models;
using ProxyControl.ViewModels;

namespace ProxyControl.Views.Hub;

public partial class HubLogsPanel : UserControl
{
    public event Action? CloseRequested;
    private ScrollViewer? _logsScrollViewer;
    private bool _isRestoringScroll;

    public HubLogsPanel()
    {
        InitializeComponent();
        Loaded += (_, _) => EnsureLogsScrollViewer();
        Unloaded += (_, _) =>
        {
            if (_logsScrollViewer != null)
            {
                _logsScrollViewer.ScrollChanged -= LogsScrollViewer_ScrollChanged;
                _logsScrollViewer = null;
            }
        };
    }

    private ScrollViewer? EnsureLogsScrollViewer()
    {
        if (_logsScrollViewer != null) return _logsScrollViewer;
        if (LogsListBox == null) return null;
        _logsScrollViewer = FindVisualChild<ScrollViewer>(LogsListBox);
        if (_logsScrollViewer != null)
        {
            _logsScrollViewer.ScrollChanged += LogsScrollViewer_ScrollChanged;
        }
        return _logsScrollViewer;
    }

    private void LogsScrollViewer_ScrollChanged(object sender, ScrollChangedEventArgs e)
    {
        if (_isRestoringScroll || DataContext is not MainViewModel vm || sender is not ScrollViewer sv)
        {
            return;
        }

        if (Math.Abs(e.VerticalChange) > 0.1)
        {
            vm.SetLogsScrollPaused(sv.VerticalOffset > 2.0);
        }
    }

    private void PendingNewLogsButton_Click(object sender, RoutedEventArgs e)
    {
        ScrollViewer? sv = EnsureLogsScrollViewer();
        if (sv != null)
        {
            _isRestoringScroll = true;
            sv.ScrollToTop();
            _ = Dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(() =>
            {
                _isRestoringScroll = false;
            }));
        }
        if (DataContext is MainViewModel vm)
        {
            vm.FlushPendingNewLogsFromScroll();
        }
    }

    private static T? FindVisualChild<T>(DependencyObject root) where T : DependencyObject
    {
        int count = VisualTreeHelper.GetChildrenCount(root);
        for (int i = 0; i < count; i++)
        {
            DependencyObject child = VisualTreeHelper.GetChild(root, i);
            if (child is T typed) return typed;
            T? found = FindVisualChild<T>(child);
            if (found != null) return found;
        }
        return null;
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

    private void LogInfoButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { DataContext: ConnectionLog log })
        {
            return;
        }

        string pathPart = string.IsNullOrWhiteSpace(log.ProcessPath) ? string.Empty : $" · {log.ProcessPath}";
        InfoWhatText.Text = $"{log.ProcessName} → {log.HostDisplay}";
        InfoMetaText.Text = $"{log.DirectionStr} · {log.TypeStr} · {log.Time}{pathPart}";

        string rawReason = !string.IsNullOrWhiteSpace(log.BlockReason) ? log.BlockReason : log.Result;
        InfoStatusText.Text = string.IsNullOrWhiteSpace(rawReason)
            || string.Equals(rawReason, log.Result, StringComparison.OrdinalIgnoreCase)
            || (!string.IsNullOrWhiteSpace(log.Result) && log.Result.Contains(rawReason, StringComparison.OrdinalIgnoreCase))
            ? log.Result
            : $"{log.Result} ({rawReason})";

        string why;
        string action;
        if (log.IsNetworkError)
        {
            why = string.Format(
                GetLocalized("Hub_Fw_BlockedInfo_Why_NetworkError", "This connection was NOT blocked by FireWall rules. It failed due to a network/DNS/proxy error ({0})."),
                rawReason);
            action = GetLocalized("Hub_Fw_BlockedInfo_Action_NetworkError", "Check whether the site is reachable, verify DNS resolution, or try another proxy node. No FireWall rule change is needed.");
        }
        else if (rawReason.Contains("DefaultDeny", StringComparison.OrdinalIgnoreCase)
            || log.Result.Contains("DefaultDeny", StringComparison.OrdinalIgnoreCase))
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

    private void LogListItem_MouseDoubleClick(object sender, MouseButtonEventArgs e)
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
