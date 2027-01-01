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

        if (mode == RuleExpirationMode.UntilSystemReboot)
        {
            var currentBootTimeUtc = DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);
            bool expiredByReboot = expiresAtUtc.HasValue && expiresAtUtc.Value < currentBootTimeUtc.AddSeconds(-30);
            if (expiredByReboot)
            {
                return isTooltip
                    ? string.Format(culture, GetLocalized("Hub_Fw_Exp_ExpiredAt", "Expired: {0}"), expiresAtUtc!.Value.ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss", culture))
                    : GetLocalized("Hub_Fw_Exp_Expired", "Expired");
            }

            return isTooltip
                ? GetLocalized("Hub_Fw_Exp_UntilRebootTip", "Valid until system reboot")
                : GetLocalized("Hub_Fw_Exp_UntilReboot", "Until reboot");
        }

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
    private FirewallMonitorViewModel? _attachedVm;
    private ScrollViewer? _eventsScrollViewer;
    private FirewallMonitorEvent? _blockedInfoEvent;
    private string? _scrollAnchorEventId;
    private int _scrollAnchorIndex = -1;
    private int _previousEventCount;
    private double _savedVerticalOffset;
    private bool _wasScrolledDown;
    private bool _isRestoringScroll;
    public event Action? CloseRequested;

    public HubFirewallPanel()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
        DataContextChanged += OnDataContextChanged;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        App.LocalizationReloaded -= OnLocalizationReloaded;
        App.LocalizationReloaded += OnLocalizationReloaded;
        AttachVmEvents(DataContext as FirewallMonitorViewModel);
        EnsureEventsScrollViewer();
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        App.LocalizationReloaded -= OnLocalizationReloaded;
        if (_eventsScrollViewer != null)
        {
            _eventsScrollViewer.ScrollChanged -= EventsScrollViewer_ScrollChanged;
            _eventsScrollViewer = null;
        }
        DetachVmEvents();
    }

    private void OnDataContextChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        AttachVmEvents(e.NewValue as FirewallMonitorViewModel);
    }

    private void AttachVmEvents(FirewallMonitorViewModel? vm)
    {
        if (ReferenceEquals(_attachedVm, vm))
        {
            return;
        }

        DetachVmEvents();
        _attachedVm = vm;
        if (_attachedVm != null)
        {
            _attachedVm.FilteredEventsAboutToReplace += OnFilteredEventsAboutToReplace;
            _attachedVm.FilteredEventsReplaced += OnFilteredEventsReplaced;
        }
    }

    private void DetachVmEvents()
    {
        if (_attachedVm != null)
        {
            _attachedVm.FilteredEventsAboutToReplace -= OnFilteredEventsAboutToReplace;
            _attachedVm.FilteredEventsReplaced -= OnFilteredEventsReplaced;
            _attachedVm = null;
        }
    }

    private ScrollViewer? EnsureEventsScrollViewer()
    {
        if (_eventsScrollViewer != null)
        {
            return _eventsScrollViewer;
        }

        if (EventsListBox == null)
        {
            return null;
        }

        _eventsScrollViewer = FindVisualChild<ScrollViewer>(EventsListBox);
        if (_eventsScrollViewer != null)
        {
            _eventsScrollViewer.ScrollChanged += EventsScrollViewer_ScrollChanged;
        }
        return _eventsScrollViewer;
    }

    private void EventsScrollViewer_ScrollChanged(object sender, ScrollChangedEventArgs e)
    {
        if (_isRestoringScroll)
        {
            return;
        }

        if (DataContext is not FirewallMonitorViewModel vm || sender is not ScrollViewer sv)
        {
            return;
        }

        if (Math.Abs(e.VerticalChange) > 0.1)
        {
            vm.SetFeedScrollPaused(sv.VerticalOffset > 2.0);
        }
    }

    private void PendingNewEventsButton_Click(object sender, RoutedEventArgs e)
    {
        ScrollViewer? sv = EnsureEventsScrollViewer();
        if (sv != null)
        {
            _isRestoringScroll = true;
            sv.ScrollToTop();
            _ = Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Background, new Action(() =>
            {
                _isRestoringScroll = false;
            }));
        }
        if (DataContext is FirewallMonitorViewModel vm)
        {
            vm.FlushPendingNewEventsFromScroll();
        }
    }

    private static T? FindVisualChild<T>(DependencyObject root) where T : DependencyObject
    {
        int count = VisualTreeHelper.GetChildrenCount(root);
        for (int i = 0; i < count; i++)
        {
            DependencyObject child = VisualTreeHelper.GetChild(root, i);
            if (child is T typed)
            {
                return typed;
            }

            T? found = FindVisualChild<T>(child);
            if (found != null)
            {
                return found;
            }
        }

        return null;
    }

    private void OnFilteredEventsAboutToReplace()
    {
        ScrollViewer? sv = EnsureEventsScrollViewer();
        if (sv == null || EventsListBox == null || sv.VerticalOffset <= 1)
        {
            _scrollAnchorEventId = null;
            _scrollAnchorIndex = -1;
            _previousEventCount = EventsListBox?.Items.Count ?? 0;
            _savedVerticalOffset = 0;
            _wasScrolledDown = false;
            return;
        }

        _wasScrolledDown = true;
        _savedVerticalOffset = sv.VerticalOffset;
        _previousEventCount = EventsListBox.Items.Count;
        _scrollAnchorEventId = null;
        _scrollAnchorIndex = -1;

        for (int i = 0; i < EventsListBox.Items.Count; i++)
        {
            if (EventsListBox.Items[i] is not FirewallMonitorEvent ev)
            {
                continue;
            }

            if (EventsListBox.ItemContainerGenerator.ContainerFromIndex(i) is FrameworkElement container)
            {
                GeneralTransform transform = container.TransformToAncestor(EventsListBox);
                Point topLeft = transform.Transform(new Point(0, 0));
                if (topLeft.Y + container.ActualHeight > 1)
                {
                    _scrollAnchorEventId = ev.Id;
                    _scrollAnchorIndex = i;
                    break;
                }
            }
        }
    }

    private void OnFilteredEventsReplaced()
    {
        if (!_wasScrolledDown)
        {
            return;
        }

        double savedOffset = _savedVerticalOffset;
        string? anchorId = _scrollAnchorEventId;
        int anchorIndex = _scrollAnchorIndex;
        int previousCount = _previousEventCount;

        Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Loaded, new Action(() =>
        {
            ScrollViewer? sv = EnsureEventsScrollViewer();
            if (sv == null || EventsListBox == null)
            {
                return;
            }

            double estimatedRowHeight = EstimateRowHeight();
            double targetOffset = savedOffset;

            if (!string.IsNullOrEmpty(anchorId) && anchorIndex >= 0)
            {
                int newIndex = -1;
                for (int i = 0; i < EventsListBox.Items.Count; i++)
                {
                    if (EventsListBox.Items[i] is FirewallMonitorEvent ev &&
                        string.Equals(ev.Id, anchorId, StringComparison.Ordinal))
                    {
                        newIndex = i;
                        break;
                    }
                }

                if (newIndex >= 0)
                {
                    if (newIndex != anchorIndex)
                    {
                        targetOffset = savedOffset + (newIndex - anchorIndex) * estimatedRowHeight;
                    }
                }
                else if (EventsListBox.Items.Count != previousCount)
                {
                    targetOffset = savedOffset + (EventsListBox.Items.Count - previousCount) * estimatedRowHeight;
                }
            }

            double clamped = Math.Clamp(targetOffset, 0, sv.ScrollableHeight);
            if (Math.Abs(sv.VerticalOffset - clamped) > 0.5)
            {
                _isRestoringScroll = true;
                try
                {
                    sv.ScrollToVerticalOffset(clamped);
                }
                finally
                {
                    _isRestoringScroll = false;
                }
            }
        }));
    }

    private double EstimateRowHeight()
    {
        if (EventsListBox != null)
        {
            for (int i = 0; i < EventsListBox.Items.Count; i++)
            {
                if (EventsListBox.ItemContainerGenerator.ContainerFromIndex(i) is FrameworkElement container &&
                    container.ActualHeight > 12)
                {
                    return container.ActualHeight;
                }
            }
        }

        return 48.0;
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
            if (BlockedInfoModalOverlay?.Visibility == Visibility.Visible)
            {
                BlockedInfoModalOverlay.Visibility = Visibility.Collapsed;
                _blockedInfoEvent = null;
                e.Handled = true;
                return;
            }

            if (SkippedRulesModalOverlay?.Visibility == Visibility.Visible)
            {
                SkippedRulesModalOverlay.Visibility = Visibility.Collapsed;
                e.Handled = true;
                return;
            }

            CloseRequested?.Invoke();
            e.Handled = true;
        }
    }

    private static string GetLocalized(string key, string fallback)
        => Application.Current?.TryFindResource(key) as string ?? fallback;

    private void BlockedInfoButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { DataContext: FirewallMonitorEvent ev })
        {
            return;
        }

        _blockedInfoEvent = ev;

        string dirText = ev.Direction switch
        {
            TrafficDirection.Inbound => GetLocalized("Hub_Fw_BlockedInfo_DirIn", "Inbound"),
            TrafficDirection.Outbound => GetLocalized("Hub_Fw_BlockedInfo_DirOut", "Outbound"),
            _ => GetLocalized("Hub_Fw_BlockedInfo_DirBoth", "Both")
        };

        BlockedInfoWhatText.Text = $"{ev.ProcessName} → {ev.DestinationDisplay}";
        string pathPart = string.IsNullOrWhiteSpace(ev.ProcessPath) ? string.Empty : $" · {ev.ProcessPath}";
        BlockedInfoMetaText.Text = $"{dirText} · {ev.TransportDisplay} · {ev.TimeText}{pathPart}";

        string rawReason = string.IsNullOrWhiteSpace(ev.RuleIdOrReason) ? ev.DecisionDisplay : ev.RuleIdOrReason;
        bool isNetworkErrorByReason = ev.Decision != MonitorDecision.BlockedWfp
            && ev.Decision != MonitorDecision.BlockedDefaultDeny
            && !rawReason.Contains("ProxyBlockRule", StringComparison.OrdinalIgnoreCase)
            && !rawReason.Contains("DefaultDeny", StringComparison.OrdinalIgnoreCase)
            && (rawReason.Contains("Этот хост неизвестен", StringComparison.OrdinalIgnoreCase)
                || rawReason.Contains("неизвестен", StringComparison.OrdinalIgnoreCase)
                || rawReason.Contains("no such host", StringComparison.OrdinalIgnoreCase)
                || rawReason.Contains("Upstream closed", StringComparison.OrdinalIgnoreCase)
                || rawReason.Contains("0 bytes received", StringComparison.OrdinalIgnoreCase)
                || rawReason.Contains("Empty Response", StringComparison.OrdinalIgnoreCase)
                || rawReason.Contains("timed out", StringComparison.OrdinalIgnoreCase)
                || rawReason.Contains("timeout", StringComparison.OrdinalIgnoreCase)
                || rawReason.Contains("refused", StringComparison.OrdinalIgnoreCase)
                || rawReason.Contains("unreachable", StringComparison.OrdinalIgnoreCase));

        bool isNetworkError = ev.Decision == MonitorDecision.NetworkError || isNetworkErrorByReason;
        if (BlockedInfoCheckProxyDnsButton != null)
        {
            BlockedInfoCheckProxyDnsButton.Visibility = isNetworkError ? Visibility.Visible : Visibility.Collapsed;
        }
        string displayDecision = isNetworkError
            ? GetLocalized("Fw_DecisionNetworkError", "Network Error")
            : ev.DecisionDisplay;
        BlockedInfoRuleText.Text = string.IsNullOrWhiteSpace(rawReason)
            || string.Equals(rawReason, displayDecision, StringComparison.OrdinalIgnoreCase)
            || (!string.IsNullOrWhiteSpace(displayDecision) && displayDecision.Contains(rawReason, StringComparison.OrdinalIgnoreCase))
            ? displayDecision
            : $"{displayDecision} ({rawReason})";

        string why;
        string action;
        if (isNetworkError)
        {
            why = string.Format(
                CultureInfo.CurrentUICulture,
                GetLocalized("Hub_Fw_BlockedInfo_Why_NetworkError", "This connection was NOT blocked by FireWall rules. It failed due to a network/DNS/proxy error ({0})."),
                rawReason);
            action = GetLocalized("Hub_Fw_BlockedInfo_Action_NetworkError", "Check whether the site is reachable, verify DNS resolution, or try another proxy node. No FireWall rule change is needed.");
        }
        else if (rawReason.Contains("ExternalOrUnknownWfpFilter", StringComparison.OrdinalIgnoreCase)
            || string.Equals(ev.RuleIdOrReason, WfpFilterAttributionTracker.ExternalOrUnknownReason, StringComparison.OrdinalIgnoreCase))
        {
            why = GetLocalized("Hub_Fw_BlockedInfo_Why_ExternalWfp", "Blocked by an external WFP filter outside ProxyControl NEXT.");
            action = GetLocalized("Hub_Fw_BlockedInfo_Action_ExternalWfp", "Check Windows Firewall or antivirus rules for this app.");
        }
        else if (rawReason.Contains("DefaultDenyInbound", StringComparison.OrdinalIgnoreCase))
        {
            why = GetLocalized("Hub_Fw_BlockedInfo_Why_DefaultDenyInbound", "FireWall blocks incoming connections without an explicit Allow rule.");
            action = GetLocalized("Hub_Fw_BlockedInfo_Action_DefaultDenyInbound", "Click Create rule below and set Direction to Inbound (or Both) with Allow.");
        }
        else if (rawReason.Contains("BlockAll", StringComparison.OrdinalIgnoreCase))
        {
            why = GetLocalized("Hub_Fw_BlockedInfo_Why_BlockAll", "FireWall is in Block All mode, denying all network traffic.");
            action = GetLocalized("Hub_Fw_BlockedInfo_Action_BlockAll", "Switch FireWall mode to Normal or Allow Outgoing.");
        }
        else if (rawReason.Contains("DefaultDeny", StringComparison.OrdinalIgnoreCase)
                 || ev.Decision == MonitorDecision.BlockedDefaultDeny)
        {
            why = GetLocalized("Hub_Fw_BlockedInfo_Why_DefaultDeny", "FireWall is in strict mode and blocks connections without an explicit Allow rule.");
            action = GetLocalized("Hub_Fw_BlockedInfo_Action_DefaultDeny", "Click Create rule below to allow this app or domain.");
        }
        else if (rawReason.Contains("ExecutableHashMismatch", StringComparison.OrdinalIgnoreCase)
                 || rawReason.Contains("HashMismatch", StringComparison.OrdinalIgnoreCase)
                 || rawReason.Contains("MissingFile", StringComparison.OrdinalIgnoreCase))
        {
            why = GetLocalized("Hub_Fw_BlockedInfo_Why_HashMismatch", "The executable file changed on disk (SHA-256 mismatch) or is missing.");
            action = GetLocalized("Hub_Fw_BlockedInfo_Action_HashMismatch", "Open FireWall → Rules and click Accept hash after verifying the update.");
        }
        else if (rawReason.Contains("ProxyOnlyBypassBlock", StringComparison.OrdinalIgnoreCase))
        {
            why = GetLocalized("Hub_Fw_BlockedInfo_Why_ProxyOnlyBypass", "Strict proxy-only mode blocked a direct connection that tried to bypass the proxy.");
            action = GetLocalized("Hub_Fw_BlockedInfo_Action_ProxyOnlyBypass", "Route this app or domain through a Proxy rule, or allow Direct access.");
        }
        else if (rawReason.Contains("ExternalIpv6Block", StringComparison.OrdinalIgnoreCase))
        {
            why = GetLocalized("Hub_Fw_BlockedInfo_Why_ExternalIpv6", "External IPv6 traffic is blocked to prevent bypassing IPv4 proxy routing.");
            action = GetLocalized("Hub_Fw_BlockedInfo_Action_ExternalIpv6", "Keep this block for leak protection, or disable IPv6 blocking in settings.");
        }
        else if (rawReason.Contains("RawSocketBlock", StringComparison.OrdinalIgnoreCase))
        {
            why = GetLocalized("Hub_Fw_BlockedInfo_Why_RawSocket", "Raw socket traffic (ICMP/low-level packets) was blocked by FireWall leak protection.");
            action = GetLocalized("Hub_Fw_BlockedInfo_Action_RawSocket", "Usually safe to leave blocked; add an Allow rule if a diagnostic tool needs it.");
        }
        else if (rawReason.Contains("InboundSilentDrop", StringComparison.OrdinalIgnoreCase))
        {
            why = GetLocalized("Hub_Fw_BlockedInfo_Why_InboundSilentDrop", "An unsolicited inbound packet was silently dropped by FireWall protection.");
            action = GetLocalized("Hub_Fw_BlockedInfo_Action_InboundSilentDrop", "If this app requires incoming connections, create an Inbound Allow rule.");
        }
        else if (rawReason.Contains("loopback-core-block", StringComparison.OrdinalIgnoreCase))
        {
            why = GetLocalized("Hub_Fw_BlockedInfo_Why_LoopbackCore", "Direct loopback connection to the local proxy core port was blocked.");
            action = GetLocalized("Hub_Fw_BlockedInfo_Action_LoopbackCore", "This is an internal protection rule; normally it should remain enabled.");
        }
        else if (rawReason.Contains("UnknownPidFailClosed", StringComparison.OrdinalIgnoreCase))
        {
            why = GetLocalized("Hub_Fw_BlockedInfo_Why_UnknownPid", "Windows did not report a PID for this packet, so FireWall blocked it in fail-closed mode.");
            action = GetLocalized("Hub_Fw_BlockedInfo_Action_UnknownPid", "Often caused by kernel/driver traffic; create a destination rule only if needed.");
        }
        else if (rawReason.Contains("MissingOrDisabledProxyProfile", StringComparison.OrdinalIgnoreCase)
                 || rawReason.Contains("UnpinnedSubscriptionProfile", StringComparison.OrdinalIgnoreCase)
                 || rawReason.Contains("ProxyUnavailableAutoProtect", StringComparison.OrdinalIgnoreCase))
        {
            why = GetLocalized("Hub_Fw_BlockedInfo_Why_ProxyUnavailable", "The assigned proxy profile is missing, disabled, unpinned, or unavailable.");
            action = GetLocalized("Hub_Fw_BlockedInfo_Action_ProxyUnavailable", "Check that the proxy node is enabled and pinned in Proxies.");
        }
        else if (rawReason.Contains("WebRtcBlocked", StringComparison.OrdinalIgnoreCase))
        {
            why = GetLocalized("Hub_Fw_BlockedInfo_Why_WebRtc", "WebRTC traffic was blocked to prevent leaking your real IP address.");
            action = GetLocalized("Hub_Fw_BlockedInfo_Action_WebRtc", "Disable WebRTC blocking in settings only if you need calls outside the proxy.");
        }
        else if (rawReason.Contains("LanOnly", StringComparison.OrdinalIgnoreCase)
                 || rawReason.Contains("LanOnlyInternetBlocked", StringComparison.OrdinalIgnoreCase))
        {
            why = GetLocalized("Hub_Fw_BlockedInfo_Why_LanOnly", "A LAN-only rule blocks connections to external internet addresses.");
            action = GetLocalized("Hub_Fw_BlockedInfo_Action_LanOnly", "Change the rule action from LanOnly to Allow.");
        }
        else if (rawReason.Contains("DuplicateRuleDifferentDecision", StringComparison.OrdinalIgnoreCase))
        {
            why = GetLocalized("Hub_Fw_BlockedInfo_Why_DuplicateConflict", "Conflicting duplicate rules with different decisions matched this connection.");
            action = GetLocalized("Hub_Fw_BlockedInfo_Action_DuplicateConflict", "Open FireWall → Rules and remove or reconcile duplicate rules.");
        }
        else if (rawReason.Contains("ImmediateBlockOverlay", StringComparison.OrdinalIgnoreCase))
        {
            why = GetLocalized("Hub_Fw_BlockedInfo_Why_ImmediateBlock", "An immediate overlay Block rule is actively blocking this connection.");
            action = GetLocalized("Hub_Fw_BlockedInfo_Action_ImmediateBlock", "Remove or disable the block overlay rule in FireWall → Rules.");
        }
        else if (rawReason.Contains("ProxyBlockRule", StringComparison.OrdinalIgnoreCase)
                 || rawReason.Contains("User rule", StringComparison.OrdinalIgnoreCase)
                 || ev.Decision == MonitorDecision.BlockedRule)
        {
            why = string.Format(
                CultureInfo.CurrentUICulture,
                GetLocalized("Hub_Fw_BlockedInfo_Why_UserRule", "An active FireWall rule explicitly blocks this traffic ({0})."),
                rawReason);
            action = GetLocalized("Hub_Fw_BlockedInfo_Action_UserRule", "Edit, disable, or delete that rule in the Rules tab.");
        }
        else
        {
            why = string.Format(
                CultureInfo.CurrentUICulture,
                GetLocalized("Hub_Fw_BlockedInfo_Why_Generic", "A FireWall policy rule or Windows WFP filter denied this connection ({0})."),
                rawReason);
            action = GetLocalized("Hub_Fw_BlockedInfo_Action_Generic", "Create an explicit Allow rule for this app or destination.");
        }

        BlockedInfoWhyText.Text = why;
        BlockedInfoActionText.Text = action;
        BlockedInfoModalOverlay.Visibility = Visibility.Visible;
        e.Handled = true;
    }

    private void CloseBlockedInfoModal_Click(object sender, RoutedEventArgs e)
    {
        BlockedInfoModalOverlay.Visibility = Visibility.Collapsed;
        _blockedInfoEvent = null;
        e.Handled = true;
    }

    private void BlockedInfoModalOverlay_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        BlockedInfoModalOverlay.Visibility = Visibility.Collapsed;
        _blockedInfoEvent = null;
        e.Handled = true;
    }

    private void BlockedInfoCheckProxyDns_Click(object sender, RoutedEventArgs e)
    {
        BlockedInfoModalOverlay.Visibility = Visibility.Collapsed;
        _blockedInfoEvent = null;

        if (DataContext is FirewallMonitorViewModel vm)
        {
            vm.RequestCheckProxyAndDns();
        }

        e.Handled = true;
    }

    private void BlockedInfoCreateRule_Click(object sender, RoutedEventArgs e)
    {
        FirewallMonitorEvent? target = _blockedInfoEvent;
        BlockedInfoModalOverlay.Visibility = Visibility.Collapsed;
        _blockedInfoEvent = null;

        if (target != null && DataContext is FirewallMonitorViewModel vm && vm.ConfigureRuleCommand.CanExecute(target))
        {
            vm.ConfigureRuleCommand.Execute(target);
        }

        e.Handled = true;
    }

    public void ShowSkippedRulesModal()
    {
        if (SkippedRulesModalOverlay != null)
        {
            SkippedRulesModalOverlay.Visibility = Visibility.Visible;
        }
    }

    private void SkippedRulesBanner_Click(object sender, RoutedEventArgs e)
    {
        ShowSkippedRulesModal();
        e.Handled = true;
    }

    private void CloseSkippedRulesModal_Click(object sender, RoutedEventArgs e)
    {
        SkippedRulesModalOverlay.Visibility = Visibility.Collapsed;
        e.Handled = true;
    }

    private void SkippedRulesModalOverlay_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        SkippedRulesModalOverlay.Visibility = Visibility.Collapsed;
        e.Handled = true;
    }

    private void ModalCard_SwallowClick(object sender, MouseButtonEventArgs e)
    {
        e.Handled = true;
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
                bool updated = await vm.UpdateRuleActionAsync(rule, selectedAction);
                if (!updated)
                {
                    BindingOperations.GetBindingExpression(combo, System.Windows.Controls.Primitives.Selector.SelectedItemProperty)?.UpdateTarget();
                }
            }
            catch (Exception ex)
            {
                BindingOperations.GetBindingExpression(combo, System.Windows.Controls.Primitives.Selector.SelectedItemProperty)?.UpdateTarget();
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
