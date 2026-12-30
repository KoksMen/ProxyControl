using System;
using System.ComponentModel;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using Hardcodet.Wpf.TaskbarNotification;
using ProxyControl.Contracts;
using ProxyControl.Helpers;
using ProxyControl.Services;
using ProxyControl.ViewModels;

namespace ProxyControl.Views.Hub;

public partial class HubWindow : Window
{
    private string? _activePanelKey;
    private MainViewModel? _subscribedVm;
    private TaskbarIcon? _trayIcon;
    private HubProxiesPanel? _proxiesPanel;
    private HubRulesPanel? _rulesPanel;
    private HubActivityPanel? _activityPanel;
    private HubLogsPanel? _logsPanel;
    private HubFirewallPanel? _firewallPanel;
    private HubSettingsPanel? _settingsPanel;

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity);

    private const uint WDA_NONE = 0x00000000;
    private const uint WDA_EXCLUDEFROMCAPTURE = 0x00000011;

    public HubWindow()
    {
        InitializeComponent();

        if (DataContext is MainViewModel vm)
        {
            _subscribedVm = vm;
            vm.RequestShowNotification += OnRequestShowNotification;
            vm.PropertyChanged += OnViewModelPropertyChanged;
            vm.SetHiddenTabUiPauseEnabled(false);
        }

        IsVisibleChanged += (_, _) => UpdateUiPauseState();
        HubCardBorder.SizeChanged += (_, _) => UpdateAmbientOrbsClip();
        Loaded += OnHubLoaded;
        Closed += OnHubClosed;
        PreviewKeyDown += OnHubPreviewKeyDown;
        ThemeService.ThemeChanged += OnThemeChanged;
        App.LocalizationReloaded += OnLocalizationReloaded;
        InitializeTrayIcon();
        UpdateUiPauseState();
    }

    private void UpdateAmbientOrbsClip()
    {
        if (AmbientOrbsLayer == null || HubCardBorder == null)
        {
            return;
        }

        double width = HubCardBorder.ActualWidth;
        double height = HubCardBorder.ActualHeight;
        if (width > 0 && height > 0)
        {
            AmbientOrbsLayer.Clip = new RectangleGeometry(new Rect(0, 0, width, height), 24, 24);
        }
    }

    private void OnHubLoaded(object sender, RoutedEventArgs e)
    {
        ThemeService.ApplyDwmAttributes(this);
        UpdateAppearanceVisuals();
        UpdateAmbientOrbsClip();
        UpdateAmbientOrbsAnimation();
        UpdateActiveRowHighlight();
        UpdatePowerSwitchKnob(animate: false);
        UpdateTransportSegmentIndicator(animate: false);
        if (_trayIcon == null || !_trayIcon.IsTaskbarIconCreated)
        {
            InitializeTrayIcon();
        }
    }

    public void InitializeTrayIcon()
    {
        try
        {
            if (_trayIcon == null)
            {
                _trayIcon = HubTrayIcon;
            }

            if (_trayIcon == null)
            {
                return;
            }

            _trayIcon.DataContext = DataContext;
            if (_trayIcon.ContextMenu != null)
            {
                _trayIcon.ContextMenu.DataContext = DataContext;
            }

            if (_trayIcon.Icon == null)
            {
                System.Drawing.Icon? resolvedIcon = null;
                string diskIconPath = System.IO.Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "proxy.ico");
                if (System.IO.File.Exists(diskIconPath))
                {
                    resolvedIcon = new System.Drawing.Icon(diskIconPath);
                }
                else
                {
                    var streamInfo = Application.GetResourceStream(new Uri("pack://application:,,,/proxy.ico"));
                    if (streamInfo?.Stream != null)
                    {
                        using var stream = streamInfo.Stream;
                        resolvedIcon = new System.Drawing.Icon(stream);
                    }
                }

                if (resolvedIcon == null && !string.IsNullOrEmpty(Environment.ProcessPath))
                {
                    resolvedIcon = System.Drawing.Icon.ExtractAssociatedIcon(Environment.ProcessPath);
                }

                if (resolvedIcon != null)
                {
                    _trayIcon.Icon = resolvedIcon;
                }
            }

            if (!_trayIcon.IsTaskbarIconCreated)
            {
                try
                {
                    // Hardcodet.NotifyIcon.Wpf 2.0.1 has no public ForceCreate(); toggling Visibility
                    // invokes OnVisibilityPropertyChanged -> CreateTaskbarIcon() without reflection.
                    _trayIcon.Visibility = Visibility.Hidden;
                    _trayIcon.Visibility = Visibility.Visible;
                }
                catch (Exception ex)
                {
                    AppLoggerService.Instance.Warning("Hub", $"Failed to recreate TrayIcon via Visibility toggle: {ex.Message}");
                }
            }
            else
            {
                _trayIcon.Visibility = Visibility.Visible;
            }

            if (!_trayIcon.IsTaskbarIconCreated)
            {
                AppLoggerService.Instance.Warning("Hub", "TrayIcon was created but IsTaskbarIconCreated is false.");
            }
        }
        catch (Exception ex)
        {
            AppLoggerService.Instance.Warning("Hub", $"Failed to initialize TrayIcon: {ex.Message}");
        }
    }

    private void OnPreviewTrayContextMenuOpen(object sender, RoutedEventArgs e)
    {
        if (_trayIcon?.ContextMenu is not { } menu)
        {
            return;
        }

        menu.DataContext = DataContext;
        bool isMainVisible = IsVisible && WindowState != WindowState.Minimized;
        if (!isMainVisible)
        {
            // Let Hardcodet.NotifyIcon.Wpf open the context menu natively when the hub is hidden.
            return;
        }

        // Cancel Hardcodet's synchronous open during WM_RBUTTONUP (which loses focus when
        // HubWindow is visible with AllowsTransparency=True) and open on the next dispatcher turn.
        e.Handled = true;

        Dispatcher.BeginInvoke(DispatcherPriority.Input, new Action(() =>
        {
            try
            {
                if (_trayIcon?.ContextMenu is not { } ctx)
                {
                    return;
                }

                if (ctx.IsOpen)
                {
                    ctx.IsOpen = false;
                }

                ctx.DataContext = DataContext;
                var hwnd = new System.Windows.Interop.WindowInteropHelper(this).Handle;
                if (hwnd != IntPtr.Zero)
                {
                    _ = SetForegroundWindow(hwnd);
                }

                ctx.PlacementTarget = this;
                ctx.Placement = PlacementMode.MousePoint;
                ctx.IsOpen = true;
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Warning("Hub", $"Failed to open tray context menu: {ex.Message}");
            }
        }));
    }

    internal void DisposeTrayIcon()
    {
        try
        {
            if (_trayIcon != null)
            {
                _trayIcon.PreviewTrayContextMenuOpen -= OnPreviewTrayContextMenuOpen;
                _trayIcon.Dispose();
                _trayIcon = null;
            }
        }
        catch
        {
        }
    }

    private void OnHubClosed(object? sender, EventArgs e)
    {
        ThemeService.ThemeChanged -= OnThemeChanged;
        App.LocalizationReloaded -= OnLocalizationReloaded;
        DisposeTrayIcon();

        if (_proxiesPanel != null) _proxiesPanel.CloseRequested -= CloseSidePanel;
        if (_rulesPanel != null) _rulesPanel.CloseRequested -= CloseSidePanel;
        if (_activityPanel != null) _activityPanel.CloseRequested -= CloseSidePanel;
        if (_logsPanel != null) _logsPanel.CloseRequested -= CloseSidePanel;
        if (_firewallPanel != null) _firewallPanel.CloseRequested -= CloseSidePanel;
        if (_settingsPanel != null) _settingsPanel.CloseRequested -= CloseSidePanel;

        if (_subscribedVm != null)
        {
            _subscribedVm.RequestShowNotification -= OnRequestShowNotification;
            _subscribedVm.PropertyChanged -= OnViewModelPropertyChanged;
            _subscribedVm = null;
        }
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(MainViewModel.IsProxyRunning))
        {
            Dispatcher.InvokeAsync(() => UpdatePowerSwitchKnob(animate: true));
        }
        else if (e.PropertyName == nameof(MainViewModel.IsSystemProxyMode)
            || e.PropertyName == nameof(MainViewModel.IsTunOnlyMode)
            || e.PropertyName == nameof(MainViewModel.IsMixedMode))
        {
            Dispatcher.InvokeAsync(() => UpdateTransportSegmentIndicator(animate: true));
        }
        else if (e.PropertyName == nameof(MainViewModel.PreventScreenCapture))
        {
            Dispatcher.InvokeAsync(ApplyScreenCaptureProtection);
        }
    }

    private void UpdatePowerSwitchKnob(bool animate)
    {
        if (PowerSwitchButton == null || DataContext is not MainViewModel vm)
        {
            return;
        }

        if (PowerSwitchButton.Template?.FindName("KnobTransform", PowerSwitchButton) is not TranslateTransform transform)
        {
            return;
        }

        double targetX = vm.IsProxyRunning ? 22.0 : 0.0;
        if (!animate || ThemeService.IsReducedMotionEffective)
        {
            transform.BeginAnimation(TranslateTransform.XProperty, null);
            transform.X = targetX;
            return;
        }

        var anim = new DoubleAnimation(targetX, TimeSpan.FromMilliseconds(160))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        };
        transform.BeginAnimation(TranslateTransform.XProperty, anim);
    }

    private void TransportSegmentHost_SizeChanged(object sender, SizeChangedEventArgs e)
        => UpdateTransportSegmentIndicator(animate: false);

    private void UpdateTransportSegmentIndicator(bool animate)
    {
        if (TransportSegmentHost == null
            || TransportSegmentIndicator == null
            || TransportSegmentIndicatorTransform == null
            || DataContext is not MainViewModel vm)
        {
            return;
        }

        double totalWidth = TransportSegmentHost.ActualWidth;
        if (totalWidth <= 0)
        {
            return;
        }

        double segmentWidth = totalWidth / 3.0;
        TransportSegmentIndicator.Width = segmentWidth;

        int index = vm.IsTunOnlyMode ? 1 : (vm.IsMixedMode ? 2 : 0);
        double targetX = index * segmentWidth;

        if (!animate || ThemeService.IsReducedMotionEffective)
        {
            TransportSegmentIndicatorTransform.BeginAnimation(TranslateTransform.XProperty, null);
            TransportSegmentIndicatorTransform.X = targetX;
            return;
        }

        var anim = new DoubleAnimation(targetX, TimeSpan.FromMilliseconds(200))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        };
        TransportSegmentIndicatorTransform.BeginAnimation(TranslateTransform.XProperty, anim);
    }

    private void OnThemeChanged(object? sender, EventArgs e)
    {
        if (!Dispatcher.CheckAccess())
        {
            Dispatcher.Invoke(() => OnThemeChanged(sender, e));
            return;
        }

        ThemeService.ApplyDwmAttributes(this);
        UpdateAppearanceVisuals();
        UpdateAmbientOrbsAnimation();
        UpdateActiveRowHighlight();
    }

    private void OnLocalizationReloaded()
    {
        if (!Dispatcher.CheckAccess())
        {
            Dispatcher.Invoke(OnLocalizationReloaded);
            return;
        }

        UpdateAppearanceVisuals();
        if (ApplyPendingRestartButton != null)
        {
            ApplyPendingRestartButton.InvalidateProperty(ContentControl.ContentProperty);
            ApplyPendingRestartButton.InvalidateProperty(FrameworkElement.ToolTipProperty);
        }
    }

    private static string GetLocalized(string key, string fallback)
        => Application.Current?.TryFindResource(key) as string ?? fallback;

    private void UpdateAppearanceVisuals()
    {
        if (ThemeToggleGlyph != null)
        {
            ThemeToggleGlyph.Text = ThemeService.IsDark ? "\uE708" : "\uE706";
        }

        if (GlassTileGlyph != null)
        {
            GlassTileGlyph.Text = ThemeService.IsGlassEnabled ? "\uE8B9" : "\uE7C8";
        }

        if (GlassTileStatusText != null)
        {
            GlassTileStatusText.Text = ThemeService.IsGlassEnabled
                ? GetLocalized("Hub_Status_On", "On")
                : GetLocalized("Hub_Surface_Solid", "Solid");
        }

        if (MotionTileGlyph != null)
        {
            MotionTileGlyph.Text = ThemeService.IsReducedMotion ? "\uE769" : "\uE768";
        }

        if (MotionTileStatusText != null)
        {
            MotionTileStatusText.Text = ThemeService.IsReducedMotion
                ? GetLocalized("Hub_Motion_Reduced", "Reduced")
                : GetLocalized("Hub_Motion_Smooth", "Smooth");
        }
    }

    private void UpdateAmbientOrbsAnimation()
    {
        if (AmbientOrbsLayer == null)
        {
            return;
        }

        bool showOrbs = ThemeService.IsGlassEnabled;
        AmbientOrbsLayer.Visibility = showOrbs ? Visibility.Visible : Visibility.Collapsed;

        // Keep ambient orbs as static gradients inside the AllowsTransparency window
        // to avoid continuous full-window repaints from infinite DoubleAnimation drift.
        StopOrbDrift(Orb1Transform);
        StopOrbDrift(Orb2Transform);
    }

    private static void StopOrbDrift(TranslateTransform? transform)
    {
        if (transform == null)
        {
            return;
        }

        transform.BeginAnimation(TranslateTransform.XProperty, null);
        transform.BeginAnimation(TranslateTransform.YProperty, null);
        transform.X = 0;
        transform.Y = 0;
    }

    private void Header_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ButtonState == MouseButtonState.Pressed)
        {
            DragMove();
        }
    }

    private void SidePanelHost_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ButtonState != MouseButtonState.Pressed || e.ClickCount >= 2)
        {
            return;
        }

        DependencyObject? current = e.OriginalSource as DependencyObject;
        while (current != null)
        {
            if (current is ButtonBase
                || current is TextBox
                || current is ComboBox
                || current is ComboBoxItem
                || current is ListBoxItem
                || current is ScrollBar
                || current is Thumb
                || current is ToggleButton
                || current is CheckBox
                || current is MenuItem)
            {
                return;
            }

            current = current is Visual or System.Windows.Media.Media3D.Visual3D
                ? VisualTreeHelper.GetParent(current)
                : LogicalTreeHelper.GetParent(current);
        }

        try
        {
            DragMove();
        }
        catch (InvalidOperationException)
        {
        }
    }

    private void ThemeToggleButton_Click(object sender, RoutedEventArgs e)
        => ThemeService.ToggleDarkLight();

    private void GlassTile_Click(object sender, RoutedEventArgs e)
        => ThemeService.ToggleGlass();

    private void MotionTile_Click(object sender, RoutedEventArgs e)
        => ThemeService.ToggleReducedMotion();

    private void FilterTile_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel vm)
        {
            return;
        }

        ICommand? cmd = vm.IsBlackListMode
            ? vm.TraySetWhiteListModeCommand
            : vm.TraySetBlackListModeCommand;

        if (cmd?.CanExecute(null) == true)
        {
            cmd.Execute(null);
        }
    }

    private void DnsTile_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is MainViewModel vm)
        {
            vm.IsDnsProtectionEnabled = !vm.IsDnsProtectionEnabled;
        }
    }

    private void ApplyPendingRestart_PreviewMouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (sender is Button btn)
        {
            SmoothMotionHelper.AnimateScale(btn, 0.94, TimeSpan.FromMilliseconds(90));
        }
    }

    private void ApplyPendingRestart_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn)
        {
            return;
        }

        SmoothMotionHelper.AnimateScale(btn, 1.0, TimeSpan.FromMilliseconds(220));

        if (!ThemeService.IsReducedMotionEffective)
        {
            var pulse = new DoubleAnimation(0.76, 1.0, TimeSpan.FromMilliseconds(240));
            btn.BeginAnimation(UIElement.OpacityProperty, pulse);
        }
    }

    public void RestoreAndActivate()
    {
        Show();
        if (WindowState == WindowState.Minimized)
        {
            WindowState = WindowState.Normal;
        }

        Activate();
        Topmost = true;
        Topmost = false;
        Focus();
        UpdateUiPauseState();
    }

    private void TrayButton_Click(object sender, RoutedEventArgs e) => Hide();

    private void PinTopmostButton_Click(object sender, RoutedEventArgs e)
    {
        Topmost = !Topmost;
        if (PinTopmostGlyph != null)
        {
            PinTopmostGlyph.Foreground = Topmost
                ? (TryFindResource("SmoothAccentBrush") as Brush ?? Brushes.MediumPurple)
                : (TryFindResource("ForegroundMutedBrush") as Brush ?? Brushes.Gray);
        }
    }

    private void CloseButton_Click(object sender, RoutedEventArgs e) => Hide();

    private void OpenPanel_Click(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement fe && fe.Tag is string panelKey)
        {
            TogglePanel(panelKey);
        }
    }

    private UIElement? GetOrCreatePanel(string panelKey)
    {
        switch (panelKey)
        {
            case "Proxies":
                if (_proxiesPanel == null)
                {
                    _proxiesPanel = new HubProxiesPanel();
                    _proxiesPanel.CloseRequested += CloseSidePanel;
                    ProxiesPanelHost.Content = _proxiesPanel;
                }
                return ProxiesPanelHost;

            case "Rules":
                if (_rulesPanel == null)
                {
                    _rulesPanel = new HubRulesPanel();
                    _rulesPanel.CloseRequested += CloseSidePanel;
                    RulesPanelHost.Content = _rulesPanel;
                }
                return RulesPanelHost;

            case "Activity":
                if (_activityPanel == null)
                {
                    _activityPanel = new HubActivityPanel();
                    _activityPanel.CloseRequested += CloseSidePanel;
                    ActivityPanelHost.Content = _activityPanel;
                }
                return ActivityPanelHost;

            case "Logs":
                if (_logsPanel == null)
                {
                    _logsPanel = new HubLogsPanel();
                    _logsPanel.CloseRequested += CloseSidePanel;
                    LogsPanelHost.Content = _logsPanel;
                }
                return LogsPanelHost;

            case "Firewall":
                if (_firewallPanel == null)
                {
                    _firewallPanel = new HubFirewallPanel();
                    _firewallPanel.SetBinding(
                        FrameworkElement.DataContextProperty,
                        new Binding(nameof(MainViewModel.FirewallMonitorVm)));
                    _firewallPanel.CloseRequested += CloseSidePanel;
                    FirewallPanelHost.Content = _firewallPanel;
                }
                return FirewallPanelHost;

            case "Settings":
                if (_settingsPanel == null)
                {
                    _settingsPanel = new HubSettingsPanel();
                    _settingsPanel.CloseRequested += CloseSidePanel;
                    SettingsPanelHost.Content = _settingsPanel;
                }
                return SettingsPanelHost;

            default:
                return null;
        }
    }

    private void TogglePanel(string panelKey)
    {
        if (string.Equals(_activePanelKey, panelKey, StringComparison.Ordinal))
        {
            CloseSidePanel();
            return;
        }

        _activePanelKey = panelKey;

        UIElement? activeHost = GetOrCreatePanel(panelKey);
        if (activeHost == null)
        {
            CloseSidePanel();
            return;
        }

        ProxiesPanelHost.Visibility = ReferenceEquals(activeHost, ProxiesPanelHost) ? Visibility.Visible : Visibility.Collapsed;
        RulesPanelHost.Visibility = ReferenceEquals(activeHost, RulesPanelHost) ? Visibility.Visible : Visibility.Collapsed;
        ActivityPanelHost.Visibility = ReferenceEquals(activeHost, ActivityPanelHost) ? Visibility.Visible : Visibility.Collapsed;
        LogsPanelHost.Visibility = ReferenceEquals(activeHost, LogsPanelHost) ? Visibility.Visible : Visibility.Collapsed;
        FirewallPanelHost.Visibility = ReferenceEquals(activeHost, FirewallPanelHost) ? Visibility.Visible : Visibility.Collapsed;
        SettingsPanelHost.Visibility = ReferenceEquals(activeHost, SettingsPanelHost) ? Visibility.Visible : Visibility.Collapsed;

        SidePanelHost.Visibility = Visibility.Visible;
        UpdatePanelModalHostPosition();
        UpdateActiveRowHighlight();
        SmoothMotionHelper.AnimateFadeSlideIn(activeHost, 10, SmoothMotionHelper.TabDuration);

        if (DataContext is MainViewModel vm)
        {
            string? mappedView = panelKey switch
            {
                "Rules" => "Rules",
                "Activity" => "Monitor",
                "Logs" => "Logs",
                "Firewall" => "FirewallMonitor",
                "Settings" => "Settings",
                _ => null
            };

            if (mappedView != null && vm.NavigateCommand?.CanExecute(mappedView) == true)
            {
                vm.NavigateCommand.Execute(mappedView);
            }

            if (string.Equals(panelKey, "Firewall", StringComparison.Ordinal) &&
                vm.FirewallMonitorVm?.RefreshCommand?.CanExecute(null) == true)
            {
                vm.FirewallMonitorVm.RefreshCommand.Execute(null);
            }
        }
    }

    private void CloseSidePanel()
    {
        _activePanelKey = null;
        SidePanelHost.Visibility = Visibility.Collapsed;
        UpdatePanelModalHostPosition();
        ProxiesPanelHost.Visibility = Visibility.Collapsed;
        RulesPanelHost.Visibility = Visibility.Collapsed;
        ActivityPanelHost.Visibility = Visibility.Collapsed;
        LogsPanelHost.Visibility = Visibility.Collapsed;
        FirewallPanelHost.Visibility = Visibility.Collapsed;
        SettingsPanelHost.Visibility = Visibility.Collapsed;
        UpdateActiveRowHighlight();
    }

    private void UpdatePanelModalHostPosition()
    {
        if (PanelModalHost == null || SidePanelHost == null)
        {
            return;
        }

        bool isSidePanelOpen = SidePanelHost.Visibility == Visibility.Visible;
        Grid.SetColumn(PanelModalHost, isSidePanelOpen ? 1 : 0);
        PanelModalHost.Margin = isSidePanelOpen ? new Thickness(12, 0, 0, 0) : new Thickness(0);

        if (RuleModalCard != null)
        {
            RuleModalCard.Width = isSidePanelOpen ? 520 : 396;
        }

        if (ProxyModalCard != null)
        {
            ProxyModalCard.Width = isSidePanelOpen ? 480 : 396;
        }

        if (MonitorPresetModalCard != null)
        {
            MonitorPresetModalCard.Width = isSidePanelOpen ? 540 : 396;
        }

        if (DeleteModalCard != null)
        {
            DeleteModalCard.Width = isSidePanelOpen ? 480 : 380;
        }
    }

    private void PresetProcessPickerButton_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel vm || vm.FirewallMonitorVm == null)
        {
            return;
        }

        var picker = new Views.ProcessPickerWindow
        {
            Owner = this,
            DataContext = DataContext
        };

        if (picker.ShowDialog() == true && picker.SelectedProcess != null)
        {
            var proc = picker.SelectedProcess;
            vm.FirewallMonitorVm.PresetProcessName = !string.IsNullOrWhiteSpace(proc.FilePath)
                ? proc.FilePath
                : proc.ProcessName;
        }
    }

    private void RuleModalAllDomains_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is MainViewModel vm)
        {
            vm.ModalHost = "*";
        }
    }

    private void UpdateActiveRowHighlight()
    {
        var activeBrush = TryFindResource("SmoothAccentSoftBrush") as Brush ?? Brushes.Transparent;

        SetRowHighlight(NavRowRules, string.Equals(_activePanelKey, "Rules", StringComparison.Ordinal), activeBrush);
        SetRowHighlight(NavRowActivity, string.Equals(_activePanelKey, "Activity", StringComparison.Ordinal), activeBrush);
        SetRowHighlight(NavRowLogs, string.Equals(_activePanelKey, "Logs", StringComparison.Ordinal), activeBrush);
        SetRowHighlight(NavRowFirewall, string.Equals(_activePanelKey, "Firewall", StringComparison.Ordinal), activeBrush);
        SetRowHighlight(NavRowSettings, string.Equals(_activePanelKey, "Settings", StringComparison.Ordinal), activeBrush);
    }

    private static void SetRowHighlight(Button? button, bool isActive, Brush activeBrush)
    {
        if (button == null)
        {
            return;
        }

        button.Background = isActive ? activeBrush : Brushes.Transparent;
    }

    private void OnHubPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (DataContext is not MainViewModel vm)
        {
            return;
        }

        if (e.Key == Key.Escape)
        {
            if (vm.IsConfirmModalVisible && vm.CloseConfirmModalCommand?.CanExecute(null) == true)
            {
                vm.CloseConfirmModalCommand.Execute(null);
                e.Handled = true;
                return;
            }
            if (vm.IsExitPromptModalVisible && vm.ExitPromptCancelCommand?.CanExecute(null) == true)
            {
                vm.ExitPromptCancelCommand.Execute(null);
                e.Handled = true;
                return;
            }
            if (vm.IsWhatsNewModalVisible && vm.CloseWhatsNewModalCommand?.CanExecute(null) == true)
            {
                vm.CloseWhatsNewModalCommand.Execute(null);
                e.Handled = true;
                return;
            }
            if (vm.IsUpdateFoundModalVisible && vm.DismissUpdateFoundModalCommand?.CanExecute(null) == true)
            {
                vm.DismissUpdateFoundModalCommand.Execute(null);
                e.Handled = true;
                return;
            }
            if (vm.IsDeleteModalVisible && vm.CloseDeleteModalCommand?.CanExecute(null) == true)
            {
                vm.CloseDeleteModalCommand.Execute(null);
                e.Handled = true;
                return;
            }
            if (vm.FirewallMonitorVm?.IsPresetModalVisible == true &&
                vm.FirewallMonitorVm.CancelPresetModalCommand?.CanExecute(null) == true)
            {
                vm.FirewallMonitorVm.CancelPresetModalCommand.Execute(null);
                e.Handled = true;
                return;
            }
            if (vm.IsProxyModalVisible && vm.CloseProxyModalCommand?.CanExecute(null) == true)
            {
                vm.CloseProxyModalCommand.Execute(null);
                e.Handled = true;
                return;
            }
            if (vm.IsModalVisible && vm.CloseModalCommand?.CanExecute(null) == true)
            {
                vm.CloseModalCommand.Execute(null);
                e.Handled = true;
                return;
            }
            if (_activePanelKey != null)
            {
                CloseSidePanel();
                e.Handled = true;
            }
            return;
        }

        if (Keyboard.Modifiers == ModifierKeys.Control)
        {
            switch (e.Key)
            {
                case Key.D1:
                    TogglePanel("Rules");
                    e.Handled = true;
                    break;
                case Key.D2:
                    TogglePanel("Activity");
                    e.Handled = true;
                    break;
                case Key.D3:
                    TogglePanel("Logs");
                    e.Handled = true;
                    break;
                case Key.D4:
                    TogglePanel("Firewall");
                    e.Handled = true;
                    break;
                case Key.D5:
                    TogglePanel("Settings");
                    e.Handled = true;
                    break;
                case Key.P:
                    TogglePanel("Proxies");
                    e.Handled = true;
                    break;
            }
            return;
        }

        if (e.Key == Key.F5 && string.Equals(_activePanelKey, "Firewall", StringComparison.Ordinal))
        {
            if (vm.FirewallMonitorVm?.RefreshCommand?.CanExecute(null) == true)
            {
                vm.FirewallMonitorVm.RefreshCommand.Execute(null);
                e.Handled = true;
            }
        }
    }

    private void OnRequestShowNotification(string tag, string url, long size)
    {
        if (Dispatcher.HasShutdownStarted)
        {
            return;
        }

        _ = Dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(() =>
        {
            if (_subscribedVm == null || _trayIcon == null || !_trayIcon.IsTaskbarIconCreated)
            {
                return;
            }

            try
            {
                bool isAppUpdate = size > 0 ||
                    (!string.IsNullOrWhiteSpace(url) &&
                     (url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                      url.StartsWith("https://", StringComparison.OrdinalIgnoreCase)));

                if (isAppUpdate)
                {
                    _subscribedVm.LatestVersion = tag;
                    var toast = new UpdateToast { DataContext = _subscribedVm };
                    _trayIcon.ShowCustomBalloon(toast, System.Windows.Controls.Primitives.PopupAnimation.None, 8000);
                }
                else
                {
                    var toast = new StatusToast(tag, url);
                    bool isSkippedFirewallNotice =
                        (!string.IsNullOrWhiteSpace(tag) &&
                         (tag.Contains("skipped", StringComparison.OrdinalIgnoreCase) ||
                          tag.Contains("пропустил", StringComparison.OrdinalIgnoreCase))) ||
                        (!string.IsNullOrWhiteSpace(url) &&
                         (url.Contains("skipped", StringComparison.OrdinalIgnoreCase) ||
                          url.Contains("пропустил", StringComparison.OrdinalIgnoreCase)));
                    if (isSkippedFirewallNotice)
                    {
                        toast.Clicked += () =>
                        {
                            Dispatcher.BeginInvoke(DispatcherPriority.Normal, new Action(() =>
                            {
                                RestoreAndActivate();
                                if (!string.Equals(_activePanelKey, "Firewall", StringComparison.Ordinal))
                                {
                                    TogglePanel("Firewall");
                                }
                                _ = GetOrCreatePanel("Firewall");

                                Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(() =>
                                {
                                    _firewallPanel?.ShowSkippedRulesModal();
                                }));
                            }));
                        };
                    }

                    _trayIcon.ShowCustomBalloon(toast, System.Windows.Controls.Primitives.PopupAnimation.None, 5000);
                }
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Debug("Hub", $"Skipped tray notification: {ex.Message}");
            }
        }));
    }

    private void UpdateUiPauseState()
    {
        if (DataContext is MainViewModel vm)
        {
            vm.SetUiUpdatesPaused(!IsVisible || WindowState == WindowState.Minimized);
        }

        UpdateAmbientOrbsAnimation();
    }

    private void ApplyScreenCaptureProtection()
    {
        try
        {
            var hwnd = new System.Windows.Interop.WindowInteropHelper(this).Handle;
            if (hwnd == IntPtr.Zero) return;
            bool protect = DataContext is MainViewModel vm && vm.PreventScreenCapture;
            _ = SetWindowDisplayAffinity(hwnd, protect ? WDA_EXCLUDEFROMCAPTURE : WDA_NONE);
        }
        catch
        {
        }
    }

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        ThemeService.ApplyDwmAttributes(this);
        ApplyScreenCaptureProtection();
    }

    private bool _isExitAnimationRunning;
    private bool _exitAnimationFinished;

    public void PlayExitAnimationAndShutdown()
    {
        if (!Dispatcher.CheckAccess())
        {
            Dispatcher.Invoke(PlayExitAnimationAndShutdown);
            return;
        }

        if (_exitAnimationFinished || ThemeService.IsReducedMotionEffective || !IsVisible)
        {
            _exitAnimationFinished = true;
            Application.Current?.Shutdown();
            return;
        }

        if (_isExitAnimationRunning)
        {
            return;
        }

        _isExitAnimationRunning = true;
        var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
        var fade = new DoubleAnimation(Opacity, 0.0, TimeSpan.FromMilliseconds(220)) { EasingFunction = ease };
        fade.Completed += (_, _) =>
        {
            _exitAnimationFinished = true;
            Application.Current?.Shutdown();
        };
        BeginAnimation(OpacityProperty, fade);
        if (HubCardBorder != null)
        {
            HubCardBorder.RenderTransformOrigin = new Point(0.5, 0.5);
            SmoothMotionHelper.AnimateScale(HubCardBorder, 0.95, TimeSpan.FromMilliseconds(220));
        }
        if (SidePanelHost is { Visibility: Visibility.Visible })
        {
            SidePanelHost.RenderTransformOrigin = new Point(0.5, 0.5);
            SmoothMotionHelper.AnimateScale(SidePanelHost, 0.95, TimeSpan.FromMilliseconds(220));
        }
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!MainWindow.AllowClose)
        {
            if (DataContext is MainViewModel vm && vm.IsExitPromptModalVisible)
            {
                vm.ExitPromptCancelCommand?.Execute(null);
            }

            e.Cancel = true;
            Hide();
            return;
        }

        if (!_exitAnimationFinished && !ThemeService.IsReducedMotionEffective)
        {
            e.Cancel = true;
            if (_isExitAnimationRunning)
            {
                return;
            }

            _isExitAnimationRunning = true;
            var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
            var fade = new DoubleAnimation(Opacity, 0.0, TimeSpan.FromMilliseconds(180)) { EasingFunction = ease };
            fade.Completed += (_, _) =>
            {
                _exitAnimationFinished = true;
                Close();
            };
            BeginAnimation(OpacityProperty, fade);
            if (HubCardBorder != null)
            {
                HubCardBorder.RenderTransformOrigin = new Point(0.5, 0.5);
                SmoothMotionHelper.AnimateScale(HubCardBorder, 0.96, TimeSpan.FromMilliseconds(180));
            }
            if (SidePanelHost is { Visibility: Visibility.Visible })
            {
                SidePanelHost.RenderTransformOrigin = new Point(0.5, 0.5);
                SmoothMotionHelper.AnimateScale(SidePanelHost, 0.96, TimeSpan.FromMilliseconds(180));
            }
            return;
        }

        base.OnClosing(e);
    }

    protected override void OnStateChanged(EventArgs e)
    {
        if (WindowState == WindowState.Minimized)
        {
            Hide();
        }

        base.OnStateChanged(e);
        UpdateUiPauseState();
    }
}

public sealed class HubFirewallModeTextConverter : IValueConverter
{
    private static string GetLocalized(string key, string fallback)
        => Application.Current?.TryFindResource(key) as string ?? fallback;

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is FirewallMode mode)
        {
            return mode switch
            {
                FirewallMode.Normal => GetLocalized("Hub_FwMode_Normal", "Normal"),
                FirewallMode.BlockAll => GetLocalized("Hub_FwMode_BlockAll", "Block All"),
                FirewallMode.AllowOutgoing => GetLocalized("Hub_FwMode_AllowOutgoing", "Allow Outgoing"),
                FirewallMode.Disabled => GetLocalized("Hub_FwMode_Disabled", "Disabled"),
                FirewallMode.Minimal => GetLocalized("Hub_FwMode_Minimal", "Minimal"),
                _ => mode.ToString()
            };
        }

        return value?.ToString() ?? GetLocalized("Hub_FwMode_Disabled", "Disabled");
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotSupportedException();
}
