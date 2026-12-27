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
    private DispatcherTimer? _applyResetTimer;
    private TaskbarIcon? _trayIcon;

    public HubWindow()
    {
        InitializeComponent();

        if (DataContext is MainViewModel vm)
        {
            _subscribedVm = vm;
            vm.RequestShowNotification += OnRequestShowNotification;
            vm.SetHiddenTabUiPauseEnabled(true);
        }

        ProxiesPanel.CloseRequested += CloseSidePanel;
        RulesPanel.CloseRequested += CloseSidePanel;
        ActivityPanel.CloseRequested += CloseSidePanel;
        LogsPanel.CloseRequested += CloseSidePanel;
        FirewallPanel.CloseRequested += CloseSidePanel;
        SettingsPanel.CloseRequested += CloseSidePanel;

        IsVisibleChanged += (_, _) => UpdateUiPauseState();
        HubCardBorder.SizeChanged += (_, _) => UpdateAmbientOrbsClip();
        Loaded += OnHubLoaded;
        Closed += OnHubClosed;
        PreviewKeyDown += OnHubPreviewKeyDown;
        ThemeService.ThemeChanged += OnThemeChanged;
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

        try
        {
            if (_trayIcon == null)
            {
                _trayIcon = new TaskbarIcon
                {
                    ToolTipText = "ProxyControl",
                    DataContext = DataContext,
                    MenuActivation = PopupActivationMode.RightClick,
                    Visibility = Visibility.Visible
                };

                if (DataContext is MainViewModel vm)
                {
                    _trayIcon.LeftClickCommand = vm.ShowWindowCommand;
                    _trayIcon.DoubleClickCommand = vm.ShowWindowCommand;
                }

                if (TryFindResource("TrayContextMenu") is ContextMenu trayMenu)
                {
                    trayMenu.DataContext = DataContext;
                    _trayIcon.ContextMenu = trayMenu;
                }
            }

            if (_trayIcon.Icon == null)
            {
                string diskIconPath = System.IO.Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "proxy.ico");
                if (System.IO.File.Exists(diskIconPath))
                {
                    _trayIcon.Icon = new System.Drawing.Icon(diskIconPath);
                }
                else
                {
                    var streamInfo = Application.GetResourceStream(new Uri("pack://application:,,,/proxy.ico"));
                    if (streamInfo?.Stream != null)
                    {
                        using var stream = streamInfo.Stream;
                        _trayIcon.Icon = new System.Drawing.Icon(stream);
                    }
                }
            }

            if (_trayIcon.Icon == null)
            {
                _trayIcon.Icon = System.Drawing.Icon.ExtractAssociatedIcon(Environment.ProcessPath!);
            }

            _trayIcon.Visibility = Visibility.Visible;
        }
        catch (Exception ex)
        {
            AppLoggerService.Instance.Warning($"Failed to initialize TrayIcon: {ex.Message}", "Hub");
        }
    }

    private void OnHubClosed(object? sender, EventArgs e)
    {
        ThemeService.ThemeChanged -= OnThemeChanged;
        _applyResetTimer?.Stop();
        _applyResetTimer = null;

        try
        {
            _trayIcon?.Dispose();
            _trayIcon = null;
        }
        catch
        {
        }

        ProxiesPanel.CloseRequested -= CloseSidePanel;
        RulesPanel.CloseRequested -= CloseSidePanel;
        ActivityPanel.CloseRequested -= CloseSidePanel;
        LogsPanel.CloseRequested -= CloseSidePanel;
        FirewallPanel.CloseRequested -= CloseSidePanel;
        SettingsPanel.CloseRequested -= CloseSidePanel;

        if (_subscribedVm != null)
        {
            _subscribedVm.RequestShowNotification -= OnRequestShowNotification;
            _subscribedVm = null;
        }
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
            GlassTileStatusText.Text = ThemeService.IsGlassEnabled ? "Вкл" : "Плотный";
        }

        if (MotionTileGlyph != null)
        {
            MotionTileGlyph.Text = ThemeService.IsReducedMotion ? "\uE769" : "\uE768";
        }

        if (MotionTileStatusText != null)
        {
            MotionTileStatusText.Text = ThemeService.IsReducedMotion ? "Спокойные" : "Плавные";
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

        if (!showOrbs || ThemeService.IsReducedMotionEffective)
        {
            StopOrbDrift(Orb1Transform);
            StopOrbDrift(Orb2Transform);
            return;
        }

        StartOrbDrift(Orb1Transform, 28, 18, TimeSpan.FromSeconds(14));
        StartOrbDrift(Orb2Transform, -24, -20, TimeSpan.FromSeconds(18));
    }

    private static void StartOrbDrift(TranslateTransform? transform, double dx, double dy, TimeSpan duration)
    {
        if (transform == null)
        {
            return;
        }

        var ease = new SineEase { EasingMode = EasingMode.EaseInOut };
        transform.BeginAnimation(TranslateTransform.XProperty, new DoubleAnimation(0, dx, duration) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = ease });
        transform.BeginAnimation(TranslateTransform.YProperty, new DoubleAnimation(0, dy, duration) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = ease });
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
        if (e.ButtonState != MouseButtonState.Pressed)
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

        btn.Content = "Применяется...";
        _applyResetTimer?.Stop();
        _applyResetTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(600) };
        _applyResetTimer.Tick += (_, _) =>
        {
            _applyResetTimer?.Stop();
            _applyResetTimer = null;
            btn.Content = "Применить";
        };
        _applyResetTimer.Start();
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

    private void CloseButton_Click(object sender, RoutedEventArgs e) => Hide();

    private void OpenPanel_Click(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement fe && fe.Tag is string panelKey)
        {
            TogglePanel(panelKey);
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

        UIElement? activePanel = panelKey switch
        {
            "Proxies" => ProxiesPanel,
            "Rules" => RulesPanel,
            "Activity" => ActivityPanel,
            "Logs" => LogsPanel,
            "Firewall" => FirewallPanel,
            "Settings" => SettingsPanel,
            _ => null
        };

        if (activePanel == null)
        {
            CloseSidePanel();
            return;
        }

        ProxiesPanel.Visibility = ReferenceEquals(activePanel, ProxiesPanel) ? Visibility.Visible : Visibility.Collapsed;
        RulesPanel.Visibility = ReferenceEquals(activePanel, RulesPanel) ? Visibility.Visible : Visibility.Collapsed;
        ActivityPanel.Visibility = ReferenceEquals(activePanel, ActivityPanel) ? Visibility.Visible : Visibility.Collapsed;
        LogsPanel.Visibility = ReferenceEquals(activePanel, LogsPanel) ? Visibility.Visible : Visibility.Collapsed;
        FirewallPanel.Visibility = ReferenceEquals(activePanel, FirewallPanel) ? Visibility.Visible : Visibility.Collapsed;
        SettingsPanel.Visibility = ReferenceEquals(activePanel, SettingsPanel) ? Visibility.Visible : Visibility.Collapsed;

        SidePanelHost.Visibility = Visibility.Visible;
        UpdatePanelModalHostPosition();
        UpdateActiveRowHighlight();
        SmoothMotionHelper.AnimateFadeSlideIn(activePanel, 10, SmoothMotionHelper.TabDuration);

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
        ProxiesPanel.Visibility = Visibility.Collapsed;
        RulesPanel.Visibility = Visibility.Collapsed;
        ActivityPanel.Visibility = Visibility.Collapsed;
        LogsPanel.Visibility = Visibility.Collapsed;
        FirewallPanel.Visibility = Visibility.Collapsed;
        SettingsPanel.Visibility = Visibility.Collapsed;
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
        Dispatcher.Invoke(() =>
        {
            if (_subscribedVm == null)
            {
                return;
            }

            bool isAppUpdate = size > 0 ||
                (!string.IsNullOrWhiteSpace(url) &&
                 (url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                  url.StartsWith("https://", StringComparison.OrdinalIgnoreCase)));

            if (isAppUpdate)
            {
                _subscribedVm.LatestVersion = tag;
                var toast = new UpdateToast { DataContext = _subscribedVm };
                _trayIcon?.ShowCustomBalloon(toast, System.Windows.Controls.Primitives.PopupAnimation.Slide, 8000);
            }
            else
            {
                var toast = new StatusToast(tag, url);
                _trayIcon?.ShowCustomBalloon(toast, System.Windows.Controls.Primitives.PopupAnimation.Slide, 5000);
            }
        });
    }

    private void UpdateUiPauseState()
    {
        if (DataContext is MainViewModel vm)
        {
            vm.SetUiUpdatesPaused(!IsVisible || WindowState == WindowState.Minimized);
        }
    }

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        ThemeService.ApplyDwmAttributes(this);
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
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is FirewallMode mode)
        {
            return mode switch
            {
                FirewallMode.Normal => "Обычный",
                FirewallMode.BlockAll => "Блок всего",
                FirewallMode.AllowOutgoing => "Исходящие",
                FirewallMode.Disabled => "Выключен",
                FirewallMode.Minimal => "Минимальный",
                _ => mode.ToString()
            };
        }

        return value?.ToString() ?? "Выключен";
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotSupportedException();
}
