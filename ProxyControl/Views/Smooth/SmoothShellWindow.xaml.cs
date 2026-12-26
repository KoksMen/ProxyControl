using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Animation;
using ProxyControl.Helpers;
using ProxyControl.Services;
using ProxyControl.ViewModels;

namespace ProxyControl.Views.Smooth;

public partial class SmoothShellWindow : Window
{
    private bool _isProxyDeckOpen;
    private bool _suppressViewSync;
    private string _activeSection = "Home";
    private MainViewModel? _subscribedVm;

    private const int WM_GETMINMAXINFO = 0x0024;
    private const uint MONITOR_DEFAULTTONEAREST = 0x00000002;

    [DllImport("user32.dll")]
    private static extern IntPtr MonitorFromWindow(IntPtr handle, uint flags);

    [DllImport("user32.dll", CharSet = CharSet.Auto)]
    private static extern bool GetMonitorInfo(IntPtr hMonitor, MONITORINFO lpmi);

    [StructLayout(LayoutKind.Sequential)]
    private struct POINT
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MINMAXINFO
    {
        public POINT ptReserved;
        public POINT ptMaxSize;
        public POINT ptMaxPosition;
        public POINT ptMinTrackSize;
        public POINT ptMaxTrackSize;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
    private class MONITORINFO
    {
        public int cbSize = Marshal.SizeOf(typeof(MONITORINFO));
        public RECT rcMonitor;
        public RECT rcWork;
        public int dwFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT
    {
        public int left;
        public int top;
        public int right;
        public int bottom;
    }

    public SmoothShellWindow()
    {
        InitializeComponent();

        if (DataContext is MainViewModel vm)
        {
            _subscribedVm = vm;
            vm.PropertyChanged += OnViewModelPropertyChanged;
            vm.RequestShowNotification += OnRequestShowNotification;
            vm.SetHiddenTabUiPauseEnabled(true);
        }

        IsVisibleChanged += (_, _) => UpdateUiPauseState();
        Loaded += OnShellLoaded;
        Closed += OnShellClosed;
        PreviewKeyDown += OnShellPreviewKeyDown;
        ThemeService.ThemeChanged += OnThemeChanged;
        UpdateUiPauseState();
    }

    private void OnShellLoaded(object sender, RoutedEventArgs e)
    {
        ThemeService.ApplyDwmAttributes(this);
        UpdateAppearanceGlyphs();
        UpdateAmbientOrbsAnimation();
        UpdateRailIndicator(animate: false);

        if (CentralProxyPillButton != null) SmoothMotionHelper.AttachButtonPressFeedback(CentralProxyPillButton);
        if (PinButton != null) SmoothMotionHelper.AttachButtonPressFeedback(PinButton);
        if (ThemeToggleButton != null) SmoothMotionHelper.AttachButtonPressFeedback(ThemeToggleButton);
    }

    private void OnShellClosed(object? sender, EventArgs e)
    {
        ThemeService.ThemeChanged -= OnThemeChanged;
        if (_subscribedVm != null)
        {
            _subscribedVm.PropertyChanged -= OnViewModelPropertyChanged;
            _subscribedVm.RequestShowNotification -= OnRequestShowNotification;
            _subscribedVm = null;
        }
    }

    private void OnRequestShowNotification(string tag, string url, long size)
    {
        Dispatcher.Invoke(() =>
        {
            if (_subscribedVm == null) return;

            bool isAppUpdate = size > 0 ||
                (!string.IsNullOrWhiteSpace(url) &&
                 (url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                  url.StartsWith("https://", StringComparison.OrdinalIgnoreCase)));

            if (isAppUpdate)
            {
                _subscribedVm.LatestVersion = tag;
                var toast = new Views.UpdateToast { DataContext = _subscribedVm };
                TrayIcon.ShowCustomBalloon(toast, System.Windows.Controls.Primitives.PopupAnimation.Slide, 8000);
            }
            else
            {
                var toast = new Views.StatusToast(tag, url);
                TrayIcon.ShowCustomBalloon(toast, System.Windows.Controls.Primitives.PopupAnimation.Slide, 5000);
            }
        });
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName != nameof(MainViewModel.CurrentView) || _suppressViewSync)
        {
            return;
        }

        if (!Dispatcher.CheckAccess())
        {
            Dispatcher.Invoke(() => OnViewModelPropertyChanged(sender, e));
            return;
        }

        if (_subscribedVm == null) return;
        string section = MapVmViewToSection(_subscribedVm.CurrentView);
        NavigateToSection(section, syncVm: false);
    }

    private static string MapVmViewToSection(string? vmView) => vmView switch
    {
        "Rules" => "Routing",
        "Monitor" => "Activity",
        "Logs" => "History",
        "FirewallMonitor" => "FirewallMonitor",
        "Settings" => "Settings",
        _ => "Home"
    };

    private static string MapSectionToVmView(string section) => section switch
    {
        "Routing" => "Rules",
        "Activity" => "Monitor",
        "History" => "Logs",
        "FirewallMonitor" => "FirewallMonitor",
        "Settings" => "Settings",
        _ => "Rules"
    };

    private void OnHomeNavigateRequested(string target)
    {
        if (string.Equals(target, "Simulator", StringComparison.OrdinalIgnoreCase))
        {
            NavigateToSection("Routing", syncVm: true);
            RoutingView?.ShowSimulatorTab();
            return;
        }

        string section = target switch
        {
            "Rules" => "Routing",
            "Monitor" => "Activity",
            "Logs" => "History",
            "FirewallMonitor" => "FirewallMonitor",
            "Settings" => "Settings",
            _ => "Home"
        };
        NavigateToSection(section, syncVm: true);
    }

    private void OnHomeOpenProxyDeckRequested()
    {
        SetProxyDeckOpen(true);
    }

    private void NavRail_Click(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement fe && fe.Tag is string section)
        {
            NavigateToSection(section, syncVm: true);
        }
    }

    private void NavigateToSection(string section, bool syncVm)
    {
        _activeSection = section;

        FrameworkElement? targetView = section switch
        {
            "Routing" => RoutingView,
            "Activity" => ActivityView,
            "History" => HistoryView,
            "FirewallMonitor" => FirewallViewHost,
            "Settings" => SettingsView,
            _ => HomeView
        };

        HomeView.Visibility = ReferenceEquals(targetView, HomeView) ? Visibility.Visible : Visibility.Collapsed;
        RoutingView.Visibility = ReferenceEquals(targetView, RoutingView) ? Visibility.Visible : Visibility.Collapsed;
        ActivityView.Visibility = ReferenceEquals(targetView, ActivityView) ? Visibility.Visible : Visibility.Collapsed;
        HistoryView.Visibility = ReferenceEquals(targetView, HistoryView) ? Visibility.Visible : Visibility.Collapsed;
        FirewallViewHost.Visibility = ReferenceEquals(targetView, FirewallViewHost) ? Visibility.Visible : Visibility.Collapsed;
        SettingsView.Visibility = ReferenceEquals(targetView, SettingsView) ? Visibility.Visible : Visibility.Collapsed;

        RadioButton? targetRadio = section switch
        {
            "Routing" => NavRailRouting,
            "Activity" => NavRailActivity,
            "History" => NavRailHistory,
            "FirewallMonitor" => NavRailFirewall,
            "Settings" => NavRailSettings,
            _ => NavRailHome
        };
        if (targetRadio != null) targetRadio.IsChecked = true;

        if (syncVm && section != "Home" && DataContext is MainViewModel vm)
        {
            string vmView = MapSectionToVmView(section);
            _suppressViewSync = true;
            try
            {
                if (!string.Equals(vm.CurrentView, vmView, StringComparison.Ordinal))
                {
                    vm.NavigateCommand?.Execute(vmView);
                }
            }
            finally
            {
                _suppressViewSync = false;
            }
        }

        UpdateRailIndicator(animate: IsLoaded);
        if (IsLoaded && targetView != null)
        {
            SmoothMotionHelper.AnimateFadeSlideIn(targetView, 8, SmoothMotionHelper.TabDuration);
        }
    }

    private void UpdateRailIndicator(bool animate)
    {
        if (RailIndicatorTransform == null || RailActiveIndicator == null) return;

        RadioButton? targetRadio = _activeSection switch
        {
            "Routing" => NavRailRouting,
            "Activity" => NavRailActivity,
            "History" => NavRailHistory,
            "FirewallMonitor" => NavRailFirewall,
            "Settings" => NavRailSettings,
            _ => NavRailHome
        };

        int index = _activeSection switch
        {
            "Routing" => 1,
            "Activity" => 2,
            "History" => 3,
            "FirewallMonitor" => 4,
            "Settings" => 5,
            _ => 0
        };

        double targetY;
        if (targetRadio != null && RailNavContainer != null && targetRadio.ActualHeight > 0)
        {
            var pt = targetRadio.TranslatePoint(new Point(0, 0), RailNavContainer);
            targetY = pt.Y + (targetRadio.ActualHeight - RailActiveIndicator.Height) / 2.0;
        }
        else
        {
            targetY = index * 56.0 + 11.0;
        }

        if (animate && !ThemeService.IsReducedMotionEffective)
        {
            var anim = new DoubleAnimation(targetY, TimeSpan.FromMilliseconds(260))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
            };
            RailIndicatorTransform.BeginAnimation(TranslateTransform.YProperty, anim);
        }
        else
        {
            RailIndicatorTransform.BeginAnimation(TranslateTransform.YProperty, null);
            RailIndicatorTransform.Y = targetY;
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
        UpdateAppearanceGlyphs();
        UpdateAmbientOrbsAnimation();
    }

    private void UpdateAppearanceGlyphs()
    {
        string themeGlyph = ThemeService.IsDark ? "\uE708" : "\uE706";
        if (ThemeToggleGlyph != null) ThemeToggleGlyph.Text = themeGlyph;
        if (RailThemeGlyph != null) RailThemeGlyph.Text = themeGlyph;
        if (RailGlassGlyph != null) RailGlassGlyph.Text = ThemeService.IsGlassEnabled ? "\uE8B9" : "\uE7C8";
    }

    private void UpdateAmbientOrbsAnimation()
    {
        if (AmbientOrbsLayer == null) return;

        bool showOrbs = ThemeService.IsGlassEnabled;
        AmbientOrbsLayer.Visibility = showOrbs ? Visibility.Visible : Visibility.Collapsed;

        if (!showOrbs || ThemeService.IsReducedMotionEffective)
        {
            StopOrbDrift(Orb1Transform);
            StopOrbDrift(Orb2Transform);
            StopOrbDrift(Orb3Transform);
            return;
        }

        StartOrbDrift(Orb1Transform, 34, 22, TimeSpan.FromSeconds(14));
        StartOrbDrift(Orb2Transform, -30, 26, TimeSpan.FromSeconds(18));
        StartOrbDrift(Orb3Transform, 26, -20, TimeSpan.FromSeconds(16));
    }

    private static void StartOrbDrift(TranslateTransform? transform, double dx, double dy, TimeSpan duration)
    {
        if (transform == null) return;
        var ease = new SineEase { EasingMode = EasingMode.EaseInOut };
        transform.BeginAnimation(TranslateTransform.XProperty, new DoubleAnimation(0, dx, duration) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = ease });
        transform.BeginAnimation(TranslateTransform.YProperty, new DoubleAnimation(0, dy, duration) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = ease });
    }

    private static void StopOrbDrift(TranslateTransform? transform)
    {
        if (transform == null) return;
        transform.BeginAnimation(TranslateTransform.XProperty, null);
        transform.BeginAnimation(TranslateTransform.YProperty, null);
        transform.X = 0;
        transform.Y = 0;
    }

    private void CentralProxyPillButton_Click(object sender, RoutedEventArgs e)
    {
        SetProxyDeckOpen(!_isProxyDeckOpen);
    }

    private void ProxyDeckBackdrop_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        SetProxyDeckOpen(false);
    }

    private void OnProxyDeckCloseRequested()
    {
        SetProxyDeckOpen(false);
    }

    private void OnShellPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape && _isProxyDeckOpen)
        {
            SetProxyDeckOpen(false);
            e.Handled = true;
        }
    }

    private void SetProxyDeckOpen(bool isOpen)
    {
        _isProxyDeckOpen = isOpen;
        if (ProxyDeckOverlay == null) return;

        ProxyDeckOverlay.Visibility = isOpen ? Visibility.Visible : Visibility.Collapsed;
        if (PillChevronText != null) PillChevronText.Text = isOpen ? "▴" : "▾";

        if (isOpen && ProxyDeckControl != null)
        {
            SmoothMotionHelper.AnimateFadeSlideIn(ProxyDeckControl, -10, SmoothMotionHelper.TabDuration);
        }
    }

    private void ThemeToggleButton_Click(object sender, RoutedEventArgs e)
        => ThemeService.ToggleDarkLight();

    private void RailGlassToggleBtn_Click(object sender, RoutedEventArgs e)
        => ThemeService.ToggleGlass();

    private void PinButton_Click(object sender, RoutedEventArgs e)
    {
        Topmost = !Topmost;
        if (sender is Button btn)
        {
            btn.Opacity = Topmost ? 1.0 : 0.75;
            btn.BorderBrush = Topmost
                ? TryFindResource("SmoothAccentBrush") as Brush ?? Brushes.Transparent
                : Brushes.Transparent;
        }
    }

    private void TrayButton_Click(object sender, RoutedEventArgs e) => Hide();

    private void MinimizeButton_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    private void MaximizeButton_Click(object sender, RoutedEventArgs e)
        => WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;

    private void CloseButton_Click(object sender, RoutedEventArgs e) => Close();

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
        IntPtr handle = new WindowInteropHelper(this).Handle;
        HwndSource.FromHwnd(handle)?.AddHook(WindowProc);
        ThemeService.ApplyDwmAttributes(this);
        EnsureWindowFitsOnScreen();
    }

    private IntPtr WindowProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == WM_GETMINMAXINFO)
        {
            WmGetMinMaxInfo(hwnd, lParam);
            handled = true;
        }
        return IntPtr.Zero;
    }

    private static void WmGetMinMaxInfo(IntPtr hwnd, IntPtr lParam)
    {
        IntPtr hMonitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        if (hMonitor == IntPtr.Zero) return;

        var mi = new MONITORINFO();
        if (!GetMonitorInfo(hMonitor, mi)) return;

        var mmi = Marshal.PtrToStructure<MINMAXINFO>(lParam);
        mmi.ptMaxPosition.X = Math.Abs(mi.rcWork.left - mi.rcMonitor.left);
        mmi.ptMaxPosition.Y = Math.Abs(mi.rcWork.top - mi.rcMonitor.top);
        mmi.ptMaxSize.X = Math.Abs(mi.rcWork.right - mi.rcWork.left);
        mmi.ptMaxSize.Y = Math.Abs(mi.rcWork.bottom - mi.rcWork.top);
        mmi.ptMaxTrackSize.X = mmi.ptMaxSize.X;
        mmi.ptMaxTrackSize.Y = mmi.ptMaxSize.Y;
        Marshal.StructureToPtr(mmi, lParam, true);
    }

    private void EnsureWindowFitsOnScreen()
    {
        try
        {
            IntPtr handle = new WindowInteropHelper(this).Handle;
            IntPtr hMonitor = MonitorFromWindow(handle, MONITOR_DEFAULTTONEAREST);
            Rect workArea = SystemParameters.WorkArea;
            if (hMonitor != IntPtr.Zero)
            {
                var mi = new MONITORINFO();
                if (GetMonitorInfo(hMonitor, mi))
                {
                    var source = HwndSource.FromHwnd(handle);
                    double dpiX = source?.CompositionTarget?.TransformToDevice.M11 ?? 1.0;
                    double dpiY = source?.CompositionTarget?.TransformToDevice.M22 ?? 1.0;
                    workArea = new Rect(
                        mi.rcWork.left / dpiX,
                        mi.rcWork.top / dpiY,
                        (mi.rcWork.right - mi.rcWork.left) / dpiX,
                        (mi.rcWork.bottom - mi.rcWork.top) / dpiY);
                }
            }

            if (Height > workArea.Height) Height = Math.Max(MinHeight, workArea.Height * 0.95);
            if (Width > workArea.Width) Width = Math.Max(MinWidth, workArea.Width * 0.95);
            if (Top < workArea.Top || Top + Height > workArea.Bottom || Left < workArea.Left || Left + Width > workArea.Right)
            {
                Top = Math.Max(workArea.Top, workArea.Top + (workArea.Height - Height) / 2);
                Left = Math.Max(workArea.Left, workArea.Left + (workArea.Width - Width) / 2);
            }
        }
        catch (Exception ex)
        {
            AppLoggerService.Instance.Debug("UI", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"SmoothShellWindow bounds fallback: {ex.Message}"));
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

        base.OnClosing(e);
    }

    protected override void OnStateChanged(EventArgs e)
    {
        if (WindowState == WindowState.Minimized)
        {
            Hide();
        }
        else if (WindowState == WindowState.Maximized)
        {
            if (OuterShadowFrame != null) OuterShadowFrame.Padding = new Thickness(0);
            if (WindowRootBorder != null)
            {
                WindowRootBorder.BorderThickness = new Thickness(0);
                WindowRootBorder.CornerRadius = new CornerRadius(0);
            }
            if (MaximizeGlyph != null) MaximizeGlyph.Text = "\uE923";
        }
        else
        {
            if (OuterShadowFrame != null) OuterShadowFrame.Padding = new Thickness(10);
            if (WindowRootBorder != null)
            {
                WindowRootBorder.BorderThickness = new Thickness(1);
                WindowRootBorder.CornerRadius = new CornerRadius(20);
            }
            if (MaximizeGlyph != null) MaximizeGlyph.Text = "\uE922";
        }

        base.OnStateChanged(e);
        UpdateUiPauseState();
    }
}
