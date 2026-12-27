using ProxyControl.Helpers;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Animation;

namespace ProxyControl
{
    public partial class MainWindow : Window
    {
        public static bool AllowClose { get; set; } = false;
        private const double LogAutoFollowThreshold = 0.5;
        private bool _preserveLogScrollOnInsert = false;
        private bool _isAdjustingLogScroll = false;
        private bool _preserveMonitorScrollOnInsert = false;
        private bool _isAdjustingMonitorScroll = false;
        private bool _isOverviewActive = true;
        private bool _isProxyFlyoutOpen = false;
        private bool _suppressCurrentViewSync = false;
        private MainViewModel? _subscribedVm;

        private const int WM_GETMINMAXINFO = 0x0024;
        private const uint MONITOR_DEFAULTTONEAREST = 0x00000002;

        [DllImport("user32.dll")]
        private static extern IntPtr MonitorFromWindow(IntPtr handle, uint flags);

        [DllImport("user32.dll", CharSet = CharSet.Auto)]
        private static extern bool GetMonitorInfo(IntPtr hMonitor, MONITORINFO lpmi);

        [StructLayout(LayoutKind.Sequential)]
        public struct POINT
        {
            public int X;
            public int Y;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct MINMAXINFO
        {
            public POINT ptReserved;
            public POINT ptMaxSize;
            public POINT ptMaxPosition;
            public POINT ptMinTrackSize;
            public POINT ptMaxTrackSize;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
        public class MONITORINFO
        {
            public int cbSize = Marshal.SizeOf(typeof(MONITORINFO));
            public RECT rcMonitor;
            public RECT rcWork;
            public int dwFlags;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct RECT
        {
            public int left;
            public int top;
            public int right;
            public int bottom;
        }

        public MainWindow()
        {
            InitializeComponent();

            if (DataContext is MainViewModel vm)
            {
                _subscribedVm = vm;
                vm.PropertyChanged += OnViewModelPropertyChanged;
                vm.RequestShowNotification += (tag, url, size) =>
                {
                    Dispatcher.Invoke(() =>
                    {
                        bool isAppUpdate = size > 0 ||
                            (!string.IsNullOrWhiteSpace(url) &&
                             (url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                              url.StartsWith("https://", StringComparison.OrdinalIgnoreCase)));

                        if (isAppUpdate)
                        {
                            vm.LatestVersion = tag;
                            var toast = new Views.UpdateToast();
                            toast.DataContext = vm;
                            TrayIcon.ShowCustomBalloon(toast, System.Windows.Controls.Primitives.PopupAnimation.Slide, 8000);
                        }
                        else
                        {
                            var toast = new Views.StatusToast(tag, url);
                            TrayIcon.ShowCustomBalloon(toast, System.Windows.Controls.Primitives.PopupAnimation.Slide, 5000);
                        }
                    });
                };
            }

            IsVisibleChanged += (_, _) => UpdateUiPauseState();
            Loaded += OnMainWindowLoaded;
            Closed += OnMainWindowClosed;
            ThemeService.ThemeChanged += OnThemeChanged;
            if (DataContext is MainViewModel initialVm)
            {
                initialVm.SetHiddenTabUiPauseEnabled(true);
            }
            UpdateUiPauseState();
        }

        private void OnMainWindowLoaded(object sender, RoutedEventArgs e)
        {
            ThemeService.ApplyDwmAttributes(this);
            UpdateAppearanceUiState();
            UpdateAmbientOrbsAnimation();
            UpdateNavIndicator(animate: false);

            if (RootLayoutGrid != null && !ThemeService.IsReducedMotionEffective)
            {
                RootLayoutGrid.RenderTransformOrigin = new Point(0.5, 0.5);
                RootLayoutGrid.RenderTransform = new ScaleTransform(0.975, 0.975);
                SmoothMotionHelper.AnimateFadeIn(RootLayoutGrid, SmoothMotionHelper.MediumDuration);
                SmoothMotionHelper.AnimateScale(RootLayoutGrid, 1.0, SmoothMotionHelper.MediumDuration);
            }

            if (CentralProxyPillButton != null) SmoothMotionHelper.AttachButtonPressFeedback(CentralProxyPillButton);
            if (PinButton != null) SmoothMotionHelper.AttachButtonPressFeedback(PinButton);
            if (ThemeToggleButton != null) SmoothMotionHelper.AttachButtonPressFeedback(ThemeToggleButton);
            if (AppearanceDarkBtn != null) SmoothMotionHelper.AttachButtonPressFeedback(AppearanceDarkBtn);
            if (AppearanceLightBtn != null) SmoothMotionHelper.AttachButtonPressFeedback(AppearanceLightBtn);
            if (AppearanceGlassBtn != null) SmoothMotionHelper.AttachButtonPressFeedback(AppearanceGlassBtn);
            if (AppearanceSolidBtn != null) SmoothMotionHelper.AttachButtonPressFeedback(AppearanceSolidBtn);
            if (AppearanceMotionSmoothBtn != null) SmoothMotionHelper.AttachButtonPressFeedback(AppearanceMotionSmoothBtn);
            if (AppearanceMotionReducedBtn != null) SmoothMotionHelper.AttachButtonPressFeedback(AppearanceMotionReducedBtn);
        }

        private void OnMainWindowClosed(object? sender, EventArgs e)
        {
            ThemeService.ThemeChanged -= OnThemeChanged;
            if (_subscribedVm != null)
            {
                _subscribedVm.PropertyChanged -= OnViewModelPropertyChanged;
                _subscribedVm = null;
            }
        }

        private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
        {
            if (e.PropertyName != nameof(MainViewModel.CurrentView) || _suppressCurrentViewSync)
            {
                return;
            }

            if (!Dispatcher.CheckAccess())
            {
                Dispatcher.Invoke(() => OnViewModelPropertyChanged(sender, e));
                return;
            }

            if (_isOverviewActive)
            {
                _isOverviewActive = false;
                if (OverviewPanel != null) OverviewPanel.Visibility = Visibility.Collapsed;
                if (MainTabControl != null)
                {
                    MainTabControl.Visibility = Visibility.Visible;
                    SmoothMotionHelper.AnimateFadeSlideIn(MainTabControl, 8, SmoothMotionHelper.TabDuration);
                }
            }

            SyncRailSelectionFromCurrentView();
            UpdateNavIndicator(animate: IsLoaded);
        }

        private void OnThemeChanged(object? sender, EventArgs e)
        {
            if (!Dispatcher.CheckAccess())
            {
                Dispatcher.Invoke(() => OnThemeChanged(sender, e));
                return;
            }

            ThemeService.ApplyDwmAttributes(this);
            UpdateAppearanceUiState();
            UpdateAmbientOrbsAnimation();
        }

        private void UpdateAppearanceUiState()
        {
            if (ThemeToggleGlyph != null)
            {
                ThemeToggleGlyph.Text = ThemeService.IsDark ? "🌙" : "☀️";
            }

            if (RailThemeGlyph != null)
            {
                RailThemeGlyph.Text = ThemeService.IsDark ? "🌙" : "☀️";
            }

            if (RailGlassGlyph != null)
            {
                RailGlassGlyph.Text = ThemeService.IsGlassEnabled ? "◈" : "◇";
            }

            SetSegmentButtonActive(AppearanceDarkBtn, ThemeService.IsDark);
            SetSegmentButtonActive(AppearanceLightBtn, !ThemeService.IsDark);
            SetSegmentButtonActive(AppearanceGlassBtn, ThemeService.IsGlassEnabled);
            SetSegmentButtonActive(AppearanceSolidBtn, !ThemeService.IsGlassEnabled);
            SetSegmentButtonActive(AppearanceMotionSmoothBtn, !ThemeService.IsReducedMotion);
            SetSegmentButtonActive(AppearanceMotionReducedBtn, ThemeService.IsReducedMotion);
        }

        private void SetSegmentButtonActive(Button? button, bool isActive)
        {
            if (button == null)
            {
                return;
            }

            if (isActive)
            {
                button.SetResourceReference(Control.BackgroundProperty, "SmoothAccentSoftBrush");
                button.SetResourceReference(Control.BorderBrushProperty, "SmoothAccentOutlineBrush");
                button.SetResourceReference(Control.ForegroundProperty, "ForegroundBrush");
            }
            else
            {
                button.Background = Brushes.Transparent;
                button.BorderBrush = Brushes.Transparent;
                button.SetResourceReference(Control.ForegroundProperty, "ForegroundMutedBrush");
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
                StopOrbDrift(Orb3Transform);
                return;
            }

            StartOrbDrift(Orb1Transform, 36, 24, TimeSpan.FromSeconds(14));
            StartOrbDrift(Orb2Transform, -32, 28, TimeSpan.FromSeconds(18));
            StartOrbDrift(Orb3Transform, 28, -22, TimeSpan.FromSeconds(16));
        }

        private static void StartOrbDrift(TranslateTransform? transform, double dx, double dy, TimeSpan duration)
        {
            if (transform == null)
            {
                return;
            }

            var ease = new SineEase { EasingMode = EasingMode.EaseInOut };
            var animX = new DoubleAnimation(0, dx, duration)
            {
                AutoReverse = true,
                RepeatBehavior = RepeatBehavior.Forever,
                EasingFunction = ease
            };
            var animY = new DoubleAnimation(0, dy, duration)
            {
                AutoReverse = true,
                RepeatBehavior = RepeatBehavior.Forever,
                EasingFunction = ease
            };
            transform.BeginAnimation(TranslateTransform.XProperty, animX);
            transform.BeginAnimation(TranslateTransform.YProperty, animY);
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

        private void MainTabControl_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (!ReferenceEquals(e.OriginalSource, MainTabControl))
            {
                return;
            }

            if (!_isOverviewActive)
            {
                SyncRailSelectionFromCurrentView();
                UpdateNavIndicator(animate: true);
                if (IsLoaded && MainTabControl != null)
                {
                    SmoothMotionHelper.AnimateFadeSlideIn(MainTabControl, 8, SmoothMotionHelper.TabDuration);
                }
            }
        }

        private void SyncRailSelectionFromCurrentView()
        {
            if (DataContext is not MainViewModel vm) return;
            if (_isOverviewActive)
            {
                if (NavRailOverview != null) NavRailOverview.IsChecked = true;
                return;
            }

            RadioButton? target = vm.CurrentView switch
            {
                "Rules" => NavRailRules,
                "Monitor" => NavRailMonitor,
                "Logs" => NavRailLogs,
                "FirewallMonitor" => NavRailFirewall,
                "Settings" => NavRailSettings,
                _ => NavRailRules
            };
            if (target != null) target.IsChecked = true;
        }

        private void UpdateNavIndicator(bool animate)
        {
            if (NavRailActiveIndicator == null || NavRailIndicatorTransform == null)
            {
                return;
            }

            int index = 0;
            if (!_isOverviewActive && DataContext is MainViewModel vm)
            {
                index = vm.CurrentView switch
                {
                    "Rules" => 1,
                    "Monitor" => 2,
                    "Logs" => 3,
                    "FirewallMonitor" => 4,
                    "Settings" => 5,
                    _ => 1
                };
            }

            // Each rail item is Height="52" + Margin="0,0,0,4" = 56px pitch.
            double targetY = index * 56.0;

            if (animate && !ThemeService.IsReducedMotionEffective)
            {
                var anim = new DoubleAnimation(targetY, TimeSpan.FromMilliseconds(260))
                {
                    EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
                };
                NavRailIndicatorTransform.BeginAnimation(TranslateTransform.YProperty, anim);
            }
            else
            {
                NavRailIndicatorTransform.BeginAnimation(TranslateTransform.YProperty, null);
                NavRailIndicatorTransform.Y = targetY;
            }
        }

        private void NavRailOverview_Click(object sender, RoutedEventArgs e)
        {
            ShowOverview();
        }

        private void NavRailTab_Click(object sender, RoutedEventArgs e)
        {
            if (sender is FrameworkElement fe && fe.Tag is string tag)
            {
                ShowTab(tag);
            }
        }

        private void ShowOverview()
        {
            _isOverviewActive = true;
            if (NavRailOverview != null) NavRailOverview.IsChecked = true;
            if (MainTabControl != null) MainTabControl.Visibility = Visibility.Collapsed;
            if (OverviewPanel != null)
            {
                OverviewPanel.Visibility = Visibility.Visible;
                SmoothMotionHelper.AnimateFadeSlideIn(OverviewPanel, 8, SmoothMotionHelper.TabDuration);
            }
            UpdateNavIndicator(animate: IsLoaded);
        }

        private void ShowTab(string tag)
        {
            bool wasOverview = _isOverviewActive;
            _isOverviewActive = false;

            if (OverviewPanel != null) OverviewPanel.Visibility = Visibility.Collapsed;
            if (MainTabControl != null) MainTabControl.Visibility = Visibility.Visible;

            if (DataContext is MainViewModel vm)
            {
                _suppressCurrentViewSync = true;
                try
                {
                    if (!string.Equals(vm.CurrentView, tag, StringComparison.Ordinal))
                    {
                        vm.NavigateCommand?.Execute(tag);
                    }
                }
                finally
                {
                    _suppressCurrentViewSync = false;
                }
            }

            SyncRailSelectionFromCurrentView();
            UpdateNavIndicator(animate: IsLoaded);

            if (wasOverview && IsLoaded && MainTabControl != null)
            {
                SmoothMotionHelper.AnimateFadeSlideIn(MainTabControl, 8, SmoothMotionHelper.TabDuration);
            }
        }

        private void OverviewGoRules_Click(object sender, RoutedEventArgs e) => ShowTab("Rules");
        private void OverviewGoMonitor_Click(object sender, RoutedEventArgs e) => ShowTab("Monitor");
        private void OverviewGoLogs_Click(object sender, RoutedEventArgs e) => ShowTab("Logs");
        private void OverviewGoFirewall_Click(object sender, RoutedEventArgs e) => ShowTab("FirewallMonitor");
        private void OverviewGoSettings_Click(object sender, RoutedEventArgs e) => ShowTab("Settings");

        private void OverviewToggleMotion_Click(object sender, RoutedEventArgs e)
        {
            ThemeService.ApplyTheme(ThemeService.IsDark, ThemeService.IsGlassEnabled, !ThemeService.IsReducedMotion);
        }

        private void RailGlassToggleBtn_Click(object sender, RoutedEventArgs e)
        {
            ThemeService.ApplyTheme(ThemeService.IsDark, !ThemeService.IsGlassEnabled, ThemeService.IsReducedMotion);
        }

        private void CentralProxyPillButton_Click(object sender, RoutedEventArgs e)
        {
            SetProxyFlyoutOpen(!_isProxyFlyoutOpen);
        }

        private void CloseProxyFlyout_Click(object sender, RoutedEventArgs e)
        {
            SetProxyFlyoutOpen(false);
        }

        private void ProxyFlyoutBackdrop_Click(object sender, MouseButtonEventArgs e)
        {
            SetProxyFlyoutOpen(false);
        }

        private void SetProxyFlyoutOpen(bool isOpen)
        {
            _isProxyFlyoutOpen = isOpen;
            if (ProxyFlyoutOverlay == null)
            {
                return;
            }

            ProxyFlyoutOverlay.Visibility = isOpen ? Visibility.Visible : Visibility.Collapsed;
            if (isOpen && ProxyFlyoutCard != null)
            {
                SmoothMotionHelper.AnimateFadeSlideIn(ProxyFlyoutCard, -10, SmoothMotionHelper.TabDuration);
            }
        }

        private void SettingsCategory_Checked(object sender, RoutedEventArgs e)
        {
            if (sender is not RadioButton rb || rb.Tag is not string category)
            {
                return;
            }

            ApplySettingsCategoryFilter(category, animate: IsLoaded);
        }

        private void ApplySettingsCategoryFilter(string category, bool animate)
        {
            bool all = string.Equals(category, "All", StringComparison.Ordinal);

            SetCardVisible(SettingsCardAppearance, all || category == "Appearance", animate);
            SetCardVisible(SettingsCardActiveCore, all || category == "Core", animate);
            SetCardVisible(SettingsCardProfiles, all || category == "Core", animate);
            SetCardVisible(SettingsCardLocalProxy, all || category == "Core", animate);
            SetCardVisible(SettingsCardBenchmark, all || category == "Core", animate);
            SetCardVisible(SettingsCardDns, all || category == "Dns", animate);
            SetCardVisible(SettingsCardFirewallHosts, all || category == "Security", animate);
            SetCardVisible(SettingsCardHostsProtection, all || category == "Security", animate);
            SetCardVisible(SettingsCardGeneral, all || category == "System", animate);
            SetCardVisible(SettingsCardBackup, all || category == "System", animate);
            SetCardVisible(SettingsCardAbout, all || category == "System", animate);
        }

        private static void SetCardVisible(FrameworkElement? card, bool visible, bool animate)
        {
            if (card == null)
            {
                return;
            }

            bool wasCollapsed = card.Visibility != Visibility.Visible;
            card.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
            if (visible && wasCollapsed && animate)
            {
                SmoothMotionHelper.AnimateFadeSlideIn(card, 8, SmoothMotionHelper.TabDuration);
            }
        }

        private void ThemeToggleButton_Click(object sender, RoutedEventArgs e)
        {
            ThemeService.ToggleDarkLight();
        }

        private void AppearanceDarkBtn_Click(object sender, RoutedEventArgs e)
        {
            ThemeService.ApplyTheme(true, ThemeService.IsGlassEnabled, ThemeService.IsReducedMotion);
        }

        private void AppearanceLightBtn_Click(object sender, RoutedEventArgs e)
        {
            ThemeService.ApplyTheme(false, ThemeService.IsGlassEnabled, ThemeService.IsReducedMotion);
        }

        private void AppearanceGlassBtn_Click(object sender, RoutedEventArgs e)
        {
            ThemeService.ApplyTheme(ThemeService.IsDark, true, ThemeService.IsReducedMotion);
        }

        private void AppearanceSolidBtn_Click(object sender, RoutedEventArgs e)
        {
            ThemeService.ApplyTheme(ThemeService.IsDark, false, ThemeService.IsReducedMotion);
        }

        private void AppearanceMotionSmoothBtn_Click(object sender, RoutedEventArgs e)
        {
            ThemeService.ApplyTheme(ThemeService.IsDark, ThemeService.IsGlassEnabled, false);
        }

        private void AppearanceMotionReducedBtn_Click(object sender, RoutedEventArgs e)
        {
            ThemeService.ApplyTheme(ThemeService.IsDark, ThemeService.IsGlassEnabled, true);
        }

        private void UpdateUiPauseState()
        {
            if (DataContext is MainViewModel vm)
            {
                bool shouldPause = !IsVisible || WindowState == WindowState.Minimized;
                vm.SetUiUpdatesPaused(shouldPause);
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

        private void WmGetMinMaxInfo(IntPtr hwnd, IntPtr lParam)
        {
            IntPtr hMonitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
            if (hMonitor != IntPtr.Zero)
            {
                var mi = new MONITORINFO();
                if (GetMonitorInfo(hMonitor, mi))
                {
                    var mmi = (MINMAXINFO)Marshal.PtrToStructure(lParam, typeof(MINMAXINFO));
                    mmi.ptMaxPosition.X = Math.Abs(mi.rcWork.left - mi.rcMonitor.left);
                    mmi.ptMaxPosition.Y = Math.Abs(mi.rcWork.top - mi.rcMonitor.top);
                    mmi.ptMaxSize.X = Math.Abs(mi.rcWork.right - mi.rcWork.left);
                    mmi.ptMaxSize.Y = Math.Abs(mi.rcWork.bottom - mi.rcWork.top);
                    mmi.ptMaxTrackSize.X = mmi.ptMaxSize.X;
                    mmi.ptMaxTrackSize.Y = mmi.ptMaxSize.Y;
                    Marshal.StructureToPtr(mmi, lParam, true);
                }
            }
        }

        private void EnsureWindowFitsOnScreen()
        {
            try
            {
                IntPtr handle = new WindowInteropHelper(this).Handle;
                IntPtr hMonitor = MonitorFromWindow(handle, MONITOR_DEFAULTTONEAREST);
                Rect workArea;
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
                    else
                    {
                        workArea = SystemParameters.WorkArea;
                    }
                }
                else
                {
                    workArea = SystemParameters.WorkArea;
                }

                if (Height > workArea.Height)
                {
                    Height = Math.Max(MinHeight, workArea.Height * 0.95);
                }
                if (Width > workArea.Width)
                {
                    Width = Math.Max(MinWidth, workArea.Width * 0.95);
                }

                // If window bounds are outside the work area (especially Top < workArea.Top which cuts off the titlebar),
                // reposition it within visible screen space
                if (Top < workArea.Top || Top + Height > workArea.Bottom ||
                    Left < workArea.Left || Left + Width > workArea.Right)
                {
                    Top = Math.Max(workArea.Top, workArea.Top + (workArea.Height - Height) / 2);
                    Left = Math.Max(workArea.Left, workArea.Left + (workArea.Width - Width) / 2);
                }
            }
            catch (Exception ex)
            {
                ProxyControl.Services.AppLoggerService.Instance.Debug("UI", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"Window bounds restore fallback: {ex.Message}"));
                var workArea = SystemParameters.WorkArea;
                if (Height > workArea.Height) Height = Math.Max(MinHeight, workArea.Height * 0.95);
                if (Width > workArea.Width) Width = Math.Max(MinWidth, workArea.Width * 0.95);
                if (Top < workArea.Top) Top = workArea.Top;
                if (Left < workArea.Left) Left = workArea.Left;
            }
        }

        protected override void OnClosing(CancelEventArgs e)
        {
            if (!AllowClose)
            {
                if (DataContext is MainViewModel vm && vm.IsExitPromptModalVisible)
                {
                    vm.ExitPromptCancelCommand?.Execute(null);
                }
                e.Cancel = true;
                Hide();
            }
            else
            {
                base.OnClosing(e);
            }
        }

        protected override void OnStateChanged(EventArgs e)
        {
            if (WindowState == WindowState.Minimized)
            {
                Hide();
            }
            else if (WindowState == WindowState.Maximized)
            {
                if (WindowRootBorder != null)
                {
                    WindowRootBorder.Padding = new Thickness(0);
                    WindowRootBorder.BorderThickness = new Thickness(0);
                }
                if (MaximizeGlyph != null) MaximizeGlyph.Text = "🗗";
                if (MaximizeButton != null) MaximizeButton.ToolTip = "Restore Down";
            }
            else
            {
                if (WindowRootBorder != null)
                {
                    WindowRootBorder.Padding = new Thickness(0);
                    WindowRootBorder.BorderThickness = new Thickness(1);
                }
                if (MaximizeGlyph != null) MaximizeGlyph.Text = "🗖";
                if (MaximizeButton != null) MaximizeButton.ToolTip = "Maximize";
            }

            base.OnStateChanged(e);
            UpdateUiPauseState();
        }

        private void PinButton_Click(object sender, RoutedEventArgs e)
        {
            Topmost = !Topmost;
            if (sender is Button btn)
            {
                btn.ToolTip = Topmost ? "Window is pinned on top (Click to unpin)" : "Keep window always on top";
                btn.Opacity = Topmost ? 1.0 : 0.7;
                btn.BorderBrush = Topmost ? (System.Windows.Media.Brush)FindResource("PrimaryAccentBrush") : System.Windows.Media.Brushes.Transparent;
            }
        }

        private void TrayButton_Click(object sender, RoutedEventArgs e)
        {
            Hide();
        }

        private void MinimizeButton_Click(object sender, RoutedEventArgs e)
        {
            WindowState = WindowState.Minimized;
        }

        private void MaximizeButton_Click(object sender, RoutedEventArgs e)
        {
            WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
        }

        private void CloseButton_Click(object sender, RoutedEventArgs e)
        {
            Close();
        }

        private void ConnectionLogsScrollViewer_OnScrollChanged(object sender, ScrollChangedEventArgs e)
        {
            if (_isAdjustingLogScroll) return;
            var scrollViewer = sender as ScrollViewer ?? e.OriginalSource as ScrollViewer;
            if (scrollViewer == null) return;

            bool isAtTop = scrollViewer.VerticalOffset <= LogAutoFollowThreshold;

            if (e.ExtentHeightChange > 0)
            {
                _isAdjustingLogScroll = true;
                try
                {
                    if (_preserveLogScrollOnInsert)
                    {
                        scrollViewer.ScrollToVerticalOffset(scrollViewer.VerticalOffset + e.ExtentHeightChange);
                    }
                    else if (isAtTop)
                    {
                        scrollViewer.ScrollToTop();
                    }
                }
                finally
                {
                    _isAdjustingLogScroll = false;
                }
            }

            _preserveLogScrollOnInsert = scrollViewer.VerticalOffset > LogAutoFollowThreshold;
        }

        private void MonitorConnectionsScrollViewer_OnScrollChanged(object sender, ScrollChangedEventArgs e)
        {
            if (_isAdjustingMonitorScroll) return;
            var scrollViewer = sender as ScrollViewer ?? e.OriginalSource as ScrollViewer;
            if (scrollViewer == null) return;

            bool isAtTop = scrollViewer.VerticalOffset <= LogAutoFollowThreshold;

            if (e.ExtentHeightChange > 0)
            {
                _isAdjustingMonitorScroll = true;
                try
                {
                    if (_preserveMonitorScrollOnInsert)
                    {
                        scrollViewer.ScrollToVerticalOffset(scrollViewer.VerticalOffset + e.ExtentHeightChange);
                    }
                    else if (isAtTop)
                    {
                        scrollViewer.ScrollToTop();
                    }
                }
                finally
                {
                    _isAdjustingMonitorScroll = false;
                }
            }

            _preserveMonitorScrollOnInsert = scrollViewer.VerticalOffset > LogAutoFollowThreshold;
        }

        internal static bool TryHandleModalPreviewKey(MainViewModel vm, Key key, ModifierKeys modifiers)
        {
            ArgumentNullException.ThrowIfNull(vm);

            bool isEscape = key == Key.Escape;
            bool isPlainEnter = key == Key.Enter && modifiers == ModifierKeys.None;
            if (!isEscape && !isPlainEnter)
            {
                return false;
            }

            // Priority strictly follows modal Panel.ZIndex (highest overlay handles Esc/Enter first).
            if (vm.IsConfirmModalVisible)
            {
                ICommand? command = isEscape ? vm.CloseConfirmModalCommand : vm.ConfirmActionCommand;
                command?.Execute(null);
                return true;
            }

            if (vm.IsExitPromptModalVisible)
            {
                ICommand? command = isEscape || vm.IsExitWfpCleanupWarningMode
                    ? vm.ExitPromptCancelCommand
                    : vm.ExitKeepWfpCommand;
                command?.Execute(null);
                return true;
            }

            if (vm.IsUpdateModalVisible)
            {
                return true;
            }

            if (vm.IsUpdateFoundModalVisible)
            {
                ICommand? command = isEscape ? vm.DismissUpdateFoundModalCommand : vm.ConfirmUpdateCommand;
                command?.Execute(null);
                return true;
            }

            if (vm.IsWhatsNewModalVisible)
            {
                vm.CloseWhatsNewModalCommand?.Execute(null);
                return true;
            }

            if (vm.IsDeleteModalVisible)
            {
                if (isEscape)
                {
                    vm.CloseDeleteModalCommand?.Execute(null);
                }
                else if (vm.IsDeleteAppEnabled)
                {
                    vm.DeleteAppRulesCommand?.Execute(null);
                }
                else if (vm.IsDeleteGroupEnabled)
                {
                    vm.DeleteGroupRulesCommand?.Execute(null);
                }

                return true;
            }

            if (vm.FirewallMonitorVm.IsPresetModalVisible)
            {
                ICommand? command = isEscape ? vm.FirewallMonitorVm.CancelPresetModalCommand : vm.FirewallMonitorVm.ConfirmPresetModalCommand;
                if (command != null && command.CanExecute(null)) command.Execute(null);
                return true;
            }

            if (vm.IsProxyModalVisible)
            {
                ICommand? command = isEscape ? vm.CloseProxyModalCommand : vm.SaveProxyModalCommand;
                if (command != null && command.CanExecute(null)) command.Execute(null);
                return true;
            }

            if (vm.IsModalVisible)
            {
                ICommand? command = isEscape ? vm.CloseModalCommand : vm.SaveModalRuleCommand;
                if (command != null && command.CanExecute(null)) command.Execute(null);
                return true;
            }

            return false;
        }

        protected override void OnPreviewKeyDown(KeyEventArgs e)
        {
            base.OnPreviewKeyDown(e);

            if (DataContext is not MainViewModel vm) return;

            if (!vm.IsConfirmModalVisible
                && vm.IsExitPromptModalVisible
                && e.Key == Key.Enter
                && Keyboard.Modifiers == ModifierKeys.None
                && (Keyboard.FocusedElement is Button || Keyboard.FocusedElement is CheckBox))
            {
                return;
            }

            if (TryHandleModalPreviewKey(vm, e.Key, Keyboard.Modifiers))
            {
                e.Handled = true;
                return;
            }

            bool isTypingInTextBox = Keyboard.FocusedElement is TextBox || Keyboard.FocusedElement is TextBoxBase;

            // 1. Esc: Close Quick Proxy Flyout first (lower priority than all 9 modals), then drill-down / clear search / blur text input
            if (e.Key == Key.Escape)
            {
                if (_isProxyFlyoutOpen)
                {
                    SetProxyFlyoutOpen(false);
                    e.Handled = true;
                    return;
                }

                // If drill-down inside an app is active
                if (!string.IsNullOrEmpty(vm.SelectedAppName))
                {
                    vm.SelectedAppName = null;
                    e.Handled = true;
                    return;
                }

                // If monitor drill-down is active
                if (vm.SelectedMonitorProcess != null)
                {
                    vm.SelectedMonitorProcess = null;
                    e.Handled = true;
                    return;
                }

                // If search query is active
                if (!string.IsNullOrEmpty(vm.SearchText))
                {
                    vm.SearchText = string.Empty;
                    e.Handled = true;
                    return;
                }

                // If typing inside a TextBox, unfocus it
                if (isTypingInTextBox)
                {
                    Keyboard.ClearFocus();
                    e.Handled = true;
                    return;
                }
            }

            // 3. Ctrl shortcuts
            if ((Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control)
            {
                // Tab switching with Ctrl + 1..4
                if (e.Key == Key.D1 || e.Key == Key.NumPad1)
                {
                    vm.NavigateCommand?.Execute("Rules");
                    e.Handled = true;
                    return;
                }
                if (e.Key == Key.D2 || e.Key == Key.NumPad2)
                {
                    vm.NavigateCommand?.Execute("Monitor");
                    e.Handled = true;
                    return;
                }
                if (e.Key == Key.D3 || e.Key == Key.NumPad3)
                {
                    vm.NavigateCommand?.Execute("Logs");
                    e.Handled = true;
                    return;
                }
                if (e.Key == Key.D4 || e.Key == Key.NumPad4)
                {
                    vm.NavigateCommand?.Execute("Settings");
                    e.Handled = true;
                    return;
                }

                // Tab cycling with Ctrl+Tab / Ctrl+Shift+Tab
                if (e.Key == Key.Tab)
                {
                    string[] tabs = { "Rules", "Monitor", "Logs", "Settings" };
                    int currentIndex = Array.IndexOf(tabs, vm.CurrentView);
                    if (currentIndex < 0) currentIndex = 0;

                    int nextIndex;
                    if ((Keyboard.Modifiers & ModifierKeys.Shift) == ModifierKeys.Shift)
                    {
                        nextIndex = (currentIndex - 1 + tabs.Length) % tabs.Length;
                    }
                    else
                    {
                        nextIndex = (currentIndex + 1) % tabs.Length;
                    }

                    vm.NavigateCommand?.Execute(tabs[nextIndex]);
                    e.Handled = true;
                    return;
                }

                // Ctrl + N: New rule
                if (e.Key == Key.N)
                {
                    vm.OpenRuleModalCommand?.Execute(null);
                    e.Handled = true;
                    return;
                }

                // Ctrl + R: Refresh
                if (e.Key == Key.R)
                {
                    vm.RefreshActiveProcessesCommand?.Execute(null);
                    e.Handled = true;
                    return;
                }
            }

            // 4. F5: Refresh
            if (e.Key == Key.F5)
            {
                vm.RefreshActiveProcessesCommand?.Execute(null);
                e.Handled = true;
                return;
            }

            // 5. Delete: Delete selected rule or app if not in text input
            if (e.Key == Key.Delete && !isTypingInTextBox)
            {
                if (vm.SelectedRule != null)
                {
                    vm.RemoveRuleCommand?.Execute(vm.SelectedRule);
                    e.Handled = true;
                    return;
                }
                if (!string.IsNullOrEmpty(vm.SelectedAppName))
                {
                    vm.RemoveAppCommand?.Execute(vm.SelectedAppName);
                    e.Handled = true;
                    return;
                }
            }
        }
    }
}
