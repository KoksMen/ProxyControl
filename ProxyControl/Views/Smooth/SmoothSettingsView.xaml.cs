using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using ProxyControl.Services;

namespace ProxyControl.Views.Smooth;

public partial class SmoothSettingsView : UserControl
{
    private bool _isSyncingThemeControls;

    public SmoothSettingsView()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
        UpdateCategoryVisibility(animate: false);
        SyncThemeControls();
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        ThemeService.ThemeChanged -= OnThemeChanged;
        ThemeService.ThemeChanged += OnThemeChanged;
        SyncThemeControls();
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        ThemeService.ThemeChanged -= OnThemeChanged;
    }

    private void OnThemeChanged(object? sender, EventArgs e)
    {
        Dispatcher.InvokeAsync(SyncThemeControls);
    }

    private void SyncThemeControls()
    {
        if (ThemeDarkRadio == null || ThemeLightRadio == null ||
            SurfaceGlassRadio == null || SurfaceSolidRadio == null ||
            MotionSmoothRadio == null || MotionCalmRadio == null)
        {
            return;
        }

        _isSyncingThemeControls = true;
        try
        {
            ThemeDarkRadio.IsChecked = ThemeService.IsDark;
            ThemeLightRadio.IsChecked = !ThemeService.IsDark;
            SurfaceGlassRadio.IsChecked = ThemeService.IsGlassEnabled;
            SurfaceSolidRadio.IsChecked = !ThemeService.IsGlassEnabled;
            MotionSmoothRadio.IsChecked = !ThemeService.IsReducedMotion;
            MotionCalmRadio.IsChecked = ThemeService.IsReducedMotion;
        }
        finally
        {
            _isSyncingThemeControls = false;
        }
    }

    private void OnThemeChoiceClick(object sender, RoutedEventArgs e)
    {
        if (_isSyncingThemeControls)
        {
            return;
        }

        bool isDark = ReferenceEquals(sender, ThemeDarkRadio);
        ThemeService.ApplyTheme(isDark, ThemeService.IsGlassEnabled, ThemeService.IsReducedMotion);
    }

    private void OnSurfaceChoiceClick(object sender, RoutedEventArgs e)
    {
        if (_isSyncingThemeControls)
        {
            return;
        }

        bool isGlass = ReferenceEquals(sender, SurfaceGlassRadio);
        ThemeService.ApplyTheme(ThemeService.IsDark, isGlass, ThemeService.IsReducedMotion);
    }

    private void OnMotionChoiceClick(object sender, RoutedEventArgs e)
    {
        if (_isSyncingThemeControls)
        {
            return;
        }

        bool isReducedMotion = ReferenceEquals(sender, MotionCalmRadio);
        ThemeService.ApplyTheme(ThemeService.IsDark, ThemeService.IsGlassEnabled, isReducedMotion);
    }

    private void OnCategoryChanged(object sender, RoutedEventArgs e)
    {
        UpdateCategoryVisibility(animate: true);
    }

    private void UpdateCategoryVisibility(bool animate)
    {
        if (CorePanel == null || DnsPanel == null || FirewallPanel == null ||
            AppearancePanel == null || DataPanel == null || ServicePanel == null)
        {
            return;
        }

        CorePanel.Visibility = CatCoreRadio?.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        DnsPanel.Visibility = CatDnsRadio?.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        FirewallPanel.Visibility = CatFirewallRadio?.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        AppearancePanel.Visibility = CatAppearanceRadio?.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        DataPanel.Visibility = CatDataRadio?.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        ServicePanel.Visibility = CatServiceRadio?.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;

        if (animate && ContentHost != null && ContentSlideTransform != null && !ThemeService.IsReducedMotionEffective)
        {
            var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
            var fade = new DoubleAnimation(0.0, 1.0, TimeSpan.FromMilliseconds(180)) { EasingFunction = ease };
            var slide = new DoubleAnimation(10.0, 0.0, TimeSpan.FromMilliseconds(220)) { EasingFunction = ease };
            ContentHost.BeginAnimation(OpacityProperty, fade);
            ContentSlideTransform.BeginAnimation(TranslateTransform.YProperty, slide);
        }
    }
}
