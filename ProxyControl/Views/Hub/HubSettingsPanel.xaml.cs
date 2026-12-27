using System;
using System.Windows;
using System.Windows.Controls;
using ProxyControl.Services;

namespace ProxyControl.Views.Hub;

public partial class HubSettingsPanel : UserControl
{
    private bool _isSyncingThemeControls;

    public event Action? CloseRequested;

    public HubSettingsPanel()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
        SyncThemeControls();
    }

    private void OnCloseClick(object sender, RoutedEventArgs e)
    {
        CloseRequested?.Invoke();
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
}
