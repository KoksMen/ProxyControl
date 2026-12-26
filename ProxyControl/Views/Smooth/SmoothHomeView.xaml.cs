using System;
using System.Windows;
using System.Windows.Controls;
using ProxyControl.Services;

namespace ProxyControl.Views.Smooth;

public partial class SmoothHomeView : UserControl
{
    public event Action<string>? NavigateRequested;
    public event Action? OpenProxyDeckRequested;

    public SmoothHomeView()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        ThemeService.ThemeChanged -= OnThemeChanged;
        ThemeService.ThemeChanged += OnThemeChanged;
        App.LocalizationReloaded -= UpdateThemeTileLabels;
        App.LocalizationReloaded += UpdateThemeTileLabels;
        UpdateThemeTileLabels();
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        ThemeService.ThemeChanged -= OnThemeChanged;
        App.LocalizationReloaded -= UpdateThemeTileLabels;
    }

    private void OnThemeChanged(object? sender, EventArgs e)
    {
        Dispatcher.BeginInvoke(UpdateThemeTileLabels);
    }

    private void UpdateThemeTileLabels()
    {
        ThemeTileValue.Text = ThemeService.IsDark
            ? LookupString("Settings_AppearanceThemeDark", "Dark")
            : LookupString("Settings_AppearanceThemeLight", "Light");

        GlassTileValue.Text = ThemeService.IsGlassEnabled
            ? LookupString("Settings_AppearanceSurfaceGlass", "Glass")
            : LookupString("Settings_AppearanceSurfaceSolid", "Solid");

        MotionTileValue.Text = ThemeService.IsReducedMotion
            ? LookupString("Settings_AppearanceMotionReduced", "Calm mode")
            : LookupString("Settings_AppearanceMotionSmooth", "Smooth");
    }

    private static string LookupString(string key, string fallback)
    {
        if (Application.Current?.TryFindResource(key) is string value && !string.IsNullOrEmpty(value))
        {
            return value;
        }
        return fallback;
    }

    private void SwitchNode_Click(object sender, RoutedEventArgs e)
        => OpenProxyDeckRequested?.Invoke();

    private void OpenFirewall_Click(object sender, RoutedEventArgs e)
        => NavigateRequested?.Invoke("FirewallMonitor");

    private void OpenRules_Click(object sender, RoutedEventArgs e)
        => NavigateRequested?.Invoke("Rules");

    private void OpenSimulator_Click(object sender, RoutedEventArgs e)
        => NavigateRequested?.Invoke("Simulator");

    private void OpenMonitor_Click(object sender, RoutedEventArgs e)
        => NavigateRequested?.Invoke("Monitor");

    private void OpenSettings_Click(object sender, RoutedEventArgs e)
        => NavigateRequested?.Invoke("Settings");

    private void ToggleTheme_Click(object sender, RoutedEventArgs e)
        => ThemeService.ToggleDarkLight();

    private void ToggleGlass_Click(object sender, RoutedEventArgs e)
        => ThemeService.ToggleGlass();

    private void ToggleMotion_Click(object sender, RoutedEventArgs e)
        => ThemeService.ToggleReducedMotion();
}
