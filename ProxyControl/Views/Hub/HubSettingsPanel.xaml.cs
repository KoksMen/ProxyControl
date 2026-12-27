using System;
using System.Windows;
using System.Windows.Controls;
using ProxyControl.Services;

namespace ProxyControl.Views.Hub;

public partial class HubSettingsPanel : UserControl
{
    private bool _isSyncingAppearance;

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
            MotionSmoothRadio == null || MotionCalmRadio == null ||
            GlassOpacitySlider == null || GlassOpacityText == null ||
            LanguageRuRadio == null || LanguageEnRadio == null)
        {
            return;
        }

        _isSyncingAppearance = true;
        try
        {
            ThemeDarkRadio.IsChecked = ThemeService.IsDark;
            ThemeLightRadio.IsChecked = !ThemeService.IsDark;
            SurfaceGlassRadio.IsChecked = ThemeService.IsGlassEnabled;
            SurfaceSolidRadio.IsChecked = !ThemeService.IsGlassEnabled;
            MotionSmoothRadio.IsChecked = !ThemeService.IsReducedMotion;
            MotionCalmRadio.IsChecked = ThemeService.IsReducedMotion;

            double opacity = Math.Clamp(ThemeService.GlassOpacity, GlassOpacitySlider.Minimum, GlassOpacitySlider.Maximum);
            GlassOpacitySlider.Value = opacity;
            GlassOpacityText.Text = $"{Math.Round(opacity * 100)}%";

            bool isEnglish = string.Equals(ThemeService.Language, "en", StringComparison.OrdinalIgnoreCase);
            LanguageRuRadio.IsChecked = !isEnglish;
            LanguageEnRadio.IsChecked = isEnglish;
        }
        finally
        {
            _isSyncingAppearance = false;
        }
    }

    private void OnThemeChoiceClick(object sender, RoutedEventArgs e)
    {
        if (_isSyncingAppearance)
        {
            return;
        }

        bool isDark = ReferenceEquals(sender, ThemeDarkRadio);
        ThemeService.ApplyTheme(isDark, ThemeService.IsGlassEnabled, ThemeService.IsReducedMotion);
    }

    private void OnSurfaceChoiceClick(object sender, RoutedEventArgs e)
    {
        if (_isSyncingAppearance)
        {
            return;
        }

        bool isGlass = ReferenceEquals(sender, SurfaceGlassRadio);
        ThemeService.ApplyTheme(ThemeService.IsDark, isGlass, ThemeService.IsReducedMotion);
    }

    private void OnMotionChoiceClick(object sender, RoutedEventArgs e)
    {
        if (_isSyncingAppearance)
        {
            return;
        }

        bool isReducedMotion = ReferenceEquals(sender, MotionCalmRadio);
        ThemeService.ApplyTheme(ThemeService.IsDark, ThemeService.IsGlassEnabled, isReducedMotion);
    }

    private void GlassOpacitySlider_ValueChanged(object sender, RoutedPropertyChangedEventArgs<double> e)
    {
        if (_isSyncingAppearance || GlassOpacityText == null)
        {
            return;
        }

        _isSyncingAppearance = true;
        try
        {
            GlassOpacityText.Text = $"{Math.Round(e.NewValue * 100)}%";
            ThemeService.SetGlassOpacity(e.NewValue);
        }
        finally
        {
            _isSyncingAppearance = false;
        }
    }

    private void OnLanguageChoiceClick(object sender, RoutedEventArgs e)
    {
        if (_isSyncingAppearance)
        {
            return;
        }

        if (sender is RadioButton { Tag: string language })
        {
            ThemeService.SetLanguage(language);
        }
    }
}
