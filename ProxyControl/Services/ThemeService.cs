using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;

namespace ProxyControl.Services;

public sealed class SmoothUiPreferences
{
    public bool IsDark { get; set; } = true;
    public bool IsGlassEnabled { get; set; } = true;
    public bool IsReducedMotion { get; set; } = false;
}

public static class ThemeService
{
    private const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
    private const int DWMWA_WINDOW_CORNER_PREFERENCE = 33;
    private const int DWMWA_SYSTEMBACKDROP_TYPE = 38;
    private const int DWMWCP_ROUND = 2;
    private const int DWMSBT_NONE = 1;
    private const int DWMSBT_TRANSIENTWINDOW = 3;

    private static readonly Uri DarkThemeUri = new("Themes/DarkTheme.xaml", UriKind.Relative);
    private static readonly Uri LightThemeUri = new("Themes/LightTheme.xaml", UriKind.Relative);

    private static readonly string PreferencesPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        "ProxyControl",
        "ui-theme.json");

    private static Application? _app;

    public static bool IsDark { get; private set; } = true;
    public static bool IsGlassEnabled { get; private set; } = true;
    public static bool IsReducedMotion { get; private set; } = false;
    public static bool IsReducedMotionEffective => IsReducedMotion || !SystemParameters.ClientAreaAnimation;

    public static event EventHandler? ThemeChanged;

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

    public static void Initialize(Application app)
    {
        _app = app;
        var prefs = LoadPreferences(PreferencesPath);
        ApplyThemeCore(prefs.IsDark, prefs.IsGlassEnabled, prefs.IsReducedMotion, persist: false);
    }

    public static void ApplyTheme(bool isDark, bool isGlassEnabled, bool isReducedMotion)
    {
        ApplyThemeCore(isDark, isGlassEnabled, isReducedMotion, persist: true);
    }

    public static void ToggleDarkLight()
    {
        ApplyTheme(!IsDark, IsGlassEnabled, IsReducedMotion);
    }

    public static void ToggleGlass()
    {
        ApplyTheme(IsDark, !IsGlassEnabled, IsReducedMotion);
    }

    public static void ToggleReducedMotion()
    {
        ApplyTheme(IsDark, IsGlassEnabled, !IsReducedMotion);
    }

    public static void ApplyDwmAttributes(Window window)
    {
        if (window == null)
        {
            return;
        }

        try
        {
            var hwnd = new WindowInteropHelper(window).Handle;
            if (hwnd == IntPtr.Zero)
            {
                return;
            }

            int useDark = IsDark ? 1 : 0;
            _ = DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, ref useDark, sizeof(int));

            if (window.AllowsTransparency)
            {
                int backdrop = DWMSBT_NONE;
                _ = DwmSetWindowAttribute(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, ref backdrop, sizeof(int));
            }
            else
            {
                int cornerPref = DWMWCP_ROUND;
                _ = DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, ref cornerPref, sizeof(int));

                int backdrop = IsGlassEnabled ? DWMSBT_TRANSIENTWINDOW : DWMSBT_NONE;
                _ = DwmSetWindowAttribute(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, ref backdrop, sizeof(int));
            }
        }
        catch
        {
            // Ignore on unsupported Windows versions or headless test hosts.
        }
    }

    internal static SmoothUiPreferences LoadPreferences(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                string json = File.ReadAllText(path);
                var parsed = JsonSerializer.Deserialize<SmoothUiPreferences>(json);
                if (parsed != null)
                {
                    return parsed;
                }
            }
        }
        catch
        {
            // Safe fallback to defaults (Dark + Glass + motion enabled).
        }

        return new SmoothUiPreferences();
    }

    internal static void SavePreferences(string path, SmoothUiPreferences prefs)
    {
        try
        {
            string? dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            string json = JsonSerializer.Serialize(prefs, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(path, json);
        }
        catch
        {
            // Never crash UI if theme preference cannot be persisted.
        }
    }

    internal static void ApplySurfaceBrushes(ResourceDictionary resources, bool isDark, bool isGlassEnabled)
    {
        if (resources == null)
        {
            return;
        }

        if (isDark)
        {
            SetBrush(resources, "SmoothGlassBgBrush", isGlassEnabled ? 0xC2 : 0xFF, isGlassEnabled ? 0x0B : 0x0D, isGlassEnabled ? 0x0E : 0x10, isGlassEnabled ? 0x18 : 0x1B);
            SetBrush(resources, "SmoothGlassIslandBrush", isGlassEnabled ? 0x7A : 0xFF, isGlassEnabled ? 0x14 : 0x16, isGlassEnabled ? 0x18 : 0x1A, isGlassEnabled ? 0x27 : 0x29);
            SetBrush(resources, "SmoothGlassOverBrush", isGlassEnabled ? 0xCC : 0xFF, isGlassEnabled ? 0x1A : 0x1B, isGlassEnabled ? 0x1E : 0x1F, isGlassEnabled ? 0x30 : 0x32);
            SetBrush(resources, "SmoothRecessedBgBrush", isGlassEnabled ? 0x4D : 0xFF, isGlassEnabled ? 0x09 : 0x0F, isGlassEnabled ? 0x0B : 0x12, isGlassEnabled ? 0x12 : 0x1D);
            SetBrush(resources, "SmoothGlassRimBrush", 0x1C, 0xFF, 0xFF, 0xFF);
            SetBrush(resources, "SmoothGlassRimActiveBrush", 0x59, 0x8B, 0x7C, 0xFF);
            SetBrush(resources, "SmoothAccentBrush", 0xFF, 0x8B, 0x7C, 0xFF);
            SetBrush(resources, "SmoothAccentSoftBrush", 0x20, 0x8B, 0x7C, 0xFF);
            SetBrush(resources, "SmoothAccentOutlineBrush", 0x40, 0x8B, 0x7C, 0xFF);
            SetBrush(resources, "SmoothScrollThumbBrush", 0x33, 0xFF, 0xFF, 0xFF);
            SetBrush(resources, "ScrollBarThumbBrush", 0x33, 0xFF, 0xFF, 0xFF);
            SetBrush(resources, "ScrollBarThumbHoverBrush", 0x5C, 0x8B, 0x7C, 0xFF);
            SetBrush(resources, "ScrollBarThumbDragBrush", 0x99, 0x8B, 0x7C, 0xFF);
            SetBrush(resources, "SmoothHoverOverlayBrush", 0x10, 0xFF, 0xFF, 0xFF);
        }
        else
        {
            SetBrush(resources, "SmoothGlassBgBrush", isGlassEnabled ? 0xC8 : 0xFF, isGlassEnabled ? 0xEE : 0xF3, isGlassEnabled ? 0xF2 : 0xF5, isGlassEnabled ? 0xFB : 0xFA);
            SetBrush(resources, "SmoothGlassIslandBrush", isGlassEnabled ? 0x8C : 0xFF, 0xFF, 0xFF, 0xFF);
            SetBrush(resources, "SmoothGlassOverBrush", isGlassEnabled ? 0xCC : 0xFF, 0xFF, 0xFF, 0xFF);
            SetBrush(resources, "SmoothRecessedBgBrush", isGlassEnabled ? 0x40 : 0xFF, isGlassEnabled ? 0xDC : 0xEA, isGlassEnabled ? 0xE2 : 0xED, isGlassEnabled ? 0xF2 : 0xF6);
            SetBrush(resources, "SmoothGlassRimBrush", 0x99, 0xFF, 0xFF, 0xFF);
            SetBrush(resources, "SmoothGlassRimActiveBrush", 0x66, 0x7C, 0x6C, 0xF6);
            SetBrush(resources, "SmoothAccentBrush", 0xFF, 0x7C, 0x6C, 0xF6);
            SetBrush(resources, "SmoothAccentSoftBrush", 0x1A, 0x7C, 0x6C, 0xF6);
            SetBrush(resources, "SmoothAccentOutlineBrush", 0x40, 0x7C, 0x6C, 0xF6);
            SetBrush(resources, "SmoothScrollThumbBrush", 0x33, 0x18, 0x16, 0x2A);
            SetBrush(resources, "ScrollBarThumbBrush", 0x33, 0x18, 0x16, 0x2A);
            SetBrush(resources, "ScrollBarThumbHoverBrush", 0x5C, 0x7C, 0x6C, 0xF6);
            SetBrush(resources, "ScrollBarThumbDragBrush", 0x99, 0x7C, 0x6C, 0xF6);
            SetBrush(resources, "SmoothHoverOverlayBrush", 0x0A, 0x18, 0x16, 0x2A);
        }
    }

    private static void ApplyThemeCore(bool isDark, bool isGlassEnabled, bool isReducedMotion, bool persist)
    {
        IsDark = isDark;
        IsGlassEnabled = isGlassEnabled;
        IsReducedMotion = isReducedMotion;

        var app = _app ?? Application.Current;
        if (app?.Resources != null)
        {
            ReplaceThemeDictionary(app.Resources, isDark ? DarkThemeUri : LightThemeUri);
            ApplySurfaceBrushes(app.Resources, isDark, isGlassEnabled);

            try
            {
                foreach (Window win in app.Windows)
                {
                    ApplyDwmAttributes(win);
                }
            }
            catch
            {
                // Ignore enumeration errors during shutdown.
            }
        }

        if (persist)
        {
            SavePreferences(PreferencesPath, new SmoothUiPreferences
            {
                IsDark = IsDark,
                IsGlassEnabled = IsGlassEnabled,
                IsReducedMotion = IsReducedMotion
            });
        }

        ThemeChanged?.Invoke(null, EventArgs.Empty);
    }

    private static void ReplaceThemeDictionary(ResourceDictionary rootResources, Uri themeUri)
    {
        var merged = rootResources.MergedDictionaries;
        int themeIndex = -1;
        for (int i = 0; i < merged.Count; i++)
        {
            var src = merged[i].Source?.OriginalString;
            if (src != null &&
                (src.EndsWith("Themes/DarkTheme.xaml", StringComparison.OrdinalIgnoreCase) ||
                 src.EndsWith("Themes/LightTheme.xaml", StringComparison.OrdinalIgnoreCase)))
            {
                themeIndex = i;
                break;
            }
        }

        var nextDict = new ResourceDictionary { Source = themeUri };
        if (themeIndex >= 0)
        {
            merged[themeIndex] = nextDict;
        }
        else
        {
            merged.Insert(0, nextDict);
        }
    }

    private static void SetBrush(ResourceDictionary resources, string key, int a, int r, int g, int b)
    {
        var brush = new SolidColorBrush(Color.FromArgb((byte)a, (byte)r, (byte)g, (byte)b));
        brush.Freeze();
        resources[key] = brush;
    }
}
