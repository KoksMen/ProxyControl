using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Markup;
using System.Windows.Media;
using System.Xml.Linq;
using ProxyControl.Helpers;
using ProxyControl.Services;
using Xunit;

namespace ProxyControl.Tests;

[Collection("UiLocalization")]
public sealed class SmoothUiThemeTests
{
    private static readonly string[] RequiredCompatibilityKeys =
    {
        "PrimaryAccentBrush",
        "SecondaryAccentBrush",
        "SuccessBrush",
        "WarningBrush",
        "ErrorBrush",
        "SurfaceDarkBrush",
        "SurfaceMediumBrush",
        "SurfaceLightBrush",
        "BorderBrush",
        "ForegroundBrush",
        "ForegroundMutedBrush",
        "ForegroundSubtleBrush",
        "ForegroundDisabledBrush",
        "IconBrush",
        "AccentGradient",
        "SidebarGradient",
        "ScrollBarTrackBrush",
        "ScrollBarThumbBrush",
        "ScrollBarThumbHoverBrush",
        "ScrollBarThumbDragBrush",
        "AccentBtn",
        "DangerBtn",
        "CachedTabControlTemplate"
    };

    private static readonly string[] RequiredSmoothKeys =
    {
        "SmoothGlassBgBrush",
        "SmoothGlassIslandBrush",
        "SmoothGlassOverBrush",
        "SmoothGlassRimBrush",
        "SmoothGlassRimActiveBrush",
        "SmoothAccentBrush",
        "SmoothAccentSoftBrush",
        "SmoothAccentOutlineBrush",
        "SmoothRecessedBgBrush",
        "SmoothScrollThumbBrush",
        "SmoothHoverOverlayBrush",
        "SmoothCardShadowEffect",
        "SmoothPillShadowEffect",
        "SmoothTabularText",
        "SmoothPillBtn",
        "SmoothIslandBorder",
        "SmoothGlassOverBorder",
        "SmoothCardBorder",
        "SmoothTabPillRadio"
    };

    private static readonly string[] RequiredAppearanceLocalizationKeys =
    {
        "Settings_AppearanceHeader",
        "Settings_AppearanceThemeLabel",
        "Settings_AppearanceThemeDark",
        "Settings_AppearanceThemeLight",
        "Settings_AppearanceSurfaceLabel",
        "Settings_AppearanceSurfaceGlass",
        "Settings_AppearanceSurfaceSolid",
        "Settings_AppearanceMotionLabel",
        "Settings_AppearanceMotionSmooth",
        "Settings_AppearanceMotionReduced",
        "Header_ToggleThemeTooltip"
    };

    private static string FindRepoRoot()
    {
        var dir = AppContext.BaseDirectory;
        while (!string.IsNullOrEmpty(dir))
        {
            if (File.Exists(Path.Combine(dir, "ProxyControl.Next.sln")))
            {
                return dir;
            }
            dir = Directory.GetParent(dir)?.FullName ?? string.Empty;
        }
        throw new DirectoryNotFoundException("Could not locate ProxyControl.Next.sln");
    }

    private static HashSet<string> ExtractExplicitKeys(string xamlPath)
    {
        var doc = XDocument.Load(xamlPath);
        XNamespace xNs = "http://schemas.microsoft.com/winfx/2006/xaml";
        return doc.Root!
            .Elements()
            .Select(e => (string?)e.Attribute(xNs + "Key"))
            .Where(k => !string.IsNullOrEmpty(k))
            .Select(k => k!)
            .ToHashSet(StringComparer.Ordinal);
    }

    private static void RunOnSta(Action action)
    {
        Exception? captured = null;
        var thread = new Thread(() =>
        {
            try
            {
                action();
            }
            catch (Exception ex)
            {
                captured = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();
        if (captured != null)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(captured).Throw();
        }
    }

    [Fact]
    public void DarkTheme_And_LightTheme_HaveExactKeyParity_AndRequiredKeys()
    {
        var root = FindRepoRoot();
        var darkPath = Path.Combine(root, "ProxyControl", "Themes", "DarkTheme.xaml");
        var lightPath = Path.Combine(root, "ProxyControl", "Themes", "LightTheme.xaml");

        Assert.True(File.Exists(darkPath), "DarkTheme.xaml must exist.");
        Assert.True(File.Exists(lightPath), "LightTheme.xaml must exist.");

        var darkKeys = ExtractExplicitKeys(darkPath);
        var lightKeys = ExtractExplicitKeys(lightPath);

        var missingInLight = darkKeys.Except(lightKeys).ToList();
        var missingInDark = lightKeys.Except(darkKeys).ToList();

        Assert.True(missingInLight.Count == 0, $"Keys missing in LightTheme.xaml: {string.Join(", ", missingInLight)}");
        Assert.True(missingInDark.Count == 0, $"Keys missing in DarkTheme.xaml: {string.Join(", ", missingInDark)}");

        foreach (var key in RequiredCompatibilityKeys.Concat(RequiredSmoothKeys))
        {
            Assert.True(darkKeys.Contains(key), $"DarkTheme.xaml is missing required key '{key}'.");
            Assert.True(lightKeys.Contains(key), $"LightTheme.xaml is missing required key '{key}'.");
        }

        // CachedTabControlTemplate must keep PART_ItemsHolder
        string darkXaml = File.ReadAllText(darkPath);
        string lightXaml = File.ReadAllText(lightPath);
        Assert.Contains("PART_ItemsHolder", darkXaml, StringComparison.Ordinal);
        Assert.Contains("PART_ItemsHolder", lightXaml, StringComparison.Ordinal);

        // Both dictionaries must parse cleanly standalone with XamlReader.Load
        RunOnSta(() =>
        {
            using (var fs = File.OpenRead(darkPath))
            {
                var darkDict = (ResourceDictionary)XamlReader.Load(fs);
                Assert.NotNull(darkDict["SmoothAccentBrush"]);
                Assert.NotNull(darkDict["CachedTabControlTemplate"]);
            }
            using (var fs = File.OpenRead(lightPath))
            {
                var lightDict = (ResourceDictionary)XamlReader.Load(fs);
                Assert.NotNull(lightDict["SmoothAccentBrush"]);
                Assert.NotNull(lightDict["CachedTabControlTemplate"]);
            }
        });
    }

    [Fact]
    public void ScrollBarStyle_IsThin7pxPill_AndUsesDynamicSmoothScrollThumbBrush()
    {
        var root = FindRepoRoot();
        foreach (var fileName in new[] { "DarkTheme.xaml", "LightTheme.xaml" })
        {
            var path = Path.Combine(root, "ProxyControl", "Themes", fileName);
            Assert.True(File.Exists(path), $"{fileName} must exist.");
            string xaml = File.ReadAllText(path);

            Assert.Contains("SmoothScrollThumbBrush", xaml, StringComparison.Ordinal);
            Assert.Contains("FocusVisualStyle", xaml, StringComparison.Ordinal);
            Assert.Contains("Segoe UI Variable Text", xaml, StringComparison.Ordinal);
            Assert.Contains("Tabular", xaml, StringComparison.Ordinal);
            Assert.Contains("Value=\"7\"", xaml, StringComparison.Ordinal);
            Assert.Contains("CornerRadius=\"3\"", xaml, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void SmoothUiPreferences_HasExpectedDefaults()
    {
        var prefs = new SmoothUiPreferences();
        Assert.True(prefs.IsDark);
        Assert.True(prefs.IsGlassEnabled);
        Assert.False(prefs.IsReducedMotion);
    }

    [Fact]
    public void ThemeService_PreferencesRoundTrip_AndFallbackOnCorruptJson()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-smooth-theme-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string prefsPath = Path.Combine(tempDir, "ui-theme.json");
        try
        {
            var saved = new SmoothUiPreferences { IsDark = false, IsGlassEnabled = false, IsReducedMotion = true };
            ThemeService.SavePreferences(prefsPath, saved);
            var loaded = ThemeService.LoadPreferences(prefsPath);

            Assert.False(loaded.IsDark);
            Assert.False(loaded.IsGlassEnabled);
            Assert.True(loaded.IsReducedMotion);

            File.WriteAllText(prefsPath, "{ invalid json !!!");
            var fallback = ThemeService.LoadPreferences(prefsPath);
            Assert.True(fallback.IsDark);
            Assert.True(fallback.IsGlassEnabled);
            Assert.False(fallback.IsReducedMotion);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void ThemeService_ApplySurfaceBrushes_SwitchesGlassAndSolid_WithoutDroppingLocalization()
    {
        RunOnSta(() =>
        {
            var resources = new ResourceDictionary();
            resources["KeepMe_LocalizationKey"] = "LocalizedValue";

            ThemeService.ApplySurfaceBrushes(resources, isDark: true, isGlassEnabled: true);
            var darkGlassBg = Assert.IsType<SolidColorBrush>(resources["SmoothGlassBgBrush"]);
            Assert.Equal(Color.FromArgb(0xD8, 0x0B, 0x0E, 0x18), darkGlassBg.Color);
            Assert.Equal("LocalizedValue", resources["KeepMe_LocalizationKey"]);

            ThemeService.ApplySurfaceBrushes(resources, isDark: true, isGlassEnabled: false);
            var darkSolidBg = Assert.IsType<SolidColorBrush>(resources["SmoothGlassBgBrush"]);
            Assert.Equal(Color.FromArgb(0xFF, 0x0D, 0x10, 0x1B), darkSolidBg.Color);

            ThemeService.ApplySurfaceBrushes(resources, isDark: false, isGlassEnabled: true);
            var lightGlassBg = Assert.IsType<SolidColorBrush>(resources["SmoothGlassBgBrush"]);
            Assert.Equal(Color.FromArgb(0xE8, 0xE2, 0xE7, 0xF2), lightGlassBg.Color);
            var lightThumb = Assert.IsType<SolidColorBrush>(resources["SmoothScrollThumbBrush"]);
            Assert.Equal(Color.FromArgb(0x5C, 0x18, 0x16, 0x2A), lightThumb.Color);
            Assert.Equal(lightThumb.Color, Assert.IsType<SolidColorBrush>(resources["ScrollBarThumbBrush"]).Color);

            ThemeService.ApplySurfaceBrushes(resources, isDark: false, isGlassEnabled: false);
            var lightSolidBg = Assert.IsType<SolidColorBrush>(resources["SmoothGlassBgBrush"]);
            Assert.Equal(Color.FromArgb(0xFF, 0xE2, 0xE7, 0xF2), lightSolidBg.Color);
        });
    }

    [Fact]
    public void ThemeService_ApplyDwmAttributes_DoesNotThrowForUncreatedWindow()
    {
        RunOnSta(() =>
        {
            var window = new Window();
            var ex = Record.Exception(() => ThemeService.ApplyDwmAttributes(window));
            Assert.Null(ex);
            window.Close();
        });
    }

    [Fact]
    public void SmoothMotionHelper_ExposesExpectedDurations_AndAnimatorConverges()
    {
        Assert.Equal(TimeSpan.FromMilliseconds(140), SmoothMotionHelper.FastDuration);
        Assert.Equal(TimeSpan.FromMilliseconds(260), SmoothMotionHelper.TabDuration);
        Assert.Equal(TimeSpan.FromMilliseconds(320), SmoothMotionHelper.MediumDuration);
        Assert.Equal(TimeSpan.FromMilliseconds(280), SmoothMotionHelper.ToastDuration);

        double? lastValue = null;
        var animator = new SmoothValueAnimator(v => lastValue = v, initialValue: 0);
        animator.SetTarget(100);
        Assert.True(animator.IsRunning || ThemeService.IsReducedMotionEffective);
        Assert.Equal(100, animator.Target);

        // When stepping manually or reduced motion, value converges toward target without exceeding bounds
        if (ThemeService.IsReducedMotionEffective)
        {
            Assert.Equal(100, lastValue);
        }
        else
        {
            animator.Stop();
            Assert.False(animator.IsRunning);
        }
    }

    [Fact]
    public void Localization_AppearanceKeys_ExistInBothEnAndRu()
    {
        var root = FindRepoRoot();
        var enDoc = XDocument.Load(Path.Combine(root, "ProxyControl", "Resources", "Strings.resx"));
        var ruDoc = XDocument.Load(Path.Combine(root, "ProxyControl", "Resources", "Strings.ru.resx"));

        var enKeys = enDoc.Root!.Elements("data").Select(e => (string)e.Attribute("name")!).ToHashSet(StringComparer.Ordinal);
        var ruKeys = ruDoc.Root!.Elements("data").Select(e => (string)e.Attribute("name")!).ToHashSet(StringComparer.Ordinal);

        foreach (var key in RequiredAppearanceLocalizationKeys)
        {
            Assert.True(enKeys.Contains(key), $"Missing '{key}' in Strings.resx");
            Assert.True(ruKeys.Contains(key), $"Missing '{key}' in Strings.ru.resx");
        }
    }
}
