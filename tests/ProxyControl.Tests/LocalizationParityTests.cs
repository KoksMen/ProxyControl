using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Xml.Linq;
using Xunit;

namespace ProxyControl.Tests;

public class LocalizationParityTests
{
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

    private static Dictionary<string, string> LoadResx(string path)
    {
        var doc = XDocument.Load(path);
        return doc.Root!
            .Elements("data")
            .ToDictionary(
                e => (string)e.Attribute("name")!,
                e => (string?)e.Element("value") ?? string.Empty);
    }

    [Fact]
    public void StringsResx_And_StringsRuResx_HaveExactKeyParity()
    {
        var root = FindRepoRoot();
        var enPath = Path.Combine(root, "ProxyControl", "Resources", "Strings.resx");
        var ruPath = Path.Combine(root, "ProxyControl", "Resources", "Strings.ru.resx");

        var en = LoadResx(enPath);
        var ru = LoadResx(ruPath);

        var missingInRu = en.Keys.Except(ru.Keys).ToList();
        var missingInEn = ru.Keys.Except(en.Keys).ToList();

        Assert.True(missingInRu.Count == 0, $"Keys missing in Strings.ru.resx: {string.Join(", ", missingInRu)}");
        Assert.True(missingInEn.Count == 0, $"Keys missing in Strings.resx: {string.Join(", ", missingInEn)}");
        Assert.All(en, kvp => Assert.False(string.IsNullOrWhiteSpace(kvp.Value), $"Empty EN value for {kvp.Key}"));
        Assert.All(ru, kvp => Assert.False(string.IsNullOrWhiteSpace(kvp.Value), $"Empty RU value for {kvp.Key}"));
    }

    [Fact]
    public void RulesNextView_DynamicResourceKeys_ExistInBothEnAndRuResources()
    {
        var root = FindRepoRoot();
        var en = LoadResx(Path.Combine(root, "ProxyControl", "Resources", "Strings.resx"));
        var ru = LoadResx(Path.Combine(root, "ProxyControl", "Resources", "Strings.ru.resx"));

        var rulesNextXaml = File.ReadAllText(Path.Combine(root, "ProxyControl", "Views", "RulesNextView.xaml"));
        var matches = System.Text.RegularExpressions.Regex.Matches(
            rulesNextXaml,
            @"\{DynamicResource\s+([A-Za-z0-9_]+)\}");

        var resourceKeys = matches
            .Select(m => m.Groups[1].Value)
            .Where(k => !k.EndsWith("Brush", StringComparison.Ordinal))
            .Append("RulesNext_TabHeader")
            .Distinct(StringComparer.Ordinal)
            .ToList();

        Assert.NotEmpty(resourceKeys);
        foreach (string key in resourceKeys)
        {
            Assert.True(en.ContainsKey(key), $"Key '{key}' referenced by RulesNextView is missing in Strings.resx");
            Assert.True(ru.ContainsKey(key), $"Key '{key}' referenced by RulesNextView is missing in Strings.ru.resx");
        }
    }

    [Theory]
    [InlineData("MainWindow.xaml")]
    [InlineData("Views\\FirewallMonitorView.xaml")]
    [InlineData("Views\\RulesNextView.xaml")]
    [InlineData("Views\\StatusToast.xaml")]
    [InlineData("Views\\UpdateToast.xaml")]
    public void ViewDynamicResourceKeys_ExistInLocalResourcesOrBothLocalizationResxFiles(string relativeViewPath)
    {
        var root = FindRepoRoot();
        var en = LoadResx(Path.Combine(root, "ProxyControl", "Resources", "Strings.resx"));
        var ru = LoadResx(Path.Combine(root, "ProxyControl", "Resources", "Strings.ru.resx"));

        var localKeys = new HashSet<string>(StringComparer.Ordinal);
        foreach (string resSource in new[]
        {
            Path.Combine(root, "ProxyControl", "App.xaml"),
            Path.Combine(root, "ProxyControl", "Themes", "DarkTheme.xaml"),
            Path.Combine(root, "ProxyControl", "MainWindow.xaml"),
            Path.Combine(root, "ProxyControl", relativeViewPath)
        })
        {
            if (!File.Exists(resSource)) continue;
            string xml = File.ReadAllText(resSource);
            foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(xml, @"x:Key=""([A-Za-z0-9_]+)"""))
            {
                localKeys.Add(m.Groups[1].Value);
            }
        }

        string viewXaml = File.ReadAllText(Path.Combine(root, "ProxyControl", relativeViewPath));
        var refs = System.Text.RegularExpressions.Regex.Matches(viewXaml, @"\{DynamicResource\s+([A-Za-z0-9_]+)\}")
            .Select(m => m.Groups[1].Value)
            .Distinct(StringComparer.Ordinal)
            .ToList();

        var missingEn = new List<string>();
        var missingRu = new List<string>();
        foreach (string key in refs)
        {
            if (localKeys.Contains(key)) continue;
            if (!en.ContainsKey(key)) missingEn.Add(key);
            if (!ru.ContainsKey(key)) missingRu.Add(key);
        }

        Assert.True(missingEn.Count == 0, $"{relativeViewPath} keys missing in Strings.resx: {string.Join(", ", missingEn)}");
        Assert.True(missingRu.Count == 0, $"{relativeViewPath} keys missing in Strings.ru.resx: {string.Join(", ", missingRu)}");
    }
}
