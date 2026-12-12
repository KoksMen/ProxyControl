using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Windows.Media;
using System.Xml.Linq;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket14eRoutingModeCardLayoutTests
{
    private static readonly XNamespace WpfNs = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace XamlNs = "http://schemas.microsoft.com/winfx/2006/xaml";

    [Theory]
    [InlineData("en", "System proxy (sing-box)", true)]
    [InlineData("en", "TUN (Xray)", true)]
    [InlineData("en", "Mixed (sing-box)", true)]
    [InlineData("en", "Core error", false)]
    [InlineData("ru", "Системный прокси (sing-box)", true)]
    [InlineData("ru", "TUN (Xray)", true)]
    [InlineData("ru", "Mixed (sing-box)", true)]
    [InlineData("ru", "Ошибка ядра", false)]
    public void RulesHeaderCards_RoutingSwitchersHaveNoTrailingEmptySpace_AndPreserveHeightAndLabels(
        string cultureCode,
        string tunModeStatus,
        bool isBlackListMode)
    {
        RunOnStaThread(() =>
        {
            ContentControl host = LoadRulesHeaderHost(cultureCode);
            var wrapPanel = (WrapPanel)host.Content;
            host.DataContext = new FakeHeaderDataContext
            {
                TunModeStatus = tunModeStatus,
                IsBlackListMode = isBlackListMode,
                IsSystemProxyMode = true,
                ProxyStatusText = cultureCode == "ru" ? "Запущен" : "Running",
                HeaderDownloadSpeedText = "⬇️ 0 B/s",
                HeaderUploadSpeedText = "⬆️ 0 B/s",
                HeaderActiveConnectionsText = cultureCode == "ru" ? "⚡ 0 акт." : "⚡ 0 active"
            };

            host.Measure(new Size(1600, 400));
            host.Arrange(new Rect(0, 0, 1600, 400));
            host.UpdateLayout();

            List<Border> cards = wrapPanel.Children.OfType<Border>().ToList();
            Assert.Equal(5, cards.Count);

            // Preserve card height (68) and WrapPanel margins across all 5 cards
            for (int i = 0; i < cards.Count; i++)
            {
                Assert.Equal(68d, cards[i].ActualHeight, precision: 1);
                Thickness expectedMargin = i < 4 ? new Thickness(0, 0, 8, 6) : new Thickness(0, 0, 0, 6);
                Assert.Equal(expectedMargin, cards[i].Margin);
            }

            // Card 1: Routing Mode (BlackList / WhiteList)
            AssertSwitcherPillFitsButtonsTightly(cards[0], expectedButtonCount: 2, cardLabel: $"Card 1 ({cultureCode}, {tunModeStatus})");

            // Card 2: Traffic Routing Choices (System proxy / TUN / Mixed)
            AssertSwitcherPillFitsButtonsTightly(cards[1], expectedButtonCount: 3, cardLabel: $"Card 2 ({cultureCode}, {tunModeStatus})");

            // Card 3..5: Verify visible labels/controls are not clipped in EN/RU and BlackList/WhiteList modes
            for (int i = 2; i < cards.Count; i++)
            {
                AssertVisibleTextBlocksNotClipped(cards[i], $"Card {i + 1} ({cultureCode}, BlackList={isBlackListMode})");
            }
        });
    }

    private static void AssertVisibleTextBlocksNotClipped(DependencyObject root, string cardLabel)
    {
        foreach (TextBlock tb in FindVisualDescendants<TextBlock>(root))
        {
            if (tb.Visibility != Visibility.Visible || string.IsNullOrEmpty(tb.Text))
                continue;
            if (tb.TextTrimming != TextTrimming.None)
                continue;

            double desiredContentWidth = tb.DesiredSize.Width - tb.Margin.Left - tb.Margin.Right;
            Assert.True(tb.ActualWidth >= desiredContentWidth - 0.5,
                $"{cardLabel}: TextBlock '{tb.Text}' is clipped (ActualWidth={tb.ActualWidth:F2}, DesiredContent={desiredContentWidth:F2}).");
        }
    }

    private static void AssertSwitcherPillFitsButtonsTightly(Border card, int expectedButtonCount, string cardLabel)
    {
        Border pillBorder = FindVisualDescendants<Border>(card)
            .First(b => b.Background is SolidColorBrush brush && brush.Color == (Color)ColorConverter.ConvertFromString("#1B1F29"));

        List<RadioButton> buttons = FindVisualDescendants<RadioButton>(pillBorder).ToList();
        Assert.Equal(expectedButtonCount, buttons.Count);

        double buttonsTotalWidth = 0;
        foreach (RadioButton button in buttons)
        {
            Assert.Equal(26d, button.ActualHeight, precision: 1);
            Assert.True(button.ActualWidth >= button.DesiredSize.Width - 0.5,
                $"{cardLabel}: RadioButton '{DescribeButton(button)}' is clipped (ActualWidth={button.ActualWidth:F2}, Desired={button.DesiredSize.Width:F2}).");

            TextBlock? labelText = FindVisualDescendants<TextBlock>(button).FirstOrDefault();
            if (labelText is not null)
            {
                double horizontalPadding = button.Padding.Left + button.Padding.Right;
                Assert.True(button.ActualWidth >= labelText.DesiredSize.Width + horizontalPadding - 0.5,
                    $"{cardLabel}: TextBlock '{labelText.Text}' is clipped inside RadioButton (Button={button.ActualWidth:F2}, Text={labelText.DesiredSize.Width:F2}, Padding={horizontalPadding:F2}).");
            }

            buttonsTotalWidth += button.ActualWidth;
        }

        double expectedPillWidth = buttonsTotalWidth
            + pillBorder.Padding.Left + pillBorder.Padding.Right
            + pillBorder.BorderThickness.Left + pillBorder.BorderThickness.Right;

        double trailingEmptySpace = pillBorder.ActualWidth - expectedPillWidth;
        Assert.True(Math.Abs(trailingEmptySpace) <= 1.0,
            $"{cardLabel}: Switcher pill '#1B1F29' has trailing empty space of {trailingEmptySpace:F2}px (PillActualWidth={pillBorder.ActualWidth:F2}, Expected={expectedPillWidth:F2}).");
    }

    private static string DescribeButton(RadioButton button)
    {
        if (button.Content is string text)
            return text;
        TextBlock? tb = FindVisualDescendants<TextBlock>(button).FirstOrDefault();
        return tb?.Text ?? "<unknown>";
    }

    private static ContentControl LoadRulesHeaderHost(string cultureCode)
    {
        string root = FindRepoRoot();
        string mainWindowPath = Path.Combine(root, "ProxyControl", "MainWindow.xaml");
        XDocument mainDoc = XDocument.Load(mainWindowPath);

        XElement rulesTab = mainDoc.Descendants(WpfNs + "TabItem")
            .Single(t => (string?)t.Attribute("Tag") == "Rules");

        XElement headerBorder = rulesTab
            .Elements(WpfNs + "Grid").Single()
            .Elements(WpfNs + "Border")
            .Single(b => (string?)b.Attribute("Grid.Row") == "0");

        XElement wrapPanelElement = new(headerBorder.Element(WpfNs + "WrapPanel")!);

        string resxFile = cultureCode == "ru" ? "Strings.ru.resx" : "Strings.resx";
        string resxPath = Path.Combine(root, "ProxyControl", "Resources", resxFile);
        XDocument resxDoc = XDocument.Load(resxPath);

        string wrapperXaml =
            $"""
            <ContentControl xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
                            xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
                            xmlns:local="clr-namespace:ProxyControl;assembly=ProxyControl">
                <ContentControl.Resources>
                    <BooleanToVisibilityConverter x:Key="BoolToVis" />
                    <local:InverseBooleanToVisibilityConverter x:Key="InvBoolToVis" />
                    <local:InverseBooleanConverter x:Key="InvBool" />
                    <SolidColorBrush x:Key="SurfaceLightBrush" Color="#252A36" />
                    <SolidColorBrush x:Key="BorderBrush" Color="#353B4B" />
                    <SolidColorBrush x:Key="ForegroundMutedBrush" Color="#9CA3AF" />
                    <SolidColorBrush x:Key="ForegroundBrush" Color="#F3F4F6" />
                    <SolidColorBrush x:Key="PrimaryAccentBrush" Color="#3B82F6" />
                    <Style x:Key="ToggleSwitchStyle" TargetType="CheckBox">
                        <Setter Property="Width" Value="38" />
                        <Setter Property="Height" Value="20" />
                    </Style>
                </ContentControl.Resources>
                {wrapPanelElement.ToString(SaveOptions.DisableFormatting)}
            </ContentControl>
            """;

        var host = (ContentControl)XamlReader.Parse(wrapperXaml);
        foreach (XElement data in resxDoc.Root!.Elements("data"))
        {
            string? key = (string?)data.Attribute("name");
            string? val = data.Element("value")?.Value;
            if (!string.IsNullOrEmpty(key) && val is not null)
                host.Resources[key] = val;
        }

        return host;
    }

    private static IEnumerable<T> FindVisualDescendants<T>(DependencyObject root) where T : DependencyObject
    {
        int count = VisualTreeHelper.GetChildrenCount(root);
        for (int i = 0; i < count; i++)
        {
            DependencyObject child = VisualTreeHelper.GetChild(root, i);
            if (child is T typed)
                yield return typed;

            foreach (T descendant in FindVisualDescendants<T>(child))
                yield return descendant;
        }
    }

    private static string FindRepoRoot()
    {
        string dir = AppContext.BaseDirectory;
        while (!string.IsNullOrEmpty(dir))
        {
            if (File.Exists(Path.Combine(dir, "ProxyControl.Next.sln")))
                return dir;
            dir = Directory.GetParent(dir)?.FullName ?? string.Empty;
        }
        throw new DirectoryNotFoundException("Could not locate ProxyControl.Next.sln");
    }

    private static void RunOnStaThread(Action action)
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

        if (captured is not null)
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(captured).Throw();
    }

    private sealed class FakeHeaderDataContext
    {
        public bool IsBlackListMode { get; set; }
        public bool IsSystemProxyMode { get; set; }
        public bool IsTunOnlyMode { get; set; }
        public bool IsMixedMode { get; set; }
        public string TunModeStatus { get; set; } = string.Empty;
        public Brush ProxyStatusColor { get; set; } = Brushes.LimeGreen;
        public string ProxyStatusText { get; set; } = string.Empty;
        public bool IsProxyRunningToggle { get; set; } = true;
        public string HeaderDownloadSpeedText { get; set; } = string.Empty;
        public string HeaderUploadSpeedText { get; set; } = string.Empty;
        public string HeaderActiveConnectionsText { get; set; } = string.Empty;
        public IReadOnlyList<object> AvailableRuleProxies { get; } = Array.Empty<object>();
        public object? SelectedBlackListMainProxy { get; set; }
    }
}
