using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;

namespace ProxyControl.Views.Hub;

public partial class HubFirewallPanel : UserControl
{
    public event Action? CloseRequested;

    public HubFirewallPanel()
    {
        InitializeComponent();
    }

    private void CloseButton_Click(object sender, RoutedEventArgs e)
        => CloseRequested?.Invoke();

    private void OnPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape)
        {
            CloseRequested?.Invoke();
            e.Handled = true;
        }
    }

    private void OnSubTabChanged(object sender, RoutedEventArgs e)
    {
        if (EventsPanel == null || RulesPanel == null)
        {
            return;
        }

        bool showRules = TabRulesRadio?.IsChecked == true;
        EventsPanel.Visibility = showRules ? Visibility.Collapsed : Visibility.Visible;
        RulesPanel.Visibility = showRules ? Visibility.Visible : Visibility.Collapsed;
    }
}
