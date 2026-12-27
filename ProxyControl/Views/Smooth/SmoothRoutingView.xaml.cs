using System.Windows;
using System.Windows.Controls;

namespace ProxyControl.Views.Smooth;

public partial class SmoothRoutingView : UserControl
{
    public SmoothRoutingView()
    {
        InitializeComponent();
        UpdateSubTabVisibility();
    }

    public void ShowSimulatorTab()
    {
        if (TabSimulatorRadio != null)
        {
            TabSimulatorRadio.IsChecked = true;
        }

        UpdateSubTabVisibility();
    }

    private void OnSubTabChanged(object sender, RoutedEventArgs e)
    {
        UpdateSubTabVisibility();
    }

    private void UpdateSubTabVisibility()
    {
        if (AppsPanel == null || RulesPanel == null || SimulatorPanel == null)
        {
            return;
        }

        AppsPanel.Visibility = TabAppsRadio?.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        RulesPanel.Visibility = TabRulesRadio?.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        SimulatorPanel.Visibility = TabSimulatorRadio?.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
    }
}
