using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;

namespace ProxyControl.Views.Hub;

public partial class HubRulesPanel : UserControl
{
    public event Action? CloseRequested;

    public HubRulesPanel()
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
}
