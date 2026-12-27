using System;
using System.Windows;
using System.Windows.Controls;

namespace ProxyControl.Views.Hub;

public partial class HubLogsPanel : UserControl
{
    public event Action? CloseRequested;

    public HubLogsPanel()
    {
        InitializeComponent();
    }

    private void OnCloseClick(object sender, RoutedEventArgs e)
    {
        CloseRequested?.Invoke();
    }
}
