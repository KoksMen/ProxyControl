using System;
using System.Windows;
using System.Windows.Controls;

namespace ProxyControl.Views.Hub;

public partial class HubActivityPanel : UserControl
{
    public event Action? CloseRequested;

    public HubActivityPanel()
    {
        InitializeComponent();
    }

    private void OnCloseClick(object sender, RoutedEventArgs e)
    {
        CloseRequested?.Invoke();
    }
}
