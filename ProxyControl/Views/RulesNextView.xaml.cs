using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using ProxyControl.ViewModels;

namespace ProxyControl.Views;

public partial class RulesNextView : UserControl
{
    public RulesNextView()
    {
        InitializeComponent();
    }

    private void BrowseAppButton_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "Выберите приложение",
            Filter = "Executable files (*.exe)|*.exe|All files (*.*)|*.*",
            CheckFileExists = true
        };

        if (dialog.ShowDialog() == true && DataContext is RulesNextViewModel vm)
        {
            vm.SimulatorAppId = dialog.FileName;
        }
    }

    private void PickProcessButton_Click(object sender, RoutedEventArgs e)
    {
        Window? owner = Window.GetWindow(this);
        var picker = new ProcessPickerWindow
        {
            Owner = owner,
            DataContext = owner?.DataContext
        };

        if (picker.ShowDialog() == true && picker.SelectedProcess != null && DataContext is RulesNextViewModel vm)
        {
            var proc = picker.SelectedProcess;
            vm.SimulatorAppId = !string.IsNullOrWhiteSpace(proc.FilePath)
                ? proc.FilePath
                : proc.ProcessName;
        }
    }
}
