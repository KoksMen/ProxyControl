using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using ProxyControl.ViewModels;

namespace ProxyControl.Views;

public partial class RulesNextView : UserControl
{
    private sealed record DiagProcessEntry(string DisplayName, string FullPath);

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

    private async void PickProcessButton_Click(object sender, RoutedEventArgs e)
    {
        if (DiagProcessPopup.IsOpen)
        {
            DiagProcessPopup.IsOpen = false;
            return;
        }

        DiagProcessPopup.IsOpen = true;
        List<DiagProcessEntry> items = await Task.Run(() =>
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var list = new List<DiagProcessEntry>();
            foreach (Process p in Process.GetProcesses())
            {
                try
                {
                    string? path = p.MainModule?.FileName;
                    if (!string.IsNullOrWhiteSpace(path) && seen.Add(path))
                    {
                        list.Add(new DiagProcessEntry(Path.GetFileName(path), path));
                    }
                }
                catch
                {
                }
                finally
                {
                    p.Dispose();
                }
            }

            return list.OrderBy(i => i.DisplayName, StringComparer.OrdinalIgnoreCase).ToList();
        });

        DiagProcessListBox.ItemsSource = items;
    }

    private void DiagProcessListBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (DiagProcessListBox.SelectedItem is DiagProcessEntry entry && DataContext is RulesNextViewModel vm)
        {
            vm.SimulatorAppId = entry.FullPath;
            DiagProcessPopup.IsOpen = false;
            DiagProcessListBox.SelectedItem = null;
        }
    }
}
