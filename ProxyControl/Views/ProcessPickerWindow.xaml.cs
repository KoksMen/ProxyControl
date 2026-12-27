using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using ProxyControl.Helpers;
using ProxyControl.Models;
using ProxyControl.Services;

namespace ProxyControl.Views;

public partial class ProcessPickerWindow : Window
{
    public sealed class ProcessPickerItem
    {
        public required ActiveProcessInfo Process { get; init; }
        public string ProcessName => Process.ProcessName;
        public string FilePath => Process.FilePath;
        public ImageSource? Icon { get; init; }
    }

    private readonly List<ProcessPickerItem> _allItems = new();
    private readonly ObservableCollection<ProcessPickerItem> _filteredItems = new();

    public ActiveProcessInfo? SelectedProcess { get; private set; }

    public ProcessPickerWindow()
    {
        InitializeComponent();
        ProcessListView.ItemsSource = _filteredItems;
        SourceInitialized += ProcessPickerWindow_SourceInitialized;
        Loaded += ProcessPickerWindow_Loaded;
        Closed += ProcessPickerWindow_Closed;
        ThemeService.ThemeChanged += OnThemeChanged;
    }

    private void ProcessPickerWindow_SourceInitialized(object? sender, EventArgs e)
    {
        ThemeService.ApplyDwmAttributes(this);
    }

    private void OnThemeChanged(object? sender, EventArgs e)
    {
        ThemeService.ApplyDwmAttributes(this);
    }

    private void ProcessPickerWindow_Closed(object? sender, EventArgs e)
    {
        ThemeService.ThemeChanged -= OnThemeChanged;
    }

    private async void ProcessPickerWindow_Loaded(object sender, RoutedEventArgs e)
    {
        ThemeService.ApplyDwmAttributes(this);
        SmoothMotionHelper.AnimateFadeSlideIn(RootGrid, fromOffsetY: 8, duration: SmoothMotionHelper.FastDuration);

        try
        {
            StatusText.Text = "...";
            var catalog = new DefaultProcessCatalogService();
            IReadOnlyList<ActiveProcessInfo> processes = await catalog.GetActiveProcessesAsync();

            _allItems.Clear();
            foreach (ActiveProcessInfo proc in processes)
            {
                ImageSource? icon = null;
                if (!string.IsNullOrWhiteSpace(proc.FilePath))
                {
                    icon = IconHelper.GetIconByPath(proc.FilePath);
                }
                _allItems.Add(new ProcessPickerItem { Process = proc, Icon = icon });
            }

            ApplyFilter();
        }
        catch (Exception ex)
        {
            StatusText.Text = ex.Message;
        }
    }

    private void ApplyFilter()
    {
        string query = (SearchBox.Text ?? string.Empty).Trim();
        _filteredItems.Clear();

        IEnumerable<ProcessPickerItem> source = string.IsNullOrEmpty(query)
            ? _allItems
            : _allItems.Where(p =>
                p.ProcessName.Contains(query, StringComparison.OrdinalIgnoreCase)
                || p.FilePath.Contains(query, StringComparison.OrdinalIgnoreCase));

        foreach (ProcessPickerItem item in source)
        {
            _filteredItems.Add(item);
        }

        StatusText.Text = $"{_filteredItems.Count} / {_allItems.Count}";
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e) => ApplyFilter();

    private void ProcessListView_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        OkButton.IsEnabled = ProcessListView.SelectedItem is ProcessPickerItem;
    }

    private void ProcessListView_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (ProcessListView.SelectedItem is ProcessPickerItem item)
        {
            SelectedProcess = item.Process;
            DialogResult = true;
            Close();
        }
    }

    private void OkButton_Click(object sender, RoutedEventArgs e)
    {
        if (ProcessListView.SelectedItem is ProcessPickerItem item)
        {
            SelectedProcess = item.Process;
            DialogResult = true;
            Close();
        }
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
