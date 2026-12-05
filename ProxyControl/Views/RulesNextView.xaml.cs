using System.Windows;
using System.Windows.Controls;
using ProxyControl.Contracts;
using ProxyControl.Domain;
using ProxyControl.ViewModels;

namespace ProxyControl.Views;

public partial class RulesNextView : UserControl
{
    public RulesNextView()
    {
        InitializeComponent();
    }

    private void GroupTree_SelectedItemChanged(object sender, RoutedPropertyChangedEventArgs<object> e)
    {
        if (DataContext is RulesNextViewModel vm)
        {
            vm.SelectedGroup = e.NewValue as GroupTreeItemViewModel;
        }
    }

    private void AppTransport_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (e.AddedItems.Count == 0 || sender is not ComboBox combo)
            return;

        if (DataContext is RulesNextViewModel vm &&
            combo.DataContext is AppPolicyItemViewModel appVm &&
            combo.SelectedItem is TransportMode mode)
        {
            _ = vm.UpdateAppTransportAsync(appVm, mode);
        }
    }
}
