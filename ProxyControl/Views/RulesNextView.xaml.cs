using System.Windows;
using System.Windows.Controls;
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
}
