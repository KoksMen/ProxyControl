using Hardcodet.Wpf.TaskbarNotification;
using System.Windows;
using System.Windows.Controls;
using ProxyControl.Helpers;

namespace ProxyControl.Views
{
    public partial class UpdateToast : UserControl
    {
        public UpdateToast()
        {
            InitializeComponent();
            Loaded += OnLoaded;
        }

        private void OnLoaded(object sender, RoutedEventArgs e)
        {
            SmoothMotionHelper.AnimateFadeSlideIn(ToastRoot, fromOffsetY: 12, duration: SmoothMotionHelper.ToastDuration);
        }

        private void OnDismissClick(object sender, RoutedEventArgs e)
        {
            var taskbarIcon = TaskbarIcon.GetParentTaskbarIcon(this);
            taskbarIcon?.CloseBalloon();
        }

        private void OnUpdateClick(object sender, RoutedEventArgs e)
        {
            if (DataContext is ViewModels.MainViewModel vm)
            {
                if (vm.OpenUpdateModalCommand.CanExecute(null))
                {
                    vm.OpenUpdateModalCommand.Execute(null);
                }
            }

            var taskbarIcon = TaskbarIcon.GetParentTaskbarIcon(this);
            taskbarIcon?.CloseBalloon();
        }
    }
}
