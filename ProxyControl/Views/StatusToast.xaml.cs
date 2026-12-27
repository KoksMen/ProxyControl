using Hardcodet.Wpf.TaskbarNotification;
using System.Windows;
using System.Windows.Controls;
using ProxyControl.Helpers;

namespace ProxyControl.Views
{
    public partial class StatusToast : UserControl
    {
        public StatusToast(string title, string message)
        {
            InitializeComponent();
            TitleText.Text = title ?? string.Empty;
            MessageText.Text = message ?? string.Empty;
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
    }
}
