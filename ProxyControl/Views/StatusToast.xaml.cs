using Hardcodet.Wpf.TaskbarNotification;
using System.Windows;
using System.Windows.Controls;

namespace ProxyControl.Views
{
    public partial class StatusToast : UserControl
    {
        public StatusToast(string title, string message)
        {
            InitializeComponent();
            TitleText.Text = title ?? string.Empty;
            MessageText.Text = message ?? string.Empty;
        }

        private void OnDismissClick(object sender, RoutedEventArgs e)
        {
            var taskbarIcon = TaskbarIcon.GetParentTaskbarIcon(this);
            taskbarIcon?.CloseBalloon();
        }
    }
}
