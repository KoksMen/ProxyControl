using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using Hardcodet.Wpf.TaskbarNotification;
using ProxyControl.Helpers;

namespace ProxyControl.Views
{
    public partial class StatusToast : UserControl
    {
        public event Action? Clicked;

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

        private void OnToastMouseLeftButtonUp(object sender, MouseButtonEventArgs e)
        {
            if (IsDescendantOfButton(e.OriginalSource as DependencyObject))
            {
                return;
            }

            Clicked?.Invoke();
            var taskbarIcon = TaskbarIcon.GetParentTaskbarIcon(this);
            taskbarIcon?.CloseBalloon();
        }

        private void OnDismissClick(object sender, RoutedEventArgs e)
        {
            e.Handled = true;
            var taskbarIcon = TaskbarIcon.GetParentTaskbarIcon(this);
            taskbarIcon?.CloseBalloon();
        }

        private static bool IsDescendantOfButton(DependencyObject? source)
        {
            DependencyObject? current = source;
            while (current != null)
            {
                if (current is ButtonBase)
                {
                    return true;
                }

                current = current is Visual or System.Windows.Media.Media3D.Visual3D
                    ? VisualTreeHelper.GetParent(current)
                    : LogicalTreeHelper.GetParent(current);
            }

            return false;
        }
    }
}
