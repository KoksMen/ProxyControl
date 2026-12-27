using System;
using System.Windows;
using System.Windows.Controls.Primitives;
using System.Windows.Media;
using System.Windows.Media.Animation;
using ProxyControl.Services;

namespace ProxyControl.Helpers;

public static class SmoothMotionHelper
{
    public static readonly TimeSpan FastDuration = TimeSpan.FromMilliseconds(140);
    public static readonly TimeSpan TabDuration = TimeSpan.FromMilliseconds(260);
    public static readonly TimeSpan MediumDuration = TimeSpan.FromMilliseconds(320);
    public static readonly TimeSpan ToastDuration = TimeSpan.FromMilliseconds(280);

    private static readonly CubicEase EaseOut = CreateEaseOut();

    private static CubicEase CreateEaseOut()
    {
        var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
        ease.Freeze();
        return ease;
    }

    public static void AnimateFadeIn(UIElement element, TimeSpan? duration = null)
    {
        if (element == null)
        {
            return;
        }

        if (ThemeService.IsReducedMotionEffective)
        {
            element.BeginAnimation(UIElement.OpacityProperty, null);
            element.Opacity = 1.0;
            return;
        }

        var anim = new DoubleAnimation(0.0, 1.0, duration ?? TabDuration)
        {
            EasingFunction = EaseOut
        };
        element.BeginAnimation(UIElement.OpacityProperty, anim);
    }

    public static void AnimateFadeSlideIn(UIElement element, double fromOffsetY = 10, TimeSpan? duration = null)
    {
        if (element == null)
        {
            return;
        }

        var translate = EnsureTranslateTransform(element);
        if (ThemeService.IsReducedMotionEffective)
        {
            element.BeginAnimation(UIElement.OpacityProperty, null);
            element.Opacity = 1.0;
            translate.BeginAnimation(TranslateTransform.YProperty, null);
            translate.Y = 0;
            return;
        }

        var dur = duration ?? TabDuration;
        var fadeAnim = new DoubleAnimation(0.0, 1.0, dur) { EasingFunction = EaseOut };
        var slideAnim = new DoubleAnimation(fromOffsetY, 0.0, dur) { EasingFunction = EaseOut };
        element.BeginAnimation(UIElement.OpacityProperty, fadeAnim);
        translate.BeginAnimation(TranslateTransform.YProperty, slideAnim);
    }

    public static void AnimateTranslateX(UIElement element, double toX, TimeSpan? duration = null)
    {
        if (element == null)
        {
            return;
        }

        var translate = EnsureTranslateTransform(element);
        if (ThemeService.IsReducedMotionEffective)
        {
            translate.BeginAnimation(TranslateTransform.XProperty, null);
            translate.X = toX;
            return;
        }

        var anim = new DoubleAnimation(toX, duration ?? TabDuration)
        {
            EasingFunction = EaseOut
        };
        translate.BeginAnimation(TranslateTransform.XProperty, anim);
    }

    public static void AnimateScale(UIElement element, double toScale, TimeSpan? duration = null)
    {
        if (element == null)
        {
            return;
        }

        var scale = EnsureScaleTransform(element);
        if (ThemeService.IsReducedMotionEffective)
        {
            scale.BeginAnimation(ScaleTransform.ScaleXProperty, null);
            scale.BeginAnimation(ScaleTransform.ScaleYProperty, null);
            scale.ScaleX = toScale;
            scale.ScaleY = toScale;
            return;
        }

        var dur = duration ?? FastDuration;
        var anim = new DoubleAnimation(toScale, dur) { EasingFunction = EaseOut };
        scale.BeginAnimation(ScaleTransform.ScaleXProperty, anim);
        scale.BeginAnimation(ScaleTransform.ScaleYProperty, anim);
    }

    public static void AnimateWidth(FrameworkElement element, double toWidth, TimeSpan? duration = null)
    {
        if (element == null)
        {
            return;
        }

        double clamped = Math.Max(0, toWidth);
        if (ThemeService.IsReducedMotionEffective)
        {
            element.BeginAnimation(FrameworkElement.WidthProperty, null);
            element.Width = clamped;
            return;
        }

        var anim = new DoubleAnimation(clamped, duration ?? MediumDuration)
        {
            EasingFunction = EaseOut
        };
        element.BeginAnimation(FrameworkElement.WidthProperty, anim);
    }

    public static void AttachButtonPressFeedback(ButtonBase button)
    {
        if (button == null)
        {
            return;
        }

        button.RenderTransformOrigin = new Point(0.5, 0.5);
        _ = EnsureScaleTransform(button);

        button.PreviewMouseLeftButtonDown += (_, _) => AnimateScale(button, 0.94, FastDuration);
        button.PreviewMouseLeftButtonUp += (_, _) => AnimateScale(button, 1.0, FastDuration);
        button.MouseLeave += (_, _) => AnimateScale(button, 1.0, FastDuration);
    }

    private static TranslateTransform EnsureTranslateTransform(UIElement element)
    {
        if (element.RenderTransform is TranslateTransform existing)
        {
            return existing;
        }

        if (element.RenderTransform is TransformGroup group)
        {
            foreach (var child in group.Children)
            {
                if (child is TranslateTransform t)
                {
                    return t;
                }
            }

            var added = new TranslateTransform();
            group.Children.Add(added);
            return added;
        }

        var created = new TranslateTransform();
        if (element.RenderTransform != null && !ReferenceEquals(element.RenderTransform, Transform.Identity))
        {
            var combined = new TransformGroup();
            combined.Children.Add(element.RenderTransform);
            combined.Children.Add(created);
            element.RenderTransform = combined;
        }
        else
        {
            element.RenderTransform = created;
        }

        return created;
    }

    private static ScaleTransform EnsureScaleTransform(UIElement element)
    {
        if (element.RenderTransform is ScaleTransform existing)
        {
            return existing;
        }

        if (element.RenderTransform is TransformGroup group)
        {
            foreach (var child in group.Children)
            {
                if (child is ScaleTransform s)
                {
                    return s;
                }
            }

            var added = new ScaleTransform(1.0, 1.0);
            group.Children.Add(added);
            return added;
        }

        var created = new ScaleTransform(1.0, 1.0);
        if (element.RenderTransform != null && !ReferenceEquals(element.RenderTransform, Transform.Identity))
        {
            var combined = new TransformGroup();
            combined.Children.Add(element.RenderTransform);
            combined.Children.Add(created);
            element.RenderTransform = combined;
        }
        else
        {
            element.RenderTransform = created;
        }

        return created;
    }
}

public sealed class SmoothValueAnimator
{
    private const double StopThreshold = 0.05;
    private readonly Action<double> _onUpdate;
    private readonly double _lerpFactor;
    private double _current;
    private double _target;
    private bool _isRunning;

    public SmoothValueAnimator(Action<double> onUpdate, double initialValue = 0, double lerpFactor = 0.2)
    {
        _onUpdate = onUpdate ?? throw new ArgumentNullException(nameof(onUpdate));
        _lerpFactor = Math.Clamp(lerpFactor, 0.05, 1.0);
        _current = initialValue;
        _target = initialValue;
    }

    public double Current => _current;
    public double Target => _target;
    public bool IsRunning => _isRunning;

    public void SetTarget(double value)
    {
        _target = value;
        if (ThemeService.IsReducedMotionEffective || Math.Abs(_current - _target) < StopThreshold)
        {
            _current = _target;
            Stop();
            _onUpdate(_current);
            return;
        }

        if (!_isRunning)
        {
            _isRunning = true;
            CompositionTarget.Rendering += OnRendering;
        }
    }

    public void Stop()
    {
        if (!_isRunning)
        {
            return;
        }

        _isRunning = false;
        CompositionTarget.Rendering -= OnRendering;
    }

    private void OnRendering(object? sender, EventArgs e)
    {
        double next = _current + ((_target - _current) * _lerpFactor);
        if (Math.Abs(next - _target) < StopThreshold)
        {
            _current = _target;
            Stop();
            _onUpdate(_current);
            return;
        }

        _current = next;
        _onUpdate(_current);
    }
}
