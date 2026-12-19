using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using ProxyControl.Models;

namespace ProxyControl
{
    public class BooleanToVisibilityConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            if (value is bool b && b) return Visibility.Visible;
            return Visibility.Collapsed;
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            return value is Visibility v && v == Visibility.Visible;
        }
    }

    public class InverseBooleanToVisibilityConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            if (value is bool b && !b) return Visibility.Visible;
            if (value == null) return Visibility.Visible; // Treat null as false
            return Visibility.Collapsed;
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            return value is Visibility v && v != Visibility.Visible;
        }
    }

    public class InverseBooleanConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            if (value is bool b) return !b;
            return false;
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            if (value is bool b) return !b;
            return false;
        }
    }

    public class NullToBooleanConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            bool isNotNull = value != null;
            if (value is string s && string.IsNullOrWhiteSpace(s))
            {
                isNotNull = false;
            }

            if (parameter is string p)
            {
                if (p == "Visible")
                    return isNotNull ? Visibility.Visible : Visibility.Collapsed;
                if (p == "InverseVisible" || p == "Collapsed")
                    return isNotNull ? Visibility.Collapsed : Visibility.Visible;
                if (p == "Inverse")
                    return !isNotNull;
            }
            return isNotNull;
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            throw new NotImplementedException();
        }
    }

    public class StatusColorConverter : IValueConverter
    {
        private static readonly SolidColorBrush OnlineBrush = CreateFrozenBrush(85, 255, 85);
        private static readonly SolidColorBrush OfflineBrush = CreateFrozenBrush(255, 85, 85);
        private static readonly SolidColorBrush CheckingBrush = CreateFrozenBrush(255, 170, 0);
        private static readonly SolidColorBrush UpdatedBrush = CreateFrozenBrush(85, 170, 255);
        private static readonly SolidColorBrush DefaultBrush = CreateFrozenBrush(170, 170, 170);

        private static SolidColorBrush CreateFrozenBrush(byte r, byte g, byte b)
        {
            var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
            brush.Freeze();
            return brush;
        }

        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            string status = value as string ?? "";
            return status switch
            {
                "Online" => OnlineBrush,
                "Offline" => OfflineBrush,
                "Checking..." => CheckingBrush,
                "New" => UpdatedBrush,
                "Updated" => UpdatedBrush,
                _ => DefaultBrush
            };
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            throw new NotImplementedException();
        }
    }

    public class ListToStringConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            if (value is List<string> list)
            {
                return string.Join("; ", list);
            }
            return "";
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            if (value is string text)
            {
                // Разделяем строку по ; или , удаляем пробелы и пустые элементы
                return text.Split(new[] { ';', ',' }, StringSplitOptions.RemoveEmptyEntries)
                           .Select(s => s.Trim())
                           .Where(s => !string.IsNullOrEmpty(s))
                           .ToList();
            }
            return new List<string>();
        }
    }

    public class ActionToBlockVisConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            if (value is RuleAction action && action == RuleAction.Block)
                return Visibility.Visible;
            return Visibility.Collapsed;
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            throw new NotImplementedException();
        }
    }

    public class EqualityConverter : IMultiValueConverter
    {
        public object Convert(object[] values, Type targetType, object parameter, CultureInfo culture)
        {
            if (values.Length < 2) return false;
            if (values[0] == null && values[1] == null) return true;
            if (values[0] == null || values[1] == null) return false;

            // Check for direct object equality first
            if (values[0].Equals(values[1])) return true;

            // Fallback for strings or value types if needed, but avoid ToString on complex objects
            if (values[0] is string s1 && values[1] is string s2) return s1 == s2;

            return false;
        }

        public object[] ConvertBack(object value, Type[] targetTypes, object parameter, CultureInfo culture)
        {
            throw new NotImplementedException();
        }
    }

    public class ActionToProxyVisConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            if (value is RuleAction action && action == RuleAction.Proxy)
                return Visibility.Visible;
            return Visibility.Collapsed;
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            throw new NotImplementedException();
        }
    }

    public class StringEqualsConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            if (value == null || parameter == null) return false;
            return value.ToString().Equals(parameter.ToString(), StringComparison.OrdinalIgnoreCase);
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            return value is bool b && b ? parameter : Binding.DoNothing;
        }
    }

    public class LocalizedDisplayConverter : IValueConverter
    {
        private static readonly System.Resources.ResourceManager StringsRes =
            new("ProxyControl.Resources.Strings", typeof(LocalizedDisplayConverter).Assembly);
        private static readonly System.Collections.Concurrent.ConcurrentDictionary<(string Raw, string CultureName), string> Cache = new();

        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            if (value == null) return string.Empty;
            string raw = value.ToString() ?? string.Empty;
            if (string.IsNullOrWhiteSpace(raw)) return string.Empty;

            string uiCultureName = CultureInfo.CurrentUICulture.Name;
            return Cache.GetOrAdd((raw, uiCultureName), key =>
            {
                string keySuffix = key.Raw.Trim()
                    .Replace("...", string.Empty, StringComparison.Ordinal)
                    .Replace(" ", "_", StringComparison.Ordinal);

                string resourceKey = "Loc_Val_" + keySuffix;
                if (Application.Current?.TryFindResource(resourceKey) is string resStr && !string.IsNullOrEmpty(resStr))
                {
                    return resStr;
                }

                string? fallback = StringsRes.GetString(resourceKey, CultureInfo.CurrentUICulture);
                return string.IsNullOrEmpty(fallback) ? key.Raw : fallback;
            });
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            throw new NotSupportedException();
        }
    }
}