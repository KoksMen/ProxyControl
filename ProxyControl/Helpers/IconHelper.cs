using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace ProxyControl.Helpers
{
    public static class IconHelper
    {
        private const int MaxIconCacheEntries = 512;
        private const int MaxFailedLookupEntries = 1024;
        // Кэш иконок (null sentinel caches failed lookups to avoid repeated filesystem/process probes)
        private static readonly ConcurrentDictionary<string, ImageSource> _iconCache = new ConcurrentDictionary<string, ImageSource>(StringComparer.OrdinalIgnoreCase);
        private static readonly ConcurrentDictionary<string, DateTimeOffset> _failedLookups = new ConcurrentDictionary<string, DateTimeOffset>(StringComparer.OrdinalIgnoreCase);

        private static bool IsLookupCoolingDown(string key) =>
            _failedLookups.TryGetValue(key, out DateTimeOffset until) && DateTimeOffset.UtcNow < until;

        private static void RecordFailedLookup(string key)
        {
            if (_failedLookups.Count >= MaxFailedLookupEntries)
            {
                DateTimeOffset now = DateTimeOffset.UtcNow;
                foreach (var kv in _failedLookups)
                {
                    if (kv.Value <= now) _failedLookups.TryRemove(kv.Key, out _);
                }
                if (_failedLookups.Count >= MaxFailedLookupEntries)
                {
                    _failedLookups.Clear();
                }
            }
            _failedLookups[key] = DateTimeOffset.UtcNow.AddSeconds(30);
        }

        public static bool TryGetCachedIcon(string key, out ImageSource? icon)
        {
            if (string.IsNullOrWhiteSpace(key))
            {
                icon = null;
                return false;
            }
            return _iconCache.TryGetValue(key, out icon);
        }

        public static ImageSource? GetIconByProcessName(string processName)
        {
            if (string.IsNullOrEmpty(processName)) return null;
            if (processName.Equals("unknown", StringComparison.OrdinalIgnoreCase) || processName == "*") return null;

            if (_iconCache.TryGetValue(processName, out var cached)) return cached;
            if (Path.IsPathRooted(processName)) return GetIconByPath(processName, processName);
            if (IsLookupCoolingDown("proc:" + processName)) return null;

            Process[]? processes = null;
            try
            {
                processes = Process.GetProcessesByName(Path.GetFileNameWithoutExtension(processName));
                if (processes.Length > 0)
                {
                    try
                    {
                        var path = processes[0].MainModule?.FileName;
                        if (!string.IsNullOrEmpty(path))
                        {
                            return GetIconByPath(path, processName);
                        }
                    }
                    catch (Exception ex) { System.Diagnostics.Trace.WriteLine($"[IconHelper] MainModule skipped for '{processName}': {ex.Message}"); }
                }
            }
            catch (Exception ex) { System.Diagnostics.Trace.WriteLine($"[IconHelper] Process icon lookup skipped for '{processName}': {ex.Message}"); }
            finally
            {
                if (processes != null)
                {
                    foreach (var p in processes)
                    {
                        p.Dispose();
                    }
                }
            }

            RecordFailedLookup("proc:" + processName);
            return null;
        }

        public static ImageSource? GetIconByPath(string path, string? cacheKey = null)
        {
            if (string.IsNullOrWhiteSpace(path)) return null;
            string key = cacheKey ?? path;
            if (_iconCache.TryGetValue(key, out var cached)) return cached;
            if (IsLookupCoolingDown("path:" + path)) return null;

            try
            {
                if (!File.Exists(path))
                {
                    RecordFailedLookup("path:" + path);
                    return null;
                }

                using (var icon = System.Drawing.Icon.ExtractAssociatedIcon(path))
                {
                    if (icon == null)
                    {
                        RecordFailedLookup("path:" + path);
                        return null;
                    }

                    var imageSource = Imaging.CreateBitmapSourceFromHIcon(
                        icon.Handle,
                        Int32Rect.Empty,
                        BitmapSizeOptions.FromEmptyOptions());

                    imageSource.Freeze();
                    if (_iconCache.Count >= MaxIconCacheEntries)
                    {
                        _iconCache.Clear();
                    }
                    _iconCache.TryAdd(key, imageSource);
                    return imageSource;
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Trace.WriteLine($"[IconHelper] Icon extraction skipped for '{path}': {ex.Message}");
                RecordFailedLookup("path:" + path);
                return null;
            }
        }

        // Конвертация в Base64 для сохранения
        public static string? ImageSourceToBase64(ImageSource source)
        {
            if (source is BitmapSource bitmapSource)
            {
                try
                {
                    PngBitmapEncoder encoder = new PngBitmapEncoder();
                    encoder.Frames.Add(BitmapFrame.Create(bitmapSource));
                    using (MemoryStream ms = new MemoryStream())
                    {
                        encoder.Save(ms);
                        return Convert.ToBase64String(ms.ToArray());
                    }
                }
                catch (Exception ex) { System.Diagnostics.Trace.WriteLine($"[IconHelper] ImageSource encoding failed: {ex.Message}"); }
            }
            return null;
        }

        // Восстановление из Base64
        public static ImageSource? Base64ToImageSource(string base64)
        {
            if (string.IsNullOrEmpty(base64)) return null;
            try
            {
                byte[] bytes = Convert.FromBase64String(base64);
                using (MemoryStream ms = new MemoryStream(bytes))
                {
                    var image = new BitmapImage();
                    image.BeginInit();
                    image.CacheOption = BitmapCacheOption.OnLoad; // Важно загрузить в память
                    image.StreamSource = ms;
                    image.EndInit();
                    image.Freeze(); // Заморозить для использования в UI
                    return image;
                }
            }
            catch
            {
                return null;
            }
        }
    }
}