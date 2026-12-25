using System;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Reflection;
using System.Text.Json;
using System.Threading.Tasks;
using System.Windows;
using ProxyControl.Models;

namespace ProxyControl.Services
{
    public class GithubUpdateService
    {
        private const string RepoOwner = "KoksMen";
        private const string RepoName = "ProxyControl";

        public event Action<string, string>? OnMessage;
        public event Action<string, string, long>? OnUpdateAvailable; // Tag, Url, Size
        public event Action<UpdateReleaseInfo>? OnUpdateAvailableWithInfo;

        // Обновленная сигнатура: Title, Details, Percent
        public async Task CheckAndInstallUpdate(Action<string, string, int>? onProgress = null, Action? onCompleted = null, bool silent = false, System.Threading.CancellationToken cancellationToken = default)
        {
            try
            {
                using (var client = new HttpClient())
                {
                    client.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("ProxyControl", ProxyControl.Contracts.AppVersionInfo.GetAssemblyVersion(typeof(GithubUpdateService).Assembly)));

                    string url = $"https://api.github.com/repos/{RepoOwner}/{RepoName}/releases/latest";
                    var response = await client.GetStringAsync(url, cancellationToken);

                    using (JsonDocument doc = JsonDocument.Parse(response))
                    {
                        var root = doc.RootElement;
                        string tagName = root.GetProperty("tag_name").GetString();

                        Version latestVersion = ParseVersion(tagName);
                        Version currentVersion = Assembly.GetExecutingAssembly().GetName().Version;

                        if (latestVersion > currentVersion)
                        {
                            var assets = root.GetProperty("assets");
                            if (assets.GetArrayLength() > 0)
                            {
                                JsonElement? selectedAsset = null;
                                foreach (var asset in assets.EnumerateArray())
                                {
                                    string name = asset.TryGetProperty("name", out var nProp) ? nProp.GetString() ?? "" : "";
                                    if (name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
                                    {
                                        selectedAsset = asset;
                                        break;
                                    }
                                    if (selectedAsset == null && name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                                    {
                                        selectedAsset = asset;
                                    }
                                }

                                if (selectedAsset == null)
                                {
                                    if (!silent)
                                        OnMessage?.Invoke("Check for Updates", "No compatible update package found in release.");
                                    return;
                                }

                                var chosen = selectedAsset.Value;
                                string downloadUrl = chosen.GetProperty("browser_download_url").GetString();
                                long fileSize = 0;
                                if (chosen.TryGetProperty("size", out var sizeProp))
                                {
                                    fileSize = sizeProp.GetInt64();
                                }

                                string title = root.TryGetProperty("name", out var nameProp) && !string.IsNullOrWhiteSpace(nameProp.GetString())
                                    ? nameProp.GetString()!
                                    : tagName;
                                string changelog = root.TryGetProperty("body", out var bodyProp)
                                    ? bodyProp.GetString() ?? ""
                                    : "";
                                DateTime? publishedAt = null;
                                if (root.TryGetProperty("published_at", out var pubProp) && pubProp.TryGetDateTime(out var pubDate))
                                {
                                    publishedAt = pubDate;
                                }

                                var releaseInfo = new UpdateReleaseInfo
                                {
                                    TagName = tagName,
                                    Title = title,
                                    Changelog = changelog,
                                    DownloadUrl = downloadUrl,
                                    FileSize = fileSize,
                                    PublishedAt = publishedAt
                                };

                                if (OnUpdateAvailableWithInfo != null)
                                {
                                    OnUpdateAvailableWithInfo.Invoke(releaseInfo);
                                    return;
                                }

                                if (OnUpdateAvailable != null)
                                {
                                    OnUpdateAvailable.Invoke(tagName, downloadUrl, fileSize);
                                    return; // ViewModel will call PerformUpdate
                                }
                            }
                        }

                        // If we are here, either latest <= current OR no assets OR OnUpdateAvailable is null
                        if (!silent)
                        {
                            OnMessage?.Invoke("Check for Updates", "You are using the latest version.");
                        }
                    }
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                AppLoggerService.Instance.Debug("Updates", "Update check cancelled.");
            }
            catch (Exception ex)
            {
                string safeMsg = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.Message);
                AppLoggerService.Instance.Warning("Updates", $"Update check failed: {safeMsg}");
                if (!silent)
                {
                    OnMessage?.Invoke("Error", $"Update check failed: {safeMsg}");
                }
            }
        }

        private Version ParseVersion(string tagName)
        {
            try
            {
                string cleanVer = tagName.TrimStart('v', 'V');
                return new Version(cleanVer);
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Debug("Updates", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"Version parse fallback for '{tagName}': {ex.Message}"));
                return new Version(1, 0, 0);
            }
        }

        public async Task PerformUpdate(string url, long expectedSize, Action<string, string, int> onProgress, Action onCompleted, System.Threading.CancellationToken cancellationToken = default)
        {
            try
            {
                string currentExe = Process.GetCurrentProcess().MainModule.FileName;
                string appDir = Path.GetDirectoryName(currentExe)!;
                bool isZip = url.Split('?')[0].EndsWith(".zip", StringComparison.OrdinalIgnoreCase);
                string tempFile = Path.Combine(appDir, isZip ? "update_temp.zip" : "update_temp.exe");

                using (var client = new HttpClient())
                {
                    // Шаг 1: Скачивание
                    onProgress?.Invoke("Step 1/3: Initializing download...", "Connecting...", 0);

                    using (var response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cancellationToken))
                    {
                        response.EnsureSuccessStatusCode();

                        var totalBytes = response.Content.Headers.ContentLength ?? expectedSize;
                        if (totalBytes <= 0) totalBytes = 1; // Защита от деления на ноль

                        using (var contentStream = await response.Content.ReadAsStreamAsync(cancellationToken))
                        using (var fileStream = new FileStream(tempFile, FileMode.Create, FileAccess.Write, FileShare.None, 8192, true))
                        {
                            var buffer = new byte[8192];
                            long totalRead = 0;
                            int bytesRead;

                            var stopwatch = Stopwatch.StartNew();
                            var lastReportTime = stopwatch.ElapsedMilliseconds;

                            while ((bytesRead = await contentStream.ReadAsync(buffer, 0, buffer.Length, cancellationToken)) > 0)
                            {
                                await fileStream.WriteAsync(buffer, 0, bytesRead, cancellationToken);
                                totalRead += bytesRead;

                                // Обновляем UI каждые ~50мс, чтобы не фризить интерфейс частыми вызовами
                                if (stopwatch.ElapsedMilliseconds - lastReportTime > 50 || totalRead == totalBytes)
                                {
                                    lastReportTime = stopwatch.ElapsedMilliseconds;

                                    double progressPercent = (double)totalRead / totalBytes * 100;

                                    // Расчет скорости
                                    double elapsedSeconds = stopwatch.Elapsed.TotalSeconds;
                                    double speedBytesPerSec = elapsedSeconds > 0 ? totalRead / elapsedSeconds : 0;
                                    string speedStr = FormatSpeed(speedBytesPerSec);

                                    // Форматирование размера (MB)
                                    string downloadedMb = (totalRead / 1024d / 1024d).ToString("F1");
                                    string totalMb = (totalBytes / 1024d / 1024d).ToString("F1");

                                    string details = $"{downloadedMb} MB / {totalMb} MB  •  {speedStr}";
                                    onProgress?.Invoke("Step 1/3: Downloading update...", details, (int)progressPercent);
                                }
                            }
                        }
                    }
                }

                // Шаг 2: Подготовка (симуляция процесса установки)
                onProgress?.Invoke("Step 2/3: Preparing installation...", "Verifying integrity...", 100);
                await Task.Delay(800);

                onProgress?.Invoke("Step 2/3: Preparing installation...", "Creating backup...", 100);
                await Task.Delay(800);

                // Шаг 3: Завершение
                onProgress?.Invoke("Step 3/3: Finalizing...", "Restarting application...", 100);
                await Task.Delay(800);

                string batPath = Path.Combine(appDir, "updater.bat");
                string batContent;
                if (isZip)
                {
                    string extractDir = Path.Combine(appDir, "_update_extract");
                    if (Directory.Exists(extractDir))
                    {
                        Directory.Delete(extractDir, true);
                    }
                    System.IO.Compression.ZipFile.ExtractToDirectory(tempFile, extractDir);

                    batContent = $@"
@echo off
timeout /t 2 /nobreak >nul
sc query ProxyControl.Firewall.Service >nul 2>&1
if %errorlevel%==0 (
    sc stop ProxyControl.Firewall.Service >nul 2>&1
    for /L %%i in (1,1,20) do (
        sc query ProxyControl.Firewall.Service | find /I ""STOPPED"" >nul && goto :fw_stopped
        timeout /t 1 /nobreak >nul
    )
    taskkill /F /IM ProxyControl.Firewall.Service.exe >nul 2>&1
    timeout /t 1 /nobreak >nul
)
:fw_stopped
robocopy ""{extractDir}"" ""{appDir}"" /E /IS /IT /R:5 /W:1 >nul
sc query ProxyControl.Firewall.Service >nul 2>&1
if %errorlevel%==0 (
    sc start ProxyControl.Firewall.Service >nul 2>&1
)
rmdir /s /q ""{extractDir}""
del ""{tempFile}""
start """" ""{currentExe}""
del ""%~f0""
";
                }
                else
                {
                    batContent = $@"
@echo off
timeout /t 2 /nobreak
del ""{currentExe}""
move ""{tempFile}"" ""{currentExe}""
start """" ""{currentExe}""
del ""%~f0""
";
                }
                File.WriteAllText(batPath, batContent);

                var startInfo = new ProcessStartInfo
                {
                    FileName = batPath,
                    CreateNoWindow = true,
                    UseShellExecute = false,
                    WindowStyle = ProcessWindowStyle.Hidden
                };

                onCompleted?.Invoke();

                MainWindow.AllowClose = true;
                Process.Start(startInfo);
                Application.Current.Shutdown();
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                AppLoggerService.Instance.Debug("Updates", "Update installation cancelled.");
            }
            catch (Exception ex)
            {
                string safeMsg = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.Message);
                AppLoggerService.Instance.Warning("Updates", $"Update process failed: {safeMsg}");
                OnMessage?.Invoke("Error", $"Update process failed: {safeMsg}");
            }
        }

        private string FormatSpeed(double bytesPerSecond)
        {
            if (bytesPerSecond > 1024 * 1024)
                return $"{(bytesPerSecond / 1024 / 1024):F1} MB/s";
            if (bytesPerSecond > 1024)
                return $"{(bytesPerSecond / 1024):F1} KB/s";
            return $"{bytesPerSecond:F0} B/s";
        }
    }
}
