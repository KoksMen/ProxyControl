using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using System.Windows;
using ProxyControl.Models;
using ProxyControl.Updater;

namespace ProxyControl.Services
{
    public class GithubUpdateService
    {
        private const string RepoOwner = "KoksMen";
        private const string RepoName = "ProxyControl";
        private const int MaxRedirects = 5;

        private static readonly HashSet<string> AllowedDownloadHosts = new(StringComparer.OrdinalIgnoreCase)
        {
            "github.com",
            "api.github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com"
        };

        public static bool IsAllowedUpdateUrl(string url, out Uri? parsedUri)
        {
            parsedUri = null;
            if (string.IsNullOrWhiteSpace(url)) return false;
            if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri)) return false;
            if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) return false;
            if (!AllowedDownloadHosts.Contains(uri.Host)) return false;
            parsedUri = uri;
            return true;
        }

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
                                string downloadUrl = chosen.GetProperty("browser_download_url").GetString() ?? string.Empty;
                                if (!IsAllowedUpdateUrl(downloadUrl, out _))
                                {
                                    AppLoggerService.Instance.Warning("Updates", "Blocked untrusted update download URL.");
                                    if (!silent)
                                        OnMessage?.Invoke("Check for Updates", "Update package URL is not from an allowed HTTPS GitHub host.");
                                    return;
                                }

                                string? sha256Digest = chosen.TryGetProperty("digest", out var digestProp)
                                    ? digestProp.GetString()
                                    : null;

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
                                    Sha256 = sha256Digest,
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

        public async Task PerformUpdate(string url, long expectedSize, Action<string, string, int> onProgress, Action onCompleted, System.Threading.CancellationToken cancellationToken = default, string? expectedSha256 = null)
        {
            if (!IsAllowedUpdateUrl(url, out Uri? downloadUri) || downloadUri == null)
            {
                const string msg = "Update blocked: download URL must use HTTPS on an allowed GitHub host.";
                AppLoggerService.Instance.Warning("Updates", msg);
                OnMessage?.Invoke("Error", msg);
                return;
            }

            if (string.IsNullOrWhiteSpace(expectedSha256))
            {
                const string msg = "Update blocked: missing SHA-256 digest for integrity verification.";
                AppLoggerService.Instance.Warning("Updates", msg);
                OnMessage?.Invoke("Error", msg);
                return;
            }

            string? currentExe = Process.GetCurrentProcess().MainModule?.FileName;
            if (string.IsNullOrWhiteSpace(currentExe))
            {
                OnMessage?.Invoke("Error", "Unable to determine current executable path.");
                return;
            }

            string appDir = Path.GetDirectoryName(currentExe)!;
            bool isZip = downloadUri.AbsolutePath.EndsWith(".zip", StringComparison.OrdinalIgnoreCase);
            string tempFile = Path.Combine(Path.GetTempPath(), $"pcn_update_{Guid.NewGuid():N}{(isZip ? ".zip" : ".exe")}");
            string stageDir = Path.Combine(Path.GetTempPath(), $"pcn_update_stage_{Guid.NewGuid():N}");
            string backupDir = Path.Combine(Path.GetTempPath(), $"pcn_update_backup_{DateTimeOffset.UtcNow:yyyyMMdd_HHmmss_fff}");

            try
            {
                using (var handler = new HttpClientHandler { AllowAutoRedirect = false })
                using (var client = new HttpClient(handler))
                {
                    client.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("ProxyControl", ProxyControl.Contracts.AppVersionInfo.GetAssemblyVersion(typeof(GithubUpdateService).Assembly)));

                    // Шаг 1: Скачивание
                    onProgress?.Invoke("Step 1/3: Initializing download...", "Connecting...", 0);

                    HttpResponseMessage? response = null;
                    try
                    {
                        Uri currentUri = downloadUri;
                        for (int redirectCount = 0; ; redirectCount++)
                        {
                            response = await client.GetAsync(currentUri, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
                            int statusCode = (int)response.StatusCode;
                            if (statusCode is 301 or 302 or 303 or 307 or 308)
                            {
                                if (redirectCount >= MaxRedirects)
                                {
                                    throw new InvalidOperationException($"Update download exceeded maximum redirect limit ({MaxRedirects}).");
                                }

                                Uri? location = response.Headers.Location;
                                if (location == null)
                                {
                                    throw new InvalidOperationException("Update redirect response is missing a Location header.");
                                }

                                Uri nextUri = location.IsAbsoluteUri ? location : new Uri(currentUri, location);
                                if (!IsAllowedUpdateUrl(nextUri.ToString(), out Uri? allowedNextUri) || allowedNextUri == null)
                                {
                                    throw new InvalidOperationException("Update redirect target is not an allowed HTTPS GitHub host.");
                                }

                                response.Dispose();
                                response = null;
                                currentUri = allowedNextUri;
                                continue;
                            }

                            break;
                        }

                        if (response.RequestMessage?.RequestUri != null && !IsAllowedUpdateUrl(response.RequestMessage.RequestUri.ToString(), out _))
                        {
                            throw new InvalidOperationException("Update redirect target is not an allowed HTTPS GitHub host.");
                        }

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

                                    double progressPercent = Math.Clamp((double)totalRead / totalBytes * 100, 0, 100);

                                    double elapsedSeconds = stopwatch.Elapsed.TotalSeconds;
                                    double speedBytesPerSec = elapsedSeconds > 0 ? totalRead / elapsedSeconds : 0;
                                    string speedStr = FormatSpeed(speedBytesPerSec);

                                    string downloadedMb = (totalRead / 1024d / 1024d).ToString("F1");
                                    string totalMb = (totalBytes / 1024d / 1024d).ToString("F1");

                                    string details = $"{downloadedMb} MB / {totalMb} MB  •  {speedStr}";
                                    onProgress?.Invoke("Step 1/3: Downloading update...", details, (int)progressPercent);
                                }
                            }
                        }
                    }
                    finally
                    {
                        response?.Dispose();
                    }
                }

                // Шаг 2: Реальная проверка SHA-256 и безопасная распаковка через один locked handle (защита от TOCTOU и Zip Slip)
                onProgress?.Invoke("Step 2/3: Verifying package...", "Checking SHA-256 integrity...", 100);
                using (var lockedStream = new FileStream(tempFile, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    if (!SafeUpdateManager.VerifyStreamSha256(lockedStream, expectedSha256))
                    {
                        throw new InvalidOperationException("SHA-256 verification failed; update aborted.");
                    }

                    if (isZip)
                    {
                        onProgress?.Invoke("Step 2/3: Preparing installation...", "Extracting package safely...", 100);
                        SafeUpdateManager.ExtractZipSafely(lockedStream, stageDir);
                    }
                }

                // Проверка Authenticode-подписи перед заменой исполняемого файла
                string exeName = Path.GetFileName(currentExe);
                string binaryToVerify = tempFile;
                if (isZip)
                {
                    binaryToVerify = Path.Combine(stageDir, exeName);
                    if (!File.Exists(binaryToVerify))
                    {
                        string[] matches = Directory.GetFiles(stageDir, exeName, SearchOption.AllDirectories);
                        if (matches.Length > 0)
                        {
                            binaryToVerify = matches[0];
                        }
                    }
                }

                if (!SafeUpdateManager.HasValidAuthenticodeSignature(binaryToVerify, currentExe, out string? sigFailure))
                {
                    string detail = string.IsNullOrWhiteSpace(sigFailure) ? string.Empty : $" ({sigFailure})";
                    throw new InvalidOperationException($"Authenticode signature verification failed{detail}; update aborted.");
                }

                // Шаг 3: Безопасный запуск PowerShell-апдейтера с backup/rollback (без .bat command injection)
                onProgress?.Invoke("Step 3/3: Finalizing...", "Restarting application...", 100);

                string psScript = BuildSafeUpdatePowerShellScript(
                    isZip: isZip,
                    tempFile: tempFile,
                    stageDir: stageDir,
                    appDir: appDir,
                    backupDir: backupDir,
                    currentExe: currentExe,
                    parentPid: Environment.ProcessId);

                string encodedScript = Convert.ToBase64String(Encoding.Unicode.GetBytes(psScript));
                var startInfo = new ProcessStartInfo("powershell.exe")
                {
                    CreateNoWindow = true,
                    UseShellExecute = false,
                    WindowStyle = ProcessWindowStyle.Hidden
                };
                startInfo.ArgumentList.Add("-NoProfile");
                startInfo.ArgumentList.Add("-NonInteractive");
                startInfo.ArgumentList.Add("-ExecutionPolicy");
                startInfo.ArgumentList.Add("Bypass");
                startInfo.ArgumentList.Add("-EncodedCommand");
                startInfo.ArgumentList.Add(encodedScript);

                onCompleted?.Invoke();

                MainWindow.AllowClose = true;
                Process.Start(startInfo);
                Application.Current.Shutdown();
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                CleanupTempUpdateArtifacts(tempFile, stageDir);
                AppLoggerService.Instance.Debug("Updates", "Update installation cancelled.");
            }
            catch (Exception ex)
            {
                CleanupTempUpdateArtifacts(tempFile, stageDir);
                string safeMsg = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.Message);
                AppLoggerService.Instance.Warning("Updates", $"Update process failed: {safeMsg}");
                OnMessage?.Invoke("Error", $"Update process failed: {safeMsg}");
            }
        }

        private static string EscapePowerShellSingleQuoted(string value) =>
            "'" + (value ?? string.Empty).Replace("'", "''") + "'";

        private static string BuildSafeUpdatePowerShellScript(
            bool isZip,
            string tempFile,
            string stageDir,
            string appDir,
            string backupDir,
            string currentExe,
            int parentPid)
        {
            string qTemp = EscapePowerShellSingleQuoted(tempFile);
            string qStage = EscapePowerShellSingleQuoted(stageDir);
            string qApp = EscapePowerShellSingleQuoted(appDir);
            string qBackup = EscapePowerShellSingleQuoted(backupDir);
            string qExe = EscapePowerShellSingleQuoted(currentExe);

            var sb = new StringBuilder();
            sb.AppendLine("$ErrorActionPreference = 'Stop'");
            sb.AppendLine($"$tempFile = {qTemp}");
            sb.AppendLine($"$stageDir = {qStage}");
            sb.AppendLine($"$appDir = {qApp}");
            sb.AppendLine($"$backupDir = {qBackup}");
            sb.AppendLine($"$currentExe = {qExe}");
            sb.AppendLine($"$parentPid = {parentPid}");
            sb.AppendLine("try { Wait-Process -Id $parentPid -Timeout 30 -ErrorAction SilentlyContinue } catch {}");
            sb.AppendLine("Start-Sleep -Milliseconds 500");
            sb.AppendLine("$svc = Get-Service -Name 'ProxyControl.Firewall.Service' -ErrorAction SilentlyContinue");
            sb.AppendLine("if ($svc -and $svc.Status -ne 'Stopped') { try { Stop-Service -Name 'ProxyControl.Firewall.Service' -Force -ErrorAction SilentlyContinue; $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20)) } catch {} }");
            sb.AppendLine("try {");
            if (isZip)
            {
                sb.AppendLine("  New-Item -ItemType Directory -Path $backupDir -Force | Out-Null");
                sb.AppendLine("  Copy-Item -Path (Join-Path $appDir '*') -Destination $backupDir -Recurse -Force -ErrorAction Stop");
                sb.AppendLine("  Copy-Item -Path (Join-Path $stageDir '*') -Destination $appDir -Recurse -Force -ErrorAction Stop");
            }
            else
            {
                sb.AppendLine("  New-Item -ItemType Directory -Path $backupDir -Force | Out-Null");
                sb.AppendLine("  Copy-Item -LiteralPath $currentExe -Destination (Join-Path $backupDir (Split-Path $currentExe -Leaf)) -Force -ErrorAction Stop");
                sb.AppendLine("  Copy-Item -LiteralPath $tempFile -Destination $currentExe -Force -ErrorAction Stop");
            }
            sb.AppendLine("} catch {");
            sb.AppendLine("  if (Test-Path -LiteralPath $backupDir) {");
            if (isZip)
            {
                sb.AppendLine("    Copy-Item -Path (Join-Path $backupDir '*') -Destination $appDir -Recurse -Force -ErrorAction SilentlyContinue");
            }
            else
            {
                sb.AppendLine("    $bakExe = Join-Path $backupDir (Split-Path $currentExe -Leaf)");
                sb.AppendLine("    if (Test-Path -LiteralPath $bakExe) { Copy-Item -LiteralPath $bakExe -Destination $currentExe -Force -ErrorAction SilentlyContinue }");
            }
            sb.AppendLine("  }");
            sb.AppendLine("  throw");
            sb.AppendLine("} finally {");
            sb.AppendLine("  if ($svc) { try { Start-Service -Name 'ProxyControl.Firewall.Service' -ErrorAction SilentlyContinue } catch {} }");
            sb.AppendLine("  if (Test-Path -LiteralPath $stageDir) { Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue }");
            sb.AppendLine("  if (Test-Path -LiteralPath $tempFile) { Remove-Item -LiteralPath $tempFile -Force -ErrorAction SilentlyContinue }");
            sb.AppendLine("  Start-Process -FilePath $currentExe | Out-Null");
            sb.AppendLine("}");
            return sb.ToString();
        }

        private static void CleanupTempUpdateArtifacts(string tempFile, string stageDir)
        {
            try { if (File.Exists(tempFile)) File.Delete(tempFile); } catch { }
            try { if (Directory.Exists(stageDir)) Directory.Delete(stageDir, recursive: true); } catch { }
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
