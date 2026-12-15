using System.ComponentModel;
using System.Diagnostics;

namespace ProxyControl.Domain;

/// <summary>
/// Shared helper for resolving a running process's full executable path by image name.
/// </summary>
public static class ProcessExecutableLocator
{
    public static string? TryFindRunningExecutablePath(string? processNameOrFile, Action<string>? onError = null)
    {
        if (string.IsNullOrWhiteSpace(processNameOrFile))
            return null;

        string baseName = Path.GetFileNameWithoutExtension(processNameOrFile.Trim());
        if (string.IsNullOrWhiteSpace(baseName))
            return null;

        try
        {
            foreach (Process proc in Process.GetProcessesByName(baseName))
            {
                try
                {
                    string? fileName = proc.MainModule?.FileName;
                    if (!string.IsNullOrWhiteSpace(fileName) && Path.IsPathRooted(fileName))
                        return fileName;

                    ProcessIdentityResult fallback = NativeProcessIdentityResolver.ResolveByPid(proc.Id);
                    if (!string.IsNullOrWhiteSpace(fallback.FullPath) && Path.IsPathRooted(fallback.FullPath))
                        return fallback.FullPath;
                }
                catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or UnauthorizedAccessException or NotSupportedException)
                {
                    ProcessIdentityResult fallback = NativeProcessIdentityResolver.ResolveByPid(proc.Id);
                    if (!string.IsNullOrWhiteSpace(fallback.FullPath) && Path.IsPathRooted(fallback.FullPath))
                        return fallback.FullPath;

                    onError?.Invoke($"MainModule skipped for '{baseName}': {ex.Message}");
                }
                finally
                {
                    proc.Dispose();
                }
            }
        }
        catch (Exception ex)
        {
            onError?.Invoke($"Process lookup failed for '{baseName}': {ex.Message}");
        }

        return null;
    }
}
