using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using ProxyControl.Diagnostics;
using ProxyControl.Models;

namespace ProxyControl.Services;

internal interface IProcessCatalogService
{
    Task<IReadOnlyList<ActiveProcessInfo>> GetActiveProcessesAsync(CancellationToken cancellationToken = default);
    string? ResolveProcessPath(string? processName, string? processPath);
}

internal sealed class DefaultProcessCatalogService : IProcessCatalogService
{
    public Task<IReadOnlyList<ActiveProcessInfo>> GetActiveProcessesAsync(CancellationToken cancellationToken = default)
    {
        return Task.Run<IReadOnlyList<ActiveProcessInfo>>(() =>
        {
            var result = new Dictionary<string, ActiveProcessInfo>(StringComparer.OrdinalIgnoreCase);
            foreach (Process process in Process.GetProcesses())
            {
                try
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    string name = process.ProcessName + ".exe";
                    string path = string.Empty;
                    try
                    {
                        path = process.MainModule?.FileName ?? string.Empty;
                    }
                    catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or UnauthorizedAccessException)
                    {
                        AppLoggerService.Instance.Debug("Processes", SecretSanitizer.Sanitize($"Process module skipped for '{name}': {ex.Message}"));
                    }

                    string key = name + "|" + path;
                    if (!result.ContainsKey(key))
                    {
                        result[key] = new ActiveProcessInfo { ProcessName = name, FilePath = path };
                    }
                }
                catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
                {
                    AppLoggerService.Instance.Debug("Processes", SecretSanitizer.Sanitize($"Process enumeration skipped exited process: {ex.Message}"));
                }
                finally
                {
                    process.Dispose();
                }
            }

            return result.Values
                .OrderBy(p => p.ProcessName, StringComparer.OrdinalIgnoreCase)
                .ThenBy(p => p.FilePath, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }, cancellationToken);
    }

    public string? ResolveProcessPath(string? processName, string? processPath) =>
        ResolveExecutablePath(processName, processPath);

    internal static string? ResolveExecutablePath(string? processName, string? processPath)
    {
        if (!string.IsNullOrWhiteSpace(processPath) && Path.IsPathRooted(processPath))
            return processPath.Trim();

        if (string.IsNullOrWhiteSpace(processName))
            return null;

        var trimmed = processName.Trim();
        if (Path.IsPathRooted(trimmed))
            return trimmed;

        try
        {
            var baseName = Path.GetFileNameWithoutExtension(trimmed);
            if (!string.IsNullOrWhiteSpace(baseName))
            {
                foreach (Process proc in Process.GetProcessesByName(baseName))
                {
                    try
                    {
                        var path = proc.MainModule?.FileName;
                        if (!string.IsNullOrWhiteSpace(path))
                            return path;
                    }
                    catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or UnauthorizedAccessException)
                    {
                        AppLoggerService.Instance.Debug("Processes", SecretSanitizer.Sanitize($"Process path lookup skipped for '{baseName}': {ex.Message}"));
                    }
                    finally
                    {
                        proc.Dispose();
                    }
                }
            }
        }
        catch (Exception ex)
        {
            AppLoggerService.Instance.Debug("Processes", SecretSanitizer.Sanitize($"Process enumeration failed for '{trimmed}': {ex.Message}"));
        }

        return null;
    }
}
