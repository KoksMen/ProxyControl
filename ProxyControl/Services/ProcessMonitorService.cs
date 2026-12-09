using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using ProxyControl.Domain;

namespace ProxyControl.Services
{
    public class ProcessMonitorService
    {
        public void Start()
        {
            // Process identity is resolved for the current PID on demand. Keeping a
            // PID keyed cache is unsafe because Windows reuses PIDs, particularly
            // with short-lived and packaged/Metro application processes.
        }

        public void Stop()
        {
        }

        public string GetProcessName(int pid) => GetProcessIdentity(pid).Name;

        public string GetProcessPath(int pid) => GetProcessIdentity(pid).FullPath;

        public (string Name, string FullPath) GetProcessIdentity(int pid)
        {
            if (pid <= 0) return ("Unknown", string.Empty);

            try
            {
                return ResolveProcessIdentity(pid);
            }
            catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or ArgumentException or NotSupportedException)
            {
                AppLoggerService.Instance.Debug("ProcessMonitor", $"Failed to resolve identity for PID {pid}: {ex.Message}");
                return ("Unknown", string.Empty);
            }
        }

        private static (string Name, string FullPath) ResolveProcessIdentity(int pid)
        {
            // 1. Try Native method (fast, low overhead, works with PROCESS_QUERY_LIMITED_INFORMATION)
            string fullPath = GetProcessPathNative(pid);
            if (!string.IsNullOrEmpty(fullPath))
            {
                string fileName = Path.GetFileName(fullPath);
                return (string.IsNullOrEmpty(fileName) ? "Unknown" : fileName, fullPath);
            }

            // 2. Fallback to .NET Process API when native query fails
            try
            {
                using var p = Process.GetProcessById(pid);
                string fallbackName = string.IsNullOrWhiteSpace(p.ProcessName)
                    ? "Unknown"
                    : (p.ProcessName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                        ? p.ProcessName
                        : p.ProcessName + ".exe");

                string modulePath = string.Empty;
                try
                {
                    string? rawModulePath = p.MainModule?.FileName;
                    if (!string.IsNullOrWhiteSpace(rawModulePath))
                    {
                        modulePath = AppPathMatcher.NormalizeFullPath(rawModulePath);
                        string moduleFileName = Path.GetFileName(modulePath);
                        if (!string.IsNullOrEmpty(moduleFileName))
                        {
                            fallbackName = moduleFileName;
                        }
                    }
                }
                catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or NotSupportedException)
                {
                    AppLoggerService.Instance.Debug("ProcessMonitor", $"MainModule unavailable for PID {pid}: {ex.Message}");
                }

                return (fallbackName, modulePath);
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception)
            {
                AppLoggerService.Instance.Debug("ProcessMonitor", $"Process lookup failed for PID {pid}: {ex.Message}");
                return ("Unknown", string.Empty);
            }
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern SafeProcessHandle OpenProcess(uint processAccess, bool bInheritHandle, int processId);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool QueryFullProcessImageName(SafeProcessHandle hProcess, int dwFlags, StringBuilder lpExeName, ref int lpdwSize);

        private static string GetProcessPathNative(int pid)
        {
            // PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            using SafeProcessHandle hProcess = OpenProcess(0x1000, false, pid);
            if (hProcess.IsInvalid) return string.Empty;

            int cap = 1024;
            var sb = new StringBuilder(cap);
            int size = cap;
            if (QueryFullProcessImageName(hProcess, 0, sb, ref size) && size > 0)
            {
                return AppPathMatcher.NormalizeFullPath(sb.ToString(0, size));
            }

            return string.Empty;
        }
    }
}
