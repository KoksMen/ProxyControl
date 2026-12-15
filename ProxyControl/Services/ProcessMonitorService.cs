using ProxyControl.Domain;

namespace ProxyControl.Services;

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
        ProcessIdentityResult result = ResolveProcessIdentityDetailed(pid);
        return (result.Name, result.FullPath);
    }

    public ProcessIdentityResult ResolveProcessIdentityDetailed(int pid, bool allowOpenProcessHandle = true)
    {
        ProcessIdentityResult result = NativeProcessIdentityResolver.ResolveByPid(pid, allowOpenProcessHandle);
        if (result.FailureReason != null)
        {
            AppLoggerService.Instance.Debug("ProcessMonitor", $"Failed to resolve identity for PID {pid}: {result.FailureReason}");
        }
        return result;
    }
}
