using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;

namespace ProxyControl.Cores;

public sealed record CliConfigValidationResult(
    bool IsValid,
    int ExitCode,
    string SanitizedOutput);

public sealed class CoreProcessManager : IDisposable
{
    private readonly InMemoryDiagnosticSink _diagnostics;
    private readonly SafeJobHandle? _jobHandle;
    private Process? _activeProcess;
    private bool _disposed;

    public CoreProcessManager(InMemoryDiagnosticSink diagnostics)
    {
        _diagnostics = diagnostics ?? throw new ArgumentNullException(nameof(diagnostics));
        _jobHandle = CreateKillOnCloseJob();
    }

    public bool IsRunning => _activeProcess is { HasExited: false };

    public async Task<CliConfigValidationResult> ValidateConfigViaCliAsync(
        CoreEngineKind core,
        string executablePath,
        string configJson,
        string correlationId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(configJson);

        if (!File.Exists(executablePath))
        {
            return new(false, -1, $"Core executable not found: '{executablePath}'.");
        }

        string tempFile = Path.Combine(Path.GetTempPath(), $"pcn-validate-{Guid.NewGuid():N}.json");
        try
        {
            await File.WriteAllTextAsync(tempFile, configJson, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), cancellationToken).ConfigureAwait(false);

            var psi = new ProcessStartInfo
            {
                FileName = executablePath,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };

            if (core == CoreEngineKind.Xray)
            {
                psi.ArgumentList.Add("run");
                psi.ArgumentList.Add("-test");
                psi.ArgumentList.Add("-c");
                psi.ArgumentList.Add(tempFile);
            }
            else
            {
                psi.ArgumentList.Add("check");
                psi.ArgumentList.Add("-c");
                psi.ArgumentList.Add(tempFile);
            }

            using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start core validation process.");
            Task<string> stdoutTask = proc.StandardOutput.ReadToEndAsync(cancellationToken);
            Task<string> stderrTask = proc.StandardError.ReadToEndAsync(cancellationToken);

            await proc.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            string combined = SecretSanitizer.Sanitize((await stdoutTask.ConfigureAwait(false)) + "\n" + (await stderrTask.ConfigureAwait(false))).Trim();

            _diagnostics.Record(
                proc.ExitCode == 0 ? "Info" : "Warning",
                $"CoreValidator:{core}",
                correlationId,
                $"CLI config validation exited with code {proc.ExitCode}.");

            return new(proc.ExitCode == 0, proc.ExitCode, combined);
        }
        finally
        {
            try
            {
                if (File.Exists(tempFile)) File.Delete(tempFile);
            }
            catch
            {
            }
        }
    }

    public async Task StartAsync(
        CoreEngineKind core,
        string executablePath,
        string configFilePath,
        string correlationId,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        Stop();

        var psi = new ProcessStartInfo
        {
            FileName = executablePath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };

        psi.ArgumentList.Add("run");
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add(configFilePath);
        if (core == CoreEngineKind.SingBox)
        {
            psi.ArgumentList.Add("--disable-color");
        }

        var startupErrors = new List<string>();
        var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
        proc.OutputDataReceived += (_, e) =>
        {
            if (!string.IsNullOrWhiteSpace(e.Data))
            {
                RecordStartupLine(startupErrors, e.Data);
                _diagnostics.Record("Info", $"Core:{core}", correlationId, e.Data);
            }
        };
        proc.ErrorDataReceived += (_, e) =>
        {
            if (!string.IsNullOrWhiteSpace(e.Data))
            {
                RecordStartupLine(startupErrors, e.Data);
                _diagnostics.Record("Warning", $"Core:{core}", correlationId, e.Data);
            }
        };

        if (!proc.Start())
        {
            proc.Dispose();
            throw new InvalidOperationException($"Failed to start {core} process.");
        }

        if (_jobHandle is { IsInvalid: false })
        {
            AssignProcessToJobObject(_jobHandle, proc.Handle);
        }

        proc.BeginOutputReadLine();
        proc.BeginErrorReadLine();
        _activeProcess = proc;

        // Verify the core stays alive past initial config/TUN/port binding (250ms)
        for (int i = 0; i < 5; i++)
        {
            if (proc.HasExited) break;
            await Task.Delay(50, cancellationToken).ConfigureAwait(false);
        }

        if (proc.HasExited)
        {
            Interlocked.CompareExchange(ref _activeProcess, null, proc);
            string detail;
            lock (startupErrors)
            {
                detail = startupErrors.Count > 0
                    ? SecretSanitizer.Sanitize(string.Join(" | ", startupErrors))
                    : $"exit code {proc.ExitCode}";
            }
            int exitCode = proc.ExitCode;
            proc.Dispose();
            throw new InvalidOperationException($"{core} failed during startup (exit {exitCode}): {detail}");
        }
    }

    private static void RecordStartupLine(List<string> startupErrors, string line)
    {
        lock (startupErrors)
        {
            if (startupErrors.Count < 10) startupErrors.Add(line);
        }
    }

    public void Stop()
    {
        Process? proc = Interlocked.Exchange(ref _activeProcess, null);
        if (proc == null) return;

        try
        {
            if (!proc.HasExited)
            {
                proc.Kill(entireProcessTree: true);
                proc.WaitForExit(3000);
                // Allow Windows Wintun driver a brief moment to release the TUN interface and IPv4 address
                Thread.Sleep(300);
            }
        }
        catch
        {
        }
        finally
        {
            proc.Dispose();
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Stop();
        _jobHandle?.Dispose();
    }

    private static SafeJobHandle? CreateKillOnCloseJob()
    {
        SafeJobHandle job = CreateJobObjectW(IntPtr.Zero, null);
        if (job.IsInvalid)
        {
            job.Dispose();
            return null;
        }

        var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            BasicLimitInformation = new JOBOBJECT_BASIC_LIMIT_INFORMATION
            {
                LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            }
        };

        int length = Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
        IntPtr ptr = Marshal.AllocHGlobal(length);
        try
        {
            Marshal.StructureToPtr(info, ptr, false);
            if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, ptr, (uint)length))
            {
                job.Dispose();
                return null;
            }
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }

        return job;
    }

    private const int JobObjectExtendedLimitInformation = 9;
    private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;

    private sealed class SafeJobHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private SafeJobHandle() : base(true) { }
        protected override bool ReleaseHandle() => CloseHandle(handle);
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeJobHandle CreateJobObjectW(IntPtr lpJobAttributes, string? lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(SafeJobHandle hJob, int infoType, IntPtr lpJobObjectInfo, uint cbJobObjectInfoLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(SafeJobHandle hJob, IntPtr hProcess);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }
}
