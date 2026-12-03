using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using ProxyControl.Contracts;

namespace ProxyControl.Firewall.Service;

/// <summary>
/// PCN-090 Hosts protection engine:
/// - Explicit user-approved baseline with SHA-256 hash and immutable backup.
/// - Real FileSystemWatcher monitoring while the service runs.
/// - Selectable policy: NotifyOnly or RestoreBaseline (atomic temp + File.Replace).
/// - Tracks modification history and rapid external writer conflicts.
/// </summary>
public sealed class HostsProtectionEngine : IDisposable
{
    private readonly string _hostsFilePath;
    private readonly string _baselineBackupPath;
    private readonly object _sync = new object();
    private readonly List<HostsChangeRecordDto> _history = new List<HostsChangeRecordDto>();
    private FileSystemWatcher? _watcher;
    private string _baselineSha256 = string.Empty;
    private HostsProtectionPolicy _policy = HostsProtectionPolicy.NotifyOnly;
    private bool _externalConflictDetected;
    private int _recentExternalWrites;
    private DateTimeOffset _lastExternalWriteUtc = DateTimeOffset.MinValue;
    private DateTimeOffset _suppressSelfWriteUntilUtc = DateTimeOffset.MinValue;
    private string _lastObservedSha256 = string.Empty;
    private bool _disposed;

    public HostsProtectionEngine(string? hostsFilePath = null, string? stateDirectory = null)
    {
        _hostsFilePath = string.IsNullOrWhiteSpace(hostsFilePath)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts")
            : hostsFilePath!;

        string stateDir = string.IsNullOrWhiteSpace(stateDirectory)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ProxyControlNext", "hosts")
            : stateDirectory!;

        Directory.CreateDirectory(stateDir);
        _baselineBackupPath = Path.Combine(stateDir, "hosts.baseline.bak");

        if (File.Exists(_baselineBackupPath))
        {
            _baselineSha256 = ComputeSha256Safe(_baselineBackupPath);
        }
    }

    public void StartMonitoring()
    {
        lock (_sync)
        {
            if (_disposed || _watcher != null) return;

            string? dir = Path.GetDirectoryName(_hostsFilePath);
            string fileName = Path.GetFileName(_hostsFilePath);
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) return;

            _watcher = new FileSystemWatcher(dir!, fileName)
            {
                NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.FileName | NotifyFilters.CreationTime,
                EnableRaisingEvents = true
            };
            _watcher.Changed += OnHostsChanged;
            _watcher.Created += OnHostsChanged;
            _watcher.Renamed += OnHostsChanged;
            _watcher.Deleted += OnHostsChanged;
        }
    }

    public HostsStatusDto GetStatus()
    {
        lock (_sync)
        {
            string currentSha = ComputeSha256Safe(_hostsFilePath);
            bool hasBaseline = !string.IsNullOrEmpty(_baselineSha256) && File.Exists(_baselineBackupPath);
            bool matches = hasBaseline && string.Equals(currentSha, _baselineSha256, StringComparison.OrdinalIgnoreCase);

            return new HostsStatusDto
            {
                HostsFilePath = _hostsFilePath,
                HasApprovedBaseline = hasBaseline,
                BaselineSha256 = _baselineSha256,
                CurrentSha256 = currentSha,
                MatchesBaseline = matches,
                Policy = _policy,
                MonitoringActive = _watcher != null && _watcher.EnableRaisingEvents,
                ExternalConflictDetected = _externalConflictDetected,
                History = new List<HostsChangeRecordDto>(_history)
            };
        }
    }

    public HostsStatusDto ApproveBaseline()
    {
        lock (_sync)
        {
            if (!File.Exists(_hostsFilePath))
            {
                throw new FileNotFoundException("Hosts file not found.", _hostsFilePath);
            }

            string tmp = _baselineBackupPath + ".tmp";
            File.Copy(_hostsFilePath, tmp, overwrite: true);
            if (File.Exists(_baselineBackupPath))
            {
                File.Replace(tmp, _baselineBackupPath, null);
            }
            else
            {
                File.Move(tmp, _baselineBackupPath);
            }

            _baselineSha256 = ComputeSha256Safe(_baselineBackupPath);
            _lastObservedSha256 = _baselineSha256;
            _externalConflictDetected = false;
            _recentExternalWrites = 0;
            RecordHistory("BaselineApproved", $"Approved hosts baseline (SHA-256: {_baselineSha256.Substring(0, Math.Min(12, _baselineSha256.Length))}...).");
        }

        StartMonitoring();
        return GetStatus();
    }

    public HostsStatusDto SetPolicy(HostsProtectionPolicy policy)
    {
        lock (_sync)
        {
            _policy = policy;
            RecordHistory("PolicyChanged", $"Hosts protection policy set to '{_policy}'.");
        }

        if (policy == HostsProtectionPolicy.RestoreBaseline)
        {
            CheckAndEnforce();
        }

        return GetStatus();
    }

    public HostsStatusDto RestoreBaseline()
    {
        lock (_sync)
        {
            RestoreBaselineLocked("ManualRestore");
        }

        return GetStatus();
    }

    public void CheckAndEnforce()
    {
        lock (_sync)
        {
            if (DateTimeOffset.UtcNow < _suppressSelfWriteUntilUtc
                || string.IsNullOrEmpty(_baselineSha256)
                || !File.Exists(_baselineBackupPath))
            {
                return;
            }

            bool exists = File.Exists(_hostsFilePath);
            string currentSha = exists ? ComputeSha256Safe(_hostsFilePath) : "MISSING";
            if (string.IsNullOrEmpty(currentSha) || string.Equals(currentSha, _baselineSha256, StringComparison.OrdinalIgnoreCase))
            {
                _lastObservedSha256 = _baselineSha256;
                return;
            }

            // Debounce duplicate FSW events for the same file state in NotifyOnly mode
            if (_policy == HostsProtectionPolicy.NotifyOnly
                && string.Equals(currentSha, _lastObservedSha256, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
            _lastObservedSha256 = currentSha;

            DateTimeOffset now = DateTimeOffset.UtcNow;
            if ((now - _lastExternalWriteUtc).TotalSeconds < 10)
            {
                _recentExternalWrites++;
                if (_recentExternalWrites >= 3)
                {
                    _externalConflictDetected = true;
                    RecordHistory("ConflictDetected", "Repeated external writes detected; another hosts-manager may be active.");
                }
            }
            else
            {
                _recentExternalWrites = 1;
            }
            _lastExternalWriteUtc = now;

            RecordHistory("Detected", exists
                ? $"Hosts file modified externally (SHA-256 changed to {currentSha.Substring(0, Math.Min(12, currentSha.Length))}...)."
                : "Hosts file was deleted externally.");

            if (_policy == HostsProtectionPolicy.RestoreBaseline)
            {
                RestoreBaselineLocked("AutoRestore");
            }
        }
    }

    private void OnHostsChanged(object sender, FileSystemEventArgs e)
    {
        try
        {
            Thread.Sleep(50);
            CheckAndEnforce();
        }
        catch (Exception ex)
        {
            lock (_sync)
            {
                RecordHistory("Error", $"Hosts watcher error: {ex.Message}");
            }
        }
    }

    private void RestoreBaselineLocked(string trigger)
    {
        if (!File.Exists(_baselineBackupPath))
        {
            throw new InvalidOperationException("No approved hosts baseline exists to restore.");
        }

        _suppressSelfWriteUntilUtc = DateTimeOffset.UtcNow.AddMilliseconds(400);
        try
        {
            string? dir = Path.GetDirectoryName(_hostsFilePath);
            if (string.IsNullOrWhiteSpace(dir)) return;

            string tmp = Path.Combine(dir!, $".hosts.pcn.{Guid.NewGuid():N}.tmp");
            string backupTmp = Path.Combine(dir!, $".hosts.pcn.{Guid.NewGuid():N}.prev");
            try
            {
                File.Copy(_baselineBackupPath, tmp, overwrite: true);
                if (File.Exists(_hostsFilePath))
                {
                    File.Replace(tmp, _hostsFilePath, backupTmp, ignoreMetadataErrors: true);
                    if (File.Exists(backupTmp)) File.Delete(backupTmp);
                }
                else
                {
                    File.Move(tmp, _hostsFilePath);
                }

                _lastObservedSha256 = _baselineSha256;
                RecordHistory("Restored", $"Hosts file atomically restored from baseline ({trigger}).");
            }
            finally
            {
                if (File.Exists(tmp)) { try { File.Delete(tmp); } catch { } }
                if (File.Exists(backupTmp)) { try { File.Delete(backupTmp); } catch { } }
            }
        }
        finally
        {
            _suppressSelfWriteUntilUtc = DateTimeOffset.UtcNow.AddMilliseconds(250);
        }
    }

    private void RecordHistory(string action, string details)
    {
        _history.Add(new HostsChangeRecordDto
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            Action = action,
            Details = details
        });
        if (_history.Count > 100)
        {
            _history.RemoveAt(0);
        }
    }

    private static string ComputeSha256Safe(string path)
    {
        if (!File.Exists(path)) return string.Empty;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                using (var sha = SHA256.Create())
                {
                    byte[] hash = sha.ComputeHash(fs);
                    return BitConverter.ToString(hash).Replace("-", string.Empty).ToLowerInvariant();
                }
            }
            catch (IOException)
            {
                Thread.Sleep(30);
            }
        }
        return string.Empty;
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed) return;
            _disposed = true;
            if (_watcher != null)
            {
                _watcher.EnableRaisingEvents = false;
                _watcher.Dispose();
                _watcher = null;
            }
        }
    }
}
