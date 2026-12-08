using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using ProxyControl.Contracts;

namespace ProxyControl.Firewall.Service;

/// <summary>
/// PCN-090 Hosts protection engine:
/// - Explicit user-approved baseline with SHA-256 hash and immutable backup.
/// - Real FileSystemWatcher monitoring while the service runs (with Error recovery).
/// - Selectable policy: NotifyOnly or RestoreBaseline (persisted in stateDirectory, atomic temp + File.Replace with retry).
/// - Tracks modification history, reparse-point safety, and rapid external writer conflicts.
/// </summary>
public sealed class HostsProtectionEngine : IDisposable
{
    private const int ReplaceMaxAttempts = 5;
    private const int ReplaceRetryDelayMs = 50;

    private readonly string _hostsFilePath;
    private readonly string _baselineBackupPath;
    private readonly string _policyFilePath;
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

    private sealed class PersistedHostsPolicy
    {
        public HostsProtectionPolicy Policy { get; set; } = HostsProtectionPolicy.NotifyOnly;
    }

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
        _policyFilePath = Path.Combine(stateDir, "hosts.policy.json");

        if (File.Exists(_baselineBackupPath) && !IsReparsePoint(_baselineBackupPath))
        {
            _baselineSha256 = ComputeSha256Safe(_baselineBackupPath);
        }

        _policy = LoadPersistedPolicy(_policyFilePath);
    }

    public void StartMonitoring()
    {
        bool created = false;
        lock (_sync)
        {
            if (_disposed) return;
            if (_watcher == null)
            {
                CreateWatcherLocked();
                created = _watcher != null;
            }
        }

        if (created)
        {
            CheckAndEnforce();
        }
    }

    private void CreateWatcherLocked()
    {
        string? dir = Path.GetDirectoryName(_hostsFilePath);
        string fileName = Path.GetFileName(_hostsFilePath);
        if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) return;

        var watcher = new FileSystemWatcher(dir!, fileName)
        {
            NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.FileName | NotifyFilters.CreationTime,
            EnableRaisingEvents = true
        };
        watcher.Changed += OnHostsChanged;
        watcher.Created += OnHostsChanged;
        watcher.Renamed += OnHostsChanged;
        watcher.Deleted += OnHostsChanged;
        watcher.Error += OnWatcherError;
        _watcher = watcher;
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

            if (IsReparsePoint(_hostsFilePath))
            {
                throw new InvalidOperationException("Hosts file is a reparse point / symbolic link; refusing baseline approval.");
            }

            if (IsReparsePoint(_baselineBackupPath))
            {
                throw new InvalidOperationException("Hosts baseline backup is a reparse point / symbolic link; refusing overwrite.");
            }

            string tmp = _baselineBackupPath + ".tmp";
            File.Copy(_hostsFilePath, tmp, overwrite: true);
            AtomicMoveOrReplace(tmp, _baselineBackupPath, null);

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
            SavePersistedPolicy(_policyFilePath, policy);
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

            if (IsReparsePoint(_hostsFilePath) || IsReparsePoint(_baselineBackupPath))
            {
                _externalConflictDetected = true;
                RecordHistory("SecurityBlocked", "Detected reparse point / symbolic link on hosts or baseline; refusing automated file replacement.");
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

    private void OnWatcherError(object sender, ErrorEventArgs e)
    {
        lock (_sync)
        {
            if (_disposed) return;

            string msg = e.GetException()?.Message ?? "Unknown FileSystemWatcher error";
            RecordHistory("WatcherError", $"Hosts watcher error ({msg}); recreating watcher.");

            if (_watcher != null)
            {
                try { _watcher.EnableRaisingEvents = false; }
                catch (Exception disableEx) { RecordHistory("WatcherWarning", $"Failed to stop hosts watcher: {disableEx.Message}"); }

                try { _watcher.Dispose(); }
                catch (Exception disposeEx) { RecordHistory("WatcherWarning", $"Failed to dispose hosts watcher: {disposeEx.Message}"); }

                _watcher = null;
            }

            try
            {
                CreateWatcherLocked();
            }
            catch (Exception ex)
            {
                RecordHistory("Error", $"Failed to recreate hosts watcher: {ex.Message}");
            }
        }

        CheckAndEnforce();
    }

    private void RestoreBaselineLocked(string trigger)
    {
        if (!File.Exists(_baselineBackupPath))
        {
            throw new InvalidOperationException("No approved hosts baseline exists to restore.");
        }

        if (IsReparsePoint(_baselineBackupPath) || IsReparsePoint(_hostsFilePath))
        {
            _externalConflictDetected = true;
            RecordHistory("SecurityBlocked", "Refused hosts restore because hosts file or baseline is a reparse point / symbolic link.");
            throw new InvalidOperationException("Refusing hosts restore because target or baseline is a reparse point / symbolic link.");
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
                    ReplaceWithRetry(tmp, _hostsFilePath, backupTmp, ignoreMetadataErrors: true);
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

    private static bool IsReparsePoint(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            return false;
        }

        try
        {
            FileAttributes attrs = File.GetAttributes(path);
            return (attrs & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Fail-closed: treat unreadable file attributes as unsafe rather than silently allowing replacement.
            return true;
        }
    }

    private static void AtomicMoveOrReplace(string tempPath, string targetPath, string? backupPath)
    {
        if (File.Exists(targetPath))
        {
            ReplaceWithRetry(tempPath, targetPath, backupPath, ignoreMetadataErrors: true);
        }
        else
        {
            File.Move(tempPath, targetPath);
        }
    }

    private static void ReplaceWithRetry(
        string sourceFileName,
        string destinationFileName,
        string? destinationBackupFileName,
        bool ignoreMetadataErrors)
    {
        for (int attempt = 0; attempt < ReplaceMaxAttempts; attempt++)
        {
            try
            {
                File.Replace(sourceFileName, destinationFileName, destinationBackupFileName, ignoreMetadataErrors);
                return;
            }
            catch (IOException) when (attempt < ReplaceMaxAttempts - 1)
            {
                Thread.Sleep(ReplaceRetryDelayMs);
            }
        }
    }

    private static HostsProtectionPolicy LoadPersistedPolicy(string policyFilePath)
    {
        if (!File.Exists(policyFilePath) || IsReparsePoint(policyFilePath))
        {
            return HostsProtectionPolicy.NotifyOnly;
        }

        try
        {
            string json = File.ReadAllText(policyFilePath);
            if (string.IsNullOrWhiteSpace(json))
            {
                return HostsProtectionPolicy.NotifyOnly;
            }

            PersistedHostsPolicy? dto = JsonSerializer.Deserialize<PersistedHostsPolicy>(json, IpcFraming.JsonOptions);
            if (dto != null && Enum.IsDefined(typeof(HostsProtectionPolicy), dto.Policy))
            {
                return dto.Policy;
            }
        }
        catch
        {
            // Fall back to NotifyOnly if policy file is corrupted
        }

        return HostsProtectionPolicy.NotifyOnly;
    }

    private static void SavePersistedPolicy(string policyFilePath, HostsProtectionPolicy policy)
    {
        string tmp = policyFilePath + ".tmp";
        string json = JsonSerializer.Serialize(new PersistedHostsPolicy { Policy = policy }, IpcFraming.JsonOptions);
        File.WriteAllText(tmp, json);
        AtomicMoveOrReplace(tmp, policyFilePath, null);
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
