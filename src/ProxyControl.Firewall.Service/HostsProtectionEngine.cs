using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using ProxyControl.Contracts;

namespace ProxyControl.Firewall.Service;

/// <summary>
/// PCN-090 / 12e TinyWall-style Hosts protection engine:
/// - Explicit user-approved baseline with SHA-256 hash and immutable backup.
/// - Hard OS-level write/delete/rename lock via FileShare.Read handle when active.
/// - Startup SHA-256 verification and automatic baseline restore before acquiring lock.
/// - Temporary unlock / relock lifecycle for legitimate edits and baseline re-approval.
/// - Real FileSystemWatcher monitoring with Error recovery, reparse-point safety, and conflict tracking.
/// </summary>
public sealed class HostsProtectionEngine : IDisposable
{
    private const int ReplaceMaxAttempts = 5;
    private const int ReplaceRetryDelayMs = 50;
    private const int LockAcquireMaxAttempts = 3;
    private const int LockAcquireRetryDelayMs = 30;
    private const int LockRetryIntervalMs = 500;

    private readonly string _hostsFilePath;
    private readonly string _baselineBackupPath;
    private readonly string _policyFilePath;
    private readonly Action<HostsChangeRecordDto>? _onHistoryRecorded;
    private readonly object _sync = new object();
    private readonly List<HostsChangeRecordDto> _history = new List<HostsChangeRecordDto>();
    private FileSystemWatcher? _watcher;
    private Timer? _lockRetryTimer;
    private FileStream? _hostsLockStream;
    private FileStream? _baselineLockStream;
    private string _baselineSha256 = string.Empty;
    private HostsProtectionPolicy _policy = HostsProtectionPolicy.NotifyOnly;
    private bool _isTemporarilyUnlocked;
    private bool _externalConflictDetected;
    private bool _pendingLockRetryConflict;
    private int _recentExternalWrites;
    private DateTimeOffset _lastExternalWriteUtc = DateTimeOffset.MinValue;
    private DateTimeOffset _suppressSelfWriteUntilUtc = DateTimeOffset.MinValue;
    private string _lastObservedSha256 = string.Empty;
    private bool _disposed;

    private sealed class PersistedHostsPolicy
    {
        public HostsProtectionPolicy Policy { get; set; } = HostsProtectionPolicy.NotifyOnly;
    }

    public HostsProtectionEngine(
        string? hostsFilePath = null,
        string? stateDirectory = null,
        Action<HostsChangeRecordDto>? onHistoryRecorded = null)
    {
        _onHistoryRecorded = onHistoryRecorded;
        _hostsFilePath = string.IsNullOrWhiteSpace(hostsFilePath)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts")
            : hostsFilePath!;

        bool usingDefaultStateDir = string.IsNullOrWhiteSpace(stateDirectory);
        string stateDir = usingDefaultStateDir
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ProxyControlNext", "hosts")
            : stateDirectory!;

        Directory.CreateDirectory(stateDir);
        _baselineBackupPath = Path.Combine(stateDir, "hosts.baseline.bak");
        _policyFilePath = Path.Combine(stateDir, "hosts.policy.json");

        if (usingDefaultStateDir)
        {
            TryMigrateLegacyState(stateDir);
        }

        if (File.Exists(_baselineBackupPath) && !IsReparsePoint(_baselineBackupPath))
        {
            _baselineSha256 = ComputeSha256Safe(_baselineBackupPath);
        }

        _policy = LoadPersistedPolicy(_policyFilePath);
    }

    public void StartMonitoring()
    {
        lock (_sync)
        {
            if (_disposed) return;

            if (_watcher == null)
            {
                CreateWatcherLocked();
            }

            try
            {
                // Verify SHA-256 and restore baseline if needed BEFORE acquiring FileShare.Read lock.
                CheckAndEnforceLocked();
            }
            catch (Exception ex)
            {
                _externalConflictDetected = true;
                RecordHistory("Error", $"Startup hosts verification failed: {ex.Message}");
            }

            EnsureLockStateLocked();
            EnsureLockRetryTimerLocked();
        }
    }

    private void EnsureLockRetryTimerLocked()
    {
        if (_disposed || _lockRetryTimer != null) return;
        _lockRetryTimer = new Timer(OnLockRetryTimerTick, null, LockRetryIntervalMs, LockRetryIntervalMs);
    }

    private void OnLockRetryTimerTick(object? state)
    {
        lock (_sync)
        {
            if (_disposed || !ShouldHoldLockLocked())
            {
                return;
            }

            if (_hostsLockStream != null && _baselineLockStream != null)
            {
                return;
            }

            bool wasConflict = _pendingLockRetryConflict;
            if (_hostsLockStream == null)
            {
                // Verify and restore baseline before re-acquiring lock in case file changed during external conflict.
                try
                {
                    CheckAndEnforceLocked();
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    if (!wasConflict)
                    {
                        _externalConflictDetected = true;
                        _pendingLockRetryConflict = true;
                        RecordHistory("LockConflict", $"Waiting for external lock release before verifying hosts: {ex.Message}");
                    }
                    return;
                }

                AcquireHostsLockLocked(isRetry: true);
            }

            if (_baselineLockStream == null)
            {
                AcquireBaselineLockLocked();
            }

            if (wasConflict && _hostsLockStream != null && _baselineLockStream != null)
            {
                _pendingLockRetryConflict = false;
                RecordHistory("Info", "Hosts file lock re-acquired after transient access conflict.");
            }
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
            return GetStatusLocked();
        }
    }

    private HostsStatusDto GetStatusLocked()
    {
        string currentSha = ComputeSha256SafeLocked(_hostsFilePath);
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
            IsLocked = _hostsLockStream != null,
            IsTemporarilyUnlocked = _isTemporarilyUnlocked,
            ExternalConflictDetected = _externalConflictDetected,
            History = new List<HostsChangeRecordDto>(_history)
        };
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

            ReleaseBaselineLockLocked();

            string tmp = _baselineBackupPath + ".tmp";
            CopyHostsToTempLocked(tmp);
            AtomicMoveOrReplace(tmp, _baselineBackupPath, null);

            _baselineSha256 = ComputeSha256SafeLocked(_baselineBackupPath);
            _lastObservedSha256 = _baselineSha256;
            _externalConflictDetected = false;
            _recentExternalWrites = 0;
            _isTemporarilyUnlocked = false;
            RecordHistory("BaselineApproved", $"Approved hosts baseline (SHA-256: {_baselineSha256.Substring(0, Math.Min(12, _baselineSha256.Length))}...).");

            if (!_disposed && _watcher == null)
            {
                CreateWatcherLocked();
            }

            EnsureLockStateLocked();
            return GetStatusLocked();
        }
    }

    public HostsStatusDto SetPolicy(HostsProtectionPolicy policy)
    {
        lock (_sync)
        {
            _policy = policy;
            SavePersistedPolicy(_policyFilePath, policy);
            RecordHistory("PolicyChanged", $"Hosts protection policy set to '{_policy}'.");

            if (policy == HostsProtectionPolicy.RestoreBaseline)
            {
                _isTemporarilyUnlocked = false;
                try
                {
                    CheckAndEnforceLocked();
                }
                catch (Exception ex)
                {
                    _externalConflictDetected = true;
                    RecordHistory("Error", $"Failed to enforce baseline on policy switch: {ex.Message}");
                    EnsureLockStateLocked();
                    throw;
                }
            }

            EnsureLockStateLocked();
            return GetStatusLocked();
        }
    }

    public HostsStatusDto RestoreBaseline()
    {
        lock (_sync)
        {
            _isTemporarilyUnlocked = false;
            try
            {
                RestoreBaselineLocked("ManualRestore");
            }
            finally
            {
                EnsureLockStateLocked();
            }

            return GetStatusLocked();
        }
    }

    public HostsStatusDto TemporaryUnlock()
    {
        lock (_sync)
        {
            _isTemporarilyUnlocked = true;
            ReleaseHostsLockLocked();
            RecordHistory("TemporarilyUnlocked", "Hosts file temporarily unlocked for editing.");
            return GetStatusLocked();
        }
    }

    public HostsStatusDto Relock()
    {
        lock (_sync)
        {
            _isTemporarilyUnlocked = false;
            RecordHistory("Relocked", "Hosts file protection re-locked.");

            if (_policy == HostsProtectionPolicy.RestoreBaseline)
            {
                try
                {
                    CheckAndEnforceLocked();
                }
                catch (Exception ex)
                {
                    _externalConflictDetected = true;
                    RecordHistory("Error", $"Failed to enforce baseline on relock: {ex.Message}");
                }
            }

            EnsureLockStateLocked();
            return GetStatusLocked();
        }
    }

    public void CheckAndEnforce()
    {
        lock (_sync)
        {
            CheckAndEnforceLocked();
        }
    }

    private void CheckAndEnforceLocked()
    {
        if (_disposed)
        {
            return;
        }

        if (_isTemporarilyUnlocked)
        {
            return;
        }

        if (DateTimeOffset.UtcNow < _suppressSelfWriteUntilUtc
            || string.IsNullOrEmpty(_baselineSha256)
            || !File.Exists(_baselineBackupPath))
        {
            EnsureLockStateLocked();
            return;
        }

        if (IsReparsePoint(_hostsFilePath) || IsReparsePoint(_baselineBackupPath))
        {
            ReleaseHostsLockLocked();
            _externalConflictDetected = true;
            RecordHistory("SecurityBlocked", "Detected reparse point / symbolic link on hosts or baseline; refusing automated file replacement.");
            return;
        }

        bool exists = File.Exists(_hostsFilePath);
        string currentSha = exists ? ComputeSha256SafeLocked(_hostsFilePath) : "MISSING";
        if (string.IsNullOrEmpty(currentSha))
        {
            _externalConflictDetected = true;
            RecordHistory("ReadConflict", "Unable to read hosts file for SHA-256 verification due to an external lock.");
            return;
        }

        if (string.Equals(currentSha, _baselineSha256, StringComparison.OrdinalIgnoreCase))
        {
            _lastObservedSha256 = _baselineSha256;
            EnsureLockStateLocked();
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
        else
        {
            EnsureLockStateLocked();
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

            try
            {
                CheckAndEnforceLocked();
            }
            catch (Exception ex)
            {
                RecordHistory("Error", $"Hosts enforcement after watcher recovery failed: {ex.Message}");
            }
        }
    }

    private void RestoreBaselineLocked(string trigger)
    {
        if (!File.Exists(_baselineBackupPath))
        {
            throw new InvalidOperationException("No approved hosts baseline exists to restore.");
        }

        if (IsReparsePoint(_baselineBackupPath) || IsReparsePoint(_hostsFilePath))
        {
            ReleaseHostsLockLocked();
            _externalConflictDetected = true;
            RecordHistory("SecurityBlocked", "Refused hosts restore because hosts file or baseline is a reparse point / symbolic link.");
            throw new InvalidOperationException("Refusing hosts restore because target or baseline is a reparse point / symbolic link.");
        }

        // Release active write-lock before replacing target hosts file, and re-acquire in finally.
        ReleaseHostsLockLocked();
        _suppressSelfWriteUntilUtc = DateTimeOffset.UtcNow.AddMilliseconds(500);
        try
        {
            string? dir = Path.GetDirectoryName(_hostsFilePath);
            if (string.IsNullOrWhiteSpace(dir)) return;

            string tmp = Path.Combine(dir!, $".hosts.pcn.{Guid.NewGuid():N}.tmp");
            try
            {
                CopyFileToTemp(_baselineBackupPath, tmp, _baselineLockStream);
                if (File.Exists(_hostsFilePath))
                {
                    ReplaceWithRetry(tmp, _hostsFilePath, null, ignoreMetadataErrors: true);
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
                if (File.Exists(tmp))
                {
                    try { File.Delete(tmp); }
                    catch (Exception delEx) when (delEx is IOException or UnauthorizedAccessException)
                    {
                        RecordHistory("TempCleanupWarning", $"Failed to clean up temporary hosts file: {delEx.Message}");
                    }
                }
            }
        }
        finally
        {
            _suppressSelfWriteUntilUtc = DateTimeOffset.UtcNow.AddMilliseconds(350);
            EnsureLockStateLocked();
        }
    }

    private bool ShouldHoldLockLocked() =>
        !_disposed
        && _policy == HostsProtectionPolicy.RestoreBaseline
        && !_isTemporarilyUnlocked
        && !string.IsNullOrEmpty(_baselineSha256)
        && File.Exists(_baselineBackupPath);

    private void EnsureLockStateLocked()
    {
        if (ShouldHoldLockLocked())
        {
            AcquireHostsLockLocked();
            AcquireBaselineLockLocked();
        }
        else
        {
            ReleaseHostsLockLocked();
            ReleaseBaselineLockLocked();
        }
    }

    private void AcquireHostsLockLocked(bool isRetry = false)
    {
        if (_hostsLockStream != null || _disposed || !ShouldHoldLockLocked())
        {
            return;
        }

        if (!File.Exists(_hostsFilePath) || IsReparsePoint(_hostsFilePath))
        {
            return;
        }

        int maxAttempts = isRetry ? 1 : LockAcquireMaxAttempts;
        for (int attempt = 0; attempt < maxAttempts; attempt++)
        {
            try
            {
                _hostsLockStream = new FileStream(_hostsFilePath, FileMode.Open, FileAccess.Read, FileShare.Read);
                _pendingLockRetryConflict = false;
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (attempt < maxAttempts - 1)
                {
                    Thread.Sleep(LockAcquireRetryDelayMs);
                    continue;
                }

                _externalConflictDetected = true;
                if (!isRetry || !_pendingLockRetryConflict)
                {
                    _pendingLockRetryConflict = true;
                    RecordHistory("LockConflict", $"Failed to acquire hosts lock: {ex.Message}");
                }
            }
        }
    }

    private void ReleaseHostsLockLocked() =>
        ReleaseLockStreamLocked(ref _hostsLockStream, "hosts");

    private void AcquireBaselineLockLocked()
    {
        if (_baselineLockStream != null || _disposed || !ShouldHoldLockLocked())
        {
            return;
        }

        if (!File.Exists(_baselineBackupPath) || IsReparsePoint(_baselineBackupPath))
        {
            return;
        }

        try
        {
            _baselineLockStream = new FileStream(_baselineBackupPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            RecordHistory("LockWarning", $"Failed to lock baseline backup: {ex.Message}");
        }
    }

    private void ReleaseBaselineLockLocked() =>
        ReleaseLockStreamLocked(ref _baselineLockStream, "baseline");

    private void ReleaseLockStreamLocked(ref FileStream? stream, string label)
    {
        if (stream == null) return;
        try
        {
            stream.Dispose();
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            RecordHistory("LockWarning", $"Warning disposing {label} lock stream: {ex.Message}");
        }
        finally
        {
            stream = null;
        }
    }

    private void CopyHostsToTempLocked(string tempPath)
    {
        CopyFileToTemp(_hostsFilePath, tempPath, _hostsLockStream);
    }

    private static void CopyFileToTemp(string sourcePath, string tempPath, FileStream? openReadStream)
    {
        if (openReadStream != null && openReadStream.CanRead)
        {
            openReadStream.Position = 0;
            using (var dest = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                openReadStream.CopyTo(dest);
            }
            return;
        }

        using (var src = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        using (var dest = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            src.CopyTo(dest);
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

    private static void ClearReadOnlyIfPresent(string path)
    {
        if (!File.Exists(path)) return;
        try
        {
            FileAttributes attrs = File.GetAttributes(path);
            if ((attrs & FileAttributes.ReadOnly) != 0)
            {
                File.SetAttributes(path, attrs & ~FileAttributes.ReadOnly);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            System.Diagnostics.Trace.TraceWarning($"ClearReadOnlyIfPresent skipped for '{path}': {ex.Message}");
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
                if (IsReparsePoint(destinationFileName))
                {
                    throw new IOException($"Refusing to modify hosts file because it is a reparse point: '{destinationFileName}'.");
                }
                ClearReadOnlyIfPresent(destinationFileName);
                File.Replace(sourceFileName, destinationFileName, destinationBackupFileName, ignoreMetadataErrors);
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (attempt < ReplaceMaxAttempts - 1)
                {
                    Thread.Sleep(ReplaceRetryDelayMs);
                    continue;
                }

                // Final attempt fallback: re-verify not a reparse point immediately before overwriting contents.
                if (IsReparsePoint(destinationFileName))
                {
                    throw new IOException($"Refusing to overwrite hosts file because it is a reparse point: '{destinationFileName}'.");
                }
                ClearReadOnlyIfPresent(destinationFileName);
                File.Copy(sourceFileName, destinationFileName, overwrite: true);
                return;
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
        var entry = new HostsChangeRecordDto
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            Action = action,
            Details = details
        };
        _history.Add(entry);
        if (_history.Count > 100)
        {
            _history.RemoveAt(0);
        }

        _onHistoryRecorded?.Invoke(entry);
    }

    private string ComputeSha256SafeLocked(string path)
    {
        if (string.Equals(path, _hostsFilePath, StringComparison.OrdinalIgnoreCase)
            && _hostsLockStream != null
            && _hostsLockStream.CanRead)
        {
            return ComputeSha256FromStream(_hostsLockStream);
        }

        if (string.Equals(path, _baselineBackupPath, StringComparison.OrdinalIgnoreCase)
            && _baselineLockStream != null
            && _baselineLockStream.CanRead)
        {
            return ComputeSha256FromStream(_baselineLockStream);
        }

        return ComputeSha256Safe(path);
    }

    private static string ComputeSha256FromStream(Stream stream)
    {
        stream.Position = 0;
        using (var sha = SHA256.Create())
        {
            byte[] hash = sha.ComputeHash(stream);
            return BitConverter.ToString(hash).Replace("-", string.Empty).ToLowerInvariant();
        }
    }

    private static string ComputeSha256Safe(string path)
    {
        if (!File.Exists(path)) return string.Empty;
        for (int attempt = 0; attempt < 5; attempt++)
        {
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    return ComputeSha256FromStream(fs);
                }
            }
            catch (IOException) when (attempt < 4)
            {
                Thread.Sleep(30);
            }
            catch (IOException)
            {
                return string.Empty;
            }
            catch (UnauthorizedAccessException)
            {
                return string.Empty;
            }
        }
        return string.Empty;
    }

    private void TryMigrateLegacyState(string targetStateDir)
    {
        string windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string[] legacyDirs =
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ProxyControlNext", "hosts"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "config", "systemprofile", "AppData", "Local", "ProxyControlNext", "hosts"),
            Path.Combine(windowsDir, "SysWOW64", "config", "systemprofile", "AppData", "Local", "ProxyControlNext", "hosts")
        };

        foreach (string legacyDir in legacyDirs)
        {
            if (string.IsNullOrWhiteSpace(legacyDir)
                || string.Equals(legacyDir, targetStateDir, StringComparison.OrdinalIgnoreCase)
                || !Directory.Exists(legacyDir)
                || IsReparsePoint(legacyDir))
            {
                continue;
            }

            foreach (string fileName in new[] { "hosts.baseline.bak", "hosts.policy.json" })
            {
                string src = Path.Combine(legacyDir, fileName);
                string dst = Path.Combine(targetStateDir, fileName);
                if (File.Exists(dst) || !File.Exists(src) || IsReparsePoint(src))
                {
                    continue;
                }

                try
                {
                    File.Copy(src, dst, overwrite: false);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    RecordHistory("Warning", $"Legacy hosts state migration skipped for '{src}': {ex.Message}");
                }
            }
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed) return;
            _disposed = true;
            _lockRetryTimer?.Dispose();
            _lockRetryTimer = null;
            if (_watcher != null)
            {
                _watcher.EnableRaisingEvents = false;
                _watcher.Dispose();
                _watcher = null;
            }
            ReleaseHostsLockLocked();
            ReleaseBaselineLockLocked();
        }
    }
}
