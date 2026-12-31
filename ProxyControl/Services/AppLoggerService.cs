using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Threading;
using ProxyControl.Contracts;
using ProxyControl.Diagnostics;
using ProxyControl.Helpers;

namespace ProxyControl.Services
{
    public enum LogLevel
    {
        Debug,
        Info,
        Warning,
        Error
    }

    public class LogEntry
    {
        public DateTime Timestamp { get; set; } = DateTime.Now;
        public LogLevel Level { get; set; }
        public string Source { get; set; } = "";
        public string Message { get; set; } = "";

        public string TimeStr => Timestamp.ToString("HH:mm:ss.fff");
        public string LevelStr => Level.ToString().ToUpper();

        public string Color => Level switch
        {
            LogLevel.Debug => "#888888",
            LogLevel.Info => "#55AAFF",
            LogLevel.Warning => "#FFAA00",
            LogLevel.Error => "#FF5555",
            _ => "#FFFFFF"
        };
    }

    public class AppLoggerService : IDisposable
    {
        private static AppLoggerService? _instance;
        public static AppLoggerService Instance => _instance ??= new AppLoggerService();

        private readonly Channel<LogEntry> _logChannel;
        private readonly string _logsDir;
        private readonly string _logFilePath;
        private readonly DailyRotatingFileLogger _firewallFileLogger;
        private readonly string _firewallDeltaStatePath;
        private readonly FirewallEventDeltaTracker _firewallDeltaTracker = new();
        private readonly object _deltaStateSync = new object();
        private readonly Timer _deltaSaveTimer;
        private int _deltaSaveDirty;
        private const int DeltaSaveDebounceMs = 500;
        private readonly object _uiLock = new object();
        private readonly Task _writerTask;
        private readonly ConcurrentQueue<LogEntry> _pendingUiEntries = new();
        private int _pendingUiEntryCount;
        private int _uiDispatchPending;
        private readonly Timer _uiFlushTimer;
        private const int UiBatchIntervalMs = 250;
        private const int MaxPendingUiEntries = 5000;
        private readonly BatchObservableCollection<LogEntry> _logEntries = new();

        public ObservableCollection<LogEntry> LogEntries => _logEntries;
        internal int UiDispatchCount { get; private set; }

        internal event Action<LogEntry>? EntryLogged;

        public string LogsDirectory => _logsDir;
        internal DailyRotatingFileLogger FirewallFileLogger => _firewallFileLogger;

        public int MaxLogEntries { get; set; } = 10000;
        public LogLevel MinLevel { get; set; } = LogLevel.Debug;
        private volatile bool _isFileLoggingEnabled = true;
        public bool IsFileLoggingEnabled
        {
            get => _isFileLoggingEnabled;
            set => _isFileLoggingEnabled = value;
        }

        private AppLoggerService()
            : this(GetDefaultLogsDir(), emitStartupEntry: true, runMaintenance: true, clock: null)
        {
        }

        internal AppLoggerService(string logsDir, bool emitStartupEntry = false, Func<DateTimeOffset>? clock = null)
            : this(logsDir, emitStartupEntry, runMaintenance: false, clock: clock)
        {
        }

        private AppLoggerService(string logsDir, bool emitStartupEntry, bool runMaintenance, Func<DateTimeOffset>? clock)
        {
            _logsDir = Path.GetFullPath(logsDir);
            if (!Directory.Exists(_logsDir)) Directory.CreateDirectory(_logsDir);

            if (runMaintenance)
            {
                var oldLogsDir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Logs");
                MigrateLegacyLogs(oldLogsDir, _logsDir);
                Task.Run(() => CleanupOldLogs(_logsDir, 30));
            }

            _logFilePath = Path.Combine(_logsDir, $"app_{(clock?.Invoke() ?? DateTimeOffset.Now):yyyy-MM-dd}.log");
            _firewallFileLogger = new DailyRotatingFileLogger(_logsDir, filePrefix: "firewall", retentionDays: 30, nowProvider: clock);
            _firewallDeltaStatePath = Path.Combine(_logsDir, ".firewall-delta-state");
            LoadFirewallDeltaState();

            _logChannel = Channel.CreateBounded<LogEntry>(new BoundedChannelOptions(5000)
            {
                SingleReader = true,
                SingleWriter = false,
                FullMode = BoundedChannelFullMode.DropOldest
            });
            _writerTask = Task.Run(ProcessLogQueue);
            _uiFlushTimer = new Timer(_ => ScheduleUiBatchFlush(), null, UiBatchIntervalMs, UiBatchIntervalMs);
            _deltaSaveTimer = new Timer(OnDeltaSaveTimerTick, null, Timeout.Infinite, Timeout.Infinite);

            if (emitStartupEntry)
            {
                // Log startup
                Info("App", "ProxyControl started");
            }
        }

        private static string GetDefaultLogsDir()
        {
            var appData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            return Path.Combine(appData, "ProxyManagerApp", "Logs");
        }

        public void Debug(string source, string message) => Log(LogLevel.Debug, source, message);
        public void Info(string source, string message) => Log(LogLevel.Info, source, message);
        public void Warning(string source, string message) => Log(LogLevel.Warning, source, message);
        public void Error(string source, string message) => Log(LogLevel.Error, source, message);

        public void Log(LogLevel level, string source, string message)
        {
            if (level < MinLevel) return;

            var entry = new LogEntry
            {
                Timestamp = DateTime.Now,
                Level = level,
                Source = source,
                Message = SecretSanitizer.Sanitize(message)
            };

            _logChannel.Writer.TryWrite(entry);
            EntryLogged?.Invoke(entry);
        }

        public void LogFirewallAudit(string category, string message, LogLevel level = LogLevel.Info, DateTimeOffset? timestamp = null)
        {
            if (_isFileLoggingEnabled)
            {
                _firewallFileLogger.Log(level.ToString(), category, message, timestamp);
            }
            Log(level, category, message);
        }

        public void RecordFirewallBlockedEvent(BlockedConnectionEventDto? ev)
        {
            if (ev == null) return;
            _firewallDeltaTracker.MarkDirectRecorded(ev);
            if (!_isFileLoggingEnabled) return;
            string category = FirewallHistoryLogFormatter.GetBlockedEventCategory(ev);
            _firewallFileLogger.Log("Info", category, FirewallHistoryLogFormatter.FormatBlockedEvent(ev), ev.TimestampUtc);
            ScheduleSaveFirewallDeltaState();
        }

        public int RecordFirewallBlockedEventsDelta(IEnumerable<BlockedConnectionEventDto>? chronologicalEvents)
        {
            List<BlockedConnectionEventDto> delta = _firewallDeltaTracker.CollectNewEvents(chronologicalEvents);
            if (!_isFileLoggingEnabled) return delta.Count;
            foreach (BlockedConnectionEventDto ev in delta)
            {
                string category = FirewallHistoryLogFormatter.GetBlockedEventCategory(ev);
                _firewallFileLogger.Log("Info", category, FirewallHistoryLogFormatter.FormatBlockedEvent(ev), ev.TimestampUtc);
            }
            if (delta.Count > 0)
            {
                ScheduleSaveFirewallDeltaState();
            }
            return delta.Count;
        }

        public void FlushFirewallHistory()
        {
            if (!_isFileLoggingEnabled) return;
            _firewallFileLogger.Flush();
            SaveFirewallDeltaState();
        }

        private void LoadFirewallDeltaState()
        {
            try
            {
                if (!File.Exists(_firewallDeltaStatePath)) return;
                string[] lines = File.ReadAllLines(_firewallDeltaStatePath);
                _firewallDeltaTracker.RestoreRememberedKeys(lines);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                System.Diagnostics.Trace.WriteLine($"[AppLogger] Failed to load firewall delta state: {ex.Message}");
            }
        }

        private void ScheduleSaveFirewallDeltaState()
        {
            if (!_isFileLoggingEnabled) return;
            Interlocked.Exchange(ref _deltaSaveDirty, 1);
            try
            {
                _deltaSaveTimer.Change(DeltaSaveDebounceMs, Timeout.Infinite);
            }
            catch (ObjectDisposedException)
            {
            }
        }

        private void OnDeltaSaveTimerTick(object? state)
        {
            if (Interlocked.Exchange(ref _deltaSaveDirty, 0) == 0)
            {
                return;
            }

            SaveFirewallDeltaState();
        }

        private void SaveFirewallDeltaState()
        {
            Interlocked.Exchange(ref _deltaSaveDirty, 0);
            if (!_isFileLoggingEnabled) return;
            lock (_deltaStateSync)
            {
                try
                {
                    List<string> keys = _firewallDeltaTracker.ExportRememberedKeys();
                    string tmp = _firewallDeltaStatePath + ".tmp";
                    File.WriteAllLines(tmp, keys);
                    File.Move(tmp, _firewallDeltaStatePath, overwrite: true);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    System.Diagnostics.Trace.WriteLine($"[AppLogger] Failed to save firewall delta state: {ex.Message}");
                }
            }
        }

        public int ExportFirewallHistory(string destinationFilePath) =>
            _firewallFileLogger.ExportSanitizedHistory(destinationFilePath);

        internal IReadOnlyList<LogEntry> GetLogEntriesSnapshot()
        {
            lock (_uiLock)
            {
                return new System.Collections.Generic.List<LogEntry>(LogEntries);
            }
        }

        internal async Task StopAndFlushAsync()
        {
            _uiFlushTimer.Change(Timeout.Infinite, Timeout.Infinite);
            _deltaSaveTimer.Change(Timeout.Infinite, Timeout.Infinite);
            _logChannel.Writer.TryComplete();
            await _writerTask.ConfigureAwait(false);
            FlushPendingUiEntries();
            if (Interlocked.Exchange(ref _deltaSaveDirty, 0) != 0)
            {
                SaveFirewallDeltaState();
            }
            _firewallFileLogger.Flush();
            _firewallFileLogger.Dispose();
        }

        public void Dispose()
        {
            _uiFlushTimer.Dispose();
            _deltaSaveTimer.Dispose();
            if (Interlocked.Exchange(ref _deltaSaveDirty, 0) != 0)
            {
                SaveFirewallDeltaState();
            }
            _logChannel.Writer.TryComplete();
            _firewallFileLogger.Dispose();
        }

        private async Task ProcessLogQueue()
        {
            StreamWriter? writer = null;
            try
            {
                while (await _logChannel.Reader.WaitToReadAsync())
                {
                    bool wroteAny = false;
                    while (_logChannel.Reader.TryRead(out var entry))
                    {
                        if (_isFileLoggingEnabled)
                        {
                            writer ??= new StreamWriter(_logFilePath, append: true) { AutoFlush = false };
                            await writer.WriteLineAsync($"[{entry.Timestamp:yyyy-MM-dd HH:mm:ss.fff}] [{entry.LevelStr}] [{entry.Source}] {entry.Message}");
                            wroteAny = true;
                        }
                        EnqueuePendingUiEntry(entry);
                    }

                    if (wroteAny && writer != null)
                    {
                        await writer.FlushAsync();
                    }
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"AppLogger error: {ex.Message}");
            }
            finally
            {
                if (writer != null)
                {
                    await writer.DisposeAsync();
                }
            }
        }

        private void EnqueuePendingUiEntry(LogEntry entry)
        {
            _pendingUiEntries.Enqueue(entry);
            int count = Interlocked.Increment(ref _pendingUiEntryCount);
            while (count > MaxPendingUiEntries && _pendingUiEntries.TryDequeue(out _))
            {
                count = Interlocked.Decrement(ref _pendingUiEntryCount);
            }
        }

        private void ScheduleUiBatchFlush()
        {
            if (_pendingUiEntries.IsEmpty)
            {
                return;
            }

            var dispatcher = Application.Current?.Dispatcher;
            if (dispatcher != null)
            {
                if (Interlocked.CompareExchange(ref _uiDispatchPending, 1, 0) != 0)
                {
                    return;
                }

                _ = dispatcher.BeginInvoke(DispatcherPriority.Background, () =>
                {
                    Interlocked.Exchange(ref _uiDispatchPending, 0);
                    FlushPendingUiEntries();
                });
            }
            else
            {
                FlushPendingUiEntries();
            }
        }

        internal void FlushPendingUiEntries()
        {
            if (_pendingUiEntries.IsEmpty)
            {
                return;
            }

            lock (_uiLock)
            {
                var batch = new List<LogEntry>();
                while (_pendingUiEntries.TryDequeue(out var entry))
                {
                    Interlocked.Decrement(ref _pendingUiEntryCount);
                    batch.Add(entry);
                }

                if (batch.Count == 0)
                {
                    return;
                }

                int maxEntries = Math.Max(1, MaxLogEntries);
                if (batch.Count >= maxEntries)
                {
                    _logEntries.ReplaceAll(batch.GetRange(batch.Count - maxEntries, maxEntries));
                }
                else
                {
                    int overflow = (_logEntries.Count + batch.Count) - maxEntries;
                    if (overflow >= _logEntries.Count)
                    {
                        _logEntries.Clear();
                    }
                    else
                    {
                        while (overflow > 0 && _logEntries.Count > 0)
                        {
                            _logEntries.RemoveAt(0);
                            overflow--;
                        }
                    }

                    for (int i = 0; i < batch.Count; i++)
                    {
                        _logEntries.Add(batch[i]);
                    }
                }

                UiDispatchCount++;
            }
        }

        public void Clear()
        {
            while (_pendingUiEntries.TryDequeue(out _))
            {
                Interlocked.Decrement(ref _pendingUiEntryCount);
            }

            var dispatcher = Application.Current?.Dispatcher;
            if (dispatcher != null && !dispatcher.CheckAccess())
            {
                dispatcher.BeginInvoke(new Action(() =>
                {
                    lock (_uiLock)
                    {
                        _logEntries.Clear();
                    }
                }));
            }
            else
            {
                lock (_uiLock)
                {
                    _logEntries.Clear();
                }
            }
        }

        private static void MigrateLegacyLogs(string oldDir, string newDir)
        {
            try
            {
                if (Directory.Exists(oldDir) && !string.Equals(Path.GetFullPath(oldDir), Path.GetFullPath(newDir), StringComparison.OrdinalIgnoreCase))
                {
                    foreach (var file in Directory.GetFiles(oldDir))
                    {
                        var destFile = Path.Combine(newDir, Path.GetFileName(file));
                        if (!File.Exists(destFile))
                        {
                            try { File.Move(file, destFile); }
                            catch (Exception moveEx) { System.Diagnostics.Trace.WriteLine($"[AppLogger] Legacy log move skipped '{file}': {moveEx.Message}"); }
                        }
                    }
                    if (Directory.GetFiles(oldDir).Length == 0 && Directory.GetDirectories(oldDir).Length == 0)
                    {
                        try { Directory.Delete(oldDir); }
                        catch (Exception delEx) { System.Diagnostics.Trace.WriteLine($"[AppLogger] Legacy log dir cleanup skipped '{oldDir}': {delEx.Message}"); }
                    }
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Trace.WriteLine($"[AppLogger] Legacy log migration skipped: {ex.Message}");
            }
        }
        private static void CleanupOldLogs(string logsDir, int retentionDays = 30)
        {
            try
            {
                if (!Directory.Exists(logsDir)) return;
                var cutoff = DateTime.Now.Date.AddDays(-retentionDays);
                var files = Directory.GetFiles(logsDir, "app_*.log");
                foreach (var file in files)
                {
                    try
                    {
                        var name = Path.GetFileNameWithoutExtension(file);
                        if (name.StartsWith("app_") && DateTime.TryParse(name.Substring(4), out var fileDate))
                        {
                            if (fileDate < cutoff)
                            {
                                File.Delete(file);
                            }
                        }
                        else if (File.GetLastWriteTime(file) < cutoff)
                        {
                            File.Delete(file);
                        }
                    }
                    catch (Exception fileEx) { System.Diagnostics.Trace.WriteLine($"[AppLogger] Log retention delete skipped '{file}': {fileEx.Message}"); }
                }
            }
            catch (Exception ex) { System.Diagnostics.Trace.WriteLine($"[AppLogger] Log retention scan failed: {ex.Message}"); }
        }
    }
}
