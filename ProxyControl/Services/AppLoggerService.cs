using System;
using System.Collections.ObjectModel;
using System.IO;
using System.Threading.Channels;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Threading;
using ProxyControl.Diagnostics;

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

    public class AppLoggerService
    {
        private static AppLoggerService? _instance;
        public static AppLoggerService Instance => _instance ??= new AppLoggerService();

        private readonly Channel<LogEntry> _logChannel;
        private readonly string _logFilePath;
        private readonly object _uiLock = new object();
        private readonly Task _writerTask;

        public ObservableCollection<LogEntry> LogEntries { get; } = new ObservableCollection<LogEntry>();

        internal event Action<LogEntry>? EntryLogged;

        public int MaxLogEntries { get; set; } = 1000;
        public LogLevel MinLevel { get; set; } = LogLevel.Debug;

        private AppLoggerService()
            : this(GetDefaultLogsDir(), emitStartupEntry: true, runMaintenance: true)
        {
        }

        internal AppLoggerService(string logsDir, bool emitStartupEntry = false)
            : this(logsDir, emitStartupEntry, runMaintenance: false)
        {
        }

        private AppLoggerService(string logsDir, bool emitStartupEntry, bool runMaintenance)
        {
            if (!Directory.Exists(logsDir)) Directory.CreateDirectory(logsDir);

            if (runMaintenance)
            {
                var oldLogsDir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Logs");
                MigrateLegacyLogs(oldLogsDir, logsDir);
                Task.Run(() => CleanupOldLogs(logsDir, 30));
            }

            _logFilePath = Path.Combine(logsDir, $"app_{DateTime.Now:yyyy-MM-dd}.log");

            _logChannel = Channel.CreateBounded<LogEntry>(new BoundedChannelOptions(5000)
            {
                SingleReader = true,
                SingleWriter = false,
                FullMode = BoundedChannelFullMode.DropOldest
            });
            _writerTask = Task.Run(ProcessLogQueue);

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

        internal IReadOnlyList<LogEntry> GetLogEntriesSnapshot()
        {
            lock (_uiLock)
            {
                return new System.Collections.Generic.List<LogEntry>(LogEntries);
            }
        }

        internal Task StopAndFlushAsync()
        {
            _logChannel.Writer.TryComplete();
            return _writerTask;
        }

        private async Task ProcessLogQueue()
        {
            try
            {
                await using var writer = new StreamWriter(_logFilePath, append: true) { AutoFlush = false };
                while (await _logChannel.Reader.WaitToReadAsync())
                {
                    bool wroteAny = false;
                    while (_logChannel.Reader.TryRead(out var entry))
                    {
                        // Write to file
                        await writer.WriteLineAsync($"[{entry.Timestamp:yyyy-MM-dd HH:mm:ss.fff}] [{entry.LevelStr}] [{entry.Source}] {entry.Message}");
                        wroteAny = true;

                        // Update UI (throttled)
                        var dispatcher = Application.Current?.Dispatcher;
                        if (dispatcher != null)
                        {
                            _ = dispatcher.BeginInvoke(DispatcherPriority.Background, () => AddEntryToUiCollection(entry));
                        }
                        else
                        {
                            AddEntryToUiCollection(entry);
                        }
                    }

                    if (wroteAny)
                    {
                        await writer.FlushAsync();
                    }
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"AppLogger error: {ex.Message}");
            }
        }

        private void AddEntryToUiCollection(LogEntry entry)
        {
            lock (_uiLock)
            {
                LogEntries.Add(entry);
                while (LogEntries.Count > MaxLogEntries)
                {
                    LogEntries.RemoveAt(0);
                }
            }
        }

        public void Clear()
        {
            Application.Current?.Dispatcher?.Invoke(() =>
            {
                lock (_uiLock)
                {
                    LogEntries.Clear();
                }
            });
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
