using Microsoft.Data.Sqlite;
using ProxyControl.Helpers;
using ProxyControl.Models;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;

namespace ProxyControl.Services
{
    public class TrafficMonitorService : IDisposable
    {
        private int _disposed;
        public event Action<ConnectionHistoryItem>? ConnectionCreated;
        public event Action? OverallStatsUpdated;

        public long TotalCurrentDownloadSpeed { get; private set; }
        public long TotalCurrentUploadSpeed { get; private set; }
        private int _activeConnections;
        public int TotalActiveConnections => Math.Max(0, _activeConnections);

        public const int MaxLiveProcessEntries = 512;
        private readonly ConcurrentDictionary<string, ProcessTrafficData> _liveProcessStats
            = new ConcurrentDictionary<string, ProcessTrafficData>(StringComparer.OrdinalIgnoreCase);
        public int LiveProcessCount => _liveProcessStats.Count;

        public ObservableCollection<ProcessTrafficData> DisplayedProcessList { get; private set; }
            = new BatchObservableCollection<ProcessTrafficData>();

        private readonly string _logsPath;
        private readonly string _dbPath;
        private readonly string _connectionString;
        private readonly Task _dbInitTask;

        private readonly Channel<ConnectionHistoryItem> _logChannel;
        private readonly CancellationTokenSource _servicesCts;

        private readonly ConcurrentQueue<ConnectionHistoryItem> _pendingConnections = new ConcurrentQueue<ConnectionHistoryItem>();
        private int _pendingConnectionCount;
        private const int MaxPendingConnections = 20000;
        private readonly ConcurrentDictionary<string, TrafficDelta> _pendingTraffic = new ConcurrentDictionary<string, TrafficDelta>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, Queue<ConnectionHistoryItem>> _pausedConnectionsByProcess = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, (long Down, long Up)> _pausedTrafficByProcess = new(StringComparer.OrdinalIgnoreCase);
        private volatile bool _isUiRedrawPaused;
        private bool _hasPendingUiFlush;
        private int _pendingProcessListSync;

        private readonly DispatcherTimer _uiBatchTimer;
        private const int UiRefreshRateMs = 250;
        private DateTime _lastSpeedUpdateUtc = DateTime.UtcNow;

        public bool IsUiRedrawPaused => _isUiRedrawPaused;
        public bool IsUiBatchTimerRunning => _uiBatchTimer.IsEnabled;

        private class TrafficDelta
        {
            public long Down;
            public long Up;
        }

        public bool IsLiveMode { get; set; } = true;

        public TrafficMonitorService(string? dataDirectory = null)
        {
            if (!string.IsNullOrWhiteSpace(dataDirectory))
            {
                _logsPath = dataDirectory;
                if (!Directory.Exists(_logsPath)) Directory.CreateDirectory(_logsPath);
            }
            else
            {
                var appData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                _logsPath = Path.Combine(appData, "ProxyManagerApp", "TrafficLogs");
                if (!Directory.Exists(_logsPath)) Directory.CreateDirectory(_logsPath);

                var oldLogsPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "TrafficLogs");
                MigrateLegacyLogs(oldLogsPath, _logsPath);
            }

            _dbPath = Path.Combine(_logsPath, "traffic.db");
            _connectionString = $"Data Source={_dbPath}";
            _dbInitTask = Task.Run(() =>
            {
                InitializeDatabase();
                MigrateJsonlToSqlite();
                CleanupOldLogs(30);
            });

            _logChannel = Channel.CreateBounded<ConnectionHistoryItem>(new BoundedChannelOptions(25000)
            {
                SingleReader = true,
                SingleWriter = false,
                FullMode = BoundedChannelFullMode.DropOldest
            });
            _servicesCts = new CancellationTokenSource();

            Task.Run(() => LogWriterLoop(_servicesCts.Token));

            _uiBatchTimer = new DispatcherTimer(DispatcherPriority.Background);
            _uiBatchTimer.Interval = TimeSpan.FromMilliseconds(UiRefreshRateMs);
            _uiBatchTimer.Tick += OnUiBatchTick;
            _uiBatchTimer.Start();
        }

        public ProcessTrafficData GetOrAddLiveProcess(string processName, string processPath, ImageSource? icon)
        {
            if (!_liveProcessStats.TryGetValue(processName, out var process))
            {
                if (_liveProcessStats.Count >= MaxLiveProcessEntries)
                {
                    EvictInactiveLiveProcesses();
                }

                var newData = new ProcessTrafficData
                {
                    ProcessName = processName,
                    ProcessPath = processPath,
                    Icon = icon
                };

                process = _liveProcessStats.GetOrAdd(processName, newData);
                if (ReferenceEquals(process, newData) && IsLiveMode)
                {
                    Interlocked.Exchange(ref _pendingProcessListSync, 1);
                    if (_isUiRedrawPaused)
                    {
                        _hasPendingUiFlush = true;
                    }
                }
            }

            if (string.IsNullOrWhiteSpace(process.ProcessPath) && !string.IsNullOrWhiteSpace(processPath))
                process.ProcessPath = processPath;
            if (process.Icon == null && icon != null)
                process.Icon = icon;
            return process;
        }

        private void EvictInactiveLiveProcesses()
        {
            if (_liveProcessStats.Count < MaxLiveProcessEntries)
            {
                return;
            }

            int toRemove = _liveProcessStats.Count - MaxLiveProcessEntries + 1;
            var inactiveCandidates = _liveProcessStats
                .Where(kv => kv.Value.CurrentTotalSpeed == 0
                             && Interlocked.Read(ref kv.Value.BytesDownLastSecond) == 0
                             && Interlocked.Read(ref kv.Value.BytesUpLastSecond) == 0)
                .OrderBy(kv => kv.Value.TotalTraffic)
                .Take(toRemove)
                .Select(kv => kv.Key)
                .ToList();

            foreach (var key in inactiveCandidates)
            {
                _liveProcessStats.TryRemove(key, out _);
            }

            if (_liveProcessStats.Count >= MaxLiveProcessEntries)
            {
                int remaining = _liveProcessStats.Count - MaxLiveProcessEntries + 1;
                var lowestTraffic = _liveProcessStats
                    .OrderBy(kv => kv.Value.TotalTraffic)
                    .Take(remaining)
                    .Select(kv => kv.Key)
                    .ToList();

                foreach (var key in lowestTraffic)
                {
                    _liveProcessStats.TryRemove(key, out _);
                }
            }
        }

        public void AddLiveTraffic(string processName, long bytes, bool isDownload)
        {
            if (_liveProcessStats.TryGetValue(processName, out var stats))
            {
                if (isDownload) Interlocked.Add(ref stats.BytesDownLastSecond, bytes);
                else Interlocked.Add(ref stats.BytesUpLastSecond, bytes);
            }

            _pendingTraffic.AddOrUpdate(processName,
                _ => new TrafficDelta { Down = isDownload ? bytes : 0, Up = isDownload ? 0 : bytes },
                (_, delta) =>
                {
                    if (isDownload) Interlocked.Add(ref delta.Down, bytes);
                    else Interlocked.Add(ref delta.Up, bytes);
                    return delta;
                });
        }

        public ConnectionHistoryItem CreateConnectionItem(
            string processName,
            ImageSource? icon,
            string host,
            string status,
            string details,
            string? flagUrl,
            string color,
            TrafficType trafficType = TrafficType.TCP,
            string processPath = "")
        {
            var item = new ConnectionHistoryItem
            {
                Timestamp = DateTime.Now,
                ProcessName = processName,
                ProcessPath = processPath,
                Host = host,
                Status = status,
                Details = details,
                FlagUrl = flagUrl,
                Color = color,
                Type = trafficType
            };

            GetOrAddLiveProcess(processName, processPath, icon);
            _pendingConnections.Enqueue(item);
            int count = Interlocked.Increment(ref _pendingConnectionCount);
            Interlocked.Increment(ref _activeConnections);
            while (count > MaxPendingConnections && _pendingConnections.TryDequeue(out _))
            {
                count = Interlocked.Decrement(ref _pendingConnectionCount);
            }
            ConnectionCreated?.Invoke(item);
            return item;
        }

        public void CompleteConnection(ConnectionHistoryItem item)
        {
            if (Interlocked.Decrement(ref _activeConnections) < 0)
                Interlocked.Exchange(ref _activeConnections, 0);
            _logChannel.Writer.TryWrite(item);
        }

        public void SetUiRedrawPaused(bool paused)
        {
            if (_isUiRedrawPaused == paused)
                return;

            _isUiRedrawPaused = paused;
            if (paused)
            {
                _uiBatchTimer.Stop();
            }
            else
            {
                _lastSpeedUpdateUtc = DateTime.UtcNow;
                foreach (var stats in _liveProcessStats.Values)
                {
                    Interlocked.Exchange(ref stats.BytesDownLastSecond, 0);
                    Interlocked.Exchange(ref stats.BytesUpLastSecond, 0);
                }

                if (IsLiveMode)
                {
                    _uiBatchTimer.Start();
                }
                SyncDisplayedProcessListIfLive();
                if (_hasPendingUiFlush || !_pendingConnections.IsEmpty || !_pendingTraffic.IsEmpty)
                {
                    FlushUiBatch();
                }
            }
        }

        private void SyncDisplayedProcessListIfLive()
        {
            if (!IsLiveMode)
                return;

            Interlocked.Exchange(ref _pendingProcessListSync, 0);
            var existing = new HashSet<string>(DisplayedProcessList.Select(p => p.ProcessName), StringComparer.OrdinalIgnoreCase);
            var missing = _liveProcessStats.Values.Where(p => !existing.Contains(p.ProcessName)).ToList();
            if (missing.Count == 0)
                return;

            if (DisplayedProcessList is BatchObservableCollection<ProcessTrafficData> batchList)
            {
                var combined = DisplayedProcessList.Concat(missing).ToList();
                batchList.ReplaceAll(combined);
            }
            else
            {
                foreach (var proc in missing)
                    DisplayedProcessList.Add(proc);
            }
        }

        private void OnUiBatchTick(object? sender, EventArgs e)
        {
            FlushUiBatch();
        }

        internal void FlushUiBatch()
        {
            if (!IsLiveMode) return;

            if (_isUiRedrawPaused)
            {
                BufferPendingUpdatesWhilePaused();
                return;
            }

            _hasPendingUiFlush = false;
            if (Interlocked.Exchange(ref _pendingProcessListSync, 0) == 1)
            {
                SyncDisplayedProcessListIfLive();
            }

            var groupedConnections = new Dictionary<string, List<ConnectionHistoryItem>>(StringComparer.OrdinalIgnoreCase);
            foreach (var kvp in _pausedConnectionsByProcess)
            {
                if (kvp.Value.Count > 0)
                {
                    groupedConnections[kvp.Key] = new List<ConnectionHistoryItem>(kvp.Value);
                }
            }
            _pausedConnectionsByProcess.Clear();

            while (_pendingConnections.TryDequeue(out var item))
            {
                Interlocked.Decrement(ref _pendingConnectionCount);
                if (!groupedConnections.TryGetValue(item.ProcessName, out var list))
                {
                    list = new List<ConnectionHistoryItem>();
                    groupedConnections[item.ProcessName] = list;
                }
                list.Add(item);
            }

            foreach (var kvp in groupedConnections)
            {
                if (!_liveProcessStats.TryGetValue(kvp.Key, out var stats))
                    continue;

                // Keep only latest 1000 and reverse so newest items are first
                var items = kvp.Value;
                if (items.Count > 1000)
                {
                    items = items.GetRange(items.Count - 1000, 1000);
                }
                items.Reverse();

                var batchConn = (BatchObservableCollection<ConnectionHistoryItem>)stats.Connections;
                batchConn.PrependBatchAndTrim(items, 10000);
            }

            foreach (var kvp in _pausedTrafficByProcess)
            {
                if (_liveProcessStats.TryGetValue(kvp.Key, out var stats))
                {
                    stats.TotalDownload += kvp.Value.Down;
                    stats.TotalUpload += kvp.Value.Up;
                }
            }
            _pausedTrafficByProcess.Clear();

            foreach (var kvp in _liveProcessStats)
            {
                var processName = kvp.Key;
                var stats = kvp.Value;

                if (_pendingTraffic.TryRemove(processName, out var delta))
                {
                    stats.TotalDownload += delta.Down;
                    stats.TotalUpload += delta.Up;
                }
            }

            var now = DateTime.UtcNow;
            var elapsed = (now - _lastSpeedUpdateUtc).TotalSeconds;
            if (elapsed >= 0.5)
            {
                _lastSpeedUpdateUtc = now;
                UpdateSpeeds(elapsed);
            }
        }

        private void BufferPendingUpdatesWhilePaused()
        {
            while (_pendingConnections.TryDequeue(out var item))
            {
                Interlocked.Decrement(ref _pendingConnectionCount);
                if (!_pausedConnectionsByProcess.TryGetValue(item.ProcessName, out var queue))
                {
                    queue = new Queue<ConnectionHistoryItem>();
                    _pausedConnectionsByProcess[item.ProcessName] = queue;
                }
                queue.Enqueue(item);
                while (queue.Count > 1000)
                {
                    queue.Dequeue();
                }
                _hasPendingUiFlush = true;
            }

            foreach (var kvp in _liveProcessStats)
            {
                if (_pendingTraffic.TryRemove(kvp.Key, out var delta))
                {
                    _pausedTrafficByProcess.TryGetValue(kvp.Key, out var existing);
                    _pausedTrafficByProcess[kvp.Key] = (existing.Down + delta.Down, existing.Up + delta.Up);
                    _hasPendingUiFlush = true;
                }
            }
        }

        private void UpdateSpeeds(double elapsedSeconds)
        {
            if (elapsedSeconds <= 0.001) elapsedSeconds = 0.5;

            long totalDown = 0;
            long totalUp = 0;

            foreach (var kvp in _liveProcessStats)
            {
                var stats = kvp.Value;
                long down = Interlocked.Exchange(ref stats.BytesDownLastSecond, 0);
                long up = Interlocked.Exchange(ref stats.BytesUpLastSecond, 0);

                long downSpeed = (long)Math.Round(down / elapsedSeconds);
                long upSpeed = (long)Math.Round(up / elapsedSeconds);

                if (stats.CurrentDownloadSpeed != downSpeed) stats.CurrentDownloadSpeed = downSpeed;
                if (stats.CurrentUploadSpeed != upSpeed) stats.CurrentUploadSpeed = upSpeed;

                totalDown += downSpeed;
                totalUp += upSpeed;
            }

            TotalCurrentDownloadSpeed = totalDown;
            TotalCurrentUploadSpeed = totalUp;

            OverallStatsUpdated?.Invoke();
        }

        public static string FormatSpeed(long bytesPerSec)
        {
            if (bytesPerSec < 1024)
                return $"{bytesPerSec} B/s";
            if (bytesPerSec < 1024 * 1024)
                return $"{bytesPerSec / 1024.0:F1} KB/s";
            if (bytesPerSec < 1024 * 1024 * 1024)
                return $"{bytesPerSec / (1024.0 * 1024.0):F1} MB/s";
            return $"{bytesPerSec / (1024.0 * 1024.0 * 1024.0):F2} GB/s";
        }

        private void InitializeDatabase()
        {
            try
            {
                using var conn = new SqliteConnection(_connectionString);
                conn.Open();

                using var cmdPragma = conn.CreateCommand();
                cmdPragma.CommandText = @"
                    PRAGMA journal_mode = WAL;
                    PRAGMA synchronous = NORMAL;
                ";
                cmdPragma.ExecuteNonQuery();

                using var cmdTable = conn.CreateCommand();
                cmdTable.CommandText = @"
                    CREATE TABLE IF NOT EXISTS connections (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        process_name TEXT NOT NULL,
                        process_path TEXT,
                        host TEXT NOT NULL,
                        status TEXT,
                        details TEXT,
                        flag_url TEXT,
                        color TEXT,
                        traffic_type INTEGER NOT NULL DEFAULT 0,
                        bytes_down INTEGER NOT NULL DEFAULT 0,
                        bytes_up INTEGER NOT NULL DEFAULT 0
                    );

                    CREATE INDEX IF NOT EXISTS idx_connections_timestamp ON connections(timestamp);
                    CREATE INDEX IF NOT EXISTS idx_connections_proc_time ON connections(process_name, timestamp);
                ";
                cmdTable.ExecuteNonQuery();
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Error("TrafficMonitor", $"Failed to initialize SQLite database: {ex.Message}");
            }
        }

        private async Task LogWriterLoop(CancellationToken token)
        {
            try
            {
                await _dbInitTask.ConfigureAwait(false);
                while (await _logChannel.Reader.WaitToReadAsync(token))
                {
                    var batch = new List<ConnectionHistoryItem>();
                    while (_logChannel.Reader.TryRead(out var item))
                    {
                        batch.Add(item);
                        if (batch.Count >= 500) break;
                    }

                    if (batch.Count > 0)
                    {
                        await InsertBatchAsync(batch);
                    }
                }
            }
            catch (OperationCanceledException) { }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Error("TrafficMonitor", $"LogWriterLoop error: {ex.Message}");
            }
        }

        private async Task InsertBatchAsync(List<ConnectionHistoryItem> batch)
        {
            try
            {
                await using var conn = new SqliteConnection(_connectionString);
                await conn.OpenAsync();

                await using var tx = conn.BeginTransaction();
                await using var cmd = conn.CreateCommand();
                cmd.Transaction = tx;
                cmd.CommandText = @"
                    INSERT INTO connections (
                        timestamp, process_name, process_path, host, status, details, flag_url, color, traffic_type, bytes_down, bytes_up
                    ) VALUES (
                        @timestamp, @process_name, @process_path, @host, @status, @details, @flag_url, @color, @traffic_type, @bytes_down, @bytes_up
                    );";

                var pTimestamp = cmd.Parameters.Add("@timestamp", SqliteType.Text);
                var pProcName = cmd.Parameters.Add("@process_name", SqliteType.Text);
                var pProcPath = cmd.Parameters.Add("@process_path", SqliteType.Text);
                var pHost = cmd.Parameters.Add("@host", SqliteType.Text);
                var pStatus = cmd.Parameters.Add("@status", SqliteType.Text);
                var pDetails = cmd.Parameters.Add("@details", SqliteType.Text);
                var pFlagUrl = cmd.Parameters.Add("@flag_url", SqliteType.Text);
                var pColor = cmd.Parameters.Add("@color", SqliteType.Text);
                var pTrafficType = cmd.Parameters.Add("@traffic_type", SqliteType.Integer);
                var pBytesDown = cmd.Parameters.Add("@bytes_down", SqliteType.Integer);
                var pBytesUp = cmd.Parameters.Add("@bytes_up", SqliteType.Integer);

                foreach (var item in batch)
                {
                    pTimestamp.Value = item.Timestamp.ToString("yyyy-MM-dd HH:mm:ss.fff");
                    pProcName.Value = item.ProcessName ?? "";
                    pProcPath.Value = item.ProcessPath ?? "";
                    pHost.Value = item.Host ?? "";
                    pStatus.Value = item.Status ?? "";
                    pDetails.Value = item.Details ?? "";
                    pFlagUrl.Value = (object?)item.FlagUrl ?? DBNull.Value;
                    pColor.Value = item.Color ?? "White";
                    pTrafficType.Value = (int)item.Type;
                    pBytesDown.Value = item.BytesDown;
                    pBytesUp.Value = item.BytesUp;

                    await cmd.ExecuteNonQueryAsync();
                }

                await tx.CommitAsync();
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Error("TrafficMonitor", $"InsertBatchAsync error: {ex.Message}");
            }
        }

        public async Task LoadHistoryAsync(
            DateTime start,
            DateTime end,
            TimeSpan? startTime = null,
            TimeSpan? endTime = null,
            CancellationToken token = default)
        {
            IsLiveMode = false;
            _uiBatchTimer.Stop();
            await _dbInitTask.ConfigureAwait(false);

            var resultDict = new Dictionary<string, ProcessTrafficData>(StringComparer.OrdinalIgnoreCase);

            await Task.Run(async () =>
            {
                var startDateTime = start.Date + (startTime ?? TimeSpan.Zero);
                var endDateTime = end.Date + (endTime ?? new TimeSpan(0, 23, 59, 59, 999));
                var startStr = startDateTime.ToString("yyyy-MM-dd HH:mm:ss.fff");
                var endStr = endDateTime.ToString("yyyy-MM-dd HH:mm:ss.fff");

                await using var conn = new SqliteConnection(_connectionString);
                await conn.OpenAsync(token);

                await using var cmd = conn.CreateCommand();
                cmd.CommandText = @"
                    SELECT timestamp, process_name, process_path, host, status, details, flag_url, color, traffic_type, bytes_down, bytes_up
                    FROM connections
                    WHERE timestamp >= @startStr AND timestamp <= @endStr
                    ORDER BY timestamp DESC;";
                cmd.Parameters.AddWithValue("@startStr", startStr);
                cmd.Parameters.AddWithValue("@endStr", endStr);

                await using var reader = await cmd.ExecuteReaderAsync(token);
                while (await reader.ReadAsync(token))
                {
                    token.ThrowIfCancellationRequested();

                    var tsStr = reader.GetString(0);
                    var procName = reader.GetString(1);
                    var procPath = reader.IsDBNull(2) ? "" : reader.GetString(2);
                    var host = reader.GetString(3);
                    var status = reader.IsDBNull(4) ? "" : reader.GetString(4);
                    var details = reader.IsDBNull(5) ? "" : reader.GetString(5);
                    var flagUrl = reader.IsDBNull(6) ? null : reader.GetString(6);
                    var color = reader.IsDBNull(7) ? "White" : reader.GetString(7);
                    var trafficType = (TrafficType)reader.GetInt32(8);
                    var bytesDown = reader.GetInt64(9);
                    var bytesUp = reader.GetInt64(10);

                    DateTime.TryParse(tsStr, out var timestamp);

                    var item = new ConnectionHistoryItem
                    {
                        Timestamp = timestamp,
                        ProcessName = procName,
                        ProcessPath = procPath,
                        Host = host,
                        Status = status,
                        Details = details,
                        FlagUrl = flagUrl,
                        Color = color,
                        Type = trafficType,
                        BytesDown = bytesDown,
                        BytesUp = bytesUp
                    };

                    if (!resultDict.TryGetValue(procName, out var pData))
                    {
                        pData = new ProcessTrafficData
                        {
                            ProcessName = procName,
                            ProcessPath = procPath
                        };
                        resultDict[procName] = pData;
                    }

                    if (string.IsNullOrWhiteSpace(pData.ProcessPath) && !string.IsNullOrWhiteSpace(procPath))
                    {
                        pData.ProcessPath = procPath;
                    }

                    pData.TotalDownload += bytesDown;
                    pData.TotalUpload += bytesUp;

                    if (pData.Connections.Count < 1000)
                    {
                        pData.Connections.Add(item);
                    }
                }
            }, token);

            token.ThrowIfCancellationRequested();

            foreach (var p in resultDict.Values)
            {
                p.Icon = !string.IsNullOrWhiteSpace(p.ProcessPath)
                    ? IconHelper.GetIconByPath(p.ProcessPath, p.ProcessPath)
                    : _liveProcessStats.TryGetValue(p.ProcessName, out var liveP)
                        ? liveP.Icon
                        : IconHelper.GetIconByProcessName(p.ProcessName);
            }

            await Application.Current.Dispatcher.InvokeAsync(() =>
            {
                if (token.IsCancellationRequested) return;
                DisplayedProcessList.Clear();
                foreach (var p in resultDict.Values.OrderByDescending(x => x.TotalTraffic))
                {
                    DisplayedProcessList.Add(p);
                }
            }, DispatcherPriority.Background);
        }

        public void SwitchToLiveMode()
        {
            IsLiveMode = true;
            if (!_isUiRedrawPaused)
            {
                _uiBatchTimer.Start();
            }
            Application.Current?.Dispatcher?.BeginInvoke(System.Windows.Threading.DispatcherPriority.Background, () =>
            {
                DisplayedProcessList.Clear();
                foreach (var p in _liveProcessStats.Values)
                {
                    DisplayedProcessList.Add(p);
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
                            catch (Exception moveEx) { AppLoggerService.Instance.Debug("TrafficMonitor", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"Legacy traffic move skipped: {moveEx.Message}")); }
                        }
                    }
                    if (Directory.GetFiles(oldDir).Length == 0 && Directory.GetDirectories(oldDir).Length == 0)
                    {
                        try { Directory.Delete(oldDir); }
                        catch (Exception delEx) { AppLoggerService.Instance.Debug("TrafficMonitor", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"Legacy traffic dir cleanup skipped: {delEx.Message}")); }
                    }
                }
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Debug("TrafficMonitor", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"Legacy traffic migration skipped: {ex.Message}"));
            }
        }

        private void CleanupOldLogs(int retentionDays = 30)
        {
            try
            {
                var cutoff = DateTime.Now.Date.AddDays(-retentionDays);
                var cutoffStr = cutoff.ToString("yyyy-MM-dd HH:mm:ss.fff");

                using var conn = new SqliteConnection(_connectionString);
                conn.Open();

                using var cmd = conn.CreateCommand();
                cmd.CommandText = "DELETE FROM connections WHERE timestamp < @cutoffStr;";
                cmd.Parameters.AddWithValue("@cutoffStr", cutoffStr);
                cmd.ExecuteNonQuery();

                if (Directory.Exists(_logsPath))
                {
                    foreach (var file in Directory.GetFiles(_logsPath, "log_*.jsonl"))
                    {
                        try
                        {
                            var name = Path.GetFileNameWithoutExtension(file);
                            if (name.StartsWith("log_") && DateTime.TryParse(name.Substring(4), out var fileDate))
                            {
                                if (fileDate < cutoff) File.Delete(file);
                            }
                            else if (File.GetLastWriteTime(file) < cutoff)
                            {
                                File.Delete(file);
                            }
                        }
                        catch (Exception fileEx)
                        {
                            AppLoggerService.Instance.Debug("TrafficMonitor", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"Old JSONL cleanup skipped '{file}': {fileEx.Message}"));
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Warning("TrafficMonitor", $"CleanupOldLogs error: {ex.Message}");
            }
        }

        private void MigrateJsonlToSqlite()
        {
            try
            {
                if (!Directory.Exists(_logsPath)) return;

                var files = Directory.GetFiles(_logsPath, "log_*.jsonl");
                if (files.Length == 0) return;

                AppLoggerService.Instance.Info("TrafficMonitor", $"Found {files.Length} legacy JSONL log files. Starting migration to SQLite...");

                using var conn = new SqliteConnection(_connectionString);
                conn.Open();

                foreach (var file in files)
                {
                    try
                    {
                        var items = new List<ConnectionHistoryItem>();
                        foreach (var line in File.ReadLines(file))
                        {
                            try
                            {
                                var item = JsonSerializer.Deserialize<ConnectionHistoryItem>(line);
                                if (item != null) items.Add(item);
                            }
                            catch (Exception lineEx)
                            {
                                AppLoggerService.Instance.Debug("TrafficMonitor", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"Corrupt legacy traffic JSONL line skipped: {lineEx.Message}"));
                            }
                        }

                        if (items.Count > 0)
                        {
                            using var tx = conn.BeginTransaction();
                            using var cmd = conn.CreateCommand();
                            cmd.Transaction = tx;
                            cmd.CommandText = @"
                                INSERT INTO connections (
                                    timestamp, process_name, process_path, host, status, details, flag_url, color, traffic_type, bytes_down, bytes_up
                                ) VALUES (
                                    @timestamp, @process_name, @process_path, @host, @status, @details, @flag_url, @color, @traffic_type, @bytes_down, @bytes_up
                                );";

                            var pTimestamp = cmd.Parameters.Add("@timestamp", SqliteType.Text);
                            var pProcName = cmd.Parameters.Add("@process_name", SqliteType.Text);
                            var pProcPath = cmd.Parameters.Add("@process_path", SqliteType.Text);
                            var pHost = cmd.Parameters.Add("@host", SqliteType.Text);
                            var pStatus = cmd.Parameters.Add("@status", SqliteType.Text);
                            var pDetails = cmd.Parameters.Add("@details", SqliteType.Text);
                            var pFlagUrl = cmd.Parameters.Add("@flag_url", SqliteType.Text);
                            var pColor = cmd.Parameters.Add("@color", SqliteType.Text);
                            var pTrafficType = cmd.Parameters.Add("@traffic_type", SqliteType.Integer);
                            var pBytesDown = cmd.Parameters.Add("@bytes_down", SqliteType.Integer);
                            var pBytesUp = cmd.Parameters.Add("@bytes_up", SqliteType.Integer);

                            foreach (var item in items)
                            {
                                pTimestamp.Value = item.Timestamp.ToString("yyyy-MM-dd HH:mm:ss.fff");
                                pProcName.Value = item.ProcessName ?? "";
                                pProcPath.Value = item.ProcessPath ?? "";
                                pHost.Value = item.Host ?? "";
                                pStatus.Value = item.Status ?? "";
                                pDetails.Value = item.Details ?? "";
                                pFlagUrl.Value = (object?)item.FlagUrl ?? DBNull.Value;
                                pColor.Value = item.Color ?? "White";
                                pTrafficType.Value = (int)item.Type;
                                pBytesDown.Value = item.BytesDown;
                                pBytesUp.Value = item.BytesUp;

                                cmd.ExecuteNonQuery();
                            }

                            tx.Commit();
                        }

                        try { File.Delete(file); }
                        catch (Exception delEx) { AppLoggerService.Instance.Debug("TrafficMonitor", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"Migrated JSONL delete skipped '{file}': {delEx.Message}")); }
                    }
                    catch (Exception ex)
                    {
                        AppLoggerService.Instance.Warning("TrafficMonitor", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"Migration of {file} failed: {ex.Message}"));
                    }
                }

                AppLoggerService.Instance.Info("TrafficMonitor", "Legacy JSONL migration to SQLite completed successfully.");
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Warning("TrafficMonitor", $"MigrateJsonlToSqlite error: {ex.Message}");
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            try { _uiBatchTimer?.Stop(); } catch { }
            try { _logChannel.Writer.TryComplete(); } catch { }
            try { _servicesCts.Cancel(); } catch { }
            try { _servicesCts.Dispose(); } catch { }
        }
    }
}
