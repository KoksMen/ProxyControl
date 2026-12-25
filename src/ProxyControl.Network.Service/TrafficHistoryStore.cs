using System.Threading.Channels;
using Microsoft.Data.Sqlite;
using ProxyControl.Contracts;

namespace ProxyControl.Network.Service;

public sealed record CompletedConnectionInfo(
    string AppId,
    string Destination,
    int Port,
    string Action,
    string? ProfileId,
    long BytesDown,
    long BytesUp);

/// <summary>
/// Real SQLite WAL traffic history store (30-day retention) and live byte counters.
/// Uses a bounded channel + background batched transaction writer for high throughput.
/// </summary>
public sealed class TrafficHistoryStore : IDisposable
{
    private const int ChannelCapacity = 4096;
    private const int MaxBatchSize = 128;

    private readonly string _connectionString;
    private readonly object _sync = new();
    private readonly Channel<CompletedConnectionInfo> _writeChannel;
    private readonly Task _writerTask;
    private long _totalBytesDown;
    private long _totalBytesUp;
    private long _totalConnections;
    private int _disposed;

    public TrafficHistoryStore(string dataDirectory)
    {
        Directory.CreateDirectory(dataDirectory);
        string dbPath = Path.Combine(dataDirectory, "traffic.db");
        _connectionString = new SqliteConnectionStringBuilder { DataSource = dbPath }.ToString();
        InitializeSchema();

        _writeChannel = Channel.CreateBounded<CompletedConnectionInfo>(new BoundedChannelOptions(ChannelCapacity)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false
        });
        _writerTask = Task.Run(WriterLoopAsync);
    }

    public void Record(CompletedConnectionInfo info)
    {
        Interlocked.Add(ref _totalBytesDown, info.BytesDown);
        Interlocked.Add(ref _totalBytesUp, info.BytesUp);
        Interlocked.Increment(ref _totalConnections);

        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        _writeChannel.Writer.TryWrite(info);
    }

    private async Task WriterLoopAsync()
    {
        var batch = new List<CompletedConnectionInfo>(MaxBatchSize);
        var reader = _writeChannel.Reader;
        try
        {
            while (await reader.WaitToReadAsync().ConfigureAwait(false))
            {
                lock (_sync)
                {
                    batch.Clear();
                    while (batch.Count < MaxBatchSize && reader.TryRead(out var item))
                    {
                        batch.Add(item);
                    }

                    if (batch.Count > 0)
                    {
                        WriteBatchLocked(batch);
                    }
                }
            }
        }
        catch (Exception ex)
        {
            System.Diagnostics.Trace.TraceWarning($"[TrafficHistoryStore] Writer loop exited: {ex.Message}");
        }
    }

    private void WriteBatchLocked(List<CompletedConnectionInfo> batch)
    {
        using var conn = new SqliteConnection(_connectionString);
        conn.Open();
        using var tx = conn.BeginTransaction();
        using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO connections (timestamp_utc, app_id, destination, port, action, profile_id, bytes_down, bytes_up)
            VALUES ($ts, $app, $dest, $port, $action, $profile, $down, $up);
            """;
        var pTs = cmd.Parameters.Add("$ts", SqliteType.Text);
        var pApp = cmd.Parameters.Add("$app", SqliteType.Text);
        var pDest = cmd.Parameters.Add("$dest", SqliteType.Text);
        var pPort = cmd.Parameters.Add("$port", SqliteType.Integer);
        var pAction = cmd.Parameters.Add("$action", SqliteType.Text);
        var pProfile = cmd.Parameters.Add("$profile", SqliteType.Text);
        var pDown = cmd.Parameters.Add("$down", SqliteType.Integer);
        var pUp = cmd.Parameters.Add("$up", SqliteType.Integer);

        string nowIso = DateTimeOffset.UtcNow.ToString("O");
        foreach (var info in batch)
        {
            pTs.Value = nowIso;
            pApp.Value = info.AppId;
            pDest.Value = info.Destination;
            pPort.Value = info.Port;
            pAction.Value = info.Action;
            pProfile.Value = (object?)info.ProfileId ?? DBNull.Value;
            pDown.Value = info.BytesDown;
            pUp.Value = info.BytesUp;
            cmd.ExecuteNonQuery();
        }

        tx.Commit();
    }

    public TrafficStatsSnapshotDto GetSnapshot(int maxRecent = 100)
    {
        FlushPendingSync();
        var recent = new List<TrafficConnectionRecordDto>();
        lock (_sync)
        {
            using var conn = new SqliteConnection(_connectionString);
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                SELECT timestamp_utc, app_id, destination, port, action, profile_id, bytes_down, bytes_up
                FROM connections
                ORDER BY id DESC
                LIMIT $limit;
                """;
            cmd.Parameters.AddWithValue("$limit", maxRecent);
            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                recent.Add(new TrafficConnectionRecordDto
                {
                    TimestampUtc = DateTimeOffset.TryParse(reader.GetString(0), out var ts) ? ts : DateTimeOffset.UtcNow,
                    AppId = reader.GetString(1),
                    Destination = reader.GetString(2),
                    Port = reader.GetInt32(3),
                    Action = reader.GetString(4),
                    ProfileId = reader.IsDBNull(5) ? null : reader.GetString(5),
                    BytesDown = reader.GetInt64(6),
                    BytesUp = reader.GetInt64(7)
                });
            }
        }

        return new TrafficStatsSnapshotDto
        {
            TotalBytesDown = Interlocked.Read(ref _totalBytesDown),
            TotalBytesUp = Interlocked.Read(ref _totalBytesUp),
            TotalConnections = Interlocked.Read(ref _totalConnections),
            RecentConnections = recent
        };
    }

    public int PruneOlderThanDays(int retentionDays = 30)
    {
        string cutoff = DateTimeOffset.UtcNow.AddDays(-retentionDays).ToString("O");
        lock (_sync)
        {
            using var conn = new SqliteConnection(_connectionString);
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "DELETE FROM connections WHERE timestamp_utc < $cutoff;";
            cmd.Parameters.AddWithValue("$cutoff", cutoff);
            return cmd.ExecuteNonQuery();
        }
    }

    private void InitializeSchema()
    {
        lock (_sync)
        {
            using var conn = new SqliteConnection(_connectionString);
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=NORMAL;
                CREATE TABLE IF NOT EXISTS connections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    app_id TEXT NOT NULL,
                    destination TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    profile_id TEXT NULL,
                    bytes_down INTEGER NOT NULL,
                    bytes_up INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_connections_ts ON connections(timestamp_utc);
                """;
            cmd.ExecuteNonQuery();

            using var sumCmd = conn.CreateCommand();
            sumCmd.CommandText = "SELECT COUNT(*), COALESCE(SUM(bytes_down), 0), COALESCE(SUM(bytes_up), 0) FROM connections;";
            using SqliteDataReader r = sumCmd.ExecuteReader();
            if (r.Read())
            {
                Interlocked.Exchange(ref _totalConnections, r.GetInt64(0));
                Interlocked.Exchange(ref _totalBytesDown, r.GetInt64(1));
                Interlocked.Exchange(ref _totalBytesUp, r.GetInt64(2));
            }
        }
    }

    private void FlushPendingSync()
    {
        lock (_sync)
        {
            var pending = new List<CompletedConnectionInfo>();
            while (_writeChannel.Reader.TryRead(out var item))
            {
                pending.Add(item);
            }
            if (pending.Count > 0)
            {
                WriteBatchLocked(pending);
            }
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _writeChannel.Writer.TryComplete();
        try
        {
            _writerTask.Wait(TimeSpan.FromSeconds(5));
        }
        catch (Exception ex)
        {
            System.Diagnostics.Trace.TraceWarning($"[TrafficHistoryStore] Flush on dispose warning: {ex.Message}");
        }
        FlushPendingSync();
    }
}
