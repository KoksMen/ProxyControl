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
/// </summary>
public sealed class TrafficHistoryStore : IDisposable
{
    private readonly string _connectionString;
    private readonly object _sync = new();
    private long _totalBytesDown;
    private long _totalBytesUp;
    private long _totalConnections;

    public TrafficHistoryStore(string dataDirectory)
    {
        Directory.CreateDirectory(dataDirectory);
        string dbPath = Path.Combine(dataDirectory, "traffic.db");
        _connectionString = new SqliteConnectionStringBuilder { DataSource = dbPath }.ToString();
        InitializeSchema();
    }

    public void Record(CompletedConnectionInfo info)
    {
        Interlocked.Add(ref _totalBytesDown, info.BytesDown);
        Interlocked.Add(ref _totalBytesUp, info.BytesUp);
        Interlocked.Increment(ref _totalConnections);

        lock (_sync)
        {
            using var conn = new SqliteConnection(_connectionString);
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO connections (timestamp_utc, app_id, destination, port, action, profile_id, bytes_down, bytes_up)
                VALUES ($ts, $app, $dest, $port, $action, $profile, $down, $up);
                """;
            cmd.Parameters.AddWithValue("$ts", DateTimeOffset.UtcNow.ToString("O"));
            cmd.Parameters.AddWithValue("$app", info.AppId);
            cmd.Parameters.AddWithValue("$dest", info.Destination);
            cmd.Parameters.AddWithValue("$port", info.Port);
            cmd.Parameters.AddWithValue("$action", info.Action);
            cmd.Parameters.AddWithValue("$profile", (object?)info.ProfileId ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$down", info.BytesDown);
            cmd.Parameters.AddWithValue("$up", info.BytesUp);
            cmd.ExecuteNonQuery();
        }
    }

    public TrafficStatsSnapshotDto GetSnapshot(int maxRecent = 100)
    {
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

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
    }
}
