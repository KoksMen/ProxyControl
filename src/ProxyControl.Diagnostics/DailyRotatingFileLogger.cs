using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;

namespace ProxyControl.Diagnostics;

/// <summary>
/// Thread-safe daily-rotating sanitized file logger with configurable retention cleanup.
/// Shared by both the desktop UI (net10.0) and Firewall Windows Service (net48).
/// </summary>
public sealed class DailyRotatingFileLogger : IDisposable
{
    private const int DefaultRetentionDays = 30;
    private static readonly UTF8Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private readonly string _logsDirectory;
    private readonly string _filePrefix;
    private readonly int _retentionDays;
    private readonly Func<DateTimeOffset> _clock;
    private readonly object _sync = new object();

    private DateTime _currentDate = DateTime.MinValue;
    private string _currentLogFilePath = string.Empty;
    private StreamWriter? _writer;
    private bool _disposed;

    public DailyRotatingFileLogger(
        string logsDirectory,
        string filePrefix = "firewall",
        int retentionDays = DefaultRetentionDays,
        Func<DateTimeOffset>? nowProvider = null)
    {
        if (string.IsNullOrWhiteSpace(logsDirectory))
            throw new ArgumentException("Logs directory must not be empty.", nameof(logsDirectory));
        if (string.IsNullOrWhiteSpace(filePrefix))
            throw new ArgumentException("File prefix must not be empty.", nameof(filePrefix));

        _logsDirectory = Path.GetFullPath(logsDirectory.Trim());
        _filePrefix = filePrefix.Trim();
        _retentionDays = retentionDays > 0 ? retentionDays : DefaultRetentionDays;
        _clock = nowProvider ?? (() => DateTimeOffset.Now);

        Directory.CreateDirectory(_logsDirectory);
        DateTimeOffset initialNow = _clock();
        CleanupExpiredLogsLocked(initialNow.Date);
        EnsureWriterForDateLocked(initialNow.Date);
    }

    public string LogsDirectory => _logsDirectory;
    public string FilePrefix => _filePrefix;
    public int RetentionDays => _retentionDays;

    public string CurrentLogFilePath
    {
        get
        {
            lock (_sync)
            {
                return _currentLogFilePath;
            }
        }
    }

    public void Log(string level, string category, string message, DateTimeOffset? timestamp = null)
    {
        string normalizedLevel = NormalizeField(level, "INFO").ToUpperInvariant();
        string normalizedCategory = NormalizeField(category, "Firewall");
        string sanitizedMessage = NormalizeSingleLine(SecretSanitizer.Sanitize(message));

        lock (_sync)
        {
            if (_disposed) return;

            DateTimeOffset now = _clock();
            EnsureWriterForDateLocked(now.Date);

            DateTimeOffset effectiveTimestamp = (timestamp ?? now).ToOffset(now.Offset);
            string line = string.Format(
                CultureInfo.InvariantCulture,
                "[{0}] [{1}] [{2}] {3}",
                effectiveTimestamp.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture),
                normalizedLevel,
                normalizedCategory,
                sanitizedMessage);

            _writer?.WriteLine(line);
            _writer?.Flush();
        }
    }

    public void Flush()
    {
        lock (_sync)
        {
            if (_disposed) return;
            _writer?.Flush();
        }
    }

    public int CleanupExpiredLogs()
    {
        lock (_sync)
        {
            if (_disposed) return 0;
            return CleanupExpiredLogsLocked(_clock().Date);
        }
    }

    public IReadOnlyList<string> GetLogFilesOldestFirst()
    {
        lock (_sync)
        {
            if (!Directory.Exists(_logsDirectory))
            {
                return Array.Empty<string>();
            }

            return Directory.GetFiles(_logsDirectory, $"{_filePrefix}_*.log")
                .Where(path => ParseFileDate(path).HasValue)
                .OrderBy(path => ParseFileDate(path)!.Value)
                .ThenBy(path => Path.GetFileName(path), StringComparer.OrdinalIgnoreCase)
                .ToList();
        }
    }

    public int ExportSanitizedHistory(string destinationFilePath)
    {
        if (string.IsNullOrWhiteSpace(destinationFilePath))
            throw new ArgumentException("Destination file path must not be empty.", nameof(destinationFilePath));

        string fullDest = Path.GetFullPath(destinationFilePath.Trim());
        string? destDir = Path.GetDirectoryName(fullDest);
        if (!string.IsNullOrWhiteSpace(destDir))
        {
            Directory.CreateDirectory(destDir!);
        }

        IReadOnlyList<string> files;
        lock (_sync)
        {
            _writer?.Flush();
            files = GetLogFilesOldestFirst();
        }

        int lineCount = 0;
        using (var outStream = new FileStream(fullDest, FileMode.Create, FileAccess.Write, FileShare.Read))
        using (var outWriter = new StreamWriter(outStream, Utf8NoBom))
        {
            foreach (string file in files)
            {
                if (!File.Exists(file)) continue;

                using (var inStream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                using (var reader = new StreamReader(inStream, Encoding.UTF8))
                {
                    string? line;
                    while ((line = reader.ReadLine()) != null)
                    {
                        outWriter.WriteLine(SecretSanitizer.Sanitize(line));
                        lineCount++;
                    }
                }
            }
            outWriter.Flush();
        }

        return lineCount;
    }

    private void EnsureWriterForDateLocked(DateTime date)
    {
        DateTime targetDate = date.Date;
        if (_writer != null && _currentDate == targetDate)
        {
            return;
        }

        DisposeWriterLocked();

        if (!Directory.Exists(_logsDirectory))
        {
            Directory.CreateDirectory(_logsDirectory);
        }

        if (_currentDate != DateTime.MinValue)
        {
            CleanupExpiredLogsLocked(targetDate);
        }

        string filePath = Path.Combine(
            _logsDirectory,
            $"{_filePrefix}_{targetDate.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}.log");

        var stream = new FileStream(filePath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
        _writer = new StreamWriter(stream, Utf8NoBom) { AutoFlush = false };
        _currentDate = targetDate;
        _currentLogFilePath = filePath;
    }

    private int CleanupExpiredLogsLocked(DateTime referenceDate)
    {
        int deleted = 0;
        try
        {
            if (!Directory.Exists(_logsDirectory)) return 0;
            DateTime cutoffDate = referenceDate.Date.AddDays(-_retentionDays);

            foreach (string file in Directory.GetFiles(_logsDirectory, $"{_filePrefix}_*.log"))
            {
                try
                {
                    DateTime? fileDate = ParseFileDate(file);
                    if (!fileDate.HasValue)
                    {
                        // Do not delete non-rotated user files (e.g. manual exports) that happen to share the prefix.
                        continue;
                    }

                    if (fileDate.Value < cutoffDate)
                    {
                        if (string.Equals(Path.GetFullPath(file), _currentLogFilePath, StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        File.Delete(file);
                        deleted++;
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    System.Diagnostics.Trace.WriteLine($"[DailyRotatingFileLogger] Retention delete skipped '{file}': {ex.Message}");
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            System.Diagnostics.Trace.WriteLine($"[DailyRotatingFileLogger] Retention scan failed: {ex.Message}");
        }

        return deleted;
    }

    private DateTime? ParseFileDate(string filePath)
    {
        string name = Path.GetFileNameWithoutExtension(filePath);
        string expectedPrefix = _filePrefix + "_";
        if (!name.StartsWith(expectedPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        string datePart = name.Substring(expectedPrefix.Length);
        return DateTime.TryParseExact(
            datePart,
            "yyyy-MM-dd",
            CultureInfo.InvariantCulture,
            DateTimeStyles.None,
            out DateTime parsed)
            ? parsed.Date
            : (DateTime?)null;
    }

    private static string NormalizeField(string? value, string fallback)
    {
        string sanitized = NormalizeSingleLine(SecretSanitizer.Sanitize(value));
        return string.IsNullOrWhiteSpace(sanitized) ? fallback : sanitized.Trim();
    }

    private static string NormalizeSingleLine(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        return value!
            .Replace("\r\n", " ")
            .Replace('\r', ' ')
            .Replace('\n', ' ');
    }

    private void DisposeWriterLocked()
    {
        if (_writer == null) return;
        try
        {
            _writer.Flush();
            _writer.Dispose();
        }
        catch (IOException ex)
        {
            System.Diagnostics.Trace.WriteLine($"[DailyRotatingFileLogger] Writer dispose failed: {ex.Message}");
        }
        finally
        {
            _writer = null;
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed) return;
            _disposed = true;
            DisposeWriterLocked();
        }
    }
}
