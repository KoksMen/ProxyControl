using System;
using System.Collections.Concurrent;
using System.IO;
using System.Security.Cryptography;
using System.Threading;

namespace ProxyControl.Contracts;

public enum FirewallRuleHashStatus
{
    NotApplicable = 0,
    Valid = 1,
    Mismatch = 2,
    MissingFile = 3,
    PendingCapture = 4
}

/// <summary>
/// Thread-safe, net48/netstandard2.0/net8+/net10-compatible SHA-256 helper for executable rules.
/// Uses metadata-keyed caching (normalized path, file length, last write UTC ticks) and retries
/// briefly when files are temporarily locked.
/// </summary>
public static class ExecutableHashHelper
{
    private const int Sha256HexLength = 64;
    private const int MaxCacheEntries = 2048;
    private const int MaxReadAttempts = 5;
    private const int RetryDelayMs = 30;

    private readonly struct HashCacheKey : IEquatable<HashCacheKey>
    {
        public string NormalizedPath { get; }
        public long Length { get; }
        public long LastWriteTimeUtcTicks { get; }

        public HashCacheKey(string normalizedPath, long length, long lastWriteTimeUtcTicks)
        {
            NormalizedPath = normalizedPath;
            Length = length;
            LastWriteTimeUtcTicks = lastWriteTimeUtcTicks;
        }

        public bool Equals(HashCacheKey other) =>
            Length == other.Length
            && LastWriteTimeUtcTicks == other.LastWriteTimeUtcTicks
            && string.Equals(NormalizedPath, other.NormalizedPath, StringComparison.OrdinalIgnoreCase);

        public override bool Equals(object? obj) => obj is HashCacheKey other && Equals(other);

        public override int GetHashCode()
        {
            unchecked
            {
                int hash = StringComparer.OrdinalIgnoreCase.GetHashCode(NormalizedPath);
                hash = (hash * 397) ^ Length.GetHashCode();
                hash = (hash * 397) ^ LastWriteTimeUtcTicks.GetHashCode();
                return hash;
            }
        }
    }

    private static readonly ConcurrentDictionary<HashCacheKey, string> HashCache = new ConcurrentDictionary<HashCacheKey, string>();

    public static void ClearCache() => HashCache.Clear();

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDeviceW(string? lpDeviceName, System.Text.StringBuilder lpTargetPath, int ucchMax);

    private static string? TryResolveKernelDevicePath(string devicePath)
    {
        try
        {
            var sb = new System.Text.StringBuilder(1024);
            foreach (string drive in Directory.GetLogicalDrives())
            {
                string driveName = drive.TrimEnd('\\');
                if (driveName.Length == 0) continue;
                sb.Clear();
                uint len = QueryDosDeviceW(driveName, sb, sb.Capacity);
                if (len == 0) continue;
                string target = sb.ToString();
                if (devicePath.StartsWith(target + "\\", StringComparison.OrdinalIgnoreCase))
                {
                    return driveName + devicePath.Substring(target.Length);
                }
            }
        }
        catch
        {
        }

        return null;
    }

    public static string? ComputeSha256Safe(string? filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return null;
        }

        string trimmed = filePath!.Trim();
        if (trimmed.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
        {
            string? resolved = TryResolveKernelDevicePath(trimmed);
            if (string.IsNullOrWhiteSpace(resolved))
            {
                return null;
            }

            trimmed = resolved!;
        }

        string normalizedPath;
        try
        {
            normalizedPath = Path.GetFullPath(trimmed);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }

        FileInfo info;
        try
        {
            info = new FileInfo(normalizedPath);
            if (!info.Exists)
            {
                return null;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }

        var cacheKey = new HashCacheKey(normalizedPath, info.Length, info.LastWriteTimeUtc.Ticks);
        if (HashCache.TryGetValue(cacheKey, out string? cachedHash))
        {
            return cachedHash;
        }

        string? computed = ComputeSha256WithRetry(normalizedPath);
        if (computed == null)
        {
            return null;
        }

        if (HashCache.Count >= MaxCacheEntries)
        {
            HashCache.Clear();
        }

        HashCache[cacheKey] = computed;
        return computed;
    }

    public static string? NormalizeSha256(string? hash)
    {
        if (string.IsNullOrWhiteSpace(hash))
        {
            return null;
        }

        string trimmed = hash!.Trim();
        if (trimmed.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed.Substring("sha256:".Length).Trim();
        }

        if (trimmed.Length != Sha256HexLength)
        {
            return null;
        }

        char[] normalized = new char[Sha256HexLength];
        for (int i = 0; i < Sha256HexLength; i++)
        {
            char c = trimmed[i];
            if (c >= '0' && c <= '9')
            {
                normalized[i] = c;
            }
            else if (c >= 'a' && c <= 'f')
            {
                normalized[i] = c;
            }
            else if (c >= 'A' && c <= 'F')
            {
                normalized[i] = (char)(c + ('a' - 'A'));
            }
            else
            {
                return null;
            }
        }

        return new string(normalized);
    }

    public static bool HashesEqual(string? expectedHash, string? actualHash)
    {
        string? normalizedExpected = NormalizeSha256(expectedHash);
        string? normalizedActual = NormalizeSha256(actualHash);
        if (normalizedExpected == null || normalizedActual == null)
        {
            return false;
        }

        int diff = 0;
        for (int i = 0; i < Sha256HexLength; i++)
        {
            diff |= normalizedExpected[i] ^ normalizedActual[i];
        }

        return diff == 0;
    }

    public static FirewallRuleHashStatus VerifyFileHash(string? filePath, string? expectedHash, out string? actualHash)
    {
        if (string.IsNullOrWhiteSpace(expectedHash))
        {
            actualHash = null;
            return FirewallRuleHashStatus.NotApplicable;
        }

        string? normalizedExpected = NormalizeSha256(expectedHash);
        if (normalizedExpected == null)
        {
            actualHash = ComputeSha256Safe(filePath);
            return FirewallRuleHashStatus.Mismatch;
        }

        if (string.IsNullOrWhiteSpace(filePath))
        {
            actualHash = null;
            return FirewallRuleHashStatus.MissingFile;
        }

        actualHash = ComputeSha256Safe(filePath);
        if (string.IsNullOrEmpty(actualHash))
        {
            actualHash = null;
            return FirewallRuleHashStatus.MissingFile;
        }

        return HashesEqual(normalizedExpected, actualHash)
            ? FirewallRuleHashStatus.Valid
            : FirewallRuleHashStatus.Mismatch;
    }

    private static string? ComputeSha256WithRetry(string path)
    {
        for (int attempt = 0; attempt < MaxReadAttempts; attempt++)
        {
            try
            {
                // Open with FileShare.Read to prevent concurrent writers (TOCTOU) during hashing.
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (var sha = SHA256.Create())
                {
                    byte[] hash = sha.ComputeHash(fs);
                    return BitConverter.ToString(hash).Replace("-", string.Empty).ToLowerInvariant();
                }
            }
            catch (IOException) when (attempt < MaxReadAttempts - 1)
            {
                Thread.Sleep(RetryDelayMs);
            }
            catch (IOException)
            {
                return null;
            }
            catch (UnauthorizedAccessException)
            {
                return null;
            }
        }

        return null;
    }
}
