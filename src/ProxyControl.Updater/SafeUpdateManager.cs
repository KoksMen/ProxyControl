using System.IO.Compression;
using System.Security.Cryptography;

namespace ProxyControl.Updater;

public sealed record UpdateApplyResult(
    bool Success,
    string? Error,
    string? BackupDirectory,
    bool RolledBack);

/// <summary>
/// PCN-110 Safe Portable & Core Updater (Section 20 of AI_AGENT_GUIDE.md):
/// - Mandatory SHA-256 verification before extraction (never fakes integrity checks).
/// - Strict ZIP Path Traversal guard (rejects ../ or rooted paths).
/// - Stages into temporary directory, backs up current binary/directory, and rolls back on failure.
/// </summary>
public static class SafeUpdateManager
{
    public static string ComputeFileSha256(string filePath)
    {
        using FileStream fs = File.OpenRead(filePath);
        byte[] hash = SHA256.HashData(fs);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public static bool VerifySha256(string filePath, string expectedSha256)
    {
        if (string.IsNullOrWhiteSpace(expectedSha256) || !File.Exists(filePath))
        {
            return false;
        }

        string actual = ComputeFileSha256(filePath);
        return CryptographicOperations.FixedTimeEquals(
            System.Text.Encoding.ASCII.GetBytes(actual),
            System.Text.Encoding.ASCII.GetBytes(expectedSha256.Trim().ToLowerInvariant()));
    }

    public static void ExtractZipSafely(string zipPath, string destinationDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(zipPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationDirectory);

        Directory.CreateDirectory(destinationDirectory);
        string destRoot = Path.GetFullPath(destinationDirectory);
        if (!destRoot.EndsWith(Path.DirectorySeparatorChar))
        {
            destRoot += Path.DirectorySeparatorChar;
        }

        using ZipArchive archive = ZipFile.OpenRead(zipPath);
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            if (string.IsNullOrEmpty(entry.FullName)) continue;

            string fullDest = Path.GetFullPath(Path.Combine(destRoot, entry.FullName));
            if (!fullDest.StartsWith(destRoot, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException($"ZIP entry '{entry.FullName}' attempts path traversal outside target directory.");
            }

            if (entry.FullName.EndsWith('/') || entry.FullName.EndsWith('\\'))
            {
                Directory.CreateDirectory(fullDest);
                continue;
            }

            string? parentDir = Path.GetDirectoryName(fullDest);
            if (!string.IsNullOrWhiteSpace(parentDir))
            {
                Directory.CreateDirectory(parentDir!);
            }

            entry.ExtractToFile(fullDest, overwrite: true);
        }
    }

    public static UpdateApplyResult ApplyVerifiedZipUpdate(
        string archivePath,
        string expectedSha256,
        string targetDirectory,
        string backupRootDirectory,
        Func<string, bool>? postStageVerifier = null)
    {
        if (!File.Exists(archivePath))
        {
            return new(false, "Update archive does not exist.", null, false);
        }

        // 1. Mandatory SHA-256 verification
        if (!VerifySha256(archivePath, expectedSha256))
        {
            return new(false, "SHA-256 verification failed; update blocked and existing files untouched.", null, false);
        }

        string stageDir = Path.Combine(Path.GetTempPath(), $"pcn-upd-stage-{Guid.NewGuid():N}");
        string backupDir = Path.Combine(backupRootDirectory, $"backup-{DateTimeOffset.UtcNow:yyyyMMdd_HHmmss_fff}");

        try
        {
            // 2. Safe extraction into temporary staging area
            ExtractZipSafely(archivePath, stageDir);

            // 3. Optional verification in staging area BEFORE touching target
            if (postStageVerifier != null && !postStageVerifier(stageDir))
            {
                return new(false, "Staged update failed verification; existing files untouched.", null, false);
            }

            // 4. Backup existing target directory (excluding backupRootDirectory to avoid recursive self-copy)
            Directory.CreateDirectory(targetDirectory);
            string fullBackupRoot = Path.GetFullPath(backupRootDirectory);
            HashSet<string> originalFiles = CopyDirectory(targetDirectory, backupDir, fullBackupRoot);

            // 5. Apply staged files into target
            try
            {
                CopyDirectory(stageDir, targetDirectory, excludeFullPath: null);
                return new(true, null, backupDir, false);
            }
            catch (Exception applyEx)
            {
                try
                {
                    // Remove newly added files not present in backup, then restore backed-up files
                    foreach (string f in Directory.GetFiles(targetDirectory, "*", SearchOption.AllDirectories))
                    {
                        string fullF = Path.GetFullPath(f);
                        if (fullF.StartsWith(fullBackupRoot, StringComparison.OrdinalIgnoreCase)) continue;
                        string rel = Path.GetRelativePath(targetDirectory, f);
                        if (!originalFiles.Contains(rel))
                        {
                            try { File.Delete(f); }
                            catch (Exception delEx) { System.Diagnostics.Trace.WriteLine($"[SafeUpdateManager] Rollback delete skipped for '{f}': {delEx.Message}"); }
                        }
                    }
                    CopyDirectory(backupDir, targetDirectory, excludeFullPath: null);
                    return new(false, $"Update apply failed and rolled back: {applyEx.Message}", backupDir, true);
                }
                catch (Exception rbEx)
                {
                    return new(false, $"Update apply failed ({applyEx.Message}) and rollback also failed ({rbEx.Message}).", backupDir, false);
                }
            }
        }
        catch (Exception ex)
        {
            return new(false, $"Update blocked before swap: {ex.Message}", null, false);
        }
        finally
        {
            if (Directory.Exists(stageDir))
            {
                try { Directory.Delete(stageDir, recursive: true); }
                catch (Exception cleanupEx) { System.Diagnostics.Trace.WriteLine($"[SafeUpdateManager] Stage dir cleanup skipped '{stageDir}': {cleanupEx.Message}"); }
            }
        }
    }

    private static HashSet<string> CopyDirectory(string sourceDir, string destDir, string? excludeFullPath)
    {
        var copiedRelPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        Directory.CreateDirectory(destDir);
        foreach (string file in Directory.GetFiles(sourceDir, "*", SearchOption.AllDirectories))
        {
            string fullSrc = Path.GetFullPath(file);
            if (!string.IsNullOrEmpty(excludeFullPath) && fullSrc.StartsWith(excludeFullPath!, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            string rel = Path.GetRelativePath(sourceDir, file);
            copiedRelPaths.Add(rel);
            string destFile = Path.Combine(destDir, rel);
            string? dir = Path.GetDirectoryName(destFile);
            if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir!);
            File.Copy(file, destFile, overwrite: true);
        }
        return copiedRelPaths;
    }
}
