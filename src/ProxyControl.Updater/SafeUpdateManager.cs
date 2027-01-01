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
    public const int MaxZipEntries = 5000;
    public const long MaxTotalUncompressedBytes = 1024L * 1024 * 1024; // 1 GiB
    public const long MaxSingleEntryBytes = 512L * 1024 * 1024; // 512 MiB

    public static string ComputeFileSha256(string filePath)
    {
        using FileStream fs = new(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        return ComputeStreamSha256(fs);
    }

    public static string ComputeStreamSha256(Stream stream)
    {
        if (stream.CanSeek) stream.Position = 0;
        byte[] hash = SHA256.HashData(stream);
        if (stream.CanSeek) stream.Position = 0;
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public static bool VerifySha256(string filePath, string expectedSha256)
    {
        if (string.IsNullOrWhiteSpace(expectedSha256) || !File.Exists(filePath))
        {
            return false;
        }

        using FileStream fs = new(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        return VerifyStreamSha256(fs, expectedSha256);
    }

    public static bool VerifyStreamSha256(Stream stream, string expectedSha256)
    {
        if (string.IsNullOrWhiteSpace(expectedSha256))
        {
            return false;
        }

        string normalized = expectedSha256.Trim();
        if (normalized.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
        {
            normalized = normalized.Substring("sha256:".Length).Trim();
        }

        string actual = ComputeStreamSha256(stream);
        return CryptographicOperations.FixedTimeEquals(
            System.Text.Encoding.ASCII.GetBytes(actual),
            System.Text.Encoding.ASCII.GetBytes(normalized.ToLowerInvariant()));
    }

    public static void ExtractZipSafely(string zipPath, string destinationDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(zipPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationDirectory);

        using FileStream fs = new(zipPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        ExtractZipSafely(fs, destinationDirectory);
    }

    public static void ExtractZipSafely(Stream archiveStream, string destinationDirectory)
    {
        ArgumentNullException.ThrowIfNull(archiveStream);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationDirectory);

        if (archiveStream.CanSeek) archiveStream.Position = 0;

        Directory.CreateDirectory(destinationDirectory);
        string destRoot = Path.GetFullPath(destinationDirectory);
        if (!destRoot.EndsWith(Path.DirectorySeparatorChar))
        {
            destRoot += Path.DirectorySeparatorChar;
        }

        using ZipArchive archive = new(archiveStream, ZipArchiveMode.Read, leaveOpen: true);
        if (archive.Entries.Count > MaxZipEntries)
        {
            throw new InvalidDataException($"ZIP archive exceeds maximum allowed entry count ({MaxZipEntries}).");
        }

        long totalBytesWritten = 0;
        byte[] buffer = new byte[81920];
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

            if (entry.Length > MaxSingleEntryBytes)
            {
                throw new InvalidDataException($"ZIP entry '{entry.FullName}' exceeds maximum allowed size ({MaxSingleEntryBytes} bytes).");
            }

            string? parentDir = Path.GetDirectoryName(fullDest);
            if (!string.IsNullOrWhiteSpace(parentDir))
            {
                Directory.CreateDirectory(parentDir!);
            }

            long entryBytesWritten = 0;
            using Stream entryStream = entry.Open();
            using FileStream outStream = new(fullDest, FileMode.Create, FileAccess.Write, FileShare.None);
            int read;
            while ((read = entryStream.Read(buffer, 0, buffer.Length)) > 0)
            {
                entryBytesWritten += read;
                totalBytesWritten += read;
                if (entryBytesWritten > MaxSingleEntryBytes)
                {
                    throw new InvalidDataException($"ZIP entry '{entry.FullName}' expanded beyond maximum allowed size ({MaxSingleEntryBytes} bytes).");
                }
                if (totalBytesWritten > MaxTotalUncompressedBytes)
                {
                    throw new InvalidDataException($"ZIP archive expanded beyond maximum allowed total size ({MaxTotalUncompressedBytes} bytes).");
                }
                outStream.Write(buffer, 0, read);
            }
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

        string stageDir = Path.Combine(Path.GetTempPath(), $"pcn-upd-stage-{Guid.NewGuid():N}");
        string backupDir = Path.Combine(backupRootDirectory, $"backup-{DateTimeOffset.UtcNow:yyyyMMdd_HHmmss_fff}");

        try
        {
            // Open archive once with FileShare.Read to prevent TOCTOU swap between SHA-256 verification and extraction.
            using (FileStream lockedStream = new(archivePath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                // 1. Mandatory SHA-256 verification on locked handle
                if (!VerifyStreamSha256(lockedStream, expectedSha256))
                {
                    return new(false, "SHA-256 verification failed; update blocked and existing files untouched.", null, false);
                }

                // 2. Safe extraction into temporary staging area from the exact same handle
                ExtractZipSafely(lockedStream, stageDir);
            }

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

    private const int CertEUntrustedRoot = unchecked((int)0x800B0109);
    private const int CertEChaining = unchecked((int)0x800B010A);
    private const int CertEUntrustedTestRoot = unchecked((int)0x800B010D);

    public static bool HasValidAuthenticodeSignature(string filePath)
        => HasValidAuthenticodeSignature(filePath, referenceSignedFilePath: null, out _);

    public static bool HasValidAuthenticodeSignature(string filePath, string? referenceSignedFilePath)
        => HasValidAuthenticodeSignature(filePath, referenceSignedFilePath, out _);

    public static bool HasValidAuthenticodeSignature(
        string filePath,
        string? referenceSignedFilePath,
        out string? failureReason)
    {
        failureReason = null;
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            failureReason = "Signed binary not found.";
            return false;
        }

        if (!OperatingSystem.IsWindows())
        {
            failureReason = "Authenticode verification is only supported on Windows.";
            return false;
        }

        try
        {
            var action = new Guid("{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
            var fileInfo = new WinTrustFileInfo(filePath);
            var data = new WinTrustData(fileInfo);
            int result;
            try
            {
                result = WinVerifyTrust(IntPtr.Zero, action, data);
                if (result == 0)
                {
                    return true;
                }
            }
            finally
            {
                if (data.StateData != IntPtr.Zero)
                {
                    data.StateAction = 2; // WTD_STATEACTION_CLOSE
                    _ = WinVerifyTrust(IntPtr.Zero, action, data);
                }
                data.Dispose();
                fileInfo.Dispose();
            }

            // Custom/self-signed PKI: if WinVerifyTrust only rejected the chain/root (digest itself is intact),
            // allow the update when the signer certificate thumbprint matches the currently running executable.
            bool isChainOnlyFailure = result is CertEUntrustedRoot or CertEChaining or CertEUntrustedTestRoot;
            if (isChainOnlyFailure && !string.IsNullOrWhiteSpace(referenceSignedFilePath) && File.Exists(referenceSignedFilePath))
            {
                string? candidateThumbprint = TryGetSignerThumbprint(filePath);
                string? referenceThumbprint = TryGetSignerThumbprint(referenceSignedFilePath);
                if (!string.IsNullOrEmpty(candidateThumbprint)
                    && !string.IsNullOrEmpty(referenceThumbprint)
                    && CryptographicOperations.FixedTimeEquals(
                        System.Text.Encoding.ASCII.GetBytes(candidateThumbprint),
                        System.Text.Encoding.ASCII.GetBytes(referenceThumbprint)))
                {
                    return true;
                }

                failureReason = $"WinVerifyTrust=0x{result:X8}; signer thumbprint mismatch (candidate={candidateThumbprint ?? "none"}, current={referenceThumbprint ?? "none"}).";
                return false;
            }

            failureReason = $"WinVerifyTrust=0x{result:X8}.";
            return false;
        }
        catch (Exception ex)
        {
            failureReason = ex.Message;
            return false;
        }
    }

    private static string? TryGetSignerThumbprint(string filePath)
    {
        try
        {
            using var cert = System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(filePath);
            using var cert2 = new System.Security.Cryptography.X509Certificates.X509Certificate2(cert);
            return cert2.Thumbprint?.Trim().ToUpperInvariant();
        }
        catch
        {
            return null;
        }
    }

    [System.Runtime.InteropServices.DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern int WinVerifyTrust(
        IntPtr hwnd,
        [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.LPStruct)] Guid pgActionID,
        WinTrustData pWVTData);

    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private sealed class WinTrustFileInfo : IDisposable
    {
        public uint StructSize = (uint)System.Runtime.InteropServices.Marshal.SizeOf(typeof(WinTrustFileInfo));
        public IntPtr FilePathPtr;
        public IntPtr FileHandle = IntPtr.Zero;
        public IntPtr KnownSubjectPtr = IntPtr.Zero;

        public WinTrustFileInfo(string filePath)
        {
            FilePathPtr = System.Runtime.InteropServices.Marshal.StringToCoTaskMemUni(filePath);
        }

        public void Dispose()
        {
            if (FilePathPtr != IntPtr.Zero)
            {
                System.Runtime.InteropServices.Marshal.FreeCoTaskMem(FilePathPtr);
                FilePathPtr = IntPtr.Zero;
            }
        }
    }

    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private sealed class WinTrustData : IDisposable
    {
        public uint StructSize = (uint)System.Runtime.InteropServices.Marshal.SizeOf(typeof(WinTrustData));
        public IntPtr PolicyCallbackData = IntPtr.Zero;
        public IntPtr SIPClientData = IntPtr.Zero;
        public uint UIChoice = 2; // WTD_UI_NONE
        public uint RevocationChecks = 0; // WTD_REVOKE_NONE
        public uint UnionChoice = 1; // WTD_CHOICE_FILE
        public IntPtr FileInfoPtr;
        public uint StateAction = 1; // WTD_STATEACTION_VERIFY
        public IntPtr StateData = IntPtr.Zero;
        public string? URLReference = null;
        public uint ProvFlags = 0x00000040; // WTD_CACHE_ONLY_URL_RETRIEVAL
        public uint UIContext = 0;
        public IntPtr SignatureSettings = IntPtr.Zero;

        public WinTrustData(WinTrustFileInfo fileInfo)
        {
            FileInfoPtr = System.Runtime.InteropServices.Marshal.AllocCoTaskMem(System.Runtime.InteropServices.Marshal.SizeOf(typeof(WinTrustFileInfo)));
            System.Runtime.InteropServices.Marshal.StructureToPtr(fileInfo, FileInfoPtr, false);
        }

        public void Dispose()
        {
            if (FileInfoPtr != IntPtr.Zero)
            {
                System.Runtime.InteropServices.Marshal.FreeCoTaskMem(FileInfoPtr);
                FileInfoPtr = IntPtr.Zero;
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
