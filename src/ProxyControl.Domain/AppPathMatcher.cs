namespace ProxyControl.Domain;

/// <summary>
/// Shared executable path normalization and matching helpers.
/// Enforces exact normalized full-path matching when a policy rule specifies a rooted path,
/// while preserving filename-only matching for legacy rules without a path.
/// </summary>
public static class AppPathMatcher
{
    public static bool IsRootedPath(string? value) =>
        !string.IsNullOrWhiteSpace(value) && Path.IsPathFullyQualified(value.Trim());

    public static string NormalizeFullPath(string appPath)
    {
        if (string.IsNullOrWhiteSpace(appPath)) return string.Empty;

        string trimmed = appPath.Trim();
        if (trimmed.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = @"\\" + trimmed[8..];
        }
        else if (trimmed.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            trimmed = trimmed[4..];
        }

        try
        {
            return Path.TrimEndingDirectorySeparator(Path.GetFullPath(trimmed));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException or System.Security.SecurityException)
        {
            return trimmed.Replace('/', '\\');
        }
    }

    public static string NormalizeLegacyName(string? appId)
    {
        if (string.IsNullOrWhiteSpace(appId)) return string.Empty;
        string name = Path.GetFileName(appId.Trim());
        return name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name[..^4] : name;
    }

    public static bool Matches(string? policyScopeId, string? queryAppId)
    {
        if (string.IsNullOrWhiteSpace(policyScopeId) || string.IsNullOrWhiteSpace(queryAppId))
        {
            return false;
        }

        if (IsRootedPath(policyScopeId))
        {
            if (!IsRootedPath(queryAppId)) return false;
            return string.Equals(
                NormalizeFullPath(policyScopeId),
                NormalizeFullPath(queryAppId),
                StringComparison.OrdinalIgnoreCase);
        }

        return string.Equals(
            NormalizeLegacyName(policyScopeId),
            NormalizeLegacyName(queryAppId),
            StringComparison.OrdinalIgnoreCase);
    }
}
