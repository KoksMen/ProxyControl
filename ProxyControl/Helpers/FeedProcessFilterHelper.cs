using System;
using System.Collections.Generic;
using System.IO;

namespace ProxyControl.Helpers;

internal static class FeedProcessFilterHelper
{
    public static bool MatchesHiddenProcess(
        IReadOnlySet<string> hiddenSet,
        string? processName,
        string? processPath)
    {
        if (hiddenSet.Count == 0)
            return false;

        if (!string.IsNullOrWhiteSpace(processName))
        {
            string trimmedName = processName.Trim();
            if (hiddenSet.Contains(trimmedName))
                return true;

            if (Path.IsPathRooted(trimmedName))
            {
                string fileName = Path.GetFileName(trimmedName);
                if (!string.IsNullOrWhiteSpace(fileName) && hiddenSet.Contains(fileName))
                    return true;
            }
        }

        if (!string.IsNullOrWhiteSpace(processPath))
        {
            string trimmedPath = processPath.Trim();
            if (hiddenSet.Contains(trimmedPath))
                return true;

            string fileName = Path.GetFileName(trimmedPath);
            if (!string.IsNullOrWhiteSpace(fileName) && hiddenSet.Contains(fileName))
                return true;
        }

        return false;
    }
}
