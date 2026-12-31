using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using ProxyControl.Contracts;

namespace ProxyControl.Firewall.Service;

/// <summary>
/// Keeps Windows Defender Firewall inbound Allow rules in sync with ProxyControl's
/// explicit inbound/both Allow rules so MPSSVC "Query User" filters do not silently
/// block connections that ProxyControl explicitly permitted.
/// Only manages rules prefixed with <see cref="RuleNamePrefix"/>.
/// </summary>
internal sealed class WindowsFirewallRuleSync
{
    public const string RuleNamePrefix = "PCN-Inbound-Allow-";
    private readonly object _sync = new object();
    private readonly Dictionary<string, (string Path, string Profile, string ExpectedHash)> _syncedRules =
        new Dictionary<string, (string Path, string Profile, string ExpectedHash)>(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _lastDesiredRuleNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    private bool _orphansReconciled;
    private int _reconcilingOrphans;

    public void SyncInboundAllowRules(
        IReadOnlyCollection<FirewallRuleEntryDto> rules,
        FirewallMode mode,
        Action<string>? onDiagnosticLog = null)
    {
        bool scheduleOrphanReconcile = false;
        lock (_sync)
        {
            var desired = new Dictionary<string, (string Path, string Profile, string ExpectedHash)>(StringComparer.OrdinalIgnoreCase);
            if (mode != FirewallMode.Disabled && rules != null)
            {
                foreach (FirewallRuleEntryDto rule in rules)
                {
                    if (rule == null) continue;
                    if (rule.Action != FirewallRuleAction.Allow) continue;
                    if (rule.Direction != TrafficDirection.Inbound && rule.Direction != TrafficDirection.Both) continue;
                    if (rule.ScopeKind != FirewallRuleScopeKind.App) continue;
                    if (string.IsNullOrWhiteSpace(rule.RuleId)) continue;

                    string dest = (rule.DestinationPattern ?? "*").Trim();
                    if (dest.Length > 0 && dest != "*") continue;

                    string path = (rule.AppPathOrId ?? string.Empty).Trim();
                    if (path.Length == 0 || path.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)) continue;
                    if (!Path.IsPathRooted(path) || !File.Exists(path)) continue;

                    string expectedHash = (rule.ExpectedFileHashSha256 ?? string.Empty).Trim();
                    string profile = rule.NetworkZone == FirewallNetworkZone.Lan ? "private" : "any";
                    string ruleName = BuildRuleName(rule.RuleId);

                    if (expectedHash.Length > 0)
                    {
                        FirewallRuleHashStatus hashStatus = ExecutableHashHelper.VerifyFileHash(path, expectedHash, out _);
                        if (hashStatus != FirewallRuleHashStatus.Valid)
                        {
                            onDiagnosticLog?.Invoke($"[WindowsFirewallRuleSync] Skipped inbound allow rule '{rule.RuleId}' for '{path}': hash verification failed ({hashStatus}).");
                            continue;
                        }
                    }

                    desired[ruleName] = (path, profile, expectedHash);
                }
            }

            _lastDesiredRuleNames.Clear();
            foreach (string key in desired.Keys)
            {
                _lastDesiredRuleNames.Add(key);
            }

            // Reconcile orphaned PCN-Inbound-Allow-* rules once after service startup in the background
            // instead of blocking the first ApplyPlan on slow `netsh advfirewall firewall show rule name=all`.
            var toRemove = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (!_orphansReconciled)
            {
                _orphansReconciled = true;
                scheduleOrphanReconcile = true;
            }
            foreach (var kv in _syncedRules)
            {
                if (!desired.TryGetValue(kv.Key, out var desiredEntry)
                    || !string.Equals(kv.Value.Path, desiredEntry.Path, StringComparison.OrdinalIgnoreCase)
                    || !string.Equals(kv.Value.Profile, desiredEntry.Profile, StringComparison.OrdinalIgnoreCase)
                    || !string.Equals(kv.Value.ExpectedHash, desiredEntry.ExpectedHash, StringComparison.OrdinalIgnoreCase))
                {
                    toRemove.Add(kv.Key);
                }
            }

            var toAddOrUpdate = new List<KeyValuePair<string, (string Path, string Profile, string ExpectedHash)>>();
            foreach (var kv in desired)
            {
                if (!_syncedRules.TryGetValue(kv.Key, out var currentEntry)
                    || !string.Equals(currentEntry.Path, kv.Value.Path, StringComparison.OrdinalIgnoreCase)
                    || !string.Equals(currentEntry.Profile, kv.Value.Profile, StringComparison.OrdinalIgnoreCase)
                    || !string.Equals(currentEntry.ExpectedHash, kv.Value.ExpectedHash, StringComparison.OrdinalIgnoreCase))
                {
                    toAddOrUpdate.Add(kv);
                }
            }

            if (toRemove.Count == 0 && toAddOrUpdate.Count == 0)
            {
                // Fall through to schedule background orphan reconciliation if needed.
            }
            else
            {
                foreach (string ruleName in toRemove)
                {
                    if (TryDeleteRule(ruleName, onDiagnosticLog))
                    {
                        _syncedRules.Remove(ruleName);
                    }
                }

                foreach (var kv in toAddOrUpdate)
                {
                    if (TryAddOrReplaceRule(kv.Key, kv.Value.Path, kv.Value.Profile, onDiagnosticLog))
                    {
                        _syncedRules[kv.Key] = kv.Value;
                    }
                }
            }
        }

        if (scheduleOrphanReconcile)
        {
            _ = Task.Run(() => ReconcileOrphans(onDiagnosticLog));
        }
    }

    private void ReconcileOrphans(Action<string>? onDiagnosticLog)
    {
        if (Interlocked.CompareExchange(ref _reconcilingOrphans, 1, 0) != 0)
        {
            return;
        }

        try
        {
            List<string> existingRules = EnumerateExistingPrefixedRules();
            var orphans = new List<string>();
            lock (_sync)
            {
                foreach (string existingName in existingRules)
                {
                    if (!_syncedRules.ContainsKey(existingName) && !_lastDesiredRuleNames.Contains(existingName))
                    {
                        orphans.Add(existingName);
                    }
                }
            }

            foreach (string ruleName in orphans)
            {
                TryDeleteRule(ruleName, onDiagnosticLog);
            }
        }
        catch (Exception ex)
        {
            onDiagnosticLog?.Invoke($"[WindowsFirewallRuleSync] Background orphan reconciliation failed: {ex.Message}");
        }
        finally
        {
            Interlocked.Exchange(ref _reconcilingOrphans, 0);
        }
    }

    public void ClearAll(Action<string>? onDiagnosticLog = null)
    {
        lock (_sync)
        {
            _lastDesiredRuleNames.Clear();
            var toRemove = new HashSet<string>(_syncedRules.Keys, StringComparer.OrdinalIgnoreCase);
            foreach (string existing in EnumerateExistingPrefixedRules())
            {
                toRemove.Add(existing);
            }

            foreach (string ruleName in toRemove)
            {
                if (TryDeleteRule(ruleName, onDiagnosticLog))
                {
                    _syncedRules.Remove(ruleName);
                }
            }
        }
    }

    private static List<string> EnumerateExistingPrefixedRules()
    {
        var found = new List<string>();
        try
        {
            var (exitCode, output) = RunNetshWithOutput("advfirewall", "firewall", "show", "rule", "name=all", "dir=in");
            if (exitCode != 0 || string.IsNullOrWhiteSpace(output)) return found;

            using var reader = new StringReader(output);
            string? line;
            while ((line = reader.ReadLine()) != null)
            {
                int idx = line.IndexOf(RuleNamePrefix, StringComparison.OrdinalIgnoreCase);
                if (idx >= 0)
                {
                    string ruleName = line.Substring(idx).Trim();
                    if (ruleName.Length > 0)
                    {
                        found.Add(ruleName);
                    }
                }
            }
        }
        catch
        {
            // Best-effort orphan reconciliation.
        }
        return found;
    }

    private static string BuildRuleName(string ruleId)
    {
        string sanitized = ruleId.Trim().Replace("\"", string.Empty).Replace("\r", string.Empty).Replace("\n", string.Empty);
        return RuleNamePrefix + sanitized;
    }

    private static bool TryDeleteRule(string ruleName, Action<string>? onDiagnosticLog)
    {
        try
        {
            int exitCode = RunNetsh("advfirewall", "firewall", "delete", "rule", $"name={ruleName}");
            return exitCode == 0;
        }
        catch (Exception ex)
        {
            onDiagnosticLog?.Invoke($"[WindowsFirewallRuleSync] Failed to delete rule '{ruleName}': {ex.Message}");
            return false;
        }
    }

    private static bool TryAddOrReplaceRule(string ruleName, string exePath, string profile, Action<string>? onDiagnosticLog)
    {
        try
        {
            RunNetsh("advfirewall", "firewall", "delete", "rule", $"name={ruleName}");
            int exitCode = RunNetsh(
                "advfirewall", "firewall", "add", "rule",
                $"name={ruleName}",
                "dir=in",
                "action=allow",
                $"program={exePath}",
                $"profile={profile}",
                "enable=yes");
            if (exitCode == 0)
            {
                onDiagnosticLog?.Invoke($"[WindowsFirewallRuleSync] Synced inbound allow rule '{ruleName}' for '{exePath}' (profile={profile}).");
                return true;
            }

            onDiagnosticLog?.Invoke($"[WindowsFirewallRuleSync] netsh add rule failed (exit {exitCode}) for '{ruleName}' ({exePath}).");
            return false;
        }
        catch (Exception ex)
        {
            onDiagnosticLog?.Invoke($"[WindowsFirewallRuleSync] Failed to sync rule '{ruleName}': {ex.Message}");
            return false;
        }
    }

    private static string QuoteWindowsArg(string arg)
    {
        if (string.IsNullOrEmpty(arg)) return "\"\"";
        // Safe strict quoting for CreateProcessW command-line parsing on net48.
        bool needsQuotes = false;
        foreach (char c in arg)
        {
            if (char.IsWhiteSpace(c) || c == '"')
            {
                needsQuotes = true;
                break;
            }
        }
        if (!needsQuotes) return arg;
        var escaped = new System.Text.StringBuilder(arg.Length + 4);
        escaped.Append('"');
        int backslashes = 0;
        foreach (char c in arg)
        {
            if (c == '\\')
            {
                backslashes++;
            }
            else if (c == '"')
            {
                escaped.Append('\\', backslashes * 2 + 1);
                escaped.Append('"');
                backslashes = 0;
            }
            else
            {
                if (backslashes > 0)
                {
                    escaped.Append('\\', backslashes);
                    backslashes = 0;
                }
                escaped.Append(c);
            }
        }
        if (backslashes > 0) escaped.Append('\\', backslashes * 2);
        escaped.Append('"');
        return escaped.ToString();
    }

    private static int RunNetsh(params string[] arguments)
    {
        return RunNetshWithOutput(arguments).ExitCode;
    }

    private static (int ExitCode, string Output) RunNetshWithOutput(params string[] arguments)
    {
        var sb = new System.Text.StringBuilder();
        for (int i = 0; i < arguments.Length; i++)
        {
            if (i > 0) sb.Append(' ');
            sb.Append(QuoteWindowsArg(arguments[i]));
        }

        var psi = new ProcessStartInfo("netsh.exe", sb.ToString())
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        using (var proc = Process.Start(psi))
        {
            if (proc == null) return (-1, string.Empty);
            // Drain stdout/stderr asynchronously to avoid buffer deadlock before WaitForExit.
            var stdoutTask = proc.StandardOutput.ReadToEndAsync();
            var stderrTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(5000))
            {
                try { proc.Kill(); } catch { }
                return (-2, string.Empty);
            }
            string stdout = stdoutTask.Wait(1000) ? stdoutTask.Result : string.Empty;
            _ = stderrTask.Wait(1000);
            return (proc.ExitCode, stdout);
        }
    }
}
