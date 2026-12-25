using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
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
    private readonly Dictionary<string, string> _syncedRules = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    public void SyncInboundAllowRules(
        IReadOnlyCollection<FirewallRuleEntryDto> rules,
        FirewallMode mode,
        Action<string>? onDiagnosticLog = null)
    {
        var desired = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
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

                string ruleName = BuildRuleName(rule.RuleId);
                desired[ruleName] = path;
            }
        }

        var toRemove = new List<string>();
        var toAddOrUpdate = new List<KeyValuePair<string, string>>();

        lock (_sync)
        {
            foreach (var kv in _syncedRules)
            {
                if (!desired.TryGetValue(kv.Key, out string? desiredPath)
                    || !string.Equals(kv.Value, desiredPath, StringComparison.OrdinalIgnoreCase))
                {
                    toRemove.Add(kv.Key);
                }
            }

            foreach (var kv in desired)
            {
                if (!_syncedRules.TryGetValue(kv.Key, out string? currentPath)
                    || !string.Equals(currentPath, kv.Value, StringComparison.OrdinalIgnoreCase))
                {
                    toAddOrUpdate.Add(kv);
                }
            }
        }

        if (toRemove.Count == 0 && toAddOrUpdate.Count == 0)
        {
            return;
        }

        foreach (string ruleName in toRemove)
        {
            TryDeleteRule(ruleName, onDiagnosticLog);
            lock (_sync)
            {
                _syncedRules.Remove(ruleName);
            }
        }

        foreach (var kv in toAddOrUpdate)
        {
            if (TryAddOrReplaceRule(kv.Key, kv.Value, onDiagnosticLog))
            {
                lock (_sync)
                {
                    _syncedRules[kv.Key] = kv.Value;
                }
            }
        }
    }

    public void ClearAll(Action<string>? onDiagnosticLog = null)
    {
        List<string> toRemove;
        lock (_sync)
        {
            if (_syncedRules.Count == 0) return;
            toRemove = new List<string>(_syncedRules.Keys);
            _syncedRules.Clear();
        }

        foreach (string ruleName in toRemove)
        {
            TryDeleteRule(ruleName, onDiagnosticLog);
        }
    }

    private static string BuildRuleName(string ruleId)
    {
        string sanitized = ruleId.Trim().Replace("\"", string.Empty).Replace("\r", string.Empty).Replace("\n", string.Empty);
        return RuleNamePrefix + sanitized;
    }

    private static void TryDeleteRule(string ruleName, Action<string>? onDiagnosticLog)
    {
        try
        {
            RunNetsh($"advfirewall firewall delete rule name=\"{ruleName}\"");
        }
        catch (Exception ex)
        {
            onDiagnosticLog?.Invoke($"[WindowsFirewallRuleSync] Failed to delete rule '{ruleName}': {ex.Message}");
        }
    }

    private static bool TryAddOrReplaceRule(string ruleName, string exePath, Action<string>? onDiagnosticLog)
    {
        try
        {
            RunNetsh($"advfirewall firewall delete rule name=\"{ruleName}\"");
            int exitCode = RunNetsh($"advfirewall firewall add rule name=\"{ruleName}\" dir=in action=allow program=\"{exePath}\" profile=any enable=yes");
            if (exitCode == 0)
            {
                onDiagnosticLog?.Invoke($"[WindowsFirewallRuleSync] Synced inbound allow rule '{ruleName}' for '{exePath}'.");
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

    private static int RunNetsh(string arguments)
    {
        var psi = new ProcessStartInfo("netsh.exe", arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        using (var proc = Process.Start(psi))
        {
            if (proc == null) return -1;
            if (!proc.WaitForExit(5000))
            {
                try { proc.Kill(); } catch { }
                return -2;
            }
            return proc.ExitCode;
        }
    }
}
