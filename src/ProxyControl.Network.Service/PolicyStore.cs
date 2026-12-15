using System.Text.Json;
using System.Text.Json.Serialization;
using ProxyControl.Domain;

namespace ProxyControl.Network.Service;

public sealed record RecoveryJournalEntry(
    DateTimeOffset TimestampUtc,
    string CorrelationId,
    string Phase, // Applying, Committed, RolledBack, Degraded
    long PreviousGeneration,
    long TargetGeneration,
    int PreservedBlockOverlayCount,
    string Details);

public sealed class PolicyStore
{
    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _dataDir;
    private readonly string _effectivePath;
    private readonly string _draftPath;
    private readonly string _journalPath;

    public PolicyStore(string? dataDirectory = null)
    {
        _dataDir = string.IsNullOrWhiteSpace(dataDirectory)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ProxyControlNext")
            : dataDirectory!;

        Directory.CreateDirectory(_dataDir);
        _effectivePath = Path.Combine(_dataDir, "policy.effective.json");
        _draftPath = Path.Combine(_dataDir, "policy.draft.json");
        _journalPath = Path.Combine(_dataDir, "recovery-journal.json");
    }

    public string DataDirectory => _dataDir;

    public (PolicyDocument Policy, bool IsFirstRun, bool IsDegraded, string? Error) LoadEffective()
    {
        string bakPath = _effectivePath + ".bak";
        if (!File.Exists(_effectivePath) && !File.Exists(bakPath))
        {
            return (PolicyDocument.CreateEmpty(), IsFirstRun: true, IsDegraded: false, Error: null);
        }

        PolicyDocument? primary = TryReadPolicy(_effectivePath);
        if (primary != null)
        {
            return (primary, IsFirstRun: false, IsDegraded: false, Error: null);
        }

        PolicyDocument? backup = TryReadPolicy(bakPath);
        if (backup != null)
        {
            SaveAtomic(_effectivePath, backup);
            return (backup, IsFirstRun: false, IsDegraded: false, Error: "Recovered effective policy from .bak backup.");
        }

        // Corrupted policy MUST NOT silently become a clean first run (ADR 0003)
        return (PolicyDocument.CreateEmpty() with { ProtectionMode = FirewallProtectionMode.BlockAll },
            IsFirstRun: false,
            IsDegraded: true,
            Error: "Effective policy and backup are both corrupted; entering Degraded fail-closed mode.");
    }

    public PolicyDocument? LoadDraft() => TryReadPolicy(_draftPath);

    public void SaveEffective(PolicyDocument policy) => SaveAtomic(_effectivePath, policy);

    public void SaveDraft(PolicyDocument policy) => SaveAtomic(_draftPath, policy);

    public void WriteJournal(RecoveryJournalEntry entry)
    {
        string json = JsonSerializer.Serialize(entry, JsonOptions);
        string tmp = _journalPath + ".tmp";
        File.WriteAllText(tmp, json);
        File.Move(tmp, _journalPath, overwrite: true);
    }

    public void ClearAllState()
    {
        foreach (string path in new[] { _effectivePath, _effectivePath + ".bak", _draftPath, _draftPath + ".bak", _journalPath })
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    private static void SaveAtomic(string targetPath, PolicyDocument policy)
    {
        string json = JsonSerializer.Serialize(policy, JsonOptions);
        if (JsonSerializer.Deserialize<PolicyDocument>(json, JsonOptions) == null)
        {
            throw new InvalidOperationException("Policy serialization roundtrip failed.");
        }

        string tmpPath = targetPath + ".tmp";
        string bakPath = targetPath + ".bak";
        File.WriteAllText(tmpPath, json);

        // Preserve healthy existing file as .bak; never overwrite healthy .bak with corrupted file
        if (File.Exists(targetPath) && TryReadPolicy(targetPath) != null)
        {
            File.Copy(targetPath, bakPath, overwrite: true);
        }

        File.Move(tmpPath, targetPath, overwrite: true);
    }

    private static PolicyDocument? TryReadPolicy(string path)
    {
        if (!File.Exists(path)) return null;
        try
        {
            string text = File.ReadAllText(path);
            if (string.IsNullOrWhiteSpace(text)) return null;
            PolicyDocument? doc = JsonSerializer.Deserialize<PolicyDocument>(text, JsonOptions);
            return doc == null ? null : PolicyDocumentSchemaMigrator.Normalize(doc);
        }
        catch (Exception ex)
        {
            System.Diagnostics.Trace.WriteLine($"[PolicyStore] Failed reading policy '{path}': {ex.Message}");
            return null;
        }
    }
}
