namespace GhostFence.Engine;

/// <summary>
/// What Windows is told to record, read from the audit policy itself. An audit-policy event is only a hint to look again: the answer
/// to "did Windows start recording less?" comes from comparing this table with a fresh read, so it never rests on decoding event codes.
/// </summary>
public static class AuditState
{
    public sealed record Setting(string Guid, string Name, bool Success, bool Failure);
    public sealed record Change(string Name, string Text, bool Reduced, bool Important = false);

    /// <summary>The categories whose loss blinds a defender (the same ones Sigma treats as critical: process creation, logon, audit-policy and account changes). Losing any other is recorded, not alerted.</summary>
    private static readonly HashSet<string> ImportantGuids = new(
        ["{0CCE9210-69AE-11D9-BED3-505054503030}", "{0CCE9211-69AE-11D9-BED3-505054503030}", "{0CCE9212-69AE-11D9-BED3-505054503030}", "{0CCE9215-69AE-11D9-BED3-505054503030}",
         "{0CCE921B-69AE-11D9-BED3-505054503030}", "{0CCE922B-69AE-11D9-BED3-505054503030}", "{0CCE922F-69AE-11D9-BED3-505054503030}", "{0CCE9230-69AE-11D9-BED3-505054503030}",
         "{0CCE9235-69AE-11D9-BED3-505054503030}", "{0CCE9236-69AE-11D9-BED3-505054503030}", "{0CCE9237-69AE-11D9-BED3-505054503030}", "{0CCE923F-69AE-11D9-BED3-505054503030}",
         "{0CCE9240-69AE-11D9-BED3-505054503030}", "{0CCE9242-69AE-11D9-BED3-505054503030}"]);

    /// <summary>Rows of `auditpol /get /category:* /r`: subcategory name, GUID, and the Inclusion Setting. English wording; a localized Windows reads as nothing recorded and is skipped by <see cref="Refresh"/>.</summary>
    internal static List<Setting> Parse(string csv)
    {
        var rows = new List<Setting>();
        foreach (var line in csv.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var c = line.Trim().Split(',');
            if (c.Length < 5 || !c[3].StartsWith('{')) continue;
            rows.Add(new(c[3].ToUpperInvariant(), c[2], c[4].Contains("Success", StringComparison.OrdinalIgnoreCase), c[4].Contains("Failure", StringComparison.OrdinalIgnoreCase)));
        }
        return rows;
    }

    public static bool HasSnapshot(Store s) => (long)s.Scalar("SELECT COUNT(*) FROM audit_state")! > 0;

    /// <summary>
    /// Reads the policy, stores it, and returns what changed since the last read. The first read stores a snapshot and returns no changes.
    /// Null when the policy could not be read, or read as nothing at all (not English): then nothing is claimed either way.
    /// </summary>
    public static List<Change>? Refresh(Store s, DateTime nowUtc, Func<string>? read = null)
    {
        List<Setting> now;
        try { now = Parse((read ?? (() => ProcessAudit.Auditpol("/get /category:* /r")))()); }
        catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception or IOException) { return null; }
        if (now.Count == 0 || !now.Any(r => r.Success || r.Failure)) return null;

        var before = s.Rows("SELECT guid,name,success,failure FROM audit_state")
            .ToDictionary(r => (string)r[0]!, r => new Setting((string)r[0]!, (string)r[1]!, (long)r[2]! == 1, (long)r[3]! == 1));
        var changes = new List<Change>();
        if (before.Count > 0)
            foreach (var n in now)
            {
                if (!before.TryGetValue(n.Guid, out var b) || (b.Success == n.Success && b.Failure == n.Failure)) continue;
                var parts = new List<string>();
                if (b.Success != n.Success) parts.Add(n.Success ? "success auditing turned on" : "success auditing turned off");
                if (b.Failure != n.Failure) parts.Add(n.Failure ? "failure auditing turned on" : "failure auditing turned off");
                changes.Add(new(n.Name, $"{n.Name}: {string.Join(", ", parts)}", (b.Success && !n.Success) || (b.Failure && !n.Failure), ImportantGuids.Contains(n.Guid)));
            }

        using var tx = s.Conn.BeginTransaction();
        foreach (var n in now)
            s.Exec("INSERT OR REPLACE INTO audit_state(guid,name,success,failure,seen_at) VALUES($g,$n,$s,$f,$t)", tx,
                ("$g", n.Guid), ("$n", n.Name), ("$s", n.Success ? 1 : 0), ("$f", n.Failure ? 1 : 0), ("$t", Store.Iso(nowUtc)));
        tx.Commit();
        return changes;
    }

    /// <summary>
    /// Replaces the code-based reading of an audit-policy event with the state comparison when there was an earlier snapshot to compare with.
    /// "Reduced" is a subcategory that stopped recording something; anything else that moved is "strengthened"; no net change is "unchanged".
    /// </summary>
    internal static EventItem Resolve(Store s, EventItem e, DateTime nowUtc, Func<string>? read = null)
    {
        var had = HasSnapshot(s);
        var changes = Refresh(s, nowUtc, read);
        if (!had || changes is null) return e;
        var action = changes.Any(c => c.Reduced && c.Important) ? "audit_policy_reduced" : changes.Any(c => c.Reduced) ? "audit_policy_minor" : changes.Count > 0 ? "audit_policy_strengthened" : "audit_policy_unchanged";
        var obs = e.Obs with { Action = action, CommandLine = changes.Count > 0 ? string.Join("; ", changes.Select(c => c.Text)) : null };
        return e with { Obs = obs, Finding = action == "audit_policy_reduced" ? new Finding(obs.EntityKey, Category.Event, FindingClass.Tamper, true, [action], obs) : null };
    }
}
