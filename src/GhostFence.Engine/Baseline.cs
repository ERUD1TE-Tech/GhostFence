namespace GhostFence.Engine;

public sealed record SensorResult(string Name, Category[] Covers, int Collected, SensorReport Report);
public sealed record Scan(List<Observation> Observations, List<SensorResult> Sensors, DateTime TimeUtc)
{
    /// <summary>Categories whose sensor read everything: only these may claim "removed".</summary>
    public HashSet<Category> Complete => Sensors.Where(s => s.Report.Complete).SelectMany(s => s.Covers).ToHashSet();
    /// <summary>Key prefixes a sensor could not see this scan (a person who is not signed in): nothing under them may be called removed or resolved.</summary>
    public List<string> Unseen => [.. Sensors.SelectMany(s => s.Report.Unseen)];
}

public static class Inventory
{
    public static Scan Run(IEnumerable<ISensor> sensors, DateTime? nowUtc = null)
    {
        var now = nowUtc ?? DateTime.UtcNow;
        var obs = new List<Observation>();
        var results = new List<SensorResult>();
        foreach (var s in sensors)
        {
            var rep = new SensorReport();
            var n = 0;
            try { foreach (var o in s.Collect(now, rep)) { obs.Add(o); n++; } }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            { rep.Error = e.GetType().Name + ": " + e.Message; }
            results.Add(new(s.Name, s.Covers, n, rep));
        }
        return new(obs, results, now);
    }
}

/// <summary>Tamper = a security-control event (log cleared, protection disabled), not a state diff.</summary>
public enum FindingClass { NewSigned, NewUnsigned, NewUserWritable, Unresolved, KnownButChanged, Removed, Tamper }

/// <param name="Notable">Worth the user's attention; the rest is available but not surfaced by default.</param>
public sealed record Finding(string Key, Category Category, FindingClass Class, bool Notable,
    string[] Reasons, Observation? Current);

/// <summary>
/// Baseline = "seen at install", NOT "known good". Diff is a pure
/// comparison of the baseline table against a fresh scan: no event history is consulted.
/// </summary>
public static class Baseline
{
    private static readonly Category[] Persistence = [Category.Service, Category.ScheduledTask, Category.Autorun, Category.Startup];

    public static int Take(Store s, Scan scan)
    {
        var items = scan.Observations.Where(o => o.Category != Category.Process).ToList();
        s.InsertMany(items.Select(o => o with { Action = "baselined" }));
        using var tx = s.Conn.BeginTransaction();
        s.Exec("DELETE FROM baseline_state", tx);
        foreach (var o in items)
            s.Exec("""
                INSERT OR REPLACE INTO baseline_state(key,category,baselined_at,fingerprint,exe_path,command_line,hash,signer,sig_status)
                VALUES($k,$c,$t,$f,$p,$cmd,$h,$sg,$st)
                """, tx, ("$k", o.EntityKey), ("$c", o.Category.ToString()), ("$t", Store.Iso(scan.TimeUtc)),
                ("$f", o.Fingerprint), ("$p", o.ExecutablePath), ("$cmd", o.CommandLine), ("$h", o.Hash),
                ("$sg", o.Signer), ("$st", o.SignatureStatus));
        tx.Commit();
        Ledger.Append(s, $"baseline entities={items.Count} categories={string.Join(',', items.Select(i => i.Category).Distinct())}", scan.TimeUtc);
        return items.Count;
    }

    private sealed record Row(string Key, Category Category, string Fingerprint, string? Path, string? Cmd,
        string? Hash, string? Signer, string? Sig);

    public static bool Exists(Store s) => (long)s.Scalar("SELECT COUNT(*) FROM baseline_state")! > 0;

    public static List<Finding> Diff(Store s, Scan scan)
    {
        var baseline = s.Rows("SELECT key,category,fingerprint,exe_path,command_line,hash,signer,sig_status FROM baseline_state")
            .Select(r => new Row((string)r[0]!, Enum.Parse<Category>((string)r[1]!), (string)r[2]!,
                r[3] as string, r[4] as string, r[5] as string, r[6] as string, r[7] as string))
            .ToDictionary(r => r.Key);
        var current = scan.Observations.Where(o => o.Category != Category.Process).ToDictionary(o => o.EntityKey);
        var complete = scan.Complete;
        var unseen = scan.Unseen;
        var findings = new List<Finding>();

        var self = SelfFiles.Load(s);
        foreach (var o in current.Values)
        {
            if (self.Count > 0 && SelfFiles.Recognises(self, o)) continue;   // GhostFence's own recorded file: no finding
            if (!baseline.TryGetValue(o.EntityKey, out var b)) findings.Add(Classify(o));
            else if (b.Fingerprint != o.Fingerprint) findings.Add(Changed(b, o));
        }
        foreach (var b in baseline.Values)
        {
            // Running-process executables come and go; only configuration-type entities can be "removed",
            // and only when that sensor read everything.
            if (b.Category is Category.Executable || !complete.Contains(b.Category) || current.ContainsKey(b.Key) || Findings.IsUnseen(b.Key, unseen)) continue;
            findings.Add(new(b.Key, b.Category, FindingClass.Removed, false, ["no_longer_present"], null));
        }
        return findings.OrderByDescending(f => f.Notable).ThenBy(f => f.Category).ThenBy(f => f.Key).ToList();
    }

    private static bool IsHijackPoint(Observation o) => o.EntityKey.StartsWith("hijack:", StringComparison.Ordinal);

    public static Finding Classify(Observation o)
    {
        var reasons = new List<string> { "new_entity" };
        var persistence = Persistence.Contains(o.Category);
        var remote = PathRules.IsRemote(o.ExecutablePath);
        var writable = PathRules.IsUserWritable(o.ExecutablePath) || remote;   // a share is writable by someone else, and cannot be inspected
        var sig = o.SignatureStatus;
        if (remote) reasons.Add("network_path");
        else if (writable) reasons.Add("user_writable_path");
        if (sig is "Unsigned") reasons.Add("unsigned");
        if (sig is "Invalid") reasons.Add("invalid_signature");
        if (persistence) reasons.Add("persistence");
        if (o.ExecutablePath is null && persistence) reasons.Add("no_executable");
        if (IsHijackPoint(o)) reasons.Add("hijack_point");

        var bad = sig is "Unsigned" or "Invalid";
        var cls = writable ? FindingClass.NewUserWritable
                : bad ? FindingClass.NewUnsigned
                : sig is "Unresolved" or null ? FindingClass.Unresolved
                : FindingClass.NewSigned;
        // New persistence is always notable; a new running file only when it is unsigned/invalid.
        return new(o.EntityKey, o.Category, cls, persistence || bad, [.. reasons], o);
    }

    private static Finding Changed(Row b, Observation o)
    {
        var reasons = new List<string>();
        if (!string.Equals(b.Path, o.ExecutablePath, StringComparison.OrdinalIgnoreCase)) reasons.Add("path_changed");
        if (b.Hash != o.Hash) reasons.Add("hash_changed");
        if (b.Cmd != o.CommandLine) reasons.Add("command_changed");
        if (b.Signer != o.Signer) reasons.Add("signer_changed");
        if (b.Sig == "Valid" && o.SignatureStatus != "Valid") reasons.Add("signature_lost");
        if (o.SignatureStatus is "Unsigned" or "Invalid") reasons.Add(o.SignatureStatus == "Invalid" ? "invalid_signature" : "unsigned");
        if (PathRules.IsRemote(o.ExecutablePath)) reasons.Add("network_path");
        else if (PathRules.IsUserWritable(o.ExecutablePath)) reasons.Add("user_writable_path");
        if (IsHijackPoint(o)) reasons.Add("hijack_point");

        // Same file, new build, same valid publisher: looks like an update, not an attack.
        var updateLike = reasons is ["hash_changed"] && o.SignatureStatus == "Valid" && b.Signer == o.Signer;
        if (updateLike) reasons.Add("update_like");
        return new(o.EntityKey, o.Category, FindingClass.KnownButChanged, !updateLike, [.. reasons], o);
    }
}
