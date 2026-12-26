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
/// Baseline = "seen at install", NOT "known good" (docs/DESIGN.md §4). Diff is a pure
/// comparison of the baseline table against a fresh scan: no event history is consulted.
/// </summary>
public static class Baseline
{
    private static readonly Category[] Persistence = [Category.Service, Category.ScheduledTask, Category.Autorun, Category.Startup];

    public static int Take(Store s, Scan scan)
    {
        var items = scan.Observations.Where(o => o.Category != Category.Process).ToList();
        using var tx = s.Conn.BeginTransaction();
        s.Exec("DELETE FROM baseline_state", tx);
        Put(s, tx, items, scan.TimeUtc);
        ListenerSeed.AfterTake(s, tx, scan);
        tx.Commit();
        Ledger.Append(s, $"baseline entities={items.Count} categories={string.Join(',', items.Select(i => i.Category).Distinct())}", scan.TimeUtc);
        return items.Count;
    }

    /// <summary>Records <paramref name="items"/> as baseline state (and their "baselined" evidence) inside the caller's transaction.</summary>
    internal static void Put(Store s, Microsoft.Data.Sqlite.SqliteTransaction tx, List<Observation> items, DateTime ts)
    {
        s.InsertMany(items.Select(o => o with { Action = "baselined" }), tx);
        foreach (var o in items)
            s.Exec("""
                INSERT OR REPLACE INTO baseline_state(key,category,baselined_at,fingerprint,exe_path,command_line,hash,signer,sig_status,fp_version)
                VALUES($k,$c,$t,$f,$p,$cmd,$h,$sg,$st,$v)
                """, tx, ("$k", o.EntityKey), ("$c", o.Category.ToString()), ("$t", Store.Iso(ts)),
                ("$f", o.Fingerprint), ("$p", o.ExecutablePath), ("$cmd", o.CommandLine), ("$h", o.Hash),
                ("$sg", o.Signer), ("$st", o.SignatureStatus), ("$v", SchemaInfo.FingerprintVersion));
    }

    private sealed record Row(string Key, Category Category, string Fingerprint, string? Path, string? Cmd,
        string? Hash, string? Signer, string? Sig, int Version);

    /// <summary>A version-1 row is compared by version 1 of the new observation, so the formula change alone is never a change.</summary>
    private static bool Same(Row b, Observation o) => b.Fingerprint == (b.Version == 1 ? o.FingerprintV1 : o.FingerprintV2);

    /// <summary>
    /// Fingerprint schema upgrade. A version-1 baseline row whose item is unchanged under version 1 is rewritten to version 2 with no finding and no
    /// alert (the migration must not flood). Only a real version-1 difference stays a change; after this, a version-2 difference is one too.
    /// </summary>
    public static int Upgrade(Store s, Scan scan)
    {
        var old = s.Rows("SELECT key,fingerprint FROM baseline_state WHERE fp_version=1").ToDictionary(r => (string)r[0]!, r => (string)r[1]!);
        if (old.Count == 0) return 0;
        var n = 0;
        using var tx = s.Conn.BeginTransaction();
        foreach (var o in scan.Observations)
            if (o.Category != Category.Process && old.TryGetValue(o.EntityKey, out var fp) && fp == o.FingerprintV1)
            {
                s.Exec("UPDATE baseline_state SET fingerprint=$f, fp_version=2 WHERE key=$k AND fp_version=1", tx, ("$f", o.FingerprintV2), ("$k", o.EntityKey));
                n++;
            }
        if (n > 0) Ledger.Append(s, $"fingerprint schema upgraded {n} items", scan.TimeUtc, tx);
        tx.Commit();
        return n;
    }

    public static bool Exists(Store s) => (long)s.Scalar("SELECT COUNT(*) FROM baseline_state")! > 0;

    public static List<Finding> Diff(Store s, Scan scan)
    {
        var baseline = s.Rows("SELECT key,category,fingerprint,exe_path,command_line,hash,signer,sig_status,fp_version FROM baseline_state")
            .Select(r => new Row((string)r[0]!, Enum.Parse<Category>((string)r[1]!), (string)r[2]!,
                r[3] as string, r[4] as string, r[5] as string, r[6] as string, r[7] as string, (int)(long)r[8]!))
            .ToDictionary(r => r.Key);
        var current = scan.Observations.Where(o => o.Category != Category.Process).ToDictionary(o => o.EntityKey);
        var complete = scan.Complete;
        var unseen = scan.Unseen;
        var findings = new List<Finding>();

        var self = SelfFiles.Load(s);
        foreach (var o in current.Values)
        {
            if (self.Count > 0 && SelfFiles.Recognises(self, o)) continue;   // GhostFence's own recorded file: no finding (docs/DESIGN.md 9o)
            if (!baseline.TryGetValue(o.EntityKey, out var b)) findings.Add(Classify(o));
            else if (!Same(b, o)) findings.Add(Changed(b, o));
        }
        foreach (var b in baseline.Values)
        {
            // Running-process executables come and go; only configuration-type entities can be "removed",
            // and only when that sensor read everything.
            // A listener that went away is a change of state, not a finding; it is only ever reported by its absence from the current scan.
            if (b.Category is Category.Executable or Category.Listener || !complete.Contains(b.Category) || current.ContainsKey(b.Key) || Findings.IsUnseen(b.Key, unseen)) continue;
            findings.Add(new(b.Key, b.Category, FindingClass.Removed, false, ["no_longer_present"], null));
        }
        return findings.OrderByDescending(f => f.Notable).ThenBy(f => f.Category).ThenBy(f => f.Key).ToList();
    }

    private static bool IsHijackPoint(Observation o) => o.EntityKey.StartsWith("hijack:", StringComparison.Ordinal);

    /// <summary>A listener bound to more than this computer (any address, or a specific non-loopback one). The bind address is not reachability: a firewall may still block it.</summary>
    private static bool ListensOnNetwork(Observation o) => o.Category == Category.Listener && !o.EntityKey.Contains("|loopback|", StringComparison.Ordinal);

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
        if (sig is "Expired") reasons.Add("signature_expired");
        if (sig is "Unresolved" && o.ExecutablePath is not null) reasons.Add("signature_unchecked");
        if (persistence) reasons.Add("persistence");
        if (o.ExecutablePath is null && persistence) reasons.Add("no_executable");
        if (IsHijackPoint(o)) reasons.Add("hijack_point");
        if (ListensOnNetwork(o)) reasons.Add("listens_on_network");

        var bad = sig is "Unsigned" or "Invalid";
        var cls = writable ? FindingClass.NewUserWritable
                : bad ? FindingClass.NewUnsigned
                : sig is "Unresolved" or null ? FindingClass.Unresolved
                : FindingClass.NewSigned;
        // New persistence is always notable; a new running file only when it is unsigned/invalid; a new listener also when its file sits in a writable folder.
        return new(o.EntityKey, o.Category, cls, persistence || bad || (o.Category == Category.Listener && writable), [.. reasons], o);
    }

    private static Finding Changed(Row b, Observation o)
    {
        var reasons = new List<string>();
        if (!string.Equals(b.Path, o.ExecutablePath, StringComparison.OrdinalIgnoreCase)) reasons.Add("path_changed");
        if (b.Hash != o.Hash) reasons.Add("hash_changed");
        if (b.Cmd != o.CommandLine) reasons.Add("command_changed");
        if (b.Signer != o.Signer) reasons.Add("signer_changed");
        if (b.Sig == "Valid" && o.SignatureStatus is not ("Valid" or "Expired" or "Unresolved")) reasons.Add("signature_lost");   // expired = still signed; unresolved = could not look, not "lost"
        if (o.SignatureStatus == "Expired") reasons.Add("signature_expired");
        if (o.SignatureStatus == "Unresolved" && o.ExecutablePath is not null) reasons.Add("signature_unchecked");
        if (o.SignatureStatus is "Unsigned" or "Invalid") reasons.Add(o.SignatureStatus == "Invalid" ? "invalid_signature" : "unsigned");
        if (PathRules.IsRemote(o.ExecutablePath)) reasons.Add("network_path");
        else if (PathRules.IsUserWritable(o.ExecutablePath)) reasons.Add("user_writable_path");
        if (IsHijackPoint(o)) reasons.Add("hijack_point");

        // Same file, new build, same valid publisher: looks like an update, not an attack.
        var updateLike = reasons is ["hash_changed"] && o.SignatureStatus == "Valid" && b.Signer == o.Signer;
        if (updateLike) reasons.Add("update_like");
        if (ListensOnNetwork(o)) reasons.Add("listens_on_network");
        return new(o.EntityKey, o.Category, FindingClass.KnownButChanged, !updateLike, [.. reasons], o);
    }
}
