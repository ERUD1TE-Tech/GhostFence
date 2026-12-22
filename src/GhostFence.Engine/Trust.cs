using Microsoft.Data.Sqlite;

namespace GhostFence.Engine;

public sealed record TrustRow(long Id, string Key, string Summary, string Note, string CreatedAt, string? RevokedAt);
public sealed record TrustPreview(string Key, string Category, string Summary);

/// <summary>An open finding a person could trust, with everything the decision window shows and the fingerprint the decision binds to.</summary>
public sealed record TrustCandidate(string Key, string Fingerprint, string Category, string Class, string Path, string? Signature,
    string? Signer, string? CommandLine, string FirstSeen, string Reasons)
{
    public string Summary => $"{Path} [{Class}; signature {Signature ?? "unknown"}; publisher {Signer ?? "none"}]";
}

/// <summary>
/// "I have looked at this and it is fine." A decision binds to the exact (key, fingerprint) - path, hash and command
/// line - never to a path pattern or a publisher, so any change to the thing stops matching and it resurfaces by
/// itself. Trusted findings leave the review queue and incident correlation but stay stored and auditable.
/// Events (log cleared, protection off) are facts, not states, and are acknowledged at incident level instead.
/// </summary>
public static class Trust
{
    /// <summary>SQL predicate over the findings table: true when no active decision matches the finding's current fingerprint.</summary>
    internal const string NotTrusted =
        "NOT EXISTS (SELECT 1 FROM trust_decisions t WHERE t.key=findings.key AND t.fingerprint=findings.fingerprint AND t.revoked_at IS NULL)";

    /// <summary>What would be trusted for an incident id or a single finding key. Changes nothing.</summary>
    public static List<TrustPreview> Preview(Store s, string target) =>
        [.. Resolve(s, target).Select(c => new TrustPreview(c.Key, c.Category, c.Summary))];

    /// <summary>Records the decisions for an incident id or finding key (CLI path). One transaction, one ledger row per decision.</summary>
    public static List<TrustRow> Add(Store s, string target, string note, DateTime now)
    {
        var plan = Resolve(s, target);
        using var tx = s.Conn.BeginTransaction();
        var made = Apply(s, tx, plan, note, now);
        tx.Commit();
        return made;
    }

    /// <summary>Writes exactly these candidates (skipping any already trusted) inside the caller's transaction. Used by the CLI path and by the decision engine.</summary>
    public static List<TrustRow> Apply(Store s, SqliteTransaction tx, IEnumerable<TrustCandidate> plan, string note, DateTime now)
    {
        var made = new List<TrustRow>();
        foreach (var c in plan)
        {
            if (IsTrusted(s, c.Key, c.Fingerprint, tx)) continue;
            var id = (long)s.Scalar("""
                INSERT INTO trust_decisions(key,fingerprint,summary,note,created_at) VALUES($k,$f,$s,$n,$t) RETURNING id
                """, tx, ("$k", c.Key), ("$f", c.Fingerprint), ("$s", c.Summary), ("$n", note), ("$t", Store.Iso(now)))!;
            Ledger.Append(s, $"trust {id} granted {c.Key} fingerprint={c.Fingerprint}", now, tx);
            made.Add(Get(s, id, tx)!);
        }
        return made;
    }

    public static TrustRow? Revoke(Store s, long id, DateTime now, SqliteTransaction? tx = null)
    {
        var row = Get(s, id, tx);
        if (row is not { RevokedAt: null }) return row;
        s.Exec("UPDATE trust_decisions SET revoked_at=$t WHERE id=$i", tx, ("$t", Store.Iso(now)), ("$i", id));
        Ledger.Append(s, $"trust {id} revoked", now, tx);
        return Get(s, id, tx);
    }

    public static List<TrustRow> List(Store s, bool all = false) =>
        [.. s.Rows($"SELECT id,key,summary,note,created_at,revoked_at FROM trust_decisions {(all ? "" : "WHERE revoked_at IS NULL")} ORDER BY id")
            .Select(Map)];

    public static TrustRow? Get(Store s, long id, SqliteTransaction? tx = null) =>
        s.Rows(tx, "SELECT id,key,summary,note,created_at,revoked_at FROM trust_decisions WHERE id=$i", ("$i", id)).Select(Map).FirstOrDefault();

    public static bool IsTrusted(Store s, string key, string fingerprint, SqliteTransaction? tx = null) =>
        (long)s.Scalar("SELECT COUNT(*) FROM trust_decisions WHERE key=$k AND fingerprint=$f AND revoked_at IS NULL", tx, ("$k", key), ("$f", fingerprint))! > 0;

    private static TrustRow Map(object?[] r) =>
        new((long)r[0]!, (string)r[1]!, (string)r[2]!, (string)r[3]!, (string)r[4]!, r[5] as string);

    /// <summary>
    /// Open, trustable findings for one incident id or for a list of finding keys (events are never trustable). Keys that do not
    /// match an open finding are left out, so a preview shows exactly what would be recorded. Changes nothing.
    /// </summary>
    public static List<TrustCandidate> Plan(Store s, IReadOnlyList<string> targets)
    {
        var keys = targets.Count == 1 && Incidents.Get(s, targets[0]) is { } incident
            ? incident.Members.Where(m => m.Kind == "finding").Select(m => m.Key).ToList()
            : [.. targets];
        var found = new List<TrustCandidate>();
        foreach (var k in keys.Distinct(StringComparer.Ordinal))
        {
            var r = s.Rows("""
                SELECT key,fingerprint,category,class,COALESCE(exe_path,key),sig_status,signer,command_line,first_seen,reasons FROM findings
                WHERE key=$k AND status='open' AND category<>'Event'
                """, ("$k", k)).FirstOrDefault();
            if (r is null) continue;
            found.Add(new TrustCandidate((string)r[0]!, (string)r[1]!, (string)r[2]!, (string)r[3]!, (string)r[4]!, r[5] as string,
                r[6] as string, r[7] as string, (string)r[8]!, (string)r[9]!));
        }
        return found;
    }

    /// <summary>Like <see cref="Plan"/> for one target, but throws if there is nothing to trust (the CLI wants a message).</summary>
    private static List<TrustCandidate> Resolve(Store s, string target)
    {
        var found = Plan(s, [target]);
        if (found.Count > 0) return found;
        throw Incidents.Get(s, target) is not null
            ? new InvalidOperationException("This incident has no trustable findings (events such as a cleared log are acknowledged, not trusted).")
            : new KeyNotFoundException("No open finding or incident matches that.");
    }
}
