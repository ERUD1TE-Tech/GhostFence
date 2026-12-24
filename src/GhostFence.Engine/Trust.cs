using Microsoft.Data.Sqlite;

namespace GhostFence.Engine;

public sealed record TrustRow(long Id, string Key, string Summary, string Note, string CreatedAt, string? RevokedAt,
    string? ExpiresAt = null, string? RevokedReason = null)
{
    /// <summary>"revoked", "expired" or "active" (expired = past its expiry and not revoked; it no longer matches, so the finding is back in review).</summary>
    public string Status(DateTime now) => RevokedAt is not null ? "revoked"
        : ExpiresAt is not null && DateTime.Parse(ExpiresAt, null, System.Globalization.DateTimeStyles.RoundtripKind).ToUniversalTime() <= now.ToUniversalTime() ? "expired" : "active";
}
public sealed record TrustPreview(string Key, string Category, string Summary);

/// <summary>An open finding a person could trust, with everything the decision window shows and the fingerprint the decision binds to.</summary>
public sealed record TrustCandidate(string Key, string Fingerprint, string Category, string Class, string Path, string? Signature,
    string? Signer, string? CommandLine, string FirstSeen, string Reasons, int FpVersion = SchemaInfo.FingerprintVersion)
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
        "NOT EXISTS (SELECT 1 FROM trust_decisions t WHERE t.key=findings.key AND t.fingerprint=findings.fingerprint AND t.fp_version=findings.fp_version AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR julianday(t.expires_at) > julianday('now')))";

    /// <summary>What would be trusted for an incident id or a single finding key. Changes nothing.</summary>
    public static List<TrustPreview> Preview(Store s, string target) =>
        [.. Resolve(s, target).Select(c => new TrustPreview(c.Key, c.Category, c.Summary))];

    /// <summary>Records the decisions for an incident id or finding key (CLI path). One transaction, one ledger row per decision.</summary>
    public static List<TrustRow> Add(Store s, string target, string note, DateTime now, DateTime? expiresAt = null)
    {
        var plan = Resolve(s, target);
        using var tx = s.Conn.BeginTransaction();
        var made = Apply(s, tx, plan, note, now, expiresAt);
        tx.Commit();
        return made;
    }

    /// <summary>Writes exactly these candidates (skipping any already trusted) inside the caller's transaction. Used by the CLI path and by the decision engine.</summary>
    public static List<TrustRow> Apply(Store s, SqliteTransaction tx, IEnumerable<TrustCandidate> plan, string note, DateTime now, DateTime? expiresAt = null)
    {
        var made = new List<TrustRow>();
        foreach (var c in plan)
        {
            if (IsTrusted(s, c.Key, c.Fingerprint, tx, c.FpVersion)) continue;
            var id = (long)s.Scalar("""
                INSERT INTO trust_decisions(key,fingerprint,summary,note,created_at,fp_version,expires_at) VALUES($k,$f,$s,$n,$t,$v,$e) RETURNING id
                """, tx, ("$k", c.Key), ("$f", c.Fingerprint), ("$s", c.Summary), ("$n", note), ("$t", Store.Iso(now)), ("$v", c.FpVersion),
                ("$e", expiresAt is { } e ? Store.Iso(e) : null))!;
            Ledger.Append(s, $"trust {id} granted {c.Key} fingerprint={c.Fingerprint}{(expiresAt is { } x ? " expires=" + Store.Iso(x) : "")}", now, tx);
            made.Add(Get(s, id, tx)!);
        }
        return made;
    }

    public static TrustRow? Revoke(Store s, long id, DateTime now, SqliteTransaction? tx = null, string reason = "")
    {
        var row = Get(s, id, tx);
        if (row is not { RevokedAt: null }) return row;
        s.Exec("UPDATE trust_decisions SET revoked_at=$t, revoked_reason=$r, updated_at=$t WHERE id=$i", tx, ("$t", Store.Iso(now)), ("$r", reason), ("$i", id));
        Ledger.Append(s, reason.Length > 0 ? $"trust {id} revoked: {reason}" : $"trust {id} revoked", now, tx);
        return Get(s, id, tx);
    }

    private const string Cols = "id,key,summary,note,created_at,revoked_at,expires_at,revoked_reason";

    public static List<TrustRow> List(Store s, bool all = false) =>
        [.. s.Rows($"SELECT {Cols} FROM trust_decisions {(all ? "" : "WHERE revoked_at IS NULL")} ORDER BY id")
            .Select(Map)];

    public static TrustRow? Get(Store s, long id, SqliteTransaction? tx = null) =>
        s.Rows(tx, $"SELECT {Cols} FROM trust_decisions WHERE id=$i", ("$i", id)).Select(Map).FirstOrDefault();

    public static bool IsTrusted(Store s, string key, string fingerprint, SqliteTransaction? tx = null, int fpVersion = SchemaInfo.FingerprintVersion) =>
        (long)s.Scalar("SELECT COUNT(*) FROM trust_decisions WHERE key=$k AND fingerprint=$f AND fp_version=$v AND revoked_at IS NULL AND (expires_at IS NULL OR julianday(expires_at) > julianday('now'))", tx, ("$k", key), ("$f", fingerprint), ("$v", fpVersion))! > 0;

    /// <summary>JSON array of every trust row. Only stored fields: the summary is the one human-readable field, no command line is copied.</summary>
    public static string Export(Store s) => System.Text.Json.JsonSerializer.Serialize(
        s.Rows("SELECT id,key,fingerprint,fp_version,summary,note,created_at,expires_at,revoked_at FROM trust_decisions ORDER BY id").Select(r => new
        {
            id = (long)r[0]!, key = (string)r[1]!, fingerprint = (string)r[2]!, fp_version = (long)r[3]!, summary = (string)r[4]!, note = (string)r[5]!,
            created_at = (string)r[6]!, expires_at = r[7] as string, revoked_at = r[8] as string,
        }), new System.Text.Json.JsonSerializerOptions { WriteIndented = true });

    private static TrustRow Map(object?[] r) =>
        new((long)r[0]!, (string)r[1]!, (string)r[2]!, (string)r[3]!, (string)r[4]!, r[5] as string, r[6] as string, r[7] as string);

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
                SELECT key,fingerprint,category,class,COALESCE(exe_path,key),sig_status,signer,command_line,first_seen,reasons,fp_version FROM findings
                WHERE key=$k AND status='open' AND category<>'Event'
                """, ("$k", k)).FirstOrDefault();
            if (r is null) continue;
            found.Add(new TrustCandidate((string)r[0]!, (string)r[1]!, (string)r[2]!, (string)r[3]!, (string)r[4]!, r[5] as string,
                r[6] as string, r[7] as string, (string)r[8]!, (string)r[9]!, (int)(long)r[10]!));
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
