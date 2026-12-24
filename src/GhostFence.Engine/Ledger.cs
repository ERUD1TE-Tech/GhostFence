using System.Security.Cryptography;
using System.Text;

namespace GhostFence.Engine;

/// <summary>
/// Append-only hash chain: hash = SHA-256(seq|ts|prev_hash|payload).
/// Limit (docs/DESIGN.md §7): proves internal consistency only; an attacker who can rewrite
/// the whole database can rewrite the whole chain. External checkpointing is a later phase.
/// </summary>
public static class Ledger
{
    public const string Genesis = "0000000000000000000000000000000000000000000000000000000000000000";

    /// <summary>Appends one row. With <paramref name="tx"/> it joins the caller's transaction (SQLite has no nested ones) and the caller commits.</summary>
    public static long Append(Store s, string payload, DateTime? nowUtc = null, Microsoft.Data.Sqlite.SqliteTransaction? tx = null)
    {
        using var own = tx is null ? s.Conn.BeginTransaction() : null;
        var t = tx ?? own;
        var last = s.Scalar("SELECT hash FROM audit_ledger ORDER BY seq DESC LIMIT 1", t) as string ?? Genesis;
        var seq = (s.Scalar("SELECT COALESCE(MAX(seq),0)+1 FROM audit_ledger", t) is long n) ? n : 1;
        var ts = Store.Iso(nowUtc ?? DateTime.UtcNow);
        s.Exec("INSERT INTO audit_ledger(seq,ts,prev_hash,hash,payload) VALUES($s,$t,$p,$h,$d)", t,
            ("$s", seq), ("$t", ts), ("$p", last), ("$h", Hash(seq, ts, last, payload)), ("$d", payload));
        own?.Commit();
        return seq;
    }

    public sealed record Row(long Seq, string Ts, string Payload);

    /// <summary>Newest first; page backwards by passing the last seq as <paramref name="before"/>.</summary>
    public static List<Row> Tail(Store s, long? before, int limit) =>
        [.. s.Rows("SELECT seq,ts,payload FROM audit_ledger WHERE seq<$b ORDER BY seq DESC LIMIT $n", ("$b", before ?? long.MaxValue), ("$n", limit))
            .Select(r => new Row((long)r[0]!, (string)r[1]!, (string)r[2]!))];

    /// <summary>Returns the first broken seq, or null if the whole chain is intact. Always a full check.</summary>
    public static long? Verify(Store s) => VerifyBounded(s).BrokenAt;

    /// <summary>
    /// BrokenAt: first broken seq among the rows checked. Partial: the check stopped (row cap or cancellation) before the end,
    /// so with no break found the chain is NOT shown intact. <see cref="Intact"/> is true only for a complete check with no break.
    /// </summary>
    public sealed record VerifyResult(long? BrokenAt, long Checked, long Total, bool Partial)
    {
        public bool Intact => BrokenAt is null && !Partial;
        public string Summary => BrokenAt is { } b ? $"BROKEN at seq {b}" : Partial ? $"partial: checked {Checked} of {Total}" : "intact";
    }

    /// <summary>Checks from the first row, oldest first, stopping after <paramref name="maxRows"/> rows or when <paramref name="ct"/> is cancelled (a cancelled check returns a partial result, it does not throw).</summary>
    public static VerifyResult VerifyBounded(Store s, long maxRows = long.MaxValue, CancellationToken ct = default)
    {
        var total = (long)s.Scalar("SELECT COUNT(*) FROM audit_ledger")!;
        using var c = s.Conn.CreateCommand();
        c.CommandText = "SELECT seq,ts,prev_hash,hash,payload FROM audit_ledger ORDER BY seq";
        using var r = c.ExecuteReader();
        var prev = Genesis;
        long expected = 1;
        while (expected <= maxRows && !ct.IsCancellationRequested && r.Read())
        {
            var seq = r.GetInt64(0);
            if (seq != expected || r.GetString(2) != prev
                || r.GetString(3) != Hash(seq, r.GetString(1), prev, r.GetString(4)))
                return new(expected, expected - 1, total, false);
            prev = r.GetString(3);
            expected++;
        }
        var done = expected - 1;
        return new(null, done, total, done < total);
    }

    private static string Hash(long seq, string ts, string prev, string payload) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{seq}|{ts}|{prev}|{payload}")));
}
