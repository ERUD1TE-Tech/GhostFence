using System.Security.Cryptography;
using System.Text;

namespace GhostFence.Engine;

/// <summary>
/// Append-only hash chain: hash = SHA-256(seq|ts|prev_hash|payload).
/// Limit: proves internal consistency only; an attacker who can rewrite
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

    /// <summary>Returns the first broken seq, or null if the chain is intact.</summary>
    public static long? Verify(Store s)
    {
        using var c = s.Conn.CreateCommand();
        c.CommandText = "SELECT seq,ts,prev_hash,hash,payload FROM audit_ledger ORDER BY seq";
        using var r = c.ExecuteReader();
        var prev = Genesis;
        long expected = 1;
        while (r.Read())
        {
            var seq = r.GetInt64(0);
            if (seq != expected || r.GetString(2) != prev
                || r.GetString(3) != Hash(seq, r.GetString(1), prev, r.GetString(4)))
                return expected;
            prev = r.GetString(3);
            expected++;
        }
        return null;
    }

    private static string Hash(long seq, string ts, string prev, string payload) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{seq}|{ts}|{prev}|{payload}")));
}
