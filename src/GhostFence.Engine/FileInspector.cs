using System.Security.Cryptography;

namespace GhostFence.Engine;

public sealed record FileResult(string Hash, SigStatus Status, string? Signer);

/// <summary>
/// SHA-256 + signature per file, cached by (path, size, mtime) with a TTL so each binary is
/// verified once, not every scan. Residual risk: an attacker who preserves size and mtime
/// is served from cache until the TTL expires.
/// </summary>
public sealed class FileInspector(Store store, TimeSpan? ttl = null)
{
    private readonly TimeSpan _ttl = ttl ?? TimeSpan.FromDays(7);
    public int Computed { get; private set; }

    /// <summary>Null when the file cannot be read (missing, locked, access denied).</summary>
    public FileResult? Inspect(string path, DateTime? nowUtc = null)
    {
        var now = nowUtc ?? DateTime.UtcNow;
        if (!PathRules.IsInspectable(path)) return null;   // another computer or a device: never opened, the sensor counts it as uninspected (T48)
        FileInfo fi;
        try { fi = new FileInfo(path); if (!fi.Exists) return null; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { return null; }

        var key = path.ToLowerInvariant();
        // In-memory layer: a process rescan inspects ~200 files; a SQLite round trip each was the bulk of its cost.
        // Same validity rule as the table (size, mtime, TTL), so it can never serve what the table would reject.
        if (_mem.TryGetValue(key, out var m) && m.Size == fi.Length && m.Mtime == fi.LastWriteTimeUtc.Ticks && now - m.Verified < _ttl)
            return m.Result;
        var rows = store.Rows("SELECT size,mtime_ticks,hash,sig_status,signer,verified_at FROM file_cache WHERE path=$p", ("$p", key));
        if (rows.Count == 1)
        {
            var r = rows[0];
            var verified = DateTime.Parse((string)r[5]!, null, System.Globalization.DateTimeStyles.RoundtripKind);
            if ((long)r[0]! == fi.Length && (long)r[1]! == fi.LastWriteTimeUtc.Ticks && now - verified < _ttl)
            {
                var hit = new FileResult((string)r[2]!, Enum.Parse<SigStatus>((string)r[3]!), r[4] as string);
                Remember(key, fi, verified, hit);
                return hit;
            }
        }

        string hash;
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            hash = Convert.ToHexString(SHA256.HashData(fs));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }

        var sig = Signature.Verify(path);
        Computed++;
        store.Exec("""
            INSERT INTO file_cache(path,size,mtime_ticks,hash,sig_status,signer,verified_at)
            VALUES($p,$s,$m,$h,$st,$sg,$v)
            ON CONFLICT(path) DO UPDATE SET size=$s,mtime_ticks=$m,hash=$h,sig_status=$st,signer=$sg,verified_at=$v
            """, null, ("$p", key), ("$s", fi.Length), ("$m", fi.LastWriteTimeUtc.Ticks), ("$h", hash),
            ("$st", sig.Status.ToString()), ("$sg", sig.Signer), ("$v", Store.Iso(now)));
        var result = new FileResult(hash, sig.Status, sig.Signer);
        Remember(key, fi, now, result);
        return result;
    }

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, (long Size, long Mtime, DateTime Verified, FileResult Result)> _mem = new();

    private void Remember(string key, FileInfo fi, DateTime verified, FileResult r)
    {
        if (_mem.Count >= 20_000) _mem.Clear();   // bounded; the table stays authoritative
        _mem[key] = (fi.Length, fi.LastWriteTimeUtc.Ticks, verified, r);
    }
}
