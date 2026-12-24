using System.Security.Cryptography;

namespace GhostFence.Engine;

/// <summary><paramref name="Uncertain"/>: the file changed while it was read, so hash and signature may not describe the same bytes; never cached.</summary>
public sealed record FileResult(string Hash, SigStatus Status, string? Signer, bool Uncertain = false);

/// <summary>
/// SHA-256 + signature per file, cached by (path, size, mtime) with a TTL so each binary is
/// verified once, not every scan. Residual risk: an attacker who preserves size and mtime
/// is served from cache until the TTL expires.
/// </summary>
public sealed class FileInspector(Store store, TimeSpan? ttl = null, double maxDuty = 1.0, Action<TimeSpan>? sleep = null)
{
    private readonly TimeSpan _ttl = ttl ?? TimeSpan.FromDays(7);
    public int Computed { get; private set; }

    // CPU cap: after hash+signature work (cache misses only) the loop thread rests so this work uses at most `maxDuty` of one core.
    // 1.0 = no cap (the CLI). Results are identical, only slower, so a cold start never turns into a CPU spike or into unhashed observations.
    private readonly double _duty = Math.Clamp(maxDuty, 0.05, 1.0);
    private readonly Action<TimeSpan> _sleep = sleep ?? Thread.Sleep;
    private TimeSpan _debt;
    private static readonly TimeSpan MinRest = TimeSpan.FromMilliseconds(20), MaxRestPerFile = TimeSpan.FromSeconds(2);

    /// <summary>How long to rest after <paramref name="work"/> of CPU so the work is at most <paramref name="duty"/> of wall time.</summary>
    internal static TimeSpan RestFor(TimeSpan work, double duty)
    {
        if (duty >= 1.0) return TimeSpan.Zero;
        var rest = work * (1.0 / duty - 1.0);
        return rest > MaxRestPerFile ? MaxRestPerFile : rest;
    }

    private void Pace(TimeSpan work)
    {
        _debt += RestFor(work, _duty);
        if (_debt < MinRest) return;   // tiny rests are batched: sleeping 1 ms at a time costs more than it saves
        var rest = _debt; _debt = TimeSpan.Zero;
        _sleep(rest);
    }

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

        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        string? hash = null; SigResult sig = default; Ident before = default;
        var stable = false;
        for (var attempt = 0; attempt < 3 && !stable; attempt++)   // first try + up to 2 retries
        {
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                if (!Ident.Of(fs.SafeFileHandle, out before)) { hash = Convert.ToHexString(SHA256.HashData(fs)); sig = Signature.Verify(path); stable = true; break; }   // identity unavailable: behave as before
                hash = Convert.ToHexString(SHA256.HashData(fs));
                AfterHash?.Invoke(path);
                sig = Signature.Verify(path);
                // Same handle must still describe the same bytes, and the path must still lead to the file we hashed.
                using var again = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                stable = Ident.Of(fs.SafeFileHandle, out var h) && Ident.Of(again.SafeFileHandle, out var p) && h == before && p == before;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
        }
        if (!stable) { Pace(System.Diagnostics.Stopwatch.GetElapsedTime(started)); return new FileResult("", SigStatus.Unresolved, null, Uncertain: true); }   // never cached
        Computed++;
        store.Exec("""
            INSERT INTO file_cache(path,size,mtime_ticks,hash,sig_status,signer,verified_at)
            VALUES($p,$s,$m,$h,$st,$sg,$v)
            ON CONFLICT(path) DO UPDATE SET size=$s,mtime_ticks=$m,hash=$h,sig_status=$st,signer=$sg,verified_at=$v
            """, null, ("$p", key), ("$s", fi.Length), ("$m", fi.LastWriteTimeUtc.Ticks), ("$h", hash!),
            ("$st", sig.Status.ToString()), ("$sg", sig.Signer), ("$v", Store.Iso(now)));
        if (Computed % EvictEvery == 0) Evict();
        var result = new FileResult(hash!, sig.Status, sig.Signer);
        Remember(key, fi, now, result);
        Pace(System.Diagnostics.Stopwatch.GetElapsedTime(started));
        return result;
    }

    /// <summary>Row budget for the SQLite file_cache; checked every <see cref="EvictEvery"/> computed files.</summary>
    internal int MaxRows = 50_000, EvictEvery = 256;
    /// <summary>Test seam: runs after hashing, before the signature check (where a swap would pair mismatched bytes).</summary>
    internal Action<string>? AfterHash;

    // Oldest-verified rows go first; trims to 90% of the budget so it does not run on every check. No index needed: runs rarely.
    private void Evict()
    {
        var n = (long)store.Rows("SELECT COUNT(*) FROM file_cache")[0][0]!;
        if (n <= MaxRows) return;
        store.Exec("DELETE FROM file_cache WHERE path IN (SELECT path FROM file_cache ORDER BY verified_at LIMIT $n)", null, ("$n", n - MaxRows * 9 / 10));
    }

    /// <summary>File identity and state read from one handle: volume serial + file index + size + mtime.</summary>
    private readonly record struct Ident(uint Serial, ulong Index, long Size, long Mtime)
    {
        public static bool Of(Microsoft.Win32.SafeHandles.SafeFileHandle h, out Ident id)
        {
            id = default;
            if (!GetFileInformationByHandle(h, out var i)) return false;
            id = new(i.Serial, ((ulong)i.IndexHigh << 32) | i.IndexLow, ((long)i.SizeHigh << 32) | i.SizeLow, ((long)i.WriteHigh << 32) | i.WriteLow);
            return true;
        }

        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        private struct Info
        {
            public uint Attrs, CreateLow, CreateHigh, AccessLow, AccessHigh, WriteLow, WriteHigh, Serial, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }

        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(Microsoft.Win32.SafeHandles.SafeFileHandle h, out Info info);
    }

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, (long Size, long Mtime, DateTime Verified, FileResult Result)> _mem = new();

    private void Remember(string key, FileInfo fi, DateTime verified, FileResult r)
    {
        if (_mem.Count >= 20_000) _mem.Clear();   // bounded; the table stays authoritative
        _mem[key] = (fi.Length, fi.LastWriteTimeUtc.Ticks, verified, r);
    }
}
