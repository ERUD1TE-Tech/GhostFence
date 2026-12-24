using GhostFence.Engine;

namespace GhostFence.Tests;

/// <summary>A file swapped while it is read must never pair one file's hash with another's signature, and never be cached.</summary>
public class InspectorUncertainTests
{
    private static string Dir()
    {
        var d = Path.Combine(Path.GetTempPath(), "gf-unc-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(d);
        return d;
    }

    private static long CacheRows(TempStore t) => (long)t.Store.Rows("SELECT COUNT(*) FROM file_cache")[0][0]!;

    [Fact]
    public void File_changed_during_read_is_uncertain_uncached_and_enriched_as_unresolved()
    {
        using var t = new TempStore();
        var dir = Dir();
        try
        {
            var p = Path.Combine(dir, "a.exe");
            File.WriteAllBytes(p, new byte[5000]);
            var attempts = 0;
            var fi = new FileInspector(t.Store) { AfterHash = f => { attempts++; File.AppendAllText(f, "x"); } };
            var r = fi.Inspect(p);
            Assert.NotNull(r);
            Assert.True(r!.Uncertain);
            Assert.Equal(3, attempts);                 // first try + 2 retries
            Assert.Equal(0, CacheRows(t));
            Assert.Equal(0, fi.Computed);

            var rep = new SensorReport();
            var o = Sensing.Enrich(new Observation("t", Category.Executable, "seen", "k", DateTime.UtcNow) { ExecutablePath = p }, fi, rep);
            Assert.Equal(1, rep.Uninspected);
            Assert.Equal(SigStatus.Unresolved.ToString(), o.SignatureStatus);
            Assert.Null(o.Hash);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void A_change_that_settles_on_retry_gives_a_normal_cached_result()
    {
        using var t = new TempStore();
        var dir = Dir();
        try
        {
            var p = Path.Combine(dir, "b.exe");
            File.WriteAllBytes(p, new byte[5000]);
            var n = 0;
            var fi = new FileInspector(t.Store) { AfterHash = f => { if (n++ == 0) File.AppendAllText(f, "x"); } };
            var r = fi.Inspect(p);
            Assert.False(r!.Uncertain);
            Assert.Equal(1, CacheRows(t));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Stable_file_gives_identical_cached_results()
    {
        using var t = new TempStore();
        var dir = Dir();
        try
        {
            var p = Path.Combine(dir, "c.exe");
            File.WriteAllBytes(p, new byte[3000]);
            var fi = new FileInspector(t.Store);
            var a = fi.Inspect(p);
            var b = fi.Inspect(p);
            Assert.False(a!.Uncertain);
            Assert.Equal(a, b);
            Assert.Equal(1, fi.Computed);
            Assert.Equal(1, CacheRows(t));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Cache_is_bounded_by_rows_oldest_first()
    {
        using var t = new TempStore();
        var dir = Dir();
        try
        {
            var fi = new FileInspector(t.Store) { MaxRows = 10, EvictEvery = 5 };
            var files = Enumerable.Range(0, 30).Select(i => { var p = Path.Combine(dir, $"f{i}.exe"); File.WriteAllBytes(p, new byte[100 + i]); return p; }).ToList();
            var t0 = DateTime.UtcNow;
            for (var i = 0; i < files.Count; i++) fi.Inspect(files[i], t0.AddMinutes(i));
            var rows = CacheRows(t);
            Assert.InRange(rows, 1, 14);
            var oldest = t.Store.Rows("SELECT COUNT(*) FROM file_cache WHERE path=$p", ("$p", files[0].ToLowerInvariant()))[0][0];
            Assert.Equal(0L, oldest);
        }
        finally { Directory.Delete(dir, true); }
    }
}
