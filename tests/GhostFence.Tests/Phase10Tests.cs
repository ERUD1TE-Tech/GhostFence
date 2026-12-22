using GhostFence.Engine;

namespace GhostFence.Tests;

public sealed class InspectorMemoryLayerTests
{
    [Fact]
    public void A_changed_file_is_never_served_from_the_in_memory_layer()
    {
        using var t = new TempStore();
        var fi = new FileInspector(t.Store);
        var path = Path.Combine(Path.GetTempPath(), "gf-mem-" + Guid.NewGuid().ToString("N") + ".bin");
        try
        {
            File.WriteAllText(path, "one");
            var a = fi.Inspect(path)!;
            Assert.Equal(a.Hash, fi.Inspect(path)!.Hash);              // served from memory, same answer
            Assert.Equal(1, fi.Computed);
            File.WriteAllText(path, "two-longer");                     // size changes -> must re-hash
            var b = fi.Inspect(path)!;
            Assert.NotEqual(a.Hash, b.Hash);
            Assert.Equal(2, fi.Computed);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void An_expired_entry_is_reverified_even_if_it_is_in_memory()
    {
        using var t = new TempStore();
        var fi = new FileInspector(t.Store, TimeSpan.FromDays(7));
        var path = Path.Combine(Path.GetTempPath(), "gf-mem-" + Guid.NewGuid().ToString("N") + ".bin");
        try
        {
            File.WriteAllText(path, "x");
            var now = DateTime.UtcNow;
            fi.Inspect(path, now);
            fi.Inspect(path, now.AddDays(8));
            Assert.Equal(2, fi.Computed);
        }
        finally { File.Delete(path); }
    }
}

public sealed class ServiceDeriveCacheTests
{
    [Fact]
    public void A_cached_rescan_returns_exactly_what_a_fresh_scan_returns_for_every_service()
    {
        using var t = new TempStore();
        var s = new ServiceSensor(new FileInspector(t.Store));
        var now = DateTime.UtcNow;
        var first = s.Collect(now, new SensorReport()).ToDictionary(o => o.EntityKey, o => o.Fingerprint);
        var second = s.Collect(now.AddSeconds(30), new SensorReport()).ToDictionary(o => o.EntityKey, o => o.Fingerprint);
        Assert.Equal(first.Count, second.Count);
        Assert.All(first, kv => Assert.Equal(kv.Value, second[kv.Key]));
    }
}
