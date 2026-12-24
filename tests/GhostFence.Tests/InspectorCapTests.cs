using GhostFence.Engine;

namespace GhostFence.Tests;

/// <summary>The hash + signature work is capped to a share of one core by resting after cache misses; results are unchanged.</summary>
public class InspectorCapTests
{
    [Fact]
    public void Rest_makes_the_work_a_fixed_share_of_wall_time()
    {
        // 100 ms of work at 25% duty: 300 ms of rest, so 100 / (100 + 300) = 25%.
        Assert.Equal(TimeSpan.FromMilliseconds(300), FileInspector.RestFor(TimeSpan.FromMilliseconds(100), 0.25));
        Assert.Equal(TimeSpan.Zero, FileInspector.RestFor(TimeSpan.FromSeconds(5), 1.0));          // no cap
        Assert.Equal(TimeSpan.FromSeconds(2), FileInspector.RestFor(TimeSpan.FromSeconds(60), 0.25)); // one huge file never stalls the loop for long
    }

    [Fact]
    public void A_cold_cache_rests_and_a_warm_cache_does_not()
    {
        using var t = new TempStore();
        var dir = Path.Combine(Path.GetTempPath(), "gf-cap-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var rested = TimeSpan.Zero;
            var fi = new FileInspector(t.Store, maxDuty: 0.05, sleep: d => rested += d);
            var files = Enumerable.Range(0, 60).Select(i => { var p = Path.Combine(dir, $"f{i}.exe"); File.WriteAllBytes(p, new byte[4096 + i]); return p; }).ToList();

            var first = files.Select(f => fi.Inspect(f)).ToList();
            Assert.All(first, r => Assert.NotNull(r));
            Assert.True(rested > TimeSpan.Zero, "cache misses must rest");

            var after = rested;
            var second = files.Select(f => fi.Inspect(f)).ToList();
            Assert.Equal(first.Select(r => r!.Hash), second.Select(r => r!.Hash));   // same answers
            Assert.Equal(after, rested);                                              // cache hits cost nothing
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void No_cap_means_no_rest()
    {
        using var t = new TempStore();
        var rested = TimeSpan.Zero;
        var fi = new FileInspector(t.Store, sleep: d => rested += d);
        Assert.NotNull(fi.Inspect(Environment.ProcessPath!));
        Assert.Equal(TimeSpan.Zero, rested);
    }
}
