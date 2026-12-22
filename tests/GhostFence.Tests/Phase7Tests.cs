using GhostFence.Engine;

namespace GhostFence.Tests;

public sealed class ProcessThrottleTests
{
    private static readonly TimeSpan Debounce = TimeSpan.FromMilliseconds(10);
    private static readonly TimeSpan Long = TimeSpan.FromSeconds(30);

    private static Task<HintBus.Batch> Next(HintBus b, TimeSpan? heartbeat = null) =>
        b.NextAsync(Debounce, heartbeat ?? Long, CancellationToken.None);

    /// <summary>The Host loop calls NextAsync again after an empty batch; mirror that.</summary>
    private static async Task<HintBus.Batch> NextNonEmpty(HintBus b)
    {
        var batch = await Next(b);
        while (batch.Areas == Area.None) batch = await Next(b);
        return batch;
    }

    [Fact]
    public async Task A_burst_of_process_hints_inside_the_gap_is_deferred_not_dropped()
    {
        var bus = new HintBus { ProcessGap = TimeSpan.FromMilliseconds(400) };
        bus.Raise(Area.Process);
        Assert.Equal(Area.Process, (await Next(bus)).Areas);               // first one is immediate

        bus.Raise(Area.Process);                                           // a new PID appeared 'right after'
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var released = await NextNonEmpty(bus);                            // no further signal: the due timer must release it
        Assert.Equal(Area.Process, released.Areas);                        // still delivered...
        Assert.True(sw.ElapsedMilliseconds >= 300, $"delivered after only {sw.ElapsedMilliseconds} ms"); // ...but not before the gap
    }
    [Fact]
    public async Task A_burst_of_service_hints_inside_the_gap_is_deferred_not_dropped()
    {
        var bus = new HintBus { ServiceGap = TimeSpan.FromMilliseconds(400) };
        bus.Raise(Area.Service);
        Assert.Equal(Area.Service, (await Next(bus)).Areas);

        bus.Raise(Area.Service);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var released = await NextNonEmpty(bus);
        Assert.Equal(Area.Service, released.Areas);
        Assert.True(sw.ElapsedMilliseconds >= 300, $"delivered after only {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public async Task Persistence_hints_are_never_delayed_by_the_process_gap()
    {
        var bus = new HintBus { ProcessGap = TimeSpan.FromSeconds(20) };
        bus.Raise(Area.Process);
        await Next(bus);                                                   // gap now running

        bus.Raise(Area.Process | Area.Autorun);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var batch = await Next(bus);
        Assert.Equal(Area.Autorun, batch.Areas);                           // autorun now, process held back
        Assert.True(sw.ElapsedMilliseconds < 2000);
    }

    [Fact]
    public async Task Heartbeat_always_covers_every_area_even_inside_the_gap()
    {
        var bus = new HintBus { ProcessGap = TimeSpan.FromSeconds(60) };
        bus.Raise(Area.Process);
        await Next(bus);
        var beat = await Next(bus, TimeSpan.FromMilliseconds(100));
        Assert.Equal(Area.All, beat.Areas);                                // staleness bound survives the throttle
    }

    [Fact]
    public async Task Constant_hints_cannot_starve_the_heartbeat()
    {
        // On a busy machine some hint arrives before every heartbeat would fire; the areas that raise no hints must still be rescanned.
        var bus = new HintBus();
        var heartbeat = TimeSpan.FromMilliseconds(300);
        var end = DateTime.UtcNow.AddSeconds(5);
        var seenAll = false;
        while (DateTime.UtcNow < end && !seenAll)
        {
            bus.Raise(Area.Process);                                        // a new PID every time, well inside the heartbeat
            seenAll = (await Next(bus, heartbeat)).Areas == Area.All;
            await Task.Delay(100);
        }
        Assert.True(seenAll, "no full rescan in 5 s although the heartbeat is 300 ms");
    }

    [Fact]
    public async Task Zero_gap_keeps_the_old_behavior()
    {
        var bus = new HintBus();
        bus.Raise(Area.Process);
        await Next(bus);
        bus.Raise(Area.Process);
        Assert.Equal(Area.Process, (await Next(bus)).Areas);
    }
}
