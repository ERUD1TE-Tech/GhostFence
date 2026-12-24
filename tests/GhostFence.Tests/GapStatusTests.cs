using GhostFence.Client;
using GhostFence.Engine;

namespace GhostFence.Tests;

/// <summary>Recorded event gaps must reach the status (and the Now wording); a loss that only sits in a table is invisible.</summary>
public class GapStatusTests
{
    private static readonly DateTime Now = new(2026, 12, 24, 12, 0, 0, DateTimeKind.Utc);
    private static Pipeline P(TempStore t) => new(t.Store, new Dictionary<Area, ISensor>());

    [Fact]
    public void No_gaps_reports_zero()
    {
        using var t = new TempStore();
        Assert.Equal(new Findings.GapSummary(0, null, null), Findings.Gaps(t.Store, Now));
    }

    [Fact]
    public void A_recent_loss_is_counted_with_its_latest_reason()
    {
        using var t = new TempStore();
        var p = P(t);
        p.RecordGap("Security", "bus_evicted", 10, 20, Now.AddHours(-3), Now.AddHours(-3), 11, Now.AddHours(-3));
        p.RecordGap("Security", "log_cleared", 50, null, Now.AddHours(-1), Now, null, Now.AddHours(-1));
        var g = Findings.Gaps(t.Store, Now);
        Assert.Equal(2, g.Recent);
        Assert.Equal("log_cleared", g.LatestReason);
    }

    [Fact]
    public void A_clock_jump_and_an_old_gap_are_not_counted()
    {
        using var t = new TempStore();
        var p = P(t);
        p.RecordGap("Security", "clock_jump", null, null, Now.AddHours(-1), Now, null, Now.AddHours(-1));
        p.RecordGap("Security", "stale_bookmark", 1, 9, Now.AddDays(-3), null, 9, Now.AddDays(-3));
        Assert.Equal(0, Findings.Gaps(t.Store, Now).Recent);
    }

    [Fact]
    public void A_new_gap_moves_the_revision_so_the_window_refetches()
    {
        using var t = new TempStore();
        var before = t.Store.Revision;
        P(t).RecordGap("Security", "ingest_failed", 1, 5, Now, Now, 5, Now);
        Assert.NotEqual(before, t.Store.Revision);
    }

    [Fact]
    public void Missed_events_change_the_wording_but_never_say_nothing_to_alert()
    {
        var line = NowText.Idle(alertsLoaded: true, allSourcesOk: true, eventsMissed: true);
        Assert.Equal("Some events may have been missed in the last day. No alerts so far.", line);
        Assert.DoesNotContain("Nothing to alert", line);
        Assert.Equal(NowText.Clear, NowText.Idle(true, true));   // unchanged when nothing was missed
    }
}
