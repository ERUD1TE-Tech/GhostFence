using GhostFence.Engine;
using Xunit;

namespace GhostFence.Tests;

/// <summary>GF-010: ledger inside the ingest transaction, reserved critical lane, bounded ledger verify, event XML hardening.</summary>
public class IngestHardeningTests
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);

    private static EventItem Routine(long rec) =>
        new(new Observation("Security", Category.Event, "logon", $"event:security:{rec}", T0.AddSeconds(rec)), Area.None, null, rec);

    private static EventItem Critical(long rec)
    {
        var o = new Observation("Security", Category.Event, "audit_log_cleared", $"event:security:{rec}", T0.AddSeconds(rec));
        return new(o, Area.None, new Finding(o.EntityKey, Category.Event, FindingClass.Tamper, true, ["audit_log_cleared"], o), rec);
    }

    private static long Count(TempStore t, string sql) => (long)t.Store.Scalar(sql)!;

    [Fact]
    public void Fault_before_commit_leaves_neither_finding_nor_ledger_line_and_replay_writes_one_of_each()
    {
        using var t = new TempStore();
        var p = new Pipeline(t.Store, new Dictionary<Area, ISensor>());
        p.FaultBeforeBookmark = () => throw new InvalidOperationException("boom");
        Assert.Throws<InvalidOperationException>(() => p.Ingest(Critical(7), T0));
        Assert.Equal(0, Count(t, "SELECT COUNT(*) FROM findings"));
        Assert.Equal(0, Count(t, "SELECT COUNT(*) FROM audit_ledger"));
        p.FaultBeforeBookmark = null;
        p.Ingest(Critical(7), T0);
        p.Ingest(Critical(7), T0);   // duplicate delivery
        Assert.Equal(1, Count(t, "SELECT COUNT(*) FROM findings"));
        Assert.Equal(1, Count(t, "SELECT COUNT(*) FROM audit_ledger WHERE payload LIKE 'finding event:security:7%'"));
        Assert.Null(Ledger.Verify(t.Store));
    }

    [Fact]
    public async Task Critical_events_survive_a_routine_flood_and_the_flood_still_records_a_gap()
    {
        var bus = new HintBus();
        bus.Enqueue(Critical(1));
        for (var i = 2; i <= 5100; i++) bus.Enqueue(Routine(i));
        var b = await bus.NextAsync(TimeSpan.FromMilliseconds(10), TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.Contains(b.Events, e => e.RecordId == 1 && e.Finding is not null);
        Assert.Equal(5000, b.Events.Count(e => e.Finding is null));
        Assert.Equal(99, Assert.Single(b.Gaps!).Lost);   // 5099 routine - 5000 kept = 99 lost
    }

    [Fact]
    public async Task Critical_lane_is_bounded_and_overflow_is_a_gap()
    {
        var bus = new HintBus();
        for (var i = 1; i <= HintBus.MaxCritical + 5; i++) bus.Enqueue(Critical(i));
        var b = await bus.NextAsync(TimeSpan.FromMilliseconds(10), TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.Equal(HintBus.MaxCritical, b.Events.Count);
        Assert.Equal(5, Assert.Single(b.Gaps!).Lost);
    }

    [Fact]
    public void Bounded_verify_is_partial_never_intact_and_the_full_check_still_works()
    {
        using var t = new TempStore();
        for (var i = 0; i < 10; i++) Ledger.Append(t.Store, "line " + i, T0);
        var part = Ledger.VerifyBounded(t.Store, 4);
        Assert.True(part.Partial); Assert.False(part.Intact);
        Assert.Equal((4L, 10L), (part.Checked, part.Total));
        Assert.Equal("partial: checked 4 of 10", part.Summary);
        var full = Ledger.VerifyBounded(t.Store);
        Assert.True(full.Intact); Assert.Equal("intact", full.Summary);
        Assert.Null(Ledger.Verify(t.Store));
    }

    [Fact]
    public void Cancelled_verify_returns_a_partial_result_and_a_break_is_still_found()
    {
        using var t = new TempStore();
        for (var i = 0; i < 5; i++) Ledger.Append(t.Store, "line " + i, T0);
        using var cts = new CancellationTokenSource(); cts.Cancel();
        var r = Ledger.VerifyBounded(t.Store, ct: cts.Token);
        Assert.True(r.Partial); Assert.Equal(0, r.Checked);
        t.Store.Exec("UPDATE audit_ledger SET payload='tampered' WHERE seq=3", null);
        Assert.Equal(3, Ledger.Verify(t.Store));
        Assert.Equal(3, Ledger.VerifyBounded(t.Store, 5).BrokenAt);
        Assert.Null(Ledger.VerifyBounded(t.Store, 2).BrokenAt);   // the break is beyond the rows checked, and the result says partial
        Assert.True(Ledger.VerifyBounded(t.Store, 2).Partial);
    }

    [Fact]
    public void Oversized_xml_is_rejected_and_counted_without_throwing()
    {
        var big = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><!--" + new string('x', EventMap.MaxXmlChars) + "--></Event>";
        Assert.Null(EventMap.Parse(big));
        Assert.Null(EventMap.TryParse(big, out var why));
        Assert.StartsWith("oversized", why);
    }

    [Theory]
    [InlineData("<Event><System>")]
    [InlineData("<!DOCTYPE Event [<!ENTITY x SYSTEM \"file:///c:/windows/win.ini\">]><Event>&x;</Event>")]
    [InlineData("<!DOCTYPE Event [<!ENTITY a \"aaaa\"><!ENTITY b \"&a;&a;&a;&a;\">]><Event>&b;</Event>")]
    public void Malformed_or_dtd_xml_is_rejected_not_thrown(string xml)
    {
        Assert.Null(EventMap.TryParse(xml, out var why));
        Assert.StartsWith("bad event xml", why);
    }

    [Fact]
    public async Task Rejected_event_becomes_a_gap_and_a_health_line()
    {
        var bus = new HintBus();
        bus.Reject("Security", 42, T0, "oversized event xml (70000 chars)");
        var b = await bus.NextAsync(TimeSpan.FromMilliseconds(10), TimeSpan.FromSeconds(5), CancellationToken.None);
        var g = Assert.Single(b.Gaps!);
        Assert.Equal((42, 42, 1), (g.FromRecord, g.ToRecord, g.Lost));
        Assert.Contains(b.Health, h => h.Name == "events:Security" && h.Status == "error");
    }
}
