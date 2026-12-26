using GhostFence.Engine;
using Microsoft.Data.Sqlite;
using Xunit;

namespace GhostFence.Tests;

/// <summary>GF-010: durable, loss-aware event ingestion (bookmarks, gaps, generations, atomic commit).</summary>
public class BookmarkTests
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);

    private static EventItem Ev(long rec, long gen = 0, string ch = "Security") =>
        new(new Observation(ch, Category.Event, "logon", $"event:{ch.ToLowerInvariant()}:{rec}", T0.AddSeconds(rec)), Area.None, null, rec, gen);

    private static Pipeline P(TempStore t) => new(t.Store, new Dictionary<Area, ISensor>());
    private static long Count(TempStore t, string sql) => (long)t.Store.Scalar(sql)!;

    [Fact]
    public void Fault_between_evidence_and_bookmark_rolls_back_and_replay_writes_exactly_one_row()
    {
        using var t = new TempStore();
        var p = P(t);
        p.FaultBeforeBookmark = () => throw new InvalidOperationException("boom");
        Assert.Throws<InvalidOperationException>(() => p.Ingest(Ev(7), T0));
        Assert.Equal(0, Count(t, "SELECT COUNT(*) FROM observations"));
        Assert.Equal(0, Count(t, "SELECT COUNT(*) FROM event_bookmark"));
        p.FaultBeforeBookmark = null;
        p.Ingest(Ev(7), T0);
        Assert.Equal(1, Count(t, "SELECT COUNT(*) FROM observations"));
        Assert.Equal(7, Count(t, "SELECT last_record_id FROM event_bookmark WHERE channel='Security'"));
    }

    [Fact]
    public void Duplicate_delivery_is_one_row_and_the_bookmark_never_moves_back()
    {
        using var t = new TempStore();
        var p = P(t);
        p.IngestBatch([Ev(5), Ev(5), Ev(9)], null, T0);
        p.Ingest(Ev(5), T0);
        Assert.Equal(2, Count(t, "SELECT COUNT(*) FROM observations"));
        Assert.Equal(9, Count(t, "SELECT last_record_id FROM event_bookmark"));
    }

    [Fact]
    public void Same_record_id_in_a_new_generation_is_a_new_event_and_old_keys_stay_valid()
    {
        using var t = new TempStore();
        var p = P(t);
        p.Ingest(Ev(3), T0);
        p.Ingest(Ev(3, gen: 1), T0);
        Assert.Equal(2, Count(t, "SELECT COUNT(*) FROM observations"));
        Assert.Equal(1, Count(t, "SELECT COUNT(*) FROM entities WHERE key='event:security:3'"));
        Assert.Equal(1, Count(t, "SELECT COUNT(*) FROM entities WHERE key='event:security:g1:3'"));
        Assert.Equal(1, Count(t, "SELECT generation FROM event_bookmark"));
    }

    [Fact]
    public async Task Bus_overflow_gap_range_matches_the_dropped_count()
    {
        var bus = new HintBus();
        for (var i = 1; i <= 5100; i++) bus.Enqueue(Ev(i));
        var b = await bus.NextAsync(TimeSpan.FromMilliseconds(10), TimeSpan.FromSeconds(5), CancellationToken.None);
        var g = Assert.Single(b.Gaps!);
        Assert.Equal(100, g.Lost);
        Assert.Equal((1, 100), (g.FromRecord, g.ToRecord));
        Assert.Equal(g.Lost, bus.DroppedEvents);
        Assert.Equal(5000, b.Events.Count);
        Assert.Equal(101, b.Events[0].RecordId);
    }

    [Fact]
    public async Task Health_is_one_latest_entry_per_name()
    {
        var bus = new HintBus();
        bus.Report("a", "error", "1"); bus.Report("a", "ok", "2"); bus.Report("b", "ok", "x");
        var b = await bus.NextAsync(TimeSpan.FromMilliseconds(10), TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.Equal([("a", "ok", "2"), ("b", "ok", "x")], b.Health);
    }

    [Fact]
    public void Skipped_records_advance_the_bookmark_but_only_after_the_chunk_commits()
    {
        using var t = new TempStore();
        var p = P(t);
        p.Ingest(Ev(10), T0);
        p.IngestBatch([], new Dictionary<string, (long, DateTime)> { ["Security"] = (50, T0.AddMinutes(1)) }, T0);
        Assert.Equal(50, Count(t, "SELECT last_record_id FROM event_bookmark"));
        p.FaultBeforeBookmark = () => throw new InvalidOperationException();
        Assert.Throws<InvalidOperationException>(() => p.IngestBatch([Ev(60)], new Dictionary<string, (long, DateTime)> { ["Security"] = (70, T0) }, T0));
        Assert.Equal(50, Count(t, "SELECT last_record_id FROM event_bookmark"));
        Assert.Equal(1, Count(t, "SELECT COUNT(*) FROM event_gap WHERE reason='ingest_failed' AND from_record=60 AND to_record=60"));
    }

    [Fact]
    public void Stale_bookmark_writes_a_gap_and_moves_to_the_oldest_record()
    {
        using var t = new TempStore();
        var p = P(t);
        p.Ingest(Ev(100), T0);
        var rev = t.Store.Revision;
        var b = p.CheckLog("Security", oldest: 250, newest: 400, T0.AddHours(1));
        Assert.Equal(249, b.RecordId);
        var row = Assert.Single(t.Store.Rows("SELECT reason,from_record,to_record,lost FROM event_gap"));
        Assert.Equal(("stale_bookmark", 101L, 249L, 149L), ((string)row[0]!, (long)row[1]!, (long)row[2]!, (long)row[3]!));
        Assert.True(t.Store.Revision > rev);
    }

    [Fact]
    public void Cleared_log_starts_a_new_generation_with_a_gap()
    {
        using var t = new TempStore();
        var p = P(t);
        p.Ingest(Ev(100), T0);
        var b = p.CheckLog("Security", oldest: 1, newest: 4, T0.AddHours(1));
        Assert.Equal((1, 0), (b.Generation, b.RecordId));
        Assert.Equal(1, Count(t, "SELECT COUNT(*) FROM event_gap WHERE reason='log_cleared' AND open=1"));
    }

    [Fact]
    public void Clock_jump_backwards_writes_a_gap_and_resets_the_bookmark_time()
    {
        using var t = new TempStore();
        var p = P(t);
        var future = Ev(5);
        p.Ingest(future with { Obs = future.Obs with { TimestampUtc = T0.AddDays(30) } }, T0);   // evidence stamped far in the future
        var now = T0;
        var b = p.CheckLog("Security", oldest: 1, newest: 5, now);
        Assert.Equal(1, Count(t, "SELECT COUNT(*) FROM event_gap WHERE reason='clock_jump'"));
        Assert.Equal(now, b.LastTime);
        Assert.Equal(5, b.RecordId);
    }

    [Fact]
    public void Healthy_log_writes_no_gap()
    {
        using var t = new TempStore();
        var p = P(t);
        p.Ingest(Ev(5), T0);
        p.CheckLog("Security", oldest: 1, newest: 9, T0.AddMinutes(1));
        Assert.Equal(0, Count(t, "SELECT COUNT(*) FROM event_gap"));
    }

    [Fact]
    public void Migration_from_v10_seeds_bookmarks_from_the_cursor_and_invents_no_gap()
    {
        var path = Path.Combine(Path.GetTempPath(), $"gf-{Guid.NewGuid():N}.db");
        using (var s = new Store(path))
        {
            s.Exec("ALTER TABLE baseline_state DROP COLUMN fp_version; ALTER TABLE findings DROP COLUMN fp_version; ALTER TABLE trust_decisions DROP COLUMN fp_version; ALTER TABLE trust_decisions DROP COLUMN expires_at; ALTER TABLE trust_decisions DROP COLUMN revoked_reason; ALTER TABLE trust_decisions DROP COLUMN updated_at; DROP TRIGGER rev_gap_i; DROP TABLE event_gap; DROP TABLE event_bookmark; DROP TABLE settings; DROP TABLE hybrid_cache; PRAGMA user_version=10;");
            s.Exec("INSERT INTO event_cursor VALUES('System',$t)", null, ("$t", Store.Iso(T0)));
        }
        SqliteConnection.ClearAllPools();
        using var t = new TempStore(path);
        Assert.Equal(15, t.Store.SchemaVersion);
        var row = Assert.Single(t.Store.Rows("SELECT channel,generation,last_record_id,last_time FROM event_bookmark"));
        Assert.Equal(("System", 0L, 0L, Store.Iso(T0)), ((string)row[0]!, (long)row[1]!, (long)row[2]!, (string)row[3]!));
        Assert.Equal(0, Count(t, "SELECT COUNT(*) FROM event_gap"));
        var p = P(t);
        Assert.Equal(T0, p.CheckLog("System", oldest: 500, newest: 900, T0.AddHours(1)).LastTime);   // record id unknown (0): no id-based gap
        Assert.Equal(0, Count(t, "SELECT COUNT(*) FROM event_gap"));
    }
}
