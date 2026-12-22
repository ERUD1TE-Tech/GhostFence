using System.Text.Json;
using GhostFence.Engine;

namespace GhostFence.Tests;

/// <summary>F1: the UI read contract (revision, durable alerts, coverage, long poll) and the local diagnostics.</summary>
public sealed class UiContractTests
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);

    private static JsonElement Call(Store s, string request, CancellationToken ct = default) =>
        JsonDocument.Parse(IpcApi.Handle(s, request, ct)).RootElement.Clone();

    private static void SeedFinding(Store s, string path = @"C:\Users\bob\x.exe") =>
        Findings.Reconcile(s, [new Finding("run:hkcu\\x\\y", Category.Autorun, FindingClass.NewUnsigned, true,
            ["new_entity", "persistence", "unsigned", "user_writable_path"],
            new Observation("test", Category.Autorun, "seen", "run:hkcu\\x\\y", T0) { ExecutablePath = path, Hash = "H", SignatureStatus = "Unsigned" })], [], T0);

    private static Pipeline Pipe(Store s) => new(s, new Dictionary<Area, ISensor>());

    private static string WaitReq(long since, int timeoutMs) =>
        "{\"v\":1,\"method\":\"events.wait\",\"params\":{\"since\":" + since + ",\"timeout_ms\":" + timeoutMs + "}}";

    [Fact]
    public void Schema_is_current_and_revision_starts_at_zero()
    {
        using var t = new TempStore();
        Assert.Equal(10, t.Store.SchemaVersion);
        Assert.Equal(0, t.Store.Revision);
    }

    [Fact]
    public void Revision_moves_on_visible_changes_and_stays_still_on_churn()
    {
        using var t = new TempStore();
        var s = t.Store;
        long Rev() => s.Revision;

        SeedFinding(s);
        var afterFinding = Rev();
        Assert.True(afterFinding > 0);
        SeedFinding(s);                                              // same finding again: only last_seen churns
        Assert.Equal(afterFinding, Rev());

        Incidents.Refresh(s, T0.AddMinutes(1), consumeAlerts: false);
        var afterIncident = Rev();
        Assert.True(afterIncident > afterFinding);
        Incidents.Refresh(s, T0.AddMinutes(2), consumeAlerts: false); // nothing changed: no new revision, no wake-up for waiters
        Assert.Equal(afterIncident, Rev());

        var p = Pipe(s);
        p.Health("host", "ok", "first", T0);
        var afterHealth = Rev();
        Assert.True(afterHealth > afterIncident);
        p.Health("host", "ok", "heartbeat, detail changed", T0.AddMinutes(10));
        Assert.Equal(afterHealth, Rev());                              // a heartbeat is not news
        p.Health("host", "degraded", "x", T0.AddMinutes(11));
        Assert.True(Rev() > afterHealth);                              // a status change is

        var before = Rev();
        var id = Incidents.List(s)[0].Id;
        Assert.True(Incidents.Acknowledge(s, id, T0.AddMinutes(12)));
        Assert.True(Rev() > before);
        before = Rev();
        var made = Trust.Add(s, "run:hkcu\\x\\y", "", T0.AddMinutes(13));
        Assert.True(Rev() > before);
        before = Rev();
        Trust.Revoke(s, made[0].Id, T0.AddMinutes(14));
        Assert.True(Rev() > before);
    }

    [Fact]
    public void A_second_writer_process_moves_the_revision_a_reader_sees()
    {
        var path = Path.Combine(Path.GetTempPath(), $"gf-rev-{Guid.NewGuid():N}.db");
        using var t = new TempStore(path);
        using var ro = new Store(path, readOnly: true);
        var seen = ro.Revision;
        using (var cli = new Store(path)) SeedFinding(cli);          // what the CLI does from its own process
        Assert.True(ro.Revision > seen);
    }

    [Fact]
    public void An_alert_gets_a_durable_ordered_sequence_and_a_quiet_refresh_does_not()
    {
        using var t = new TempStore();
        var s = t.Store;
        SeedFinding(s);
        Incidents.Refresh(s, T0.AddMinutes(1), consumeAlerts: false);
        Assert.Null(Incidents.List(s)[0].AlertSeq);
        Assert.Empty(Incidents.Pending(s, 0));

        var alerts = Incidents.Refresh(s, T0.AddMinutes(2));
        var one = Assert.Single(alerts);
        Assert.Equal(1, one.AlertSeq);
        var stored = Incidents.Get(s, one.Id)!;
        Assert.Equal(1, stored.AlertSeq);
        Assert.NotNull(stored.AlertedAt);
        Assert.Single(Incidents.Pending(s, 0));
        Assert.Empty(Incidents.Pending(s, 1));                         // a UI that has seen sequence 1 is up to date
        Assert.Empty(Incidents.Refresh(s, T0.AddMinutes(3)));          // same band: no second alert, no new sequence
        Assert.Equal(1, (long)s.Scalar("SELECT value FROM meta WHERE key='alert_seq'")!);

        Incidents.Acknowledge(s, one.Id, T0.AddMinutes(4));
        Assert.Empty(Incidents.Pending(s, 0));                         // acknowledged incidents are not "pending"
    }

    [Fact]
    public void Status_reports_revision_coverage_and_monitor_truthfully()
    {
        using var t = new TempStore();
        var s = t.Store;
        var fresh = Call(s, """{"v":1,"method":"status"}""").GetProperty("result");
        Assert.Equal("unknown", fresh.GetProperty("monitor").GetProperty("state").GetString());
        var cov = fresh.GetProperty("coverage");
        Assert.Equal(4, cov.GetArrayLength());                          // every expected sensor appears, even if it never reported
        Assert.All(cov.EnumerateArray(), c => Assert.Equal("unknown", c.GetProperty("state").GetString()));

        var p = Pipe(s);
        var now = DateTime.UtcNow;
        p.Health("host", "ok", "up", now);
        p.Health("sensor:process", "partial", "items=120 hidden=300 uninspected=2", now, 120, 300, 2);
        p.Health("sensor:service", "ok", "items=200 hidden=0 uninspected=0", now.AddMinutes(-30), 200, 0, 0); // reported long ago
        var r = Call(s, """{"v":1,"method":"status"}""").GetProperty("result");
        Assert.Equal("running", r.GetProperty("monitor").GetProperty("state").GetString());
        var by = r.GetProperty("coverage").EnumerateArray().ToDictionary(c => c.GetProperty("sensor").GetString()!);
        Assert.Equal("partial", by["sensor:process"].GetProperty("state").GetString());
        Assert.Equal(300, by["sensor:process"].GetProperty("hidden").GetInt32());
        Assert.Equal("stale", by["sensor:service"].GetProperty("state").GetString());   // never shown as fine when it is old
        Assert.Equal("unknown", by["sensor:task"].GetProperty("state").GetString());
        Assert.Equal(s.Revision, r.GetProperty("revision").GetInt64());
        Assert.Equal(0, r.GetProperty("alert_seq").GetInt64());
        Assert.Equal(0, r.GetProperty("diag").GetProperty("errors").GetInt64());
    }

    [Fact]
    public void Cards_carry_an_evidence_word_a_why_line_and_the_review_queue_has_keys()
    {
        using var t = new TempStore();
        var s = t.Store;
        SeedFinding(s);
        Incidents.Refresh(s, T0.AddMinutes(1));
        var list = Call(s, """{"v":1,"method":"incidents.list"}""").GetProperty("result").GetProperty("items")[0];
        Assert.Contains(list.GetProperty("evidence").GetString(), new[] { "strong", "partial", "thin" });
        Assert.False(string.IsNullOrWhiteSpace(list.GetProperty("why").GetString()));
        Assert.Equal(1, list.GetProperty("alert_seq").GetInt64());
        var pending = Call(s, """{"v":1,"method":"incidents.pending","params":{"after_seq":0}}""").GetProperty("result");
        Assert.Equal(1, pending.GetProperty("total").GetInt32());
        Assert.Equal(0, Call(s, """{"v":1,"method":"incidents.pending","params":{"after_seq":1}}""").GetProperty("result").GetProperty("total").GetInt32());
        var review = Call(s, """{"v":1,"method":"findings.open"}""").GetProperty("result").GetProperty("items")[0];
        Assert.Equal("run:hkcu\\x\\y", review.GetProperty("key").GetString());   // a UI can name the item to trust
    }

    [Theory]
    [InlineData(0.45, "thin")]
    [InlineData(0.5, "partial")]
    [InlineData(0.75, "partial")]
    [InlineData(0.8, "strong")]
    [InlineData(0.95, "strong")]
    public void Evidence_words_follow_the_configured_thresholds(double confidence, string word) =>
        Assert.Equal(word, Model.Default.Evidence(confidence));

    [Fact]
    public void Record_list_pages_the_ledger_newest_first()
    {
        using var t = new TempStore();
        var s = t.Store;
        for (var i = 1; i <= 5; i++) Ledger.Append(s, $"entry {i}", T0.AddMinutes(i));
        var page = Call(s, """{"v":1,"method":"record.list"}""").GetProperty("result");
        Assert.Equal(5, page.GetProperty("items").GetArrayLength());
        Assert.Equal(5, page.GetProperty("items")[0].GetProperty("seq").GetInt64());
        Assert.False(page.GetProperty("truncated").GetBoolean());
        var older = Call(s, """{"v":1,"method":"record.list","params":{"before_seq":3}}""").GetProperty("result").GetProperty("items");
        Assert.Equal([2L, 1L], older.EnumerateArray().Select(x => x.GetProperty("seq").GetInt64()).ToArray());
    }

    [Fact]
    public void Events_wait_returns_at_once_when_behind_and_times_out_quietly_when_current()
    {
        using var t = new TempStore();
        SeedFinding(t.Store);
        var rev = t.Store.Revision;
        var behind = Call(t.Store, """{"v":1,"method":"events.wait","params":{"since":0,"timeout_ms":5000}}""").GetProperty("result");
        Assert.True(behind.GetProperty("changed").GetBoolean());
        Assert.Equal(rev, behind.GetProperty("revision").GetInt64());

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var quiet = Call(t.Store, WaitReq(rev, 300)).GetProperty("result");
        Assert.False(quiet.GetProperty("changed").GetBoolean());
        Assert.InRange(sw.ElapsedMilliseconds, 250, 1500);
        Assert.Equal("bad_request", Call(t.Store, """{"v":1,"method":"events.wait"}""").GetProperty("error").GetProperty("code").GetString());
    }

    [Fact]
    public async Task Events_wait_wakes_when_another_process_changes_state_and_stops_on_cancel()
    {
        var path = Path.Combine(Path.GetTempPath(), $"gf-wait-{Guid.NewGuid():N}.db");
        using var t = new TempStore(path);
        SeedFinding(t.Store);
        Incidents.Refresh(t.Store, T0.AddMinutes(1), consumeAlerts: false);
        var id = Incidents.List(t.Store)[0].Id;
        var rev = t.Store.Revision;

        var waiter = Task.Run(() =>
        {
            using var ro = new Store(path, readOnly: true);
            return Call(ro, WaitReq(rev, 20000)).GetProperty("result");
        });
        await Task.Delay(300);
        using (var cli = new Store(path)) Incidents.Acknowledge(cli, id, T0.AddMinutes(2));   // the CLI is a separate writer
        var result = await waiter.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(result.GetProperty("changed").GetBoolean());

        using var cts = new CancellationTokenSource();
        var cancelled = Task.Run(() =>
        {
            using var ro = new Store(path, readOnly: true);
            return Call(ro, WaitReq(t.Store.Revision, 20000), cts.Token).GetProperty("result");
        });
        await Task.Delay(200);
        cts.Cancel();
        Assert.False((await cancelled.WaitAsync(TimeSpan.FromSeconds(5))).GetProperty("changed").GetBoolean());
    }
}

public sealed class DiagnosticsTests
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void Repeated_errors_are_counted_not_stored_one_by_one_and_keep_the_first_sample()
    {
        using var t = new TempStore();
        var s = t.Store;
        Exception? boom = null;
        try { throw new InvalidOperationException("boom"); } catch (Exception e) { boom = e; }
        for (var i = 0; i < 50; i++) Assert.True(Diag.Error(s, "host", "cycle_failed", boom!, T0.AddSeconds(i)));
        var row = Assert.Single(s.Rows("SELECT n,level,sample,first_ts,last_ts FROM diag"));
        Assert.Equal(50L, row[0]);
        Assert.Equal("error", row[1]);
        Assert.Contains("InvalidOperationException: boom", (string)row[2]!);
        Assert.NotEqual(row[3], row[4]);
        Assert.Equal(50, Diag.Recent(s, T0.AddMinutes(1)).Errors);
        Assert.Equal(0, Diag.Recent(s, T0.AddDays(2)).Errors);          // only the last 24 h count for the status line
    }

    [Fact]
    public void Recording_never_throws_even_when_the_database_cannot_be_written()
    {
        var path = Path.Combine(Path.GetTempPath(), $"gf-diag-{Guid.NewGuid():N}.db");
        using var t = new TempStore(path);
        using var ro = new Store(path, readOnly: true);
        Assert.False(Diag.Record(ro, "error", "host", "x", "cannot write", T0));
    }

    [Fact]
    public void Sensor_health_transitions_are_logged_by_trigger_so_flapping_shows_as_a_count()
    {
        using var t = new TempStore();
        var p = new Pipeline(t.Store, new Dictionary<Area, ISensor>());
        p.Health("sensor:process", "ok", "all", T0);                    // a first "ok" is not a problem
        Assert.Empty(t.Store.Rows("SELECT * FROM diag"));
        for (var i = 1; i <= 3; i++)
        {
            p.Health("sensor:process", "partial", $"hidden={i}", T0.AddMinutes(i * 2));
            p.Health("sensor:process", "ok", "all", T0.AddMinutes(i * 2 + 1));
        }
        var rows = t.Store.Rows("SELECT code,level,n FROM diag ORDER BY code").ToDictionary(r => (string)r[0]!, r => ((string)r[1]!, (long)r[2]!));
        Assert.Equal(("warn", 3L), rows["sensor:process partial"]);
        Assert.Equal(("info", 3L), rows["sensor:process ok"]);          // recoveries are kept so a flap is visible
        p.Health("sensor:task", "error", "no tasks readable (run elevated?)", T0);
        Assert.Equal("warn", (string)t.Store.Scalar("SELECT level FROM diag WHERE code='sensor:task error'")!);   // a coverage gap is not a GhostFence fault
        Assert.Equal(0, Diag.Recent(t.Store, T0.AddMinutes(1)).Errors);
        p.Health("ipc", "error", "the listener faulted", T0);
        Assert.Equal("error", (string)t.Store.Scalar("SELECT level FROM diag WHERE code='ipc error'")!);          // a fault in the app is
        Assert.Equal(1, Diag.Recent(t.Store, T0.AddMinutes(1)).Errors);
    }

    [Fact]
    public void Metrics_are_sampled_and_old_diagnostics_are_pruned()
    {
        using var t = new TempStore();
        var s = t.Store;
        Diag.Sample(s, new HostSample(1.5, 90, 70, 300, 20, 4, 10, 0, 800, 120, 400), T0);
        var m = Assert.Single(s.Rows("SELECT cpu_s,ws_mb,cycles,db_mb,open_incidents FROM metrics"));
        Assert.Equal(1.5, (double)m[0]!);
        Assert.Equal(4L, m[2]);
        Assert.True((double)m[3]! > 0);
        Diag.Record(s, "error", "host", "old", "x", T0.AddDays(-90));
        Diag.Record(s, "error", "host", "new", "x", T0);
        Diag.Sample(s, new HostSample(1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1), T0.AddDays(-40));
        Diag.Prune(s, T0);
        Assert.Equal(["new"], s.Rows("SELECT code FROM diag").Select(r => (string)r[0]!).ToArray());
        Assert.Single(s.Rows("SELECT ts FROM metrics"));
    }

    [Fact]
    public void The_review_report_summarises_runtime_alerts_coverage_and_problems()
    {
        using var t = new TempStore();
        var s = t.Store;
        var empty = Diag.Report(s, T0.AddDays(1), 7);
        Assert.Contains("too few to judge", empty);                     // says so instead of inventing a trend
        Assert.Contains("Problems: none recorded", empty);

        // Two hours of 10-minute samples, CPU about 1.2 % of a core, one gap, one restart.
        double cpu = 0;
        for (var i = 0; i < 13; i++)
        {
            cpu += 0.012 * 600;
            Diag.Sample(s, new HostSample(cpu, 90 + i, 70, 300, 20, i * 3, i * 5, 0, i * 900, i * 100, 400 + i), T0.AddMinutes(i * 10));
        }
        Diag.Sample(s, new HostSample(5, 80, 60, 290, 19, 1, 1, 0, 10, 10, 50), T0.AddMinutes(200));   // counter went backwards: a restart, after a 80-minute gap
        Diag.Error(s, "host", "cycle_failed", new InvalidOperationException("boom"), T0.AddMinutes(30));
        var pipe = new Pipeline(s, new Dictionary<Area, ISensor>());
        pipe.Health("sensor:process", "partial", "hidden=9", T0.AddMinutes(40), 100, 9, 0);
        Findings.Reconcile(s, [new Finding("run:hkcu\\x\\y", Category.Autorun, FindingClass.NewUnsigned, true, ["new_entity", "persistence", "unsigned", "user_writable_path"],
            new Observation("test", Category.Autorun, "seen", "run:hkcu\\x\\y", T0) { ExecutablePath = @"C:\Users\bob\x.exe", Hash = "H", SignatureStatus = "Unsigned" })], [], T0);
        Incidents.Refresh(s, T0.AddMinutes(45));

        var report = Diag.Report(s, T0.AddMinutes(210), 1);
        Assert.Contains("14 samples", report);
        Assert.Contains("1 restart(s)", report);
        Assert.Contains("1 gap(s)", report);
        Assert.Contains("mean 1.20", report);                           // the CPU arithmetic is checked, not just present
        Assert.Contains("Alerts: 1 in 1 day(s)", report);
        Assert.Contains("sensor:process", report);
        Assert.Contains("ERROR host: cycle_failed", report);
        Assert.Contains("InvalidOperationException: boom", report);
    }
}
