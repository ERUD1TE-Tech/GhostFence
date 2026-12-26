using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using GhostFence.Engine;
using Xunit.Abstractions;

namespace GhostFence.Tests;

/// <summary>The live findings log (docs/rnd/LIVE_LOG.md): what is written and what is not, restarts, rotation, retention, privacy, the hash chain, failure and bursts.</summary>
public sealed class LiveLogTests(ITestOutputHelper output)
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);
    private const string Secret = "hunter2secret", Dummy = "alice_dummy", Ip = "10.20.30.40";

    private sealed class Env : IDisposable
    {
        public string Data = Path.Combine(Path.GetTempPath(), $"gf-live-{Guid.NewGuid():N}");
        public string Db;
        public TempStore T;
        public LiveLog Log;
        public Store S => T.Store;
        public Env() { Directory.CreateDirectory(Data); Db = Path.Combine(Path.GetTempPath(), $"gf-{Guid.NewGuid():N}.db"); T = new TempStore(Db); Log = new LiveLog(Data, Db); }
        public LiveLog Restart() => Log = new LiveLog(Data, Db);
        public void Step(DateTime now, bool on = true) => Log.Step(S, now, on);
        public string Live => LiveLog.Dir(Data);
        public string Jsonl(DateTime now) => LiveLog.DayFile(Data, now, "jsonl");
        public string Txt(DateTime now) => LiveLog.DayFile(Data, now, "log");
        public List<JsonElement> Entries(DateTime now) => File.Exists(Jsonl(now)) ? [.. File.ReadAllLines(Jsonl(now)).Where(l => l.Length > 0).Select(l => JsonDocument.Parse(l).RootElement.Clone())] : [];
        public string[] Kinds(DateTime now) => [.. Entries(now).Select(e => e.GetProperty("kind").GetString()!)];
        public string AllText() => string.Join("\n", Directory.Exists(Live) ? Directory.GetFiles(Live).Select(File.ReadAllText) : []);
        public void Dispose()
        {
            T.Dispose();
            try   // a test that locked Reports down to service rules (owner included) gets the inherited access back so its temp folder can go
            {
                var reports = new DirectoryInfo(Path.Combine(Data, "Reports"));
                if (reports.Exists) { var sec = reports.GetAccessControl(); sec.SetAccessRuleProtection(false, false); reports.SetAccessControl(sec); }
                Directory.Delete(Data, true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    private static Incident Inc(string id, string sev = "High", string target = @"C:\tools\a.exe", string sig = "Unsigned", string[]? factors = null, DateTime? seen = null)
    {
        string[] f = factors ?? ["unsigned", "new_entity"];
        return new(id, sev, 60, 0.7, $"Unsigned program {id}", Store.Iso(T0), Store.Iso(seen ?? T0),
            [new Member($"k-{id}", "finding", "Autorun", "a", target, Store.Iso(T0), f, [], sig)], [.. f], [], [], [], [], false);
    }

    private static void Put(Store s, Incident i, string status = "open") =>
        s.Exec("""
            INSERT INTO incidents(id,status,severity,risk,confidence,first_seen,last_seen,alerted_severity,body) VALUES($i,$st,$sv,$r,$c,$f,$l,NULL,$b)
            ON CONFLICT(id) DO UPDATE SET status=$st,severity=$sv,risk=$r,confidence=$c,last_seen=$l,body=$b
            """, null, ("$i", i.Id), ("$st", status), ("$sv", i.Severity), ("$r", i.Risk), ("$c", i.Confidence), ("$f", i.FirstSeen), ("$l", i.LastSeen), ("$b", JsonSerializer.Serialize(i, Json.Opts)));

    private static void Health(Store s, string name, string status, DateTime at, string detail = "") =>
        s.Exec("INSERT OR REPLACE INTO sensor_health(name,updated_at,status,detail) VALUES($n,$t,$s,$d)", null, ("$n", name), ("$t", Store.Iso(at)), ("$s", status), ("$d", detail));

    [Fact]
    public void An_opened_incident_is_logged_once_with_its_drivers_full_path_and_evidence_and_unchanged_state_writes_nothing()
    {
        using var e = new Env();
        Put(e.S, Inc("I-A"));
        e.Step(T0);
        var one = Assert.Single(e.Entries(T0));
        Assert.Equal("incident_opened", one.GetProperty("kind").GetString());
        Assert.Equal("High", one.GetProperty("severity").GetString());
        Assert.Equal(@"C:\tools\a.exe", one.GetProperty("where")[0].GetString());
        Assert.InRange(one.GetProperty("why").GetArrayLength(), 1, 4);
        Assert.Contains("persists via a startup (Run key) entry", one.GetProperty("evidence").GetString());
        Assert.Equal(1, one.GetProperty("schema_version").GetInt32());
        Assert.Matches(@"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}$", one.GetProperty("t_local").GetString());
        Assert.Single(File.ReadAllLines(e.Txt(T0)));
        output.WriteLine("EXAMPLE jsonl: " + File.ReadAllLines(e.Jsonl(T0))[0]);
        output.WriteLine("EXAMPLE log:   " + File.ReadAllLines(e.Txt(T0))[0]);

        // heartbeat, last-seen churn, an ok sensor, finding / report / baseline ledger lines and a finished decision: none of it is worth a line
        Put(e.S, Inc("I-A", seen: T0.AddMinutes(5)));
        Health(e.S, "host", "ok", T0.AddMinutes(5));
        foreach (var p in new[] { "finding x NewUnsigned [a]", "report daily-1 revision=1 files=3 manifest_sha256=ab", "baseline entities=3 categories=Autorun", "decision d1 trust done ref=I-A items=1 by=S-1-5-18",
            "event e recognised as GhostFence's own audit change", "action 4 proposed kill x", "fingerprint schema upgraded 3 items", "self set files=3" })
            Ledger.Append(e.S, p, T0.AddMinutes(5));
        e.Step(T0.AddMinutes(5));
        e.Step(T0.AddMinutes(6));
        Assert.Single(e.Entries(T0));
    }

    [Fact]
    public void Escalation_a_new_item_a_signature_change_and_resolution_are_logged_with_what_changed()
    {
        using var e = new Env();
        Put(e.S, Inc("I-A", "Medium"));
        e.Step(T0);
        var up = Inc("I-A", "High", sig: "Valid") with { Members = [new Member("k-I-A", "finding", "Autorun", "a", @"C:\tools\a.exe", Store.Iso(T0), [], [], "Valid"), new Member("k-new", "finding", "Service", "b", @"C:\tools\b.exe", Store.Iso(T0), [], [], "Unsigned")] };
        Put(e.S, up);
        e.Step(T0.AddMinutes(1));
        var esc = e.Entries(T0).Last();
        Assert.Equal("incident_escalated", esc.GetProperty("kind").GetString());
        var why = string.Join(" | ", esc.GetProperty("why").EnumerateArray().Select(x => x.GetString()));
        Assert.Contains("severity Medium to High", why);
        Assert.Contains(@"new item: C:\tools\b.exe", why);
        Assert.Contains("signature of C:\\tools\\a.exe changed from Unsigned to Valid", why);
        output.WriteLine("EXAMPLE jsonl: " + File.ReadAllLines(e.Jsonl(T0)).Last());
        output.WriteLine("EXAMPLE log:   " + File.ReadAllLines(e.Txt(T0)).Last());

        Put(e.S, up with { Factors = [.. up.Factors, "persistence_new"] });
        e.Step(T0.AddMinutes(2));
        Assert.Equal("incident_changed", e.Entries(T0).Last().GetProperty("kind").GetString());

        Put(e.S, up, "resolved");
        e.Step(T0.AddMinutes(3));
        var res = e.Entries(T0).Last();
        Assert.Equal("incident_resolved", res.GetProperty("kind").GetString());
        Assert.Contains("the cause went away", res.GetProperty("evidence").GetString());
        e.Step(T0.AddMinutes(4));
        Assert.Equal(4, e.Entries(T0).Count);
    }

    [Fact]
    public void Decisions_settings_critical_alerts_gaps_and_health_transitions_are_logged_and_nothing_else()
    {
        using var e = new Env();
        e.Step(T0);
        Assert.Empty(e.Entries(T0));
        Ledger.Append(e.S, "setting alert_level old=quiet new=balanced expires=-", T0);
        Ledger.Append(e.S, "setting feature.minor_events old=on new=off expires=-", T0);
        Ledger.Append(e.S, @"trust 3 granted C:\tools\a.exe fingerprint=abc expires=2027-01-01T00:00:00Z", T0);
        Ledger.Append(e.S, "trust 3 revoked: no longer needed", T0);
        Ledger.Append(e.S, "incident I-A Critical risk=95 confidence=0.90", T0);
        Ledger.Append(e.S, "incident I-B High risk=70 confidence=0.80", T0);   // a High alert is already an opened incident; only Critical earns its own line
        Ledger.Append(e.S, "action 7 applied: stopped the service", T0);
        e.S.Exec("INSERT INTO event_gap(channel,reason,from_time,to_time,lost,detected_at) VALUES('Security','bus_overflow','2026-12-20T09:00:00Z','2026-12-20T09:05:00Z',40,'2026-12-20T09:06:00Z')");
        e.S.Exec("INSERT INTO event_gap(channel,reason,detected_at) VALUES('Security','clock_jump','2026-12-20T09:06:00Z')");
        Health(e.S, "sensor:service", "error", T0, "access denied");
        e.Step(T0.AddMinutes(1));
        var kinds = e.Kinds(T0);
        Assert.Equal(new[] { "alert", "gap", "health", "setting", "setting", "decision", "decision", "decision" }.Order(), kinds.Order());
        Assert.Contains("DEGRADED", File.ReadAllText(e.Txt(T0)));
        Assert.Contains("Setting changed: Minor events from on to off", File.ReadAllText(e.Txt(T0)));
        Assert.Contains("expires 2027-01-01", File.ReadAllText(e.Txt(T0)));
        output.WriteLine("EXAMPLE log:   " + File.ReadAllLines(e.Txt(T0)).First(l => l.Contains("Owner trusted")));
        output.WriteLine("EXAMPLE jsonl: " + File.ReadAllLines(e.Jsonl(T0)).First(l => l.Contains("Owner trusted")));

        Health(e.S, "sensor:service", "ok", T0.AddMinutes(2));
        e.Step(T0.AddMinutes(2));
        Assert.Equal("health", e.Entries(T0).Last().GetProperty("kind").GetString());
        Assert.Contains("RECOVERED", File.ReadAllLines(e.Txt(T0)).Last());
        var n = e.Entries(T0).Count;
        e.Step(T0.AddMinutes(3));
        Assert.Equal(n, e.Entries(T0).Count);
    }

    [Fact]
    public void An_identical_entry_is_never_written_twice_and_its_repeats_are_aggregated_at_10()
    {
        using var e = new Env();
        e.Step(T0);
        for (var i = 0; i < 12; i++) Ledger.Append(e.S, "correlation bound reached: more than 500 minor events in the last 24 h", T0);
        e.Step(T0.AddMinutes(1));
        Assert.Equal(new[] { "gap", "repeat" }, e.Kinds(T0));
        Assert.Contains("Seen 10 times since", File.ReadAllText(e.Txt(T0)));
    }

    [Fact]
    public void A_restart_resumes_from_the_cursor_without_duplicates_and_a_torn_write_becomes_an_explicit_gap()
    {
        using var e = new Env();
        Put(e.S, Inc("I-A"));
        e.Step(T0);
        e.Restart();
        e.Step(T0.AddMinutes(1));
        Assert.Single(e.Entries(T0));
        Ledger.Append(e.S, "setting alert_level old=quiet new=balanced expires=-", T0);
        e.Restart().Step(e.S, T0.AddMinutes(2), true);
        Assert.Equal(new[] { "incident_opened", "setting" }, e.Kinds(T0));
        Assert.Equal(new[] { 1L, 2L }, e.Entries(T0).Select(x => x.GetProperty("seq").GetInt64()));

        // the Host stopped between saving its position and writing the lines: the lost entries are not replayed, and the log says so
        File.WriteAllText(e.Jsonl(T0), File.ReadAllLines(e.Jsonl(T0))[0] + "\n");
        File.WriteAllText(e.Txt(T0), File.ReadAllLines(e.Txt(T0))[0] + "\n");
        Ledger.Append(e.S, "setting digest old=off new=18:00 expires=-", T0);
        e.Restart().Step(e.S, T0.AddMinutes(3), true);
        var kinds = e.Kinds(T0);
        Assert.Equal(new[] { "incident_opened", "gap", "setting" }, kinds);
        Assert.Contains("1 log entries were not written", File.ReadAllText(e.Jsonl(T0)));
        Assert.Empty(LiveLog.Verify(e.Live));
        Assert.True(e.Entries(T0).Select(x => x.GetProperty("seq").GetInt64()).SequenceEqual(e.Entries(T0).Select(x => x.GetProperty("seq").GetInt64()).Order()));

        // a lost cursor: said plainly, and what is open is logged again
        File.Delete(Path.Combine(e.Data, "livelog.cursor.json"));
        e.Restart().Step(e.S, T0.AddMinutes(4), true);
        Assert.Contains("position record was missing", File.ReadAllText(e.Jsonl(T0)));
    }

    [Fact]
    public void Live_files_inherit_the_reports_folder_access_so_a_reader_can_read_and_only_system_and_administrators_can_change()
    {
        using var e = new Env();
        const string reader = "S-1-5-21-1-2-3-1001";
        // Only SYSTEM and Administrators may write under the service rules, so this (non-elevated) test writes first and then applies the service ACL:
        // Windows pushes it to children that inherit, which is exactly what a file the Host creates under it gets. A real service write is UNTESTED here.
        Put(e.S, Inc("I-A"));
        e.Step(T0);
        ReportFolder.Prepare(e.Data, service: true, [reader]);
        foreach (var path in new[] { e.Live, e.Jsonl(T0), e.Txt(T0) })
        {
            var rules = (path == e.Live ? new DirectoryInfo(path).GetAccessControl().GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier))
                : new FileInfo(path).GetAccessControl().GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier))).Cast<System.Security.AccessControl.FileSystemAccessRule>().ToList();
            Assert.Contains(rules, r => r.IdentityReference.Value == reader && (r.FileSystemRights & System.Security.AccessControl.FileSystemRights.WriteData) == 0 && (r.FileSystemRights & System.Security.AccessControl.FileSystemRights.ReadData) != 0);
            Assert.All(rules.Where(r => r.IdentityReference.Value != reader), r => Assert.Contains(r.IdentityReference.Value, new[] { "S-1-5-18", "S-1-5-32-544" }));
        }
    }

    [Fact]
    public void Switching_it_off_writes_only_its_own_setting_line_and_switching_on_says_what_was_skipped()
    {
        using var e = new Env();
        Put(e.S, Inc("I-A"));
        e.Step(T0);
        Settings.Set(e.S, new SettingsRequest(new Dictionary<string, string> { [Settings.LiveLog] = "off" }, new Dictionary<string, string>()), T0.AddMinutes(1));
        Put(e.S, Inc("I-B"));
        Ledger.Append(e.S, "setting alert_level old=quiet new=balanced expires=-", T0.AddMinutes(2));
        e.Step(T0.AddMinutes(2), on: false);
        Assert.Equal(new[] { "incident_opened", "setting" }, e.Kinds(T0));
        Assert.Contains("Live findings log from on to off", File.ReadAllText(e.Txt(T0)));
        e.Step(T0.AddMinutes(3), on: false);
        Assert.Equal(2, e.Entries(T0).Count);
        e.Step(T0.AddMinutes(10), on: true);
        Assert.Equal(new[] { "incident_opened", "setting", "gap", "incident_opened" }, e.Kinds(T0));
        Assert.Contains("switched off", File.ReadAllText(e.Txt(T0)));
        using (var ro = new Store(e.Db, readOnly: true)) Assert.False(Settings.Read(ro, T0).On(Settings.LiveLog));
        Assert.True(Settings.DefaultState.On(Settings.LiveLog));
        Assert.Contains(Settings.Switchable, f => f.Key == Settings.LiveLog && f.Label == "Live findings log");
    }

    [Fact]
    public void Files_rotate_by_local_day_the_chain_continues_and_retention_only_removes_files_the_log_wrote()
    {
        using var e = new Env();
        var old = T0.AddDays(-40);
        Put(e.S, Inc("I-A"));
        e.Step(old);
        File.WriteAllText(Path.Combine(e.Live, "notes.txt"), "mine");
        File.WriteAllText(Path.Combine(e.Live, "findings-2020-01-01.jsonl.bak"), "mine");
        Directory.CreateDirectory(Path.Combine(e.Data, "Reports", "daily-2020-01-01"));
        File.WriteAllText(Path.Combine(e.Data, "Reports", "daily-2020-01-01", "other.txt"), "mine");
        Assert.True(File.Exists(e.Jsonl(old)) && File.Exists(e.Txt(old)));
        Put(e.S, Inc("I-B"));
        e.Step(T0);
        Assert.NotEqual(e.Jsonl(old), e.Jsonl(T0));
        Assert.False(File.Exists(e.Jsonl(old)) || File.Exists(e.Txt(old)));   // older than the 30 days every report keeps
        Assert.True(File.Exists(e.Jsonl(T0)));
        Assert.All(new[] { "notes.txt", "findings-2020-01-01.jsonl.bak" }, f => Assert.True(File.Exists(Path.Combine(e.Live, f))));
        Assert.True(File.Exists(Path.Combine(e.Data, "Reports", "daily-2020-01-01", "other.txt")));

        Put(e.S, Inc("I-C"));
        e.Step(T0.AddDays(2));
        Assert.Equal(2, LiveLog.Files(e.Live, "jsonl").Count);
        Assert.Empty(LiveLog.Verify(e.Live));
        var first = JsonDocument.Parse(File.ReadAllLines(e.Jsonl(T0.AddDays(2)))[0]).RootElement.GetProperty("prev").GetString();
        var lastOfDay1 = File.ReadAllLines(e.Jsonl(T0)).Last();
        Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(lastOfDay1))).ToLowerInvariant(), first);

        ReportFolder.Prune(ReportFolder.Dir(e.Data), T0.AddDays(2).ToLocalTime(), cap: 1);   // the size cap is shared: the newest day always stays
        Assert.Equal(new[] { e.Jsonl(T0.AddDays(2)) }, LiveLog.Files(e.Live, "jsonl"));
        Assert.True(File.Exists(Path.Combine(e.Live, "notes.txt")));
    }

    [Fact]
    public void Names_addresses_and_secrets_never_reach_the_files_and_placeholders_match_across_days_and_restarts()
    {
        using var e = new Env();
        var me = Environment.UserName;
        Findings.Reconcile(e.S, [new Finding($@"run:hkcu\{Dummy}\x", Category.Autorun, FindingClass.NewUnsigned, true, ["new_entity", "unsigned", "user_writable_path"],
            new Observation("test", Category.Autorun, "seen", $@"run:hkcu\{Dummy}\x", T0)
            {
                ExecutablePath = $@"C:\Users\{Dummy}\AppData\x.exe", Hash = "H1", SignatureStatus = "Unsigned", User = $@"{Environment.MachineName}\{Dummy}",
                CommandLine = $@"x.exe --password={Secret} --server {Ip} --home C:\Users\{me}\docs",
            })], [], T0);
        Incidents.Refresh(e.S, T0, consumeAlerts: false);
        Assert.NotEmpty(e.S.Rows("SELECT 1 FROM incidents"));
        e.Step(T0);
        Ledger.Append(e.S, $@"trust 9 granted C:\Users\{Dummy}\AppData\x.exe fingerprint=ff", T0);
        e.Restart().Step(e.S, T0.AddDays(1), true);

        var all = e.AllText();
        Assert.NotEmpty(e.Entries(T0));
        foreach (var bad in new[] { Dummy, Secret, Ip }) Assert.DoesNotContain(bad, all, StringComparison.OrdinalIgnoreCase);
        if (Environment.MachineName.Length >= 3) Assert.DoesNotContain(Environment.MachineName, all, StringComparison.OrdinalIgnoreCase);
        if (me.Length >= 3) Assert.DoesNotContain(me, all, StringComparison.OrdinalIgnoreCase);
        var day1 = File.ReadAllText(e.Jsonl(T0)); var day2 = File.ReadAllText(e.Jsonl(T0.AddDays(1)));
        var p1 = Regex.Matches(day1, @"USER-[0-9a-f]{8}").Select(m => m.Value).ToHashSet();
        var p2 = Regex.Matches(day2, @"USER-[0-9a-f]{8}").Select(m => m.Value).ToHashSet();
        Assert.NotEmpty(p1);
        Assert.Contains(p2.Single(), p1);   // the same person is the same label on the next day, in a new process

        // the secret lives with the data, never in Reports, and never in a log; the position record holds raw titles so it is not in Reports either
        var key = File.ReadAllBytes(Path.Combine(e.Data, "livelog.key"));
        Assert.Equal(32, key.Length);
        Assert.DoesNotContain(Convert.ToHexString(key), all, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("livelog.", string.Join(",", Directory.GetFiles(e.Live)));
        Assert.True(File.Exists(Path.Combine(e.Data, "livelog.cursor.json")));
        foreach (var f in Directory.GetFiles(e.Live)) Assert.False(File.ReadAllBytes(f) is [0xEF, 0xBB, ..], "no BOM");
    }

    [Fact]
    public void The_hash_chain_shows_a_changed_or_removed_line_and_cannot_see_the_newest_line_alone()
    {
        using var e = new Env();
        e.Step(T0.AddMinutes(-1));
        for (var i = 0; i < 4; i++) { Ledger.Append(e.S, $"setting alert_level old=a{i} new=b{i} expires=-", T0); e.Step(T0.AddMinutes(i)); }
        Assert.Empty(LiveLog.Verify(e.Live));
        var good = File.ReadAllLines(e.Jsonl(T0));
        Assert.Equal(4, good.Length);

        File.WriteAllLines(e.Jsonl(T0), good.Select((l, i) => i == 1 ? l.Replace("to b1", "to zz") : l));
        Assert.Contains(LiveLog.Verify(e.Live), p => p.Contains("line 3") && p.Contains("changed, removed or added"));

        File.WriteAllLines(e.Jsonl(T0), good.Where((_, i) => i != 1));
        Assert.Contains(LiveLog.Verify(e.Live), p => p.Contains("line 2"));
        Assert.Contains(LiveLog.Verify(e.Live), p => p.Contains(".log has 4 lines"));   // the plain twin no longer matches

        File.WriteAllLines(e.Jsonl(T0), good.Select((l, i) => i == 3 ? l.Replace("to b3", "to zz") : l));
        Assert.DoesNotContain(LiveLog.Verify(e.Live), p => p.Contains("changed, removed or added"));   // documented limit: nothing follows the newest line yet

        File.WriteAllLines(e.Jsonl(T0), good.Append("not json"));
        Assert.Contains(LiveLog.Verify(e.Live), p => p.Contains("not a valid entry"));
    }

    [Fact]
    public void A_write_failure_never_blocks_the_loop_is_reported_once_and_clears_when_writing_works_again()
    {
        var data = Path.Combine(Path.GetTempPath(), $"gf-live-{Guid.NewGuid():N}");
        var db = Path.Combine(Path.GetTempPath(), $"gf-{Guid.NewGuid():N}.db");
        Directory.CreateDirectory(data);
        try
        {
            using var t = new TempStore(db);
            File.WriteAllText(Path.Combine(data, "Reports"), "a file where the folder should be");
            var log = new LiveLog(data, db);
            Put(t.Store, Inc("I-A"));
            var sw = Stopwatch.StartNew();
            log.Poll(t.Store, T0);
            Assert.True(sw.ElapsedMilliseconds < 1000, "Poll only starts a worker");
            log.Running!.Join();
            log.Poll(t.Store, T0.AddSeconds(1));                 // inside the retry delay: records the failure, starts nothing
            log.Poll(t.Store, T0.AddSeconds(40)); log.Running!.Join();   // fails again
            log.Poll(t.Store, T0.AddSeconds(41));
            Assert.Equal(1L, t.Store.Scalar("SELECT COALESCE(SUM(n),0) FROM diag WHERE source='livelog' AND code='write_failed'"));
            var s1 = (JsonElement)JsonSerializer.SerializeToElement(LiveLog.Status(data, t.Store, T0.AddSeconds(41)));
            Assert.Equal("problem", s1.GetProperty("state").GetString());

            File.Delete(Path.Combine(data, "Reports"));
            log.Poll(t.Store, T0.AddSeconds(90)); log.Running!.Join();
            log.Poll(t.Store, T0.AddSeconds(91));
            Assert.Equal(1L, t.Store.Scalar("SELECT COALESCE(SUM(n),0) FROM diag WHERE source='livelog' AND code='write_failed'"));
            Assert.Equal(1L, t.Store.Scalar("SELECT COALESCE(SUM(n),0) FROM diag WHERE source='livelog' AND code='recovered'"));
            Assert.Single(File.ReadAllLines(LiveLog.DayFile(data, T0.AddSeconds(90), "jsonl")));
            var s2 = JsonSerializer.SerializeToElement(LiveLog.Status(data, t.Store, T0.AddSeconds(91)));
            Assert.Equal("writing", s2.GetProperty("state").GetString());

            var worker = log.Running;                            // unchanged state: the next poll does not start another worker
            log.Poll(t.Store, T0.AddSeconds(92));
            Assert.Same(worker, log.Running);
        }
        finally { Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools(); try { Directory.Delete(data, true); } catch (IOException) { } }
    }

    [Fact]
    public void A_burst_is_capped_per_minute_with_one_explicit_suppressed_line()
    {
        using var e = new Env();
        for (var i = 0; i < 200; i++) Put(e.S, Inc($"I-{i:D3}", i < 5 ? "Critical" : "Medium"));
        e.Step(T0);
        var entries = e.Entries(T0);
        Assert.Equal(LiveLog.MaxPerMinute + 1, entries.Count);
        var sup = entries.Last();
        Assert.Equal("suppressed", sup.GetProperty("kind").GetString());
        Assert.Contains("Suppressed 140 similar entries", sup.GetProperty("what").GetString());
        Assert.Equal(5, entries.Count(x => x.TryGetProperty("severity", out var sv) && sv.GetString() == "Critical"));   // the most important come first
        Put(e.S, Inc("I-new"));
        e.Step(T0.AddSeconds(20));
        Assert.Equal(LiveLog.MaxPerMinute + 2, e.Entries(T0).Count);   // inside the same minute: one more suppressed line, nothing else
        Put(e.S, Inc("I-new2"));
        e.Step(T0.AddMinutes(2));
        Assert.Equal("incident_opened", e.Entries(T0).Last().GetProperty("kind").GetString());
    }

    [Fact]
    public void Measured_cost_on_a_synthetic_10k_incident_churn()
    {
        using var e = new Env();
        const int N = 10_000;
        using (var tx = e.S.Conn.BeginTransaction())
        {
            for (var i = 0; i < N; i++)
            {
                var inc = Inc($"I-{i:D5}", i % 50 == 0 ? "High" : "Medium", $@"C:\Users\u{i % 7}\AppData\x{i}.exe");
                e.S.Exec("INSERT INTO incidents(id,status,severity,risk,confidence,first_seen,last_seen,alerted_severity,body) VALUES($i,'open',$sv,60,0.7,$f,$l,NULL,$b)", tx,
                    ("$i", inc.Id), ("$sv", inc.Severity), ("$f", inc.FirstSeen), ("$l", inc.LastSeen), ("$b", JsonSerializer.Serialize(inc, Json.Opts)));
            }
            tx.Commit();
        }
        using var me = Process.GetCurrentProcess();
        (double Cpu, long Ms) Run(string what, DateTime now)
        {
            var (c0, sw) = (me.TotalProcessorTime.TotalMilliseconds, Stopwatch.StartNew());
            e.Step(now);
            me.Refresh();
            var r = (me.TotalProcessorTime.TotalMilliseconds - c0, sw.ElapsedMilliseconds);
            output.WriteLine($"{what}: wall {r.Item2} ms, process cpu {r.Item1:0} ms, log {Size(e)} bytes, cursor {new FileInfo(Path.Combine(e.Data, "livelog.cursor.json")).Length} bytes, entries {e.Entries(T0).Count}");
            return r;
        }
        static long Size(Env e) => Directory.GetFiles(e.Live).Sum(f => new FileInfo(f).Length);
        Run("first pass, 10000 open incidents", T0);
        var logAfterFirst = Size(e);
        // churn: every incident's last_seen moves (what a busy refresh does); nothing material changed
        e.S.Exec("UPDATE incidents SET last_seen=$l, body=json_set(body,'$.LastSeen',$l)", null, ("$l", Store.Iso(T0.AddMinutes(5))));
        Run("churn, last_seen moved on all 10000", T0.AddMinutes(5));
        Assert.Equal(logAfterFirst, Size(e));   // the churn wrote nothing
        // 1000 incidents escalate
        e.S.Exec("UPDATE incidents SET severity='Critical', body=json_set(body,'$.Severity','Critical') WHERE CAST(substr(id,3) AS INTEGER) % 10 = 0");
        Run("1000 escalations in one pass", T0.AddMinutes(10));
        var lines = e.Entries(T0).Count;
        Assert.InRange(lines, 2, 3 * (LiveLog.MaxPerMinute + 1) + 5);   // 3 minutes of capped output, never 11000 lines
        Assert.True(Size(e) < 400_000, "bounded size: " + Size(e));
        Assert.Contains(e.Kinds(T0), k => k == "suppressed");
    }

    [Fact]
    public async Task Status_since_and_follow_read_the_files_without_writing()
    {
        using var e = new Env();
        var now = DateTime.UtcNow;
        Put(e.S, Inc("I-A"));
        e.Step(now);
        var st = JsonSerializer.SerializeToElement(new ReportExporter(e.Data).LiveStatus(e.S, now));
        Assert.True(st.GetProperty("enabled").GetBoolean());
        Assert.Equal("writing", st.GetProperty("state").GetString());
        Assert.Equal(e.Txt(now), st.GetProperty("path").GetString());
        Assert.Equal(e.Live, st.GetProperty("folder").GetString());
        var ipc = JsonDocument.Parse(IpcApi.Handle(e.S, """{"v":1,"id":1,"method":"livelog.status"}""", default, new ReportExporter(e.Data))).RootElement;
        Assert.True(ipc.GetProperty("ok").GetBoolean());
        Assert.Contains("\"code\":\"unavailable\"", IpcApi.Handle(e.S, """{"v":1,"id":1,"method":"livelog.status"}"""));

        Assert.Single(LiveLog.Since(e.Live, DateTime.Now.AddHours(-1)));
        Assert.Empty(LiveLog.Since(e.Live, DateTime.Now.AddHours(1)));
        var got = new List<string>();
        using var cts = new CancellationTokenSource();
        var follow = Task.Run(() => LiveLog.Follow(e.Live, null, l => { lock (got) got.Add(l); }, cts.Token, TimeSpan.FromMilliseconds(30)));
        Thread.Sleep(200);
        Ledger.Append(e.S, "setting alert_level old=quiet new=balanced expires=-", now);
        e.Step(now.AddSeconds(5));
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (DateTime.UtcNow < deadline) { lock (got) if (got.Count > 0) break; Thread.Sleep(30); }
        cts.Cancel(); await follow.WaitAsync(TimeSpan.FromSeconds(3));
        lock (got) { Assert.Single(got); Assert.Contains("Setting changed: Alert level".Replace("Alert level", "alert level"), got[0]); }
    }
}
