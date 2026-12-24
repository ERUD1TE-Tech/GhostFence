using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Security.AccessControl;
using System.Security.Principal;
using GhostFence.Engine;
using Microsoft.Win32;

namespace GhostFence.Tests;

file sealed class FakeSensor(Category[] covers, Func<List<Observation>> produce, bool complete = true) : ISensor
{
    public string Name => "fake-" + covers[0];
    public Category[] Covers => covers;
    public IEnumerable<Observation> Collect(DateTime nowUtc, SensorReport report)
    {
        if (!complete) report.Hidden = 1;
        return produce();
    }
}

public class HintBusTests
{
    [Fact]
    public async Task Hints_coalesce_into_one_batch_after_the_quiet_period()
    {
        var bus = new HintBus();
        for (var i = 0; i < 1000; i++) bus.Raise(i % 2 == 0 ? Area.Service : Area.Task);
        var b = await bus.NextAsync(TimeSpan.FromMilliseconds(30), TimeSpan.FromSeconds(30), CancellationToken.None);
        Assert.Equal(Area.Service | Area.Task, b.Areas);
        // nothing left over: the next wait must time out into a heartbeat, not return stale hints
        var next = await bus.NextAsync(TimeSpan.FromMilliseconds(10), TimeSpan.FromMilliseconds(80), CancellationToken.None);
        Assert.Equal(Area.All, next.Areas);
    }

    [Fact]
    public async Task Heartbeat_forces_a_full_rescan_when_nothing_happens()
    {
        var b = await new HintBus().NextAsync(TimeSpan.FromMilliseconds(10), TimeSpan.FromMilliseconds(50), CancellationToken.None);
        Assert.Equal(Area.All, b.Areas);
    }

    [Fact]
    public async Task Concurrent_producers_never_lose_an_area_and_events_are_capped()
    {
        var bus = new HintBus();
        var obs = new Observation("s", Category.Event, "a", "event:s:1", DateTime.UtcNow);
        await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
        {
            for (var i = 0; i < 1000; i++) bus.Enqueue(new EventItem(obs, Area.Autorun, null));
        })));
        var b = await bus.NextAsync(TimeSpan.FromMilliseconds(10), TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.Equal(Area.Autorun, b.Areas);
        Assert.Equal(5000, b.Events.Count);
        Assert.Equal(3000, bus.DroppedEvents);
    }

    [Fact]
    public async Task Health_reports_ride_the_same_batch()
    {
        var bus = new HintBus();
        bus.Report("registry:x", "unavailable", "denied");
        var b = await bus.NextAsync(TimeSpan.FromMilliseconds(10), TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.Equal(("registry:x", "unavailable", "denied"), Assert.Single(b.Health));
    }

    [Fact]
    public async Task Cancellation_stops_the_wait()
    {
        using var cts = new CancellationTokenSource(50);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            new HintBus().NextAsync(TimeSpan.FromMilliseconds(10), TimeSpan.FromMinutes(5), cts.Token));
    }
}

public class FindingsTests
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);
    private static readonly HashSet<Category> Svc = [Category.Service];

    private static Observation Svc1(string hash = "h1") =>
        new("service", Category.Service, "seen", "svc:evil", T0)
        { ExecutablePath = @"C:\Users\bob\evil.exe", Hash = hash, SignatureStatus = "Unsigned" };

    private static Finding F(Observation o) => Baseline.Classify(o);

    [Fact]
    public void Same_state_alerts_once_not_every_cycle()
    {
        using var t = new TempStore();
        Assert.Single(Findings.Reconcile(t.Store, [F(Svc1())], Svc, T0));
        Assert.Empty(Findings.Reconcile(t.Store, [F(Svc1())], Svc, T0.AddMinutes(1)));
        Assert.Empty(Findings.Reconcile(t.Store, [F(Svc1())], Svc, T0.AddMinutes(2)));
    }

    [Fact]
    public void A_changed_fingerprint_re_alerts()
    {
        using var t = new TempStore();
        Findings.Reconcile(t.Store, [F(Svc1("h1"))], Svc, T0);
        Assert.Single(Findings.Reconcile(t.Store, [F(Svc1("h2"))], Svc, T0.AddMinutes(1)));
    }

    [Fact]
    public void Finding_resolves_when_cause_disappears_and_re_alerts_if_it_returns()
    {
        using var t = new TempStore();
        Findings.Reconcile(t.Store, [F(Svc1())], Svc, T0);
        Findings.Reconcile(t.Store, [], Svc, T0.AddMinutes(1));
        Assert.Equal("resolved", t.Store.Scalar("SELECT status FROM findings WHERE key='svc:evil'"));
        Assert.Single(Findings.Reconcile(t.Store, [F(Svc1())], Svc, T0.AddMinutes(2)));
    }

    [Fact]
    public void Incomplete_sensor_never_resolves_a_finding()
    {
        using var t = new TempStore();
        Findings.Reconcile(t.Store, [F(Svc1())], Svc, T0);
        Findings.Reconcile(t.Store, [], [], T0.AddMinutes(1)); // sensor could not read everything
        Assert.Equal("open", t.Store.Scalar("SELECT status FROM findings WHERE key='svc:evil'"));
    }

    [Fact]
    public void Uninspected_files_do_not_make_absence_untrustworthy_but_hidden_items_do()
    {
        var onlyUninspected = new SensorReport { Uninspected = 5 };
        var hidden = new SensorReport { Hidden = 1 };
        Assert.True(onlyUninspected.Complete);
        Assert.False(hidden.Complete);
    }

    [Fact]
    public void Executable_findings_stay_open_when_the_process_exits_and_never_re_alert()
    {
        using var t = new TempStore();
        var exe = Baseline.Classify(new Observation("p", Category.Executable, "seen", "exe:c:\\users\\bob\\x.exe", T0)
        { ExecutablePath = @"C:\Users\bob\x.exe", Hash = "h", SignatureStatus = "Unsigned" });
        var complete = new HashSet<Category> { Category.Executable };
        Assert.Single(Findings.Reconcile(t.Store, [exe], complete, T0));
        Findings.Reconcile(t.Store, [], complete, T0.AddMinutes(1));          // process exited
        Assert.Equal("open", t.Store.Scalar("SELECT status FROM findings"));
        Assert.Empty(Findings.Reconcile(t.Store, [exe], complete, T0.AddMinutes(2))); // launched again: same state, silent
    }

    [Fact]
    public void Non_notable_findings_are_stored_but_not_raised()
    {
        using var t = new TempStore();
        var quiet = F(new Observation("p", Category.Executable, "seen", "exe:c:\\program files\\a.exe", T0)
        { ExecutablePath = @"C:\Program Files\a.exe", Hash = "h", SignatureStatus = "Valid", Signer = "Acme" });
        Assert.Empty(Findings.Reconcile(t.Store, [quiet], [Category.Executable], T0));
        Assert.Equal(1L, t.Store.Scalar("SELECT COUNT(*) FROM findings"));
    }
}

public class PipelineTests
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);

    private static Observation Svc(string name, string cmd = "svc") =>
        new("service", Category.Service, "seen", "svc:" + name, T0)
        { ExecutablePath = @"C:\Program Files\App\a.exe", Hash = "h", SignatureStatus = "Valid", Signer = "Acme", CommandLine = cmd };

    [Fact]
    public void Hinted_area_is_rescanned_and_a_change_is_alerted_exactly_once_with_ledger_evidence()
    {
        using var t = new TempStore();
        var live = new List<Observation> { Svc("a") };
        var sensors = new Dictionary<Area, ISensor> { [Area.Service] = new FakeSensor([Category.Service], () => live) };
        Baseline.Take(t.Store, Inventory.Run(sensors.Values, T0));
        var p = new Pipeline(t.Store, sensors);

        Assert.Empty(p.Cycle(Area.Service, T0.AddMinutes(1)));
        live.Add(Svc("b"));
        var raised = Assert.Single(p.Cycle(Area.Service, T0.AddMinutes(2)));
        Assert.Equal("svc:b", raised.Key);
        Assert.Empty(p.Cycle(Area.Service, T0.AddMinutes(3)));      // unchanged state: silent
        Assert.Equal(2L, t.Store.Scalar("SELECT COUNT(*) FROM audit_ledger")); // baseline + 1 finding
        Assert.Null(Ledger.Verify(t.Store));
        Assert.Equal("ok", t.Store.Scalar("SELECT status FROM sensor_health WHERE name='sensor:fake-Service'"));
    }

    [Fact]
    public void Unhinted_areas_are_not_scanned()
    {
        using var t = new TempStore();
        var calls = 0;
        var sensors = new Dictionary<Area, ISensor>
        {
            [Area.Service] = new FakeSensor([Category.Service], () => { calls++; return []; }),
            [Area.Task] = new FakeSensor([Category.ScheduledTask], () => { calls += 100; return []; }),
        };
        new Pipeline(t.Store, sensors).Cycle(Area.Service, T0);
        Assert.Equal(1, calls);
    }

    [Fact]
    public void Partial_sensor_is_health_partial_and_removal_is_not_claimed()
    {
        using var t = new TempStore();
        var live = new List<Observation> { Svc("a") };
        var sensors = new Dictionary<Area, ISensor> { [Area.Service] = new FakeSensor([Category.Service], () => live, complete: false) };
        Baseline.Take(t.Store, Inventory.Run(sensors.Values, T0));
        live.Clear();
        var p = new Pipeline(t.Store, sensors);
        Assert.Empty(p.Cycle(Area.Service, T0.AddMinutes(1)));
        Assert.Equal("partial", t.Store.Scalar("SELECT status FROM sensor_health WHERE name='sensor:fake-Service'"));
    }

    private const string Xml7045 = """
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System><Provider Name="Service Control Manager"/><EventID Qualifiers="16384">7045</EventID>
            <TimeCreated SystemTime="2026-12-20T10:15:30.123456700Z"/><EventRecordID>42</EventRecordID>
            <Channel>System</Channel><Security UserID="S-1-5-21-1-2-3-1001"/></System>
          <EventData><Data Name="ServiceName">Updater</Data>
            <Data Name="ImagePath">C:\Users\bob\AppData\Local\Temp\upd.exe -k</Data>
            <Data Name="ServiceType">user mode service</Data><Data Name="StartType">auto start</Data>
            <Data Name="AccountName">LocalSystem</Data></EventData>
        </Event>
        """;

    private const string Xml1102 = """
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System><EventID>1102</EventID><TimeCreated SystemTime="2026-12-20T11:00:00.000Z"/>
            <EventRecordID>7</EventRecordID><Channel>Security</Channel></System>
          <UserData><LogFileCleared xmlns="http://schemas.microsoft.com/win/2004/08/events/eventlog"><SubjectUserName>bob</SubjectUserName></LogFileCleared></UserData>
        </Event>
        """;

    [Fact]
    public void Service_install_event_becomes_evidence_plus_a_service_hint_not_a_finding()
    {
        var e = EventMap.Parse(Xml7045)!;
        Assert.Equal(Area.Service, e.Hint);
        Assert.Null(e.Finding);
        Assert.Equal("service_installed", e.Obs.Action);
        Assert.Equal("event:system:42", e.Obs.EntityKey);
        Assert.Equal("LocalSystem", e.Obs.User);
        Assert.Equal(new DateTime(2026, 12, 20, 10, 15, 30, DateTimeKind.Utc).AddTicks(1234567), e.Obs.TimestampUtc);
        Assert.Contains("upd.exe", e.Obs.CommandLine);
        Assert.Contains("ServiceName", e.Obs.RawPayload);
    }

    [Fact]
    public void Log_cleared_is_a_notable_tamper_finding()
    {
        var e = EventMap.Parse(Xml1102)!;
        Assert.Equal(FindingClass.Tamper, e.Finding!.Class);
        Assert.True(e.Finding.Notable);
    }

    [Fact]
    public void Unknown_events_are_ignored()
    {
        Assert.Null(EventMap.Parse(Xml7045.Replace(">7045<", ">1<")));
    }

    [Fact]
    public void Ingest_dedupes_replayed_events_alerts_once_and_advances_the_cursor()
    {
        using var t = new TempStore();
        var p = new Pipeline(t.Store, new Dictionary<Area, ISensor>());
        var item = EventMap.Parse(Xml1102)!;
        Assert.NotNull(p.Ingest(item, T0));
        Assert.Null(p.Ingest(item, T0));   // catch-up replay of the same record
        Assert.Equal(1L, t.Store.Scalar("SELECT COUNT(*) FROM observations"));
        Assert.Equal(1L, t.Store.Scalar("SELECT COUNT(*) FROM audit_ledger"));
        Assert.Equal(Store.Iso(item.Obs.TimestampUtc), t.Store.Scalar("SELECT last_time FROM event_bookmark WHERE channel='Security'"));
        Assert.Equal("open", t.Store.Scalar("SELECT status FROM findings"));
    }

    [Fact]
    public void Cursor_first_run_starts_at_now_then_returns_history_bound()
    {
        using var t = new TempStore();
        var p = new Pipeline(t.Store, new Dictionary<Area, ISensor>());
        Assert.Null(p.LastSeen("System", T0));
        Assert.Equal(T0, p.LastSeen("System", T0.AddHours(5)));
    }

    [Fact]
    public void Queries_group_ids_and_keep_data_filters_narrow()
    {
        var logon = EventMap.Defs.Where(d => d.Id == 4624).ToArray();
        Assert.Equal("*[System[(EventID=4624)] and EventData[Data[@Name='LogonType']='3' or Data[@Name='LogonType']='7' or Data[@Name='LogonType']='10']]", EventMap.Query(logon, null));
        var sys = EventMap.Defs.Where(d => d.Channel == "System").ToArray();
        Assert.Contains("EventID=7045 or EventID=7040 or EventID=104", EventMap.Query(sys, null));
        Assert.Contains("TimeCreated[@SystemTime>='2026-12-20T10:00:00.000Z']", EventMap.Query(sys, T0));
    }
}

public class LiveWatcherTests
{
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(8);

    [Fact]
    public void Every_event_query_is_valid_XPath_for_the_real_log_service()
    {
        // Security and Sysmon need elevation here: access denied is fine, a bad query is not.
        foreach (var (channel, defs) in EventMap.Groups())
        {
            try
            {
                using var r = new EventLogReader(new EventLogQuery(channel, PathType.LogName,
                    EventMap.Query(defs, DateTime.UtcNow.AddDays(-30))));
                r.ReadEvent()?.Dispose(); // must not throw; empty is fine
            }
            catch (Exception e) when (e is UnauthorizedAccessException or EventLogNotFoundException) { }   // a log this PC does not have is fine
        }
    }

    [Fact]
    public async Task Event_health_never_claims_a_channel_it_cannot_read()
    {
        var bus = new HintBus();
        using (var src = new EventLogSource(bus)) src.Start();
        var health = (await bus.NextAsync(TimeSpan.FromMilliseconds(10), TimeSpan.FromSeconds(5), CancellationToken.None)).Health;
        foreach (var (channel, defs) in EventMap.Groups())
        {
            var canRead = true;
            try { using var r = new EventLogReader(new EventLogQuery(channel, PathType.LogName, EventMap.Query(defs, null))); r.ReadEvent()?.Dispose(); }
            catch (Exception e) when (e is UnauthorizedAccessException or EventLogException) { canRead = false; }
            var status = health.Last(h => h.Name == "events:" + channel).Status;
            Assert.Equal(canRead && WinLog.State(channel) == "on" ? "ok" : "unavailable", status);   // a switched-off log is reported, not claimed
        }
    }

    [Fact]
    public void Registry_change_raises_a_hint_without_polling()
    {
        var sub = $@"Software\GhostFenceTest\{Guid.NewGuid():N}";
        using var key = Registry.CurrentUser.CreateSubKey(sub);
        var got = new ManualResetEventSlim();
        Area seen = Area.None;
        using var w = new RegistryWatcher([(Registry.CurrentUser, sub, false, Area.Autorun)],
            a => { seen = a; got.Set(); }, (_, _, _) => { });
        try
        {
            Thread.Sleep(300);
            key.SetValue("probe", "1");
            Assert.True(got.Wait(Wait), "no registry hint");
            Assert.Equal(Area.Autorun, seen);
            got.Reset();
            key.SetValue("probe", "2");     // watcher must re-arm after firing
            Assert.True(got.Wait(Wait), "watcher did not re-arm");
        }
        finally { Registry.CurrentUser.DeleteSubKeyTree(@"Software\GhostFenceTest", false); }
    }

    [Fact]
    public void Missing_registry_key_is_health_not_a_crash()
    {
        var status = new List<string>();
        using var w = new RegistryWatcher([(Registry.CurrentUser, @"Software\GhostFenceTest\nope-" + Guid.NewGuid(), false, Area.Autorun)],
            _ => { }, (n, s, _) => status.Add(s));
        Thread.Sleep(300);
        Assert.Contains("unavailable", status);
    }

    [Fact]
    public void Directory_change_raises_a_hint()
    {
        var dir = Directory.CreateTempSubdirectory("gf-dw").FullName;
        var got = new ManualResetEventSlim();
        using var w = new DirectoryWatcher(dir, false, Area.Task, _ => got.Set(), (_, _, _) => { });
        try
        {
            File.WriteAllText(Path.Combine(dir, "t"), "x");
            Assert.True(got.Wait(Wait), "no directory hint");
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void New_process_is_detected_by_the_pid_poller()
    {
        var got = new ManualResetEventSlim();
        using var poller = new ProcessPoller(TimeSpan.FromMilliseconds(200), a => { if (a == Area.Process) got.Set(); });
        using var p = Process.Start(new ProcessStartInfo("ping", "-n 4 127.0.0.1") { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true })!;
        Assert.True(got.Wait(Wait), "new process not detected");
        p.WaitForExit();
    }
}

public class DataDirTests
{
    [Fact]
    public void Secure_leaves_only_system_and_administrators()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"gf-acl-{Guid.NewGuid():N}");
        try
        {
            DataDir.Secure(dir);
            var rules = new DirectoryInfo(dir).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier))
                .Cast<FileSystemAccessRule>().Select(r => ((SecurityIdentifier)r.IdentityReference).Value).Order().ToList();
            Assert.Equal(["S-1-5-18", "S-1-5-32-544"], rules);
            Assert.True(new DirectoryInfo(dir).GetAccessControl().AreAccessRulesProtected);
        }
        finally
        {
            // We just locked ourselves out by design; the owner can always rewrite the ACL to clean up.
            var di = new DirectoryInfo(dir);
            var sec = di.GetAccessControl();
            sec.SetAccessRuleProtection(false, false);
            sec.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            di.SetAccessControl(sec);
            Directory.Delete(dir, true);
        }
    }
}
