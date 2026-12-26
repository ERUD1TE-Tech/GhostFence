using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using GhostFence.Engine;

namespace GhostFence.Tests;

public class ListenerTests
{
    sealed class Fake(params Listener[] rows) : IListenerSource { public ListenerRead Read() => new(rows); }

    static Listener L(string ip, int port, int pid = 100, string? img = @"C:\app\a.exe", ListenerProtocol p = ListenerProtocol.Tcp) =>
        new(p, IPAddress.Parse(ip), port, pid, img);

    [Theory]
    [InlineData("127.0.0.1", BindScope.Loopback)]
    [InlineData("::1", BindScope.Loopback)]
    [InlineData("0.0.0.0", BindScope.AnyAddress)]
    [InlineData("::", BindScope.AnyAddress)]
    [InlineData("192.168.1.5", BindScope.Specific)]
    [InlineData("fe80::1", BindScope.Specific)]
    [InlineData("::ffff:127.0.0.1", BindScope.Loopback)]
    public void Scope_classifies_bind_address(string ip, BindScope expected) =>
        Assert.Equal(expected, L(ip, 80).Scope);

    [Fact]
    public void Diff_reports_opened_and_closed()
    {
        var keep = L("0.0.0.0", 80);
        var gone = L("127.0.0.1", 9000);
        var fresh = L("::", 443, img: @"C:\app\b.exe");
        var d = Listeners.Diff(new Fake(keep, gone).Read().Rows, new Fake(keep, fresh).Read().Rows);
        Assert.Equal([fresh], d.Opened);
        Assert.Equal([gone], d.Closed);
    }

    [Fact]
    public void Pid_change_for_same_listener_is_no_change()
    {
        var d = Listeners.Diff([L("0.0.0.0", 80, pid: 1)], [L("0.0.0.0", 80, pid: 999)]);
        Assert.Empty(d.Opened); Assert.Empty(d.Closed);
    }

    [Fact]
    public void Same_port_by_different_image_or_protocol_is_a_different_listener()
    {
        var d = Listeners.Diff([L("0.0.0.0", 80)], [L("0.0.0.0", 80, img: @"C:\evil.exe"), L("0.0.0.0", 80, p: ListenerProtocol.Udp)]);
        Assert.Equal(2, d.Opened.Count); Assert.Single(d.Closed);
    }

    [Fact]
    public void Unresolved_owner_is_labelled_not_suspicious_and_diffs_stably()
    {
        var u = L("0.0.0.0", 5, img: null);
        Assert.Equal("unresolved", u.ProcessName);
        Assert.Contains("unresolved", Listeners.Describe(u));
        var d = Listeners.Diff([u], [u with { Pid = 7 }]);
        Assert.Empty(d.Opened); Assert.Empty(d.Closed);
    }

    [Fact]
    public void Identity_is_scope_not_exact_address_and_the_dynamic_port_range_is_one_bucket()
    {
        Assert.Equal(L("0.0.0.0", 80).Key, L("::", 80).Key);                       // IPv4 and IPv6 any-address are one listener
        Assert.NotEqual(L("127.0.0.1", 80).Key, L("0.0.0.0", 80).Key);              // a different reach is a different listener
        Assert.Equal(L("0.0.0.0", 50000).Key, L("0.0.0.0", 61000).Key);             // the OS picks these; a program's port there changes every run
        Assert.NotEqual(L("0.0.0.0", 49151).Key, L("0.0.0.0", 49152).Key);
    }

    [Fact]
    public void A_shared_host_shows_the_services_it_runs_here()
    {
        var l = L("0.0.0.0", 53, img: @"C:\Windows\System32\svchost.exe") with { Services = ["Dnscache"] };
        Assert.Equal("svchost.exe (Dnscache)", l.Owner);
        Assert.Contains("svchost.exe (Dnscache)", Listeners.Describe(l));
        Assert.Equal("svchost.exe (A, B, C +2)", (l with { Services = ["A", "B", "C", "D", "E"] }).Owner);
        Assert.Equal("svchost.exe", (l with { Services = null }).Owner);
    }

    [Fact]
    public void Real_machine_read_returns_rows_with_valid_ports()
    {
        var read = new NativeListenerSource().Read();
        Assert.All(read.Rows, r => Assert.InRange(r.Port, 1, 65535));
        Assert.Equal(0, read.FailedTables);
    }

    [Fact]
    public void The_service_control_manager_names_the_services_each_process_hosts()
    {
        var map = NativeListenerSource.ServicesByPid();
        Assert.NotEmpty(map);
        Assert.All(map, kv => { Assert.NotEqual(0u, kv.Key); Assert.NotEmpty(kv.Value); });
    }

    [Fact]
    public void A_real_loopback_socket_is_seen_with_this_process_as_its_owner()
    {
        var sock = new TcpListener(IPAddress.Loopback, 0);
        sock.Start();
        try
        {
            var port = ((IPEndPoint)sock.LocalEndpoint).Port;
            var mine = new NativeListenerSource().Read().Rows.Single(r => r.Port == port && r.Protocol == ListenerProtocol.Tcp);
            Assert.Equal(Environment.ProcessId, mine.Pid);
            Assert.Equal(BindScope.Loopback, mine.Scope);
            Assert.Equal(Process.GetCurrentProcess().MainModule!.FileName, mine.ImagePath, ignoreCase: true);
        }
        finally { sock.Stop(); }
    }

    [Fact]
    public void A_process_that_started_after_the_table_was_read_is_not_the_owner_so_a_reused_pid_is_not_misattributed()
    {
        using var me = Process.GetCurrentProcess();
        var started = me.StartTime.ToFileTimeUtc();
        Assert.NotNull(NativeListenerSource.ImagePath(me.Id, DateTime.UtcNow.ToFileTimeUtc()));   // started before the read: this is its owner
        Assert.Null(NativeListenerSource.ImagePath(me.Id, started - 10_000_000));                  // "started" after the read: a different process with a recycled PID
        Assert.Equal("System", NativeListenerSource.ImagePath(4, 0));                              // the kernel has no start to compare
    }
}

/// <summary>The listening-ports sensor through the real pipeline, baseline, scoring and evidence sheet, with a fake listener source (no sockets).</summary>
public sealed class ListenerSensorTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);
    private int _tick;
    private DateTime Now => T0.AddSeconds(30 * _tick++);

    private sealed class Src : IListenerSource
    {
        public ListenerRead Next = new([]);
        public int Reads;
        public ListenerRead Read() { Reads++; return Next; }
    }

    private readonly TempStore _t = new();
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "gf-ports-" + Guid.NewGuid().ToString("N"));
    private readonly Src _src = new();
    private readonly Pipeline _p;
    private readonly string _unsigned, _system = Path.Combine(Environment.SystemDirectory, "svchost.exe");
    private Store S => _t.Store;

    public ListenerSensorTests()
    {
        Directory.CreateDirectory(_dir);
        _unsigned = Path.Combine(_dir, "srv.exe");
        File.WriteAllBytes(_unsigned, [1, 2, 3, 4, 5, 6, 7, 8]);   // not a signed program
        _p = new Pipeline(S, new Dictionary<Area, ISensor> { [Area.Listener] = new ListenerSensor(new FileInspector(S), _src) });
    }

    public void Dispose()
    {
        _t.Dispose();
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private static Listener L(string ip, int port, string? img, int pid = 100, ListenerProtocol p = ListenerProtocol.Tcp) => new(p, IPAddress.Parse(ip), port, pid, img);

    private List<Finding> Poll(params Listener[] rows) { _src.Next = new(rows); return _p.Cycle(Area.Listener, Now); }

    private List<Incident> Alerts() => _p.Refresh(Now);

    private long Count(string table) => (long)S.Scalar($"SELECT COUNT(*) FROM {table}")!;

    /// <summary>The state every later test starts from: a seeded sensor holding two ordinary listeners.</summary>
    private void Seed()
    {
        Assert.Empty(Poll(L("0.0.0.0", 135, _system), L("127.0.0.1", 5000, _system)));
        Assert.True(ListenerSeed.Seeded(S));
    }

    [Fact]
    public void The_first_complete_read_is_a_silent_baseline_with_one_ledger_line_and_no_incident_finding_or_alert()
    {
        // an install that already has other sensors' baselines: only the listener sensor seeds
        _p.Cycle(Area.None, Now);
        S.Exec("INSERT INTO baseline_state(key,category,baselined_at,fingerprint,fp_version) VALUES ('svc:x','Service','t','f',2)");
        var rows = new[] { L("0.0.0.0", 135, _system), L("127.0.0.1", 5000, _system), L("0.0.0.0", 9000, _unsigned), L("::", 9000, _unsigned) };   // the last two are one listener
        Assert.Empty(Poll(rows));
        Assert.Empty(Alerts());
        Assert.Equal(0, Count("findings")); Assert.Equal(0, Count("incidents"));
        Assert.Contains(S.Rows("SELECT payload FROM audit_ledger").Select(r => (string)r[0]!), p => p == "listening ports baseline: 3 listeners");
        Assert.Equal(3, (long)S.Scalar("SELECT COUNT(*) FROM baseline_state WHERE category='Listener'")!);
        Assert.Equal(1, (long)S.Scalar("SELECT COUNT(*) FROM baseline_state WHERE category='Service'")!);   // the others are untouched
        Assert.Empty(Poll(rows));                                                                              // and it stays quiet
        Assert.Single(S.Rows("SELECT 1 FROM audit_ledger WHERE payload LIKE 'listening ports baseline:%'"));   // seeded once
    }

    [Fact]
    public void A_failed_partial_or_empty_first_read_does_not_seed_and_is_not_read_as_everything_gone()
    {
        _src.Next = new([L("0.0.0.0", 135, _system)], FailedTables: 2);
        Assert.Empty(_p.Cycle(Area.Listener, Now));
        Assert.False(ListenerSeed.Seeded(S));
        Assert.Equal("error", (string)S.Scalar("SELECT status FROM sensor_health WHERE name='sensor:listeners'")!);
        _src.Next = new([]);
        Assert.Empty(_p.Cycle(Area.Listener, Now));
        Assert.False(ListenerSeed.Seeded(S));
        Assert.Equal(0, Count("findings")); Assert.Equal(0, (long)S.Scalar("SELECT COUNT(*) FROM baseline_state WHERE category='Listener'")!);
        Assert.Empty(Poll(L("0.0.0.0", 135, _system)));                                                       // the first whole read seeds, still silently
        Assert.True(ListenerSeed.Seeded(S));
        Assert.Equal(0, Count("findings"));
    }

    [Fact]
    public void A_partial_read_later_does_not_resolve_findings_or_report_listeners_as_gone()
    {
        Seed();
        var bad = L("0.0.0.0", 9000, _unsigned);
        Assert.Single(Poll(bad));
        _src.Next = new([], FailedTables: 4);
        _p.Cycle(Area.Listener, Now);
        Assert.Equal("open", (string)S.Scalar("SELECT status FROM findings WHERE category='Listener'")!);
        Assert.Equal(0, (long)S.Scalar("SELECT COUNT(*) FROM findings WHERE class='Removed'")!);
    }

    [Fact]
    public void A_new_network_listener_by_an_unsigned_program_in_a_user_folder_is_an_alert_but_not_critical_on_its_own()
    {
        Seed();
        var f = Assert.Single(Poll(L("0.0.0.0", 135, _system), L("127.0.0.1", 5000, _system), L("0.0.0.0", 9000, _unsigned)));
        Assert.True(f.Notable);
        Assert.Contains("listens_on_network", f.Reasons);
        Assert.Contains("user_writable_path", f.Reasons);
        var alert = Assert.Single(Alerts());
        Assert.Equal("High", alert.Severity);                                   // never Critical without corroboration (critical_needs_weight)
        Assert.InRange(alert.Risk, 60, 84.9);
        Assert.Equal("A program started waiting for connections", alert.Title);
        Assert.Contains("listens_on_network", alert.Factors);
        Assert.Contains("inspect_listener", alert.Actions);
    }

    [Fact]
    public void A_new_loopback_listener_by_an_unsigned_program_is_recorded_below_the_alert_line()
    {
        Seed();
        Assert.Single(Poll(L("0.0.0.0", 135, _system), L("127.0.0.1", 5000, _system), L("127.0.0.1", 9000, _unsigned)));
        Assert.Empty(Alerts());                                                 // Medium at most: kept and listed, nothing interrupts
        Assert.DoesNotContain(Incidents.List(S), i => Model.Rank(i.Severity) >= 3);
    }

    [Fact]
    public void New_listeners_by_a_signed_binary_are_quiet_whether_loopback_or_any_address_and_a_microsoft_system_binary_too()
    {
        using var fi = new TempStore();
        Assert.Equal(SigStatus.Valid, new FileInspector(fi.Store).Inspect(_system)?.Status);
        Seed();
        Poll(L("0.0.0.0", 135, _system), L("127.0.0.1", 5000, _system), L("127.0.0.1", 5001, _system), L("0.0.0.0", 5002, _system), L("::", 5003, _system), L("192.168.1.5", 5004, _system));
        Assert.Empty(Alerts());
        Assert.Equal(0, Count("incidents"));
    }

    [Fact]
    public void A_listener_that_disappears_is_a_state_change_with_no_alert_and_its_own_finding_resolves()
    {
        Seed();
        Assert.Single(Poll(L("0.0.0.0", 135, _system), L("127.0.0.1", 5000, _system), L("0.0.0.0", 9000, _unsigned)));
        Assert.Single(Alerts());
        Assert.Empty(Poll(L("0.0.0.0", 135, _system)));                          // the new one and a baselined one are both gone
        Assert.Empty(Alerts());
        Assert.Equal("resolved", (string)S.Scalar("SELECT status FROM findings WHERE category='Listener'")!);
        Assert.Equal(0, (long)S.Scalar("SELECT COUNT(*) FROM findings WHERE class='Removed'")!);
        Assert.Equal(1, Count("findings"));
    }

    [Fact]
    public void A_restart_with_a_new_pid_is_not_a_new_listener_and_the_same_scope_on_ipv6_is_the_same_listener()
    {
        Seed();
        Assert.Empty(Poll(L("0.0.0.0", 135, _system, pid: 4242), L("::1", 5000, _system, pid: 4242)));
        Assert.Equal(0, Count("findings"));
    }

    [Fact]
    public void An_owner_that_cannot_be_seen_is_a_counted_gap_never_a_finding_and_never_scored()
    {
        _src.Next = new([L("0.0.0.0", 135, _system), L("0.0.0.0", 7000, null), L("127.0.0.1", 7001, null)]);
        _p.Cycle(Area.Listener, Now);
        var c = Findings.Coverage(S, Now).Single(x => x.Sensor == "sensor:listeners");
        Assert.Equal("ok", c.State);
        Assert.Equal(1, c.Items);
        Assert.Equal(2, c.Uninspected);
        Assert.Contains("owner not visible for 2", (string)S.Scalar("SELECT detail FROM sensor_health WHERE name='sensor:listeners'")!);
        Assert.Equal(1, (long)S.Scalar("SELECT COUNT(*) FROM baseline_state WHERE category='Listener'")!);   // they are not entities at all
        Assert.Empty(Poll(L("0.0.0.0", 135, _system), L("0.0.0.0", 7002, null), L("0.0.0.0", 7003, null), L("::", 7004, null)));
        Assert.Empty(Alerts());
        Assert.Equal(0, Count("findings")); Assert.Equal(0, Count("incidents"));
        Assert.Equal(3, Findings.Coverage(S, Now).Single(x => x.Sensor == "sensor:listeners").Uninspected);
    }

    [Fact]
    public void A_svchost_owner_is_recorded_with_its_service_names_on_the_evidence_sheet()
    {
        Seed();
        var host = Path.Combine(_dir, "svchost.exe");
        File.WriteAllBytes(host, [9, 9, 9]);
        Poll(L("0.0.0.0", 135, _system), L("127.0.0.1", 5000, _system), L("192.168.1.5", 8443, host) with { Services = ["Dnscache", "NlaSvc"] });
        var inc = Assert.Single(Alerts());
        var item = Assert.Single(EvidenceSheet.Build(S, inc).Items);
        Assert.Equal(host, item.Path);
        Assert.Equal("svchost.exe (Dnscache, NlaSvc)", item.Rows.Single(r => r.Label == "Program").Value);
    }

    [Fact]
    public void The_evidence_sheet_names_the_owner_path_signature_address_port_protocol_scope_and_what_to_check()
    {
        Seed();
        Poll(L("0.0.0.0", 135, _system), L("127.0.0.1", 5000, _system), L("0.0.0.0", 9000, _unsigned));
        var sheet = EvidenceSheet.Build(S, Assert.Single(Alerts()));
        var item = Assert.Single(sheet.Items);
        Assert.Equal(_unsigned, item.Path);                                                                  // the full owner path
        string Row(string label) => item.Rows.Single(r => r.Label == label).Value;
        Assert.Equal("TCP 0.0.0.0:9000", Row("Listening on"));
        Assert.Equal("Any network this PC is on", Row("Reaches"));
        Assert.Contains(item.Rows, r => r.Label == "Signature");
        Assert.Contains(sheet.Checks, c => c.Contains("expect this program to wait for connections"));
        Assert.InRange(sheet.Checks.Count, 2, EvidenceSheet.MaxChecks);
        Assert.Contains(sheet.Drivers, d => d.Contains("accept connections from other computers"));
    }

    [Fact]
    public void A_listener_incident_reaches_the_live_log_and_the_report_with_the_user_name_redacted()
    {
        Seed();
        Poll(L("0.0.0.0", 135, _system), L("127.0.0.1", 5000, _system), L("0.0.0.0", 9000, _unsigned));
        Alerts();
        var me = Environment.UserName;

        var report = FindingsReport.Build(S, Now, new ReportOptions(7));
        var text = string.Join("\n", report.Files.Select(f => System.Text.Encoding.UTF8.GetString(f.Bytes)));
        Assert.Contains("A program started waiting for connections", text);
        Assert.Contains("srv.exe", text);
        if (me.Length >= 3) Assert.DoesNotContain(me, text, StringComparison.OrdinalIgnoreCase);

        var data = Path.Combine(Path.GetTempPath(), "gf-live-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(data);
        try
        {
            var db = S.Conn.DataSource;
            var log = new LiveLog(data, db);
            log.Step(S, Now, true);
            var line = File.ReadAllLines(LiveLog.DayFile(data, Now, "jsonl")).Select(l => JsonDocument.Parse(l).RootElement)
                .Single(e => e.GetProperty("kind").GetString() == "incident_opened");
            Assert.Contains("srv.exe", line.GetProperty("where")[0].GetString());
            Assert.Equal("High", line.GetProperty("severity").GetString());
            if (me.Length >= 3) Assert.DoesNotContain(me, File.ReadAllText(LiveLog.DayFile(data, Now, "jsonl")), StringComparison.OrdinalIgnoreCase);
        }
        finally { try { Directory.Delete(data, true); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { } }
    }

    [Fact]
    public void Switched_off_means_the_sensor_is_not_read_existing_findings_stay_and_coverage_says_so()
    {
        Seed();
        Poll(L("0.0.0.0", 135, _system), L("127.0.0.1", 5000, _system), L("0.0.0.0", 9000, _unsigned));
        var reads = _src.Reads;
        Settings.Set(S, new SettingsRequest(new Dictionary<string, string> { [Settings.ListeningPorts] = "off" }, new Dictionary<string, string>()), Now);
        var off = Settings.Read(S, Now);
        Assert.Equal(Area.Process | Area.Service | Area.Task | Area.Autorun, Settings.Active(off, Area.All));   // what the Host runs: no Listener bit
        Assert.Equal(Area.None, Settings.Active(off, Area.Listener));
        _p.Cycle(Settings.Active(off, Area.All), Now);
        Assert.Equal(reads, _src.Reads);                                                                         // not read at all
        Assert.Equal("open", (string)S.Scalar("SELECT status FROM findings WHERE category='Listener'")!);       // what was found stays recorded
        var c = Findings.Coverage(S, Now).Single(x => x.Sensor == "sensor:listeners");
        Assert.Equal("off", c.State);
        Settings.Set(S, new SettingsRequest(new Dictionary<string, string> { [Settings.ListeningPorts] = "on" }, new Dictionary<string, string>()), Now);
        Assert.Equal(Area.All, Settings.Active(Settings.Read(S, Now), Area.All));
        Assert.Equal("ok", Findings.Coverage(S, Now).Single(x => x.Sensor == "sensor:listeners").State);
    }

    [Fact]
    public void A_re_baseline_without_the_listener_sensor_clears_the_marker_so_the_next_read_seeds_silently_instead_of_flooding()
    {
        Seed();
        Baseline.Take(S, Inventory.Run([], Now));                                                                // a full baseline that did not include the sensor
        Assert.False(ListenerSeed.Seeded(S));
        Assert.Empty(Poll(L("0.0.0.0", 135, _system), L("0.0.0.0", 9000, _unsigned)));
        Assert.True(ListenerSeed.Seeded(S));
        Assert.Equal(0, Count("findings"));
        Baseline.Take(S, Inventory.Run([new ListenerSensor(new FileInspector(S), _src)], Now));                   // one that did: seeded by the baseline itself
        Assert.True(ListenerSeed.Seeded(S));
        Assert.Empty(Poll(L("0.0.0.0", 135, _system), L("0.0.0.0", 9000, _unsigned)));
        Assert.Equal(0, Count("findings"));
    }

    [Fact]
    public void One_scan_is_bounded_and_the_rest_is_counted_as_not_looked_at()
    {
        var many = Enumerable.Range(1, ListenerSensor.MaxEntities + 76).Select(i => L("0.0.0.0", i, _unsigned)).ToArray();
        _src.Next = new(many);
        var rep = new SensorReport();
        var seen = new ListenerSensor(new FileInspector(S), _src).Collect(Now, rep).Count();
        Assert.Equal(ListenerSensor.MaxEntities, seen);
        Assert.Equal(76, rep.Hidden);
        Assert.False(rep.Complete);                                                                              // partial: it never seeds, nothing is called gone
    }

    [Fact]
    public void Reading_runs_at_below_normal_priority_and_puts_it_back()
    {
        ThreadPriority? during = null;
        var spy = new Spy(() => during = Thread.CurrentThread.Priority);
        var before = Thread.CurrentThread.Priority;
        _ = new ListenerSensor(new FileInspector(S), spy).Collect(Now, new SensorReport()).ToList();
        Assert.Equal(ThreadPriority.BelowNormal, during);
        Assert.Equal(before, Thread.CurrentThread.Priority);
    }

    private sealed class Spy(Action seen) : IListenerSource { public ListenerRead Read() { seen(); return new([L("0.0.0.0", 1, @"C:\x.exe")]); } }
}
