using GhostFence.Engine;

namespace GhostFence.Tests;

/// <summary>
/// Nuisance negatives (benign near-misses that must NOT fire) and the one new rule's end-to-end proof. See docs/rnd/COVERAGE_MATRIX.md.
/// </summary>
public sealed class CoverageMatrixTests
{
    private static readonly Model M = Model.Default;
    private static readonly DateTime T0 = new(2026, 12, 22, 12, 0, 0, DateTimeKind.Utc);

    private static string SysEv(int id, params (string Name, string Value)[] data) => $"""
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System><EventID>{id}</EventID><Channel>System</Channel><EventRecordID>{id}</EventRecordID>
            <TimeCreated SystemTime="2026-12-22T12:00:00.000Z"/></System>
          <EventData>{string.Concat(data.Select(d => $"<Data Name=\"{d.Name}\">{d.Value}</Data>"))}</EventData>
        </Event>
        """;

    private static Fact Ev(string label, double t) => new() { Key = "ev:" + label + t, Kind = "event", Category = "Event", Label = label, T = t };

    private static Fact Persist(string cat, string[] reasons, string exe, string sig, double t) =>
        new() { Key = $"{cat}:{exe}", Category = cat, Label = "NewSigned", Reasons = reasons, ExePath = exe, SigStatus = sig, T = t };

    // ---- Family 1: monitoring interruption --------------------------------------------------------------------------------------

    [Fact]
    public void An_unrelated_service_stopping_is_a_quiet_minor_event_and_never_an_incident()
    {
        var item = EventMap.Parse(SysEv(7036, ("param1", "Print Spooler"), ("param2", "stopped")));
        Assert.NotNull(item);
        Assert.Null(item!.Finding);
        Assert.Equal(WinLog.Label("System", 7036), item.Obs.Action);
        Assert.Equal(0, M.Score(M.Factors(Ev(item.Obs.Action, 0)), []));
        Assert.Empty(Correlator.Build(M, [Ev(item.Obs.Action, 0)], _ => false, []));
    }

    [Fact]
    public void A_start_type_change_of_an_unrelated_service_rescans_services_but_raises_no_finding()
    {
        var item = EventMap.Parse(SysEv(7040, ("param1", "Print Spooler"), ("param2", "auto start"), ("param3", "demand start")));
        Assert.Equal("service_start_type_changed", item!.Obs.Action);
        Assert.Equal(Area.Service, item.Hint);
        Assert.Null(item.Finding);
        Assert.Empty(Correlator.Build(M, [Ev(item.Obs.Action, 0)], _ => false, []));
    }

    // ---- Family 3: privileged identity change + new activity ----------------------------------------------------------------------

    [Fact]
    public void Admin_added_then_unsigned_autorun_chains_and_an_ordinary_installer_does_not()
    {
        var risky = Persist("Autorun", ["persistence", "unsigned"], @"C:\Users\bob\x.exe", "Unsigned", 600);
        var chained = Assert.Single(Correlator.Build(M, [Ev("admin_group_member_added", 0), risky], _ => false, []));
        Assert.Contains("chain_admin_then_persistence", chained.Chains);

        // Same administrator change, but the new item is a signed service in Program Files: the event still alerts alone, the chain does not add to it.
        var installer = Persist("Service", ["new_entity", "persistence"], @"C:\Program Files\App\svc.exe", "Valid", 600);
        var alone = Assert.Single(Correlator.Build(M, [Ev("admin_group_member_added", 0), installer], _ => false, []));
        Assert.DoesNotContain("chain_admin_then_persistence", alone.Chains);
        Assert.True(chained.Risk > alone.Risk);
    }

    [Fact]
    public void Account_created_and_a_plain_group_change_do_not_trigger_the_administrator_chain()
    {
        var risky = Persist("Autorun", ["persistence", "unsigned"], @"C:\Users\bob\x.exe", "Unsigned", 600);
        foreach (var label in new[] { "group_member_added", "account_created", "account_disabled", "password_reset" })
            foreach (var inc in Correlator.Build(M, [Ev(label, 0), risky], _ => false, []))
                Assert.DoesNotContain("chain_admin_then_persistence", inc.Chains);
    }

    // ---- Family 4: failure cluster then compatible success -----------------------------------------------------------------------

    private static (TempStore T, Pipeline P) Fresh()
    {
        var t = new TempStore();
        return (t, new Pipeline(t.Store, new Dictionary<Area, ISensor>()));
    }

    private static void Fail(Pipeline p, int n, string ip, DateTime at) => p.Ingest(new EventItem(
        new Observation("Security", Category.Event, "failed_logon", $"event:security:f{ip}:{n}:{at.Ticks}", at) { CommandLine = $"bob from {ip} (type 3)" }, Area.None, null), at);

    private static long After(TempStore t) => (long)t.Store.Scalar("SELECT COUNT(*) FROM observations WHERE action='logon_after_failures'")!;

    private static void Success(Pipeline p, string action, string ip, DateTime at) => p.Ingest(new EventItem(
        new Observation("Security", Category.Event, action, $"event:security:s{at.Ticks}", at) { User = "bob", CommandLine = $"bob from {ip} (type 10)" }, Area.None, null), at);

    [Fact]
    public void A_remote_signin_with_no_earlier_failures_is_not_a_guessed_password()
    {
        var (t, p) = Fresh();
        using (t) { Success(p, "remote_logon", "192.168.1.20", T0); Assert.Equal(0, After(t)); }
    }

    [Fact]
    public void Two_typos_then_a_signin_stay_below_the_failure_threshold()
    {
        var (t, p) = Fresh();
        using (t)
        {
            Fail(p, 1, "192.168.1.20", T0); Fail(p, 2, "192.168.1.20", T0.AddSeconds(5));
            Success(p, "remote_logon", "192.168.1.20", T0.AddSeconds(30));
            Assert.Equal(0, After(t));
        }
    }

    [Fact]
    public void Failures_older_than_the_window_do_not_taint_a_later_signin()
    {
        var (t, p) = Fresh();
        using (t)
        {
            for (var i = 1; i <= 5; i++) Fail(p, i, "203.0.113.9", T0.AddSeconds(i));
            Success(p, "network_logon_internet", "203.0.113.9", T0.AddMinutes(45));
            Assert.Equal(0, After(t));
        }
    }

    [Fact]
    public void A_signin_from_a_different_address_than_the_failures_is_not_linked()
    {
        var (t, p) = Fresh();
        using (t)
        {
            for (var i = 1; i <= 6; i++) Fail(p, i, "203.0.113.9", T0.AddSeconds(i));
            Success(p, "remote_logon", "192.168.1.20", T0.AddMinutes(2));
            Assert.Equal(0, After(t));
        }
    }

    [Fact]
    public void Three_failures_then_a_signin_from_the_same_address_is_the_positive_control()
    {
        var (t, p) = Fresh();
        using (t)
        {
            for (var i = 1; i <= 3; i++) Fail(p, i, "203.0.113.9", T0.AddSeconds(i));
            Success(p, "remote_logon_internet", "203.0.113.9", T0.AddMinutes(2));
            Assert.Equal(1, After(t));
        }
    }

    // ---- Families 2 and 7: persistence + related execution; ordinary installer / updater behaviour -----------------------------------------

    [Fact]
    public void A_signed_installer_that_runs_and_registers_a_service_in_program_files_makes_no_incident()
    {
        const string exe = @"C:\Program Files\App\svc.exe";
        var run = new Fact { Key = "exe:svc", Category = "Executable", Label = "NewSigned", Reasons = ["new_entity"], ExePath = exe, SigStatus = "Valid", T = 0 };
        var svc = Persist("Service", ["new_entity", "persistence"], exe, "Valid", 30);
        var logged = new Fact { Key = "ev:7045", Kind = "event", Category = "Event", Label = "service_installed", ExePath = exe, T = 20 };
        Assert.Empty(Correlator.Build(M, [run, svc, logged], _ => true, []));
    }

    [Fact]
    public void A_signed_app_started_from_appdata_that_then_adds_a_run_key_is_a_medium_incident_not_an_alert_today()
    {
        // Characterisation of a known nuisance candidate (see COVERAGE_MATRIX.md, proposals): an event member earns no reducer, so the signed finding's
        // valid_signature discount is lost once a launch event joins it. Update this expectation when that is decided.
        const string exe = @"C:\Users\bob\AppData\Local\Chat\chat.exe";
        var launch = new Fact { Key = "ev:launch", Kind = "event", Category = "Event", Label = "launch_from_user_writable_path", ExePath = exe, T = 0 };
        var run = Persist("Autorun", ["new_entity", "persistence"], exe, "Valid", 60);
        var inc = Assert.Single(Correlator.Build(M, [launch, run], _ => false, []));
        Assert.Contains("chain_launch_then_persistence", inc.Chains);
        Assert.Equal("Medium", inc.Severity);
        Assert.True(inc.Risk < M.Cfg.AlertRisk);
    }

    [Fact]
    public void An_ordinary_installer_command_and_an_ordinary_system_tool_are_not_kept_as_launches()
    {
        Assert.Null(M.LaunchLabel(@"C:\Windows\System32\msiexec.exe", "msiexec.exe /i C:\\Setup\\app.msi /qn", @"C:\Windows\explorer.exe"));
        Assert.Null(M.LaunchLabel(@"C:\Program Files\App\setup.exe", "setup.exe /silent", @"C:\Windows\explorer.exe"));
    }
}
