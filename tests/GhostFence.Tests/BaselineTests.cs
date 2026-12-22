using GhostFence.Engine;

namespace GhostFence.Tests;

public class BaselineTests
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);
    private const string PF = @"C:\Program Files\App\a.exe";

    private static Observation Svc(string name, string? path = PF, string hash = "h1", string sig = "Valid",
        string? signer = "Acme", string cmd = "svc") =>
        new("service", Category.Service, "seen", "svc:" + name, T0)
        { ExecutablePath = path, Hash = hash, SignatureStatus = sig, Signer = signer, CommandLine = cmd };

    private static Observation Exe(string path, string hash = "h", string sig = "Valid", string? signer = "Acme") =>
        new("process", Category.Executable, "seen", "exe:" + path.ToLowerInvariant(), T0)
        { ExecutablePath = path, Hash = hash, SignatureStatus = sig, Signer = signer };

    private static Scan ScanOf(Observation[] obs, params Category[] complete)
    {
        var rep = new SensorReport();
        return new(obs.ToList(), [new("all", complete, obs.Length, rep)], T0);
    }

    private static TempStore Based(params Observation[] obs)
    {
        var t = new TempStore();
        Baseline.Take(t.Store, ScanOf(obs));
        return t;
    }

    [Fact]
    public void Unchanged_host_yields_nothing()
    {
        using var t = Based(Svc("a"), Exe(PF));
        Assert.Empty(Baseline.Diff(t.Store, ScanOf([Svc("a"), Exe(PF)], Category.Service)));
    }

    [Fact]
    public void Taking_a_baseline_is_recorded_in_the_ledger_and_verifies()
    {
        using var t = Based(Svc("a"));
        Assert.Equal(1L, t.Store.Scalar("SELECT COUNT(*) FROM audit_ledger"));
        Assert.Null(Ledger.Verify(t.Store));
    }

    [Fact]
    public void New_persistence_is_always_notable_even_when_signed()
    {
        using var t = Based(Svc("a"));
        var f = Assert.Single(Baseline.Diff(t.Store, ScanOf([Svc("a"), Svc("b")])));
        Assert.True(f.Notable);
        Assert.Equal(FindingClass.NewSigned, f.Class);
        Assert.Contains("persistence", f.Reasons);
    }

    [Fact]
    public void New_unsigned_executable_is_notable_but_new_signed_one_is_not()
    {
        using var t = Based(Exe(PF));
        var fs = Baseline.Diff(t.Store, ScanOf([Exe(PF), Exe(@"C:\Program Files\B\b.exe"),
            Exe(@"C:\Program Files\C\c.exe", sig: "Unsigned", signer: null)]));
        Assert.Equal(2, fs.Count);
        Assert.Equal(FindingClass.NewUnsigned, fs[0].Class); // notable sorted first
        Assert.True(fs[0].Notable);
        Assert.False(fs[1].Notable);
    }

    [Fact]
    public void Unsigned_from_user_writable_path_is_classified_by_the_path_first_with_both_reasons()
    {
        var f = Baseline.Classify(Exe(@"C:\Users\bob\Downloads\x.exe", sig: "Unsigned", signer: null));
        Assert.Equal(FindingClass.NewUserWritable, f.Class);
        Assert.True(f.Notable);
        Assert.Contains("unsigned", f.Reasons);
        Assert.Contains("user_writable_path", f.Reasons);
    }

    [Fact]
    public void Signed_new_exe_in_user_path_is_visible_but_not_notable()
    {
        var f = Baseline.Classify(Exe(@"C:\Users\bob\AppData\Local\Chat\chat.exe"));
        Assert.Equal(FindingClass.NewUserWritable, f.Class);
        Assert.False(f.Notable);
    }

    [Fact]
    public void Same_publisher_new_hash_looks_like_an_update_and_is_not_notable()
    {
        using var t = Based(Exe(PF, hash: "v1"));
        var f = Assert.Single(Baseline.Diff(t.Store, ScanOf([Exe(PF, hash: "v2")])));
        Assert.Equal(FindingClass.KnownButChanged, f.Class);
        Assert.False(f.Notable);
        Assert.Contains("update_like", f.Reasons);
    }

    [Fact]
    public void Changed_hash_with_changed_signer_or_lost_signature_is_notable()
    {
        using var t = Based(Svc("a", hash: "v1"));
        var swapped = Assert.Single(Baseline.Diff(t.Store, ScanOf([Svc("a", hash: "v2", signer: "Mallory")])));
        Assert.True(swapped.Notable);
        Assert.Contains("signer_changed", swapped.Reasons);
        var lost = Assert.Single(Baseline.Diff(t.Store, ScanOf([Svc("a", hash: "v2", sig: "Unsigned", signer: null)])));
        Assert.Contains("signature_lost", lost.Reasons);
        Assert.True(lost.Notable);
    }

    [Fact]
    public void Service_command_line_change_is_notable_even_if_binary_is_unchanged()
    {
        using var t = Based(Svc("a"));
        var f = Assert.Single(Baseline.Diff(t.Store, ScanOf([Svc("a", cmd: "svc -evil")])));
        Assert.True(f.Notable);
        Assert.Equal(["command_changed"], f.Reasons);
    }

    [Fact]
    public void Removed_is_reported_only_for_complete_categories_and_never_for_executables()
    {
        using var t = Based(Svc("a"), Exe(PF));
        Assert.DoesNotContain(Baseline.Diff(t.Store, ScanOf([], Category.Service, Category.Executable)),
            f => f.Category == Category.Executable);
        Assert.Empty(Baseline.Diff(t.Store, ScanOf([]))); // sensor incomplete: silence, not "removed"
        var f = Assert.Single(Baseline.Diff(t.Store, ScanOf([], Category.Service)));
        Assert.Equal(FindingClass.Removed, f.Class);
        Assert.False(f.Notable);
    }

    [Fact]
    public void Rebaselining_replaces_the_previous_baseline()
    {
        using var t = Based(Svc("a"));
        Baseline.Take(t.Store, ScanOf([Svc("b")]));
        Assert.Equal(1L, t.Store.Scalar("SELECT COUNT(*) FROM baseline_state"));
        Assert.Equal(2L, t.Store.Scalar("SELECT COUNT(*) FROM audit_ledger"));
    }

    [Fact]
    public void Failed_sensor_marks_its_categories_incomplete()
    {
        var bad = new SensorReport { Error = "denied" };
        var scan = new Scan([], [new("task", [Category.ScheduledTask], 0, bad)], T0);
        Assert.Empty(scan.Complete);
    }
}

public class SensorParserTests
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void Svchost_hosted_service_is_identified_by_its_dll()
    {
        var o = ServiceSensor.FromValues("Foo", @"C:\Windows\System32\svchost.exe -k netsvcs -p", 0x20, 2, "LocalSystem",
            @"%SystemRoot%\System32\foo.dll", T0);
        Assert.EndsWith("foo.dll", o.ExecutablePath);
        Assert.Equal("svc:foo", o.EntityKey);
        Assert.Equal("LocalSystem", o.User);
        Assert.Contains("svchost.exe -k netsvcs", o.CommandLine);
    }

    [Fact]
    public void A_per_user_service_copy_is_skipped_only_when_it_matches_its_template()
    {
        const string image = @"C:\windows\system32\svchost.exe -k AarSvcGroup -p";
        const string dll = @"C:\windows\System32\AarSvc.dll";
        (string, string?)? Template(string n) => n == "AarSvc" ? (image, dll) : null;
        Assert.True(ServiceSensor.IsCopyOfItsTemplate("AarSvc_10b3d3", 0xE0, image, null, Template));      // what Windows makes at each sign-in: the DLL stays on the template
        Assert.False(ServiceSensor.IsCopyOfItsTemplate("AarSvc_10b3d3", 0xE0, image, @"C:\Temp\evil.dll", Template)); // a copy that names another DLL: still seen
        Assert.False(ServiceSensor.IsCopyOfItsTemplate("AarSvc_10b3d3", 0xE0, @"C:\Temp\evil.exe", null, Template)); // same name, different program: still seen
        Assert.False(ServiceSensor.IsCopyOfItsTemplate("Evil_10b3d3", 0xE0, image, null, Template));      // no template of that name: still seen
        Assert.False(ServiceSensor.IsCopyOfItsTemplate("AarSvc_10b3d3", 0x60, image, null, Template));      // without the per-user flag it is an ordinary service
        Assert.False(ServiceSensor.IsCopyOfItsTemplate("AarSvc", 0xE0, image, null, Template));            // no suffix: not a copy
    }

    [Fact]
    public void Task_xml_gives_exec_target_triggers_and_principal()
    {
        const string xml = """
            <Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <Triggers><LogonTrigger/><TimeTrigger/></Triggers>
              <Principals><Principal id="A"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
              <Actions><Exec><Command>C:\Windows\System32\cmd.exe</Command><Arguments>/c whoami</Arguments></Exec></Actions>
            </Task>
            """;
        var o = TaskSensor.Parse(xml, @"Vendor\Updater", T0);
        Assert.Equal("task:vendor\\updater", o.EntityKey);
        Assert.EndsWith("cmd.exe", o.ExecutablePath, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(@"C:\Windows\System32\cmd.exe /c whoami", o.CommandLine);
        Assert.Equal("S-1-5-18", o.User);
        Assert.Contains("LogonTrigger", o.RawPayload);
        Assert.Contains("HighestAvailable", o.RawPayload);
    }

    [Fact]
    public void Run_value_key_is_stable_and_target_extracted()
    {
        var o = AutorunSensor.FromRun("HKCU", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "Updater",
            "\"C:\\Users\\bob\\AppData\\Local\\u.exe\" --silent", T0);
        Assert.Equal(@"run:hkcu\software\microsoft\windows\currentversion\run\updater", o.EntityKey);
        Assert.Equal(@"C:\Users\bob\AppData\Local\u.exe", o.ExecutablePath);
    }
}

public class LiveSensorTests
{
    [Fact]
    public void Process_sensor_sees_this_process_with_hash_parent_and_user()
    {
        using var t = new TempStore();
        var fi = new FileInspector(t.Store);
        var scan = Inventory.Run([new ProcessSensor(fi)]);
        var self = Environment.ProcessId;
        var me = scan.Observations.Single(o => o.Category == Category.Process && o.EntityKey.StartsWith($"proc:{self}:"));
        Assert.NotNull(me.ExecutablePath);
        Assert.NotNull(me.Hash);
        Assert.NotNull(me.User);
        Assert.NotNull(me.ParentKey);
        Assert.Contains(scan.Observations, o => o.Category == Category.Executable && o.ExecutablePath == me.ExecutablePath);
        // each distinct file appears once as an Executable
        var exes = scan.Observations.Where(o => o.Category == Category.Executable).Select(o => o.EntityKey).ToList();
        Assert.Equal(exes.Count, exes.Distinct().Count());
    }

    [Fact]
    public void Service_sensor_finds_eventlog_service_with_a_target()
    {
        using var t = new TempStore();
        var scan = Inventory.Run([new ServiceSensor(new FileInspector(t.Store))]);
        var o = scan.Observations.Single(x => x.EntityKey == "svc:eventlog");
        Assert.NotNull(o.ExecutablePath);
        Assert.Equal("Valid", o.SignatureStatus);
    }

    [Fact]
    public void Real_scan_baselined_then_diffed_has_no_notable_findings()
    {
        using var t = new TempStore();
        var fi = new FileInspector(t.Store);
        ISensor[] sensors = [new ProcessSensor(fi), new ServiceSensor(fi), new AutorunSensor(fi)];
        Baseline.Take(t.Store, Inventory.Run(sensors));
        var again = Inventory.Run(sensors);
        // A process that did not exist at baseline time (a test-host child, a build server) is rightly "new" on a live
        // machine, and the cold scan takes seconds. What must never be flagged is anything that WAS baselined.
        var notable = Baseline.Diff(t.Store, again)
            .Where(f => f.Notable && !(f.Category == Category.Executable && f.Reasons.Contains("new_entity"))).ToList();
        Assert.True(notable.Count == 0, string.Join("; ", notable.Select(f => $"{f.Key}[{string.Join(',', f.Reasons)}]")));
    }
}
