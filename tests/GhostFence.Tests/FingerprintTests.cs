using GhostFence.Engine;
using Microsoft.Data.Sqlite;

namespace GhostFence.Tests;

file sealed class ListSensor(Func<List<Observation>> produce) : ISensor
{
    public string Name => "service";
    public Category[] Covers => [Category.Service];
    public IEnumerable<Observation> Collect(DateTime nowUtc, SensorReport report) => produce();
}

/// <summary>GF-011: semantic fingerprints (version 2) and the silent upgrade from version 1.</summary>
public class FingerprintTests
{
    private static readonly DateTime T0 = new(2026, 12, 24, 10, 0, 0, DateTimeKind.Utc);
    private const string Exe = @"C:\Program Files\App\a.exe";

    private static Observation Svc(string name = "a", int? start = 3, string? account = "LocalSystem", string? dll = null, int type = 16, bool startUnreadable = false) =>
        ServiceSensor.FromValues(name, Exe, type, start, account, dll, T0, startUnreadable) with { Hash = "h1", Signer = "Acme", SignatureStatus = "Valid" };

    private static string TaskXml(string trigger = "<LogonTrigger><Enabled>true</Enabled></LogonTrigger>", string userId = "S-1-5-18", string logon = "InteractiveToken",
        string run = "HighestAvailable", string enabled = "true", string hidden = "false", string exec = @"C:\x\a.exe") =>
        $"""<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Triggers>{trigger}</Triggers><Principals><Principal id="A"><UserId>{userId}</UserId><LogonType>{logon}</LogonType><RunLevel>{run}</RunLevel></Principal></Principals><Settings><Enabled>{enabled}</Enabled><Hidden>{hidden}</Hidden></Settings><Actions><Exec><Command>{exec}</Command></Exec></Actions></Task>""";

    private static Observation Task(string xml) => TaskSensor.Parse(xml, "T", T0) with { Hash = "h", Signer = "Acme" };

    private static Scan ScanOf(IEnumerable<Observation> obs, params Category[] complete)
    {
        var l = obs.ToList();
        return new(l, [new("all", complete, l.Count, new SensorReport())], T0);
    }

    /// <summary>Makes the stored baseline look like it did before the upgrade: version-1 fingerprints.</summary>
    private static void AsVersion1(Store s, IEnumerable<Observation> obs)
    {
        foreach (var o in obs)
            s.Exec("UPDATE baseline_state SET fingerprint=$f, fp_version=1 WHERE key=$k", null, ("$f", o.FingerprintV1), ("$k", o.EntityKey));
    }

    private static long Count(Store s, string sql) => (long)s.Scalar(sql)!;

    // ---- formula ----

    [Fact]
    public void Version1_is_frozen_and_ignores_the_new_facts()
    {
        var o = Svc();
        var expected = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes($"{o.ExecutablePath?.ToLowerInvariant()}|{o.Hash}|{o.CommandLine}")));
        Assert.Equal(expected, o.FingerprintV1);
        Assert.Equal(o.FingerprintV1, Svc(start: 2, account: "NT AUTHORITY\\NetworkService", dll: @"C:\x.dll").FingerprintV1);
        Assert.NotEqual(o.FingerprintV1, o.FingerprintV2);
        Assert.Equal(o.FingerprintV2, o.Fingerprint);
    }

    [Fact]
    public void Version2_is_deterministic_and_independent_of_fact_order()
    {
        var o = Svc(dll: @"C:\x.dll");
        Assert.Equal(o.FingerprintV2, Svc(dll: @"C:\x.dll").FingerprintV2);
        Assert.Equal(o.FingerprintV2, (o with { Facts = [.. o.Facts!.Reverse()] }).FingerprintV2);
        var a = FpField.Set("s", ["b", "a", "c"]);
        Assert.Equal(a, FpField.Set("s", ["c", "b", "a"]));
        Assert.NotEqual(a, FpField.Set("s", ["abc"]));          // item boundaries are length-prefixed
        Assert.NotEqual(FpField.Set("s", ["ab", "c"]), FpField.Set("s", ["a", "bc"]));
    }

    [Fact]
    public void Task_actions_are_a_sorted_set_and_triggers_ignore_whitespace()
    {
        static string Two(string a, string b) => TaskXml().Replace("<Exec><Command>" + @"C:\x\a.exe" + "</Command></Exec>",
            $"<Exec><Command>{a}</Command></Exec><Exec><Command>{b}</Command></Exec>");
        static FpField Actions(Observation o) => o.Facts!.Single(f => f.Name == "task.actions");
        Assert.Equal(Actions(Task(Two("a.exe", "b.exe"))), Actions(Task(Two("b.exe", "a.exe"))));
        Assert.NotEqual(Actions(Task(Two("a.exe", "b.exe"))), Actions(Task(Two("a.exe", "c.exe"))));
        Assert.Equal(Task(TaskXml()).FingerprintV2, Task(TaskXml(trigger: "<LogonTrigger>\n  <Enabled> true </Enabled>\n</LogonTrigger>")).FingerprintV2);
    }

    // ---- one negative per added field ----

    [Fact]
    public void Service_start_mode_account_dll_and_type_each_change_version2_but_not_version1()
    {
        var b = Svc(dll: @"C:\x.dll");
        foreach (var changed in new[] { Svc(start: 2, dll: @"C:\x.dll"), Svc(account: "NT AUTHORITY\\LocalService", dll: @"C:\x.dll"),
                     Svc(dll: @"C:\y.dll"), Svc(dll: @"C:\x.dll", type: 32) })
        {
            Assert.NotEqual(b.FingerprintV2, changed.FingerprintV2);
            Assert.Equal(b.FingerprintV1, changed.FingerprintV1);
        }
    }

    [Fact]
    public void Task_trigger_principal_logon_runlevel_enabled_hidden_and_actions_each_change_version2()
    {
        var b = Task(TaskXml());
        foreach (var xml in new[]
        {
            TaskXml(trigger: "<TimeTrigger><Enabled>true</Enabled></TimeTrigger>"),
            TaskXml(trigger: "<LogonTrigger><Enabled>false</Enabled></LogonTrigger>"),
            TaskXml(trigger: "<LogonTrigger><Enabled>true</Enabled></LogonTrigger><BootTrigger/>"),
            TaskXml(userId: "S-1-5-21-1-2-3-1001"), TaskXml(logon: "Password"), TaskXml(run: "LeastPrivilege"),
            TaskXml(enabled: "false"), TaskXml(hidden: "true"), TaskXml(exec: @"C:\x\b.exe"),
        })
            Assert.NotEqual(b.FingerprintV2, Task(xml).FingerprintV2);
        Assert.Equal(b.FingerprintV2, Task(TaskXml()).FingerprintV2);
    }

    [Fact]
    public void Absent_unreadable_and_empty_are_three_different_things()
    {
        var absent = Svc(start: null);
        var unreadable = Svc(start: null, startUnreadable: true);
        var zero = Svc(start: 0);
        Assert.Equal(3, new[] { absent.FingerprintV2, unreadable.FingerprintV2, zero.FingerprintV2 }.Distinct().Count());
        var e = Svc(account: "");
        Assert.Equal(3, new[] { Svc(account: null).FingerprintV2, e.FingerprintV2, Svc(account: "x").FingerprintV2 }.Distinct().Count());
        Assert.Equal(3, new[] { FpField.Of("n", (string?)null), FpField.Unreadable("n"), FpField.Of("n", "") }.Distinct().Count());
        Assert.NotEqual(FpField.Set("n", null), FpField.Set("n", []));
    }

    [Fact]
    public void Signer_identity_is_part_of_version2()
    {
        var o = Svc();
        Assert.NotEqual(o.FingerprintV2, (o with { Signer = "Mallory" }).FingerprintV2);
        Assert.NotEqual(o.FingerprintV2, (o with { Signer = null }).FingerprintV2);
        Assert.Equal(o.FingerprintV1, (o with { Signer = "Mallory" }).FingerprintV1);
    }

    // ---- upgrade ----

    [Fact]
    public void Initial_snapshot_writes_version2_and_trusts_nothing()
    {
        using var t = new TempStore();
        Baseline.Take(t.Store, ScanOf([Svc()]));
        Assert.Equal(1, Count(t.Store, "SELECT COUNT(*) FROM baseline_state WHERE fp_version=2"));
        Assert.Equal(0, Count(t.Store, "SELECT COUNT(*) FROM trust_decisions"));
        Assert.Equal(0, Baseline.Upgrade(t.Store, ScanOf([Svc()])));
        Assert.Equal(0, Count(t.Store, "SELECT COUNT(*) FROM trust_decisions"));
    }

    [Fact]
    public void Upgrading_a_baseline_of_300_items_raises_nothing()
    {
        using var t = new TempStore();
        var items = Enumerable.Range(0, 300).Select(i => Svc("svc" + i, start: i % 5)).ToList();
        Baseline.Take(t.Store, ScanOf(items));
        AsVersion1(t.Store, items);
        Assert.Equal(300, Count(t.Store, "SELECT COUNT(*) FROM baseline_state WHERE fp_version=1"));

        var pipe = new Pipeline(t.Store, new Dictionary<Area, ISensor> { [Area.Service] = new ListSensor(() => items) });
        var raised = pipe.Cycle(Area.Service, T0.AddMinutes(1));

        Assert.Empty(raised);
        Assert.Equal(0, Count(t.Store, "SELECT COUNT(*) FROM findings"));
        Assert.Empty(pipe.Refresh(T0.AddMinutes(1)));
        Assert.Equal(0, Count(t.Store, "SELECT COUNT(*) FROM incidents"));
        Assert.Equal(300, Count(t.Store, "SELECT COUNT(*) FROM baseline_state WHERE fp_version=2"));
        Assert.Equal(1, Count(t.Store, "SELECT COUNT(*) FROM audit_ledger WHERE payload='fingerprint schema upgraded 300 items'"));
        Assert.Empty(Baseline.Diff(t.Store, ScanOf(items)));   // and it stays quiet
        Assert.Empty(pipe.Cycle(Area.Service, T0.AddMinutes(2)));
    }

    [Fact]
    public void A_real_version1_difference_still_alerts_and_a_version2_only_difference_alerts_only_after_the_upgrade()
    {
        using var t = new TempStore();
        var a = Svc("a"); var b = Svc("b");
        Baseline.Take(t.Store, ScanOf([a, b]));
        AsVersion1(t.Store, [a, b]);
        var hijacked = a with { CommandLine = "evil" };
        var pipe = new Pipeline(t.Store, new Dictionary<Area, ISensor> { [Area.Service] = new ListSensor(() => [hijacked, b]) });
        var raised = Assert.Single(pipe.Cycle(Area.Service, T0.AddMinutes(1)));
        Assert.Equal("svc:a", raised.Key);
        Assert.Contains("command_changed", raised.Reasons);
        Assert.Equal(1, Count(t.Store, "SELECT COUNT(*) FROM baseline_state WHERE key='svc:b' AND fp_version=2"));   // b upgraded, a left version 1

        // after the upgrade b's start mode changes: a version-2 difference, reported
        var changed = Svc("b", start: 2);
        var f = Assert.Single(Baseline.Diff(t.Store, ScanOf([a, changed])), x => x.Key == "svc:b");
        Assert.Equal(FindingClass.KnownButChanged, f.Class);
    }

    [Fact]
    public void A_start_mode_change_before_the_upgrade_is_invisible_to_version1_and_adopted_silently()
    {
        using var t = new TempStore();
        var a = Svc("a", start: 4);                  // Disabled when baselined
        Baseline.Take(t.Store, ScanOf([a]));
        AsVersion1(t.Store, [a]);
        var nowAuto = Svc("a", start: 2);            // changed while old code (blind to it) ran
        Assert.Empty(Baseline.Diff(t.Store, ScanOf([nowAuto])));
        Assert.Equal(1, Baseline.Upgrade(t.Store, ScanOf([nowAuto])));
        Assert.Empty(Baseline.Diff(t.Store, ScanOf([nowAuto])));
        Assert.Single(Baseline.Diff(t.Store, ScanOf([Svc("a", start: 4)])));   // from now on any start-mode change shows
    }

    private static (TempStore T, Observation O, Pipeline P, Func<Observation> Current, Action<Observation> Set) TrustedV1Service()
    {
        var t = new TempStore();
        var o = Svc("a", start: 3);
        var cur = o;
        var pipe = new Pipeline(t.Store, new Dictionary<Area, ISensor> { [Area.Service] = new ListSensor(() => [cur]) });
        // before the upgrade: the item is new, was reviewed and trusted
        Findings.Reconcile(t.Store, [Baseline.Classify(o)], [], T0);
        Trust.Add(t.Store, "svc:a", "ok", T0);
        t.Store.Exec("UPDATE findings SET fingerprint=$f, fp_version=1", null, ("$f", o.FingerprintV1));
        t.Store.Exec("UPDATE trust_decisions SET fingerprint=$f, fp_version=1", null, ("$f", o.FingerprintV1));
        return (t, o, pipe, () => cur, n => cur = n);
    }

    [Fact]
    public void A_version1_trust_row_on_an_unchanged_item_stays_trusted_and_is_upgraded()
    {
        var (t, o, pipe, _, _) = TrustedV1Service();
        using var _t = t;
        Assert.Empty(Findings.Open(t.Store));
        Assert.Empty(pipe.Cycle(Area.Service, T0.AddMinutes(1)));
        Assert.Empty(Findings.Open(t.Store));
        Assert.True(Trust.IsTrusted(t.Store, "svc:a", o.FingerprintV2));
        Assert.False(Trust.IsTrusted(t.Store, "svc:a", o.FingerprintV1, null, 2));
        Assert.Equal(1, Count(t.Store, "SELECT COUNT(*) FROM trust_decisions WHERE fp_version=2 AND revoked_at IS NULL"));
        Assert.Equal(1, Count(t.Store, "SELECT COUNT(*) FROM audit_ledger WHERE payload='fingerprint schema upgraded 1 items'"));
    }

    [Fact]
    public void After_the_upgrade_a_start_mode_change_reopens_a_trusted_item()
    {
        var (t, _, pipe, _, set) = TrustedV1Service();
        using var _t = t;
        pipe.Cycle(Area.Service, T0.AddMinutes(1));   // silent upgrade
        Assert.Empty(Findings.Open(t.Store));
        set(Svc("a", start: 2));                      // Auto
        var raised = Assert.Single(pipe.Cycle(Area.Service, T0.AddMinutes(2)));
        Assert.Equal("svc:a", raised.Key);
        Assert.Single(Findings.Open(t.Store));
    }

    [Fact]
    public void A_version1_trust_row_does_not_cover_a_real_version1_change()
    {
        var (t, _, pipe, _, set) = TrustedV1Service();
        using var _t = t;
        set(Svc("a") with { Hash = "evil" });
        Assert.Single(pipe.Cycle(Area.Service, T0.AddMinutes(1)));
        Assert.Single(Findings.Open(t.Store));
    }

    [Fact]
    public void Migration_adds_fp_version_defaulting_existing_rows_to_1()
    {
        var path = Path.Combine(Path.GetTempPath(), $"gf-{Guid.NewGuid():N}.db");
        using (var s = new Store(path))
        {
            s.Exec("ALTER TABLE baseline_state DROP COLUMN fp_version; ALTER TABLE findings DROP COLUMN fp_version; ALTER TABLE trust_decisions DROP COLUMN fp_version; ALTER TABLE trust_decisions DROP COLUMN expires_at; ALTER TABLE trust_decisions DROP COLUMN revoked_reason; ALTER TABLE trust_decisions DROP COLUMN updated_at; DROP TABLE settings; DROP TABLE hybrid_cache; PRAGMA user_version=11;");
            s.Exec("INSERT INTO baseline_state(key,category,baselined_at,fingerprint) VALUES('svc:a','Service','t','fp')");
            s.Exec("INSERT INTO trust_decisions(key,fingerprint,summary,created_at) VALUES('svc:a','fp','s','t')");
            s.Exec("INSERT INTO findings(key,category,class,notable,fingerprint,reasons,first_seen,last_seen,status) VALUES('svc:a','Service','NewSigned',1,'fp','','t','t','open')");
        }
        SqliteConnection.ClearAllPools();
        using var t = new TempStore(path);
        Assert.Equal(15, t.Store.SchemaVersion);
        foreach (var table in new[] { "baseline_state", "findings", "trust_decisions" })
            Assert.Equal(1L, t.Store.Scalar($"SELECT fp_version FROM {table}"));
    }
}
