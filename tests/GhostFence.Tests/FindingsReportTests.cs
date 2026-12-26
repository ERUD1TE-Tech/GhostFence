using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using GhostFence.Engine;
using Xunit.Abstractions;

namespace GhostFence.Tests;

/// <summary>The findings report (docs/rnd/FINDINGS_LOG.md): privacy, integrity, retention, determinism, honesty about gaps, bounds, no network.</summary>
public sealed class FindingsReportTests(ITestOutputHelper output)
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);
    private const string Secret = "hunter2secret", Dummy = "alice_dummy", Ip = "10.20.30.40";

    private static string Text(ReportResult r, string name) => Encoding.UTF8.GetString(r.Files.Single(f => f.Name == name).Bytes);
    private static string All(ReportResult r) => string.Join("\n", r.Files.Select(f => Encoding.UTF8.GetString(f.Bytes)));

    private static string Tmp(string kind) => Path.Combine(Path.GetTempPath(), $"gf-{kind}-{Guid.NewGuid():N}");

    private static void SeedPersonal(Store s)
    {
        var me = Environment.UserName;
        Findings.Reconcile(s, [new Finding($@"run:hkcu\{Dummy}\x", Category.Autorun, FindingClass.NewUnsigned, true, ["new_entity", "unsigned", "user_writable_path"],
            new Observation("test", Category.Autorun, "seen", $@"run:hkcu\{Dummy}\x", T0)
            {
                ExecutablePath = $@"C:\Users\{Dummy}\AppData\x.exe", Hash = "H1", SignatureStatus = "Unsigned", User = $@"{Environment.MachineName}\{Dummy}",
                CommandLine = $@"x.exe --password={Secret} --server {Ip} --home C:\Users\{me}\docs",
            })], [], T0);
        Incidents.Refresh(s, T0, consumeAlerts: false);
        Ledger.Append(s, $"decision d-1 done by=S-1-5-21-111-222-333-1001 as=S-1-5-21-111-222-333-1001 mode=service items=1 host={Environment.MachineName}", T0);
    }

    [Fact]
    public void Redacted_output_hides_names_addresses_and_secrets_everywhere_including_manifest_and_summary()
    {
        using var t = new TempStore();
        SeedPersonal(t.Store);
        var r = FindingsReport.Build(t.Store, T0.AddHours(1), new ReportOptions(7));
        var all = All(r);
        foreach (var bad in new[] { Dummy, Secret, Ip, "S-1-5-21-111-222-333" }) Assert.DoesNotContain(bad, all, StringComparison.OrdinalIgnoreCase);
        if (Environment.MachineName.Length >= 3) Assert.DoesNotContain(Environment.MachineName, all, StringComparison.OrdinalIgnoreCase);
        if (Environment.UserName.Length >= 3) Assert.DoesNotContain(Environment.UserName, all, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("USER-1", all);
        Assert.Contains("IP-1", all);
        Assert.Contains("best effort", Text(r, "SUMMARY.md"));
        foreach (var f in r.Files) Assert.False(f.Bytes.Length >= 3 && f.Bytes[0] == 0xEF && f.Bytes[1] == 0xBB, "no BOM");
    }

    [Fact]
    public void Full_detail_keeps_names_warns_plainly_but_still_masks_secrets()
    {
        using var t = new TempStore();
        SeedPersonal(t.Store);
        var r = FindingsReport.Build(t.Store, T0.AddHours(1), new ReportOptions(7, FullDetail: true));
        var all = All(r);
        Assert.Contains(Dummy, all);
        Assert.DoesNotContain(Secret, all);
        Assert.Contains("contains personal data", Text(r, "SUMMARY.md"));
        Assert.Contains("none (full detail", Text(r, "manifest.json"));
    }

    [Fact]
    public void Placeholders_are_stable_within_a_report_and_numbered_by_appearance_not_by_value()
    {
        var sc = new Scrub(false, ["alice_dummy", "bobby_dummy"], ["PCNAME-9"]);
        var a = sc.Apply(@"C:\Users\carol\x alice_dummy bobby_dummy alice_dummy PCNAME-9 192.168.1.5 192.168.1.5 192.168.1.6");
        Assert.Equal("C:\\Users\\USER-1\\x USER-2 USER-3 USER-2 HOST-1 IP-1 IP-1 IP-2", a);
        Assert.Equal("10:00:00 and 10.0.19041.1", new Scrub(false, [], []).Apply("10:00:00 and 10.0.19041.1"));   // times and build numbers are not addresses
    }

    [Fact]
    public void Manifest_hashes_verify_and_any_alteration_is_detected_and_ledger_records_the_manifest_hash()
    {
        using var t = new TempStore();
        SeedPersonal(t.Store);
        var r = FindingsReport.Build(t.Store, T0.AddHours(1), new ReportOptions(7));
        var dir = Tmp("man");
        try
        {
            ReportFolder.Write(dir, r, zip: true);
            Assert.Empty(ReportFolder.Verify(dir, out var sha));
            Assert.Equal(r.ManifestSha256, sha);
            Assert.True(File.Exists(Path.Combine(dir, FindingsReport.ZipName)));
            Ledger.Append(t.Store, $"report export-x revision=1 files=3 manifest_sha256={r.ManifestSha256}", T0);
            Assert.True(ReportFolder.InLedger(t.Store, r.ManifestSha256));
            Assert.False(ReportFolder.InLedger(t.Store, new string('0', 64)));
            File.AppendAllText(Path.Combine(dir, "findings.jsonl"), "{}\n");
            Assert.Contains(ReportFolder.Verify(dir, out _), p => p.Contains("findings.jsonl"));
        }
        finally { if (Directory.Exists(dir)) Directory.Delete(dir, true); }
    }

    [Fact]
    public void Generation_is_deterministic_and_rewriting_is_idempotent()
    {
        using var t = new TempStore();
        SeedPersonal(t.Store);
        var a = FindingsReport.Build(t.Store, T0.AddHours(1), new ReportOptions(7));
        var b = FindingsReport.Build(t.Store, T0.AddHours(1), new ReportOptions(7));
        Assert.Equal(a.ManifestSha256, b.ManifestSha256);
        for (var i = 0; i < a.Files.Count; i++) Assert.Equal(a.Files[i].Bytes, b.Files[i].Bytes);
        var dir = Tmp("idem");
        try
        {
            ReportFolder.Write(dir, a, false);
            var before = Directory.GetFiles(dir).OrderBy(f => f).Select(f => (f, Convert.ToHexString(File.ReadAllBytes(f)))).ToList();
            ReportFolder.Write(dir, b, false);
            Assert.Equal(before, Directory.GetFiles(dir).OrderBy(f => f).Select(f => (f, Convert.ToHexString(File.ReadAllBytes(f)))).ToList());
            Assert.DoesNotContain(Directory.GetFiles(dir), f => f.EndsWith(".tmp"));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Retention_removes_only_old_or_excess_ghostfence_report_files_and_never_anything_else()
    {
        var root = Tmp("ret");
        Directory.CreateDirectory(root);
        try
        {
            void Make(string name, int size, params string[] extra)
            {
                var d = Path.Combine(root, name); Directory.CreateDirectory(d);
                foreach (var n in FindingsReport.FileNames) File.WriteAllBytes(Path.Combine(d, n), new byte[size]);
                foreach (var e in extra) File.WriteAllText(Path.Combine(d, e), "mine");
            }
            var now = new DateTime(2026, 12, 20, 12, 0, 0, DateTimeKind.Local);
            Make("daily-2026-10-01", 10, "keep.txt");           // old, with a foreign file
            Make("daily-2026-12-18", 1000); Make("daily-2026-12-19", 1000); Make("daily-2026-12-20", 1000);
            Make("notes-2026-01-01", 10);                        // not a GhostFence folder name
            File.WriteAllText(Path.Combine(root, "loose.txt"), "x");
            Assert.Equal(1, ReportFolder.Prune(root, now, cap: 10_000));
            Assert.False(File.Exists(Path.Combine(root, "daily-2026-10-01", "SUMMARY.md")));
            Assert.True(File.Exists(Path.Combine(root, "daily-2026-10-01", "keep.txt")));   // foreign file survives, so does its folder
            Assert.True(Directory.Exists(Path.Combine(root, "notes-2026-01-01")) && File.Exists(Path.Combine(root, "loose.txt")));
            Assert.Equal(1, ReportFolder.Prune(root, now, cap: 6000));   // 3 x 3000 bytes = 9000 > 6000: the oldest goes
            Assert.False(Directory.Exists(Path.Combine(root, "daily-2026-12-18")));
            Assert.Equal(1, ReportFolder.Prune(root, now, cap: 1));      // the newest is always kept
            Assert.True(Directory.Exists(Path.Combine(root, "daily-2026-12-20")));
            Assert.Equal(0, ReportFolder.Prune(root, now, cap: 1));
        }
        finally { Directory.Delete(root, true); }
    }

    [Fact]
    public void A_degraded_sensor_and_a_missed_stretch_are_stated_not_hidden()
    {
        using var t = new TempStore();
        t.Store.Exec("INSERT INTO sensor_health(name,updated_at,status,detail) VALUES('sensor:process',$t,'error','Access is denied')", null, ("$t", Store.Iso(T0.AddHours(1))));
        t.Store.Exec("INSERT INTO event_gap(channel,reason,lost,detected_at,open) VALUES('Security','bus_overflow',42,$t,1)", null, ("$t", Store.Iso(T0)));
        var r = FindingsReport.Build(t.Store, T0.AddHours(1), new ReportOptions(1));
        var md = Text(r, "SUMMARY.md");
        Assert.Contains("Sensor sensor:process is error", md);
        Assert.Contains("missed events (bus_overflow)", md);
        Assert.Contains("could not see", md, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("\"type\":\"gap\"", Text(r, "findings.jsonl"));
    }

    [Fact]
    public void An_empty_database_gives_a_valid_report_that_says_nothing_was_recorded_and_never_all_clear()
    {
        using var t = new TempStore();
        var r = FindingsReport.Build(t.Store, T0, new ReportOptions(7));
        var md = Text(r, "SUMMARY.md");
        Assert.Contains("Nothing was recorded", md);
        Assert.Contains("does not mean the computer is safe", md);
        Assert.DoesNotContain("all clear", All(r), StringComparison.OrdinalIgnoreCase);
        foreach (var line in Text(r, "findings.jsonl").Split('\n', StringSplitOptions.RemoveEmptyEntries))
            Assert.Equal(1, JsonDocument.Parse(line).RootElement.GetProperty("schema_version").GetInt32());
        using var man = JsonDocument.Parse(Text(r, "manifest.json"));
        Assert.True(man.RootElement.GetProperty("nothing_recorded").GetBoolean());
        Assert.Equal(3, md.Split("\n").Count(l => l.Length > 2 && char.IsDigit(l[0]) && l[1] == '.'));   // the three suggested questions
    }

    [Fact]
    public void A_large_database_gives_bounded_files_and_the_cost_is_measured()
    {
        using var t = new TempStore();
        var s = t.Store;
        var rev0 = s.Revision;
        using (var tx = s.Conn.BeginTransaction())
        {
            for (var i = 0; i < 100_000; i++)
                s.Exec("INSERT INTO findings(key,category,class,notable,fingerprint,reasons,exe_path,first_seen,last_seen,status,user,command_line) VALUES($k,'Autorun',$c,$n,'fp',$r,$p,$t,$t,$st,'PC\\bob_dummy','x.exe --token=abc123def')",
                    tx, ("$k", "run:" + i), ("$c", i % 7 == 0 ? "NewUnsigned" : "NewSigned"), ("$n", i % 7 == 0 ? 1 : 0), ("$r", i % 3 == 0 ? "new_entity,unsigned" : "new_entity"),
                    ("$p", @"C:\Users\bob_dummy\p" + i + ".exe"), ("$t", Store.Iso(T0)), ("$st", i % 5 == 0 ? "resolved" : "open"));
            for (var i = 0; i < 10_000; i++)
            {
                var inc = new Incident($"I-{i:D10}", i % 4 == 0 ? "High" : "Medium", 40 + i % 50, 0.5, "Something on this computer changed", Store.Iso(T0), Store.Iso(T0),
                    [.. Enumerable.Range(0, 30).Select(k => new Member($"k{i}-{k}", "finding", "Autorun", "NewUnsigned", @"C:\Users\bob_dummy\z.exe", Store.Iso(T0), ["new_entity"], [], "Unsigned"))],
                    ["new_entity", "unsigned"], [], [], ["Check it"], [], false);
                s.Exec("INSERT INTO incidents(id,status,severity,risk,confidence,first_seen,last_seen,body) VALUES($i,'open',$sv,$r,0.5,$t,$t,$b)", tx,
                    ("$i", inc.Id), ("$sv", inc.Severity), ("$r", inc.Risk), ("$t", Store.Iso(T0)), ("$b", JsonSerializer.Serialize(inc, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower })));
            }
            tx.Commit();
        }
        using var me = Process.GetCurrentProcess();
        var cpu0 = me.TotalProcessorTime; var sw = Stopwatch.StartNew();
        var r = FindingsReport.Build(s, T0.AddHours(1), new ReportOptions(7));
        sw.Stop(); me.Refresh();
        var cpu = (me.TotalProcessorTime - cpu0).TotalMilliseconds;
        output.WriteLine($"MEASURED 100k findings + 10k incidents: wall {sw.ElapsedMilliseconds} ms, process CPU {cpu:0} ms; " +
            string.Join(", ", r.Files.Select(f => $"{f.Name} {f.Bytes.Length:N0} B")) + $"; truncated={r.Truncated}");
        Assert.True(Text(r, "SUMMARY.md").Length <= FindingsReport.SummaryLimit);
        Assert.True(r.Files.Single(f => f.Name == "findings.jsonl").Bytes.Length <= FindingsReport.MaxJsonBytes);
        Assert.True(r.Truncated);
        Assert.Contains("Showing", Text(r, "SUMMARY.md"));
        Assert.DoesNotContain("bob_dummy", All(r));
        Assert.DoesNotContain("abc123def", All(r));
        Assert.Equal(rev0 + 110_000, s.Revision);   // reading changed nothing
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(60));
    }

    [Fact]
    public void The_report_code_uses_no_network_api()
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null && !Directory.Exists(Path.Combine(dir, "src", "GhostFence.Engine"))) dir = Path.GetDirectoryName(dir);
        Assert.NotNull(dir);
        foreach (var f in new[] { "FindingsReport.cs", "ReportScrub.cs", "ReportFolder.cs" })
        {
            var src = File.ReadAllText(Path.Combine(dir!, "src", "GhostFence.Engine", f));
            foreach (var bad in new[] { "System.Net", "HttpClient", "Socket", "WebRequest", "Dns." }) Assert.DoesNotContain(bad, src);
        }
    }

    [Fact]
    public void The_scheduler_coalesces_by_revision_and_gap_and_the_loop_appends_the_ledger_line()
    {
        var dir = Tmp("sched"); Directory.CreateDirectory(dir);
        var db = Path.Combine(dir, "ghostfence.db");
        try
        {
            using var t = new TempStore(db);
            SeedPersonal(t.Store);
            ReportFolder.Prepare(dir, service: false, []);
            var now = DateTime.UtcNow;
            var sch = new ReportScheduler(dir, db, now.AddMinutes(-10));
            void Settle() { while (sch.Running is { IsAlive: true } th) th.Join(); }
            sch.Poll(t.Store, now); Settle();
            var daily = Directory.GetDirectories(ReportFolder.Dir(dir), "daily-*");
            Assert.Single(daily);
            sch.Poll(t.Store, now.AddMinutes(1)); Settle();                 // the line is appended by the loop's call
            Assert.Contains(t.Store.Rows("SELECT payload FROM audit_ledger WHERE payload LIKE 'report %'"), r => ((string)r[0]!).Contains("manifest_sha256="));
            var ledgerRows = (long)t.Store.Scalar("SELECT COUNT(*) FROM audit_ledger")!;
            sch.Poll(t.Store, now.AddMinutes(30)); Settle();                // same revision, same day: nothing
            Assert.Equal(ledgerRows, (long)t.Store.Scalar("SELECT COUNT(*) FROM audit_ledger")!);
            Findings.Reconcile(t.Store, [new Finding("run:new", Category.Autorun, FindingClass.NewUnsigned, true, ["new_entity"], new Observation("t", Category.Autorun, "seen", "run:new", T0) { ExecutablePath = @"C:\x\n.exe" })], [], T0);
            var mtime = File.GetLastWriteTimeUtc(Path.Combine(daily[0], "SUMMARY.md"));
            sch.Poll(t.Store, now.AddMinutes(31)); Settle();                // revision moved and the gap has passed
            sch.Poll(t.Store, now.AddMinutes(32)); Settle();
            Assert.True(File.GetLastWriteTimeUtc(Path.Combine(daily[0], "SUMMARY.md")) >= mtime);
            Assert.Equal(2, t.Store.Rows("SELECT 1 FROM audit_ledger WHERE payload LIKE 'report %'").Count);
        }
        finally { Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools(); try { Directory.Delete(dir, true); } catch (IOException) { } }
    }

    [Fact]
    public void The_ipc_export_is_typed_limited_and_writes_redacted_files_under_reports()
    {
        var dir = Tmp("ipc"); Directory.CreateDirectory(dir);
        try
        {
            using var t = new TempStore();
            SeedPersonal(t.Store);
            var lines = new List<string>();
            var ex = new ReportExporter(dir, lines.Add);
            var ok = JsonDocument.Parse(IpcApi.Handle(t.Store, """{"v":1,"id":1,"method":"report.export","params":{"days":7}}""", default, ex)).RootElement;
            Assert.True(ok.GetProperty("ok").GetBoolean());
            var folder = ok.GetProperty("result").GetProperty("folder").GetString()!;
            Assert.StartsWith(ReportFolder.Dir(dir), folder);
            Assert.Empty(ReportFolder.Verify(folder, out _));
            Assert.DoesNotContain(Dummy, File.ReadAllText(Path.Combine(folder, "SUMMARY.md")));
            Assert.Single(lines);
            Assert.Contains("\"code\":\"bad_request\"", IpcApi.Handle(t.Store, """{"v":1,"id":1,"method":"report.export","params":{"days":99}}""", default, ex));
            Assert.Contains("\"code\":\"unavailable\"", IpcApi.Handle(t.Store, """{"v":1,"id":1,"method":"report.export","params":{"days":1}}"""));
        }
        finally { Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools(); Directory.Delete(dir, true); }
    }

    [Fact]
    public void The_reports_folder_gives_a_reader_read_only_access_and_nobody_else_any()
    {
        var dir = Tmp("acl"); Directory.CreateDirectory(dir);
        const string reader = "S-1-5-21-1-2-3-1001";
        try
        {
            var reports = ReportFolder.Prepare(dir, service: true, [reader]);
            var rules = new DirectoryInfo(reports).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
            Assert.Contains(rules, r => r.IdentityReference.Value == reader && (r.FileSystemRights & FileSystemRights.WriteData) == 0 && (r.FileSystemRights & FileSystemRights.ReadData) != 0);
            Assert.All(rules.Where(r => r.IdentityReference.Value != reader), r => Assert.Contains(r.IdentityReference.Value, new[] { "S-1-5-18", "S-1-5-32-544" }));
            Assert.Single(rules, r => r.IdentityReference.Value == reader);
        }
        finally
        {
            var rp = Path.Combine(dir, "Reports");
            if (Directory.Exists(rp))
            {
                var di = new DirectoryInfo(rp); var sec = di.GetAccessControl();
                sec.SetAccessRuleProtection(false, false);
                sec.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
                di.SetAccessControl(sec);
            }
            Directory.Delete(dir, true);
        }
    }
}
