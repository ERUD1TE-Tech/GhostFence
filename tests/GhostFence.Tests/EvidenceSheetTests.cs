using System.Text.Json;
using System.Text.RegularExpressions;
using GhostFence.Client;
using GhostFence.Engine;
using Replay = GhostFence.Replay;

namespace GhostFence.Tests;

public sealed class EvidenceSheetTests
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);
    private const string Exe = @"C:\Users\bob\x.exe";

    private static Finding Fnd(string key, Category c, string path, string[] reasons, string? cmd = null, string? hash = "AB12", string? sig = "Unsigned", string? signer = null) =>
        new(key, c, FindingClass.NewUnsigned, true, reasons,
            new Observation("test", c, "seen", key, T0) { ExecutablePath = path, Hash = hash, SignatureStatus = sig, Signer = signer, CommandLine = cmd, User = "bob" });

    private static readonly string[] Persistent = ["new_entity", "persistence", "unsigned", "user_writable_path"];

    private static Incident One(Store s, params Finding[] f)
    {
        Findings.Reconcile(s, f, [], T0);
        Incidents.Refresh(s, T0.AddMinutes(1));
        return Assert.Single(Incidents.List(s));
    }

    [Fact]
    public void One_file_named_by_several_members_is_one_item_with_a_count_and_where_it_runs_from()
    {
        using var t = new TempStore();
        var inc = One(t.Store, Fnd("exe:c:\\users\\bob\\x.exe", Category.Executable, Exe, Persistent),
            Fnd(@"run:hkcu\software\microsoft\windows\currentversion\run\x", Category.Autorun, Exe, Persistent, cmd: Exe + " --silent"));
        var sheet = EvidenceSheet.Build(t.Store, inc);
        var item = Assert.Single(sheet.Items);
        Assert.Equal(Exe, item.Path);
        Assert.Equal(2, item.Instances);
        Assert.Equal(@"hkcu\software\microsoft\windows\currentversion\run\x", item.Rows.Single(r => r.Label == "Run key").Value);
        Assert.Equal(Exe + " --silent", item.Rows.Single(r => r.Label == "Starts with").Value);
        Assert.Equal("bob", item.Rows.Single(r => r.Label == "User").Value);
        Assert.Equal("A folder that ordinary programs can write to", item.Rows.Single(r => r.Label == "Folder").Value);
        Assert.Equal("ab12", item.Rows.Single(r => r.Label == "SHA-256").Value);
        Assert.Equal("Not signed", item.Rows.Single(r => r.Label == "Signature").Value);
        Assert.Equal(1, sheet.Version);
    }

    [Fact]
    public void Command_lines_are_redacted_and_bounded()
    {
        using var t = new TempStore();
        var inc = One(t.Store, Fnd(@"run:hkcu\x\y", Category.Autorun, Exe, Persistent, cmd: Exe + " --password hunter2 " + new string('a', 5000)));
        var cmd = Assert.Single(Assert.Single(EvidenceSheet.Build(t.Store, inc).Items).Rows, r => r.Label == "Starts with").Value;
        Assert.DoesNotContain("hunter2", cmd);
        Assert.Contains("***", cmd);
        Assert.True(cmd.Length <= EvidenceSheet.CommandMax);
    }

    [Fact]
    public void A_fact_that_was_not_stored_is_said_to_be_not_recorded_or_left_out_never_invented()
    {
        using var t = new TempStore();
        var inc = One(t.Store, Fnd(@"run:hkcu\x\y", Category.Autorun, Exe, Persistent, hash: null, sig: null));
        var rows = Assert.Single(EvidenceSheet.Build(t.Store, inc).Items).Rows;
        Assert.Equal("Not recorded", rows.Single(r => r.Label == "SHA-256").Value);
        Assert.Equal("Not recorded", rows.Single(r => r.Label == "Signature").Value);
        Assert.DoesNotContain(rows, r => r.Label is "Size" or "Modified" or "Session" or "Started by" or "Created");   // nothing stored for these
    }

    [Fact]
    public void File_cache_fills_size_modified_and_a_missing_hash_and_expiry_is_said_plainly()
    {
        using var t = new TempStore();
        var mtime = new DateTime(2026, 11, 2, 8, 30, 0, DateTimeKind.Utc);
        t.Store.Exec("INSERT INTO file_cache(path,size,mtime_ticks,hash,sig_status,signer,verified_at) VALUES($p,2048,$m,'CAFE','Expired','Contoso Ltd','2026-12-20T10:00:00Z')", null,
            ("$p", Exe.ToLowerInvariant()), ("$m", mtime.Ticks));
        var inc = One(t.Store, Fnd(@"run:hkcu\x\y", Category.Autorun, Exe, Persistent, hash: null, sig: null));
        var rows = Assert.Single(EvidenceSheet.Build(t.Store, inc).Items).Rows;
        Assert.Equal("cafe", rows.Single(r => r.Label == "SHA-256").Value);
        Assert.Equal("Certificate expired, Contoso Ltd", rows.Single(r => r.Label == "Signature").Value);
        Assert.StartsWith("2.0 KB", rows.Single(r => r.Label == "Size").Value);
        Assert.Equal(mtime.ToString("O"), rows.Single(r => r.Label == "Modified").Value);
    }

    [Fact]
    public void The_full_path_is_never_shortened()
    {
        using var t = new TempStore();
        var path = @"C:\Users\bob\" + string.Join('\\', Enumerable.Repeat(new string('d', 40), 12)) + @"\x.exe";
        var inc = One(t.Store, Fnd(@"run:hkcu\x\y", Category.Autorun, path, Persistent));
        Assert.Equal(path, Assert.Single(EvidenceSheet.Build(t.Store, inc).Items).Path);
    }

    [Fact]
    public void Open_folder_is_offered_only_for_an_existing_file_on_a_local_drive()
    {
        var real = Path.GetTempFileName();
        try
        {
            Assert.Null(LocalFile.WhyNot(real));
            Assert.Equal("the file is no longer there", LocalFile.WhyNot(real + ".gone"));
        }
        finally { File.Delete(real); }
        Assert.Equal("this is not on a local drive", LocalFile.WhyNot(@"\\server\share\x.exe"));
        Assert.Equal("this is not on a local drive", LocalFile.WhyNot("event:security:7"));
        Assert.Equal("this is not on a local drive", LocalFile.WhyNot(@"1:\x.exe"));
        Assert.Equal("this is not on a local drive", LocalFile.WhyNot(null));
    }

    [Fact]
    public void Drivers_are_the_heaviest_distinct_reasons_and_scores_are_untouched()
    {
        using var t = new TempStore();
        var inc = One(t.Store, Fnd(@"run:hkcu\x\y", Category.Autorun, Exe, Persistent));
        var (risk, severity, conf, factors) = (inc.Risk, inc.Severity, inc.Confidence, inc.Factors.ToList());
        var sheet = EvidenceSheet.Build(t.Store, inc);
        Assert.InRange(sheet.Drivers.Count, 2, 4);
        Assert.Equal(sheet.Drivers.Count, sheet.Drivers.Distinct().Count());
        Assert.StartsWith("It has no valid digital signature", sheet.Drivers[0]);   // unsigned 0.35 outweighs writable folder 0.25, persistence 0.20
        Assert.Equal($"{inc.Severity}, {Model.Default.Evidence(inc.Confidence)} evidence", sheet.Verdict);
        Assert.EndsWith(inc.Id, sheet.Reference);
        Assert.Equal((risk, severity, conf), (inc.Risk, inc.Severity, inc.Confidence));
        Assert.Equal(factors, inc.Factors);
        var again = Assert.Single(Incidents.List(t.Store));   // building the sheet changed nothing that is stored
        Assert.Equal((risk, severity, conf), (again.Risk, again.Severity, again.Confidence));
    }

    [Fact]
    public void An_event_sheet_names_what_happened_and_asks_the_right_questions()
    {
        using var t = new TempStore();
        t.Store.Insert(new Observation("Security", Category.Event, "audit_log_cleared", "event:security:7", T0) { User = "S-1-5-18" });
        Incidents.Refresh(t.Store, T0.AddMinutes(1));
        var inc = Assert.Single(Incidents.List(t.Store));
        var sheet = EvidenceSheet.Build(t.Store, inc);
        var item = Assert.Single(sheet.Items);
        Assert.Equal("The Security log was erased", item.Title);
        Assert.Null(item.Path);
        Assert.Equal("Security log, record 7", item.Rows.Single(r => r.Label == "Recorded in").Value);
        Assert.Contains(sheet.Checks, c => c.Contains("administrator access"));
        Assert.InRange(sheet.Checks.Count, 2, 4);
    }

    [Fact]
    public void No_sheet_text_mentions_other_security_products_or_links()
    {
        using var t = new TempStore();
        t.Store.Insert(new Observation("Security", Category.Event, "audit_log_cleared", "event:security:7", T0));
        var inc1 = One(t.Store, Fnd(@"run:hkcu\x\y", Category.Autorun, Exe, Persistent));
        Incidents.Refresh(t.Store, T0.AddMinutes(2));
        foreach (var inc in Incidents.List(t.Store))
        {
            var s = EvidenceSheet.Build(t.Store, inc);
            var all = string.Join('\n', s.Checks.Concat(s.Drivers).Concat(s.Relief).Append(s.Verdict).Concat(s.Items.SelectMany(i => i.Rows.Select(r => r.Value))));
            Assert.DoesNotMatch(new Regex("defender|antivirus|virustotal|https?://", RegexOptions.IgnoreCase), all);
        }
        Assert.NotNull(inc1);
    }

    [Fact]
    public void Incidents_get_adds_the_sheet_and_keeps_every_old_field()
    {
        using var t = new TempStore();
        var inc = One(t.Store, Fnd(@"run:hkcu\x\y", Category.Autorun, Exe, Persistent));
        var reply = JsonDocument.Parse(IpcApi.Handle(t.Store, "{\"v\":1,\"method\":\"incidents.get\",\"params\":{\"id\":\"" + inc.Id + "\"}}")).RootElement.GetProperty("result");
        foreach (var old in new[] { "incident", "evidence", "why", "narrative" }) Assert.True(reply.TryGetProperty(old, out _), old);
        var sheet = JsonSerializer.Deserialize<SheetInfo>(reply.GetProperty("sheet").GetRawText(), new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower, PropertyNameCaseInsensitive = true })!;
        Assert.Equal(1, sheet.Version);
        Assert.Equal(Exe, Assert.Single(sheet.Items).Path);
        Assert.Contains(sheet.Checks, c => c.Contains("Run key"));
    }

    [Theory]
    [InlineData("details-executable")]
    [InlineData("details-persistence")]
    [InlineData("details-event")]
    public void The_replay_fixtures_carry_a_sheet_the_client_contract_can_read(string name)
    {
        var get = Replay.Scenario.Load(Path.Combine(AppContext.BaseDirectory, "scenarios", name + ".json")).Steps[0].Results["incidents.get"]!;
        var sheet = JsonSerializer.Deserialize<SheetInfo>(get["sheet"]!.ToJsonString(), new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower, PropertyNameCaseInsensitive = true })!;
        Assert.Equal(1, sheet.Version);
        Assert.NotEmpty(sheet.Items);
        Assert.All(sheet.Items.SelectMany(i => i.Rows), r => Assert.Contains(r.Format, new[] { "text", "mono", "hash", "time" }));
        Assert.InRange(sheet.Checks.Count, 2, 4);
        Assert.Equal(name == "details-event", sheet.Items[0].Path is null);
    }

    [Fact]
    public void The_narrative_names_a_target_once_and_has_no_second_unusual_section()
    {
        using var t = new TempStore();
        var inc = One(t.Store, Fnd("exe:c:\\users\\bob\\x.exe", Category.Executable, Exe, Persistent), Fnd(@"run:hkcu\x\y", Category.Autorun, Exe, Persistent));
        var text = Narrative.Render(inc);
        Assert.Single(Regex.Matches(text, Regex.Escape(Exe)));
        Assert.DoesNotContain("unusual", text);
        Assert.Contains("anomaly, not a confirmed threat", text);
    }
}
