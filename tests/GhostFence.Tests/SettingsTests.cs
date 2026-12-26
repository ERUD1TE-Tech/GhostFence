using System.Text;
using System.Text.Json;
using GhostFence.Client;
using GhostFence.Engine;
using Microsoft.Data.Sqlite;

namespace GhostFence.Tests;

/// <summary>Settings (docs/rnd/SETTINGS_DESIGN.md): defaults, validation, alert levels, holds, the confirmation flow, feature seams and the client.</summary>
public sealed class SettingsTests
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);
    private sealed record Person(bool Elevated = true, string Sid = "S-1-5-21-1-2-3-1001", string InteractiveSid = "S-1-5-21-1-2-3-1001") : IClientIdentity;

    private static void SeedFinding(Store s) =>
        Findings.Reconcile(s, [new Finding("run:hkcu\\x\\y", Category.Autorun, FindingClass.NewUnsigned, true,
            ["new_entity", "persistence", "unsigned", "user_writable_path"],
            new Observation("test", Category.Autorun, "seen", "run:hkcu\\x\\y", T0) { ExecutablePath = @"C:\Users\bob\x.exe", Hash = "H", SignatureStatus = "Unsigned" })], [], T0);

    /// <summary>A model in which the seeded finding's incident has exactly this severity and (not) strong evidence; the alert bar is 1 so only the level decides.</summary>
    private static Model Mk(string severity, bool strong)
    {
        var c = Model.Default.Cfg;
        var bands = severity switch { "Medium" => new Bands(1, 998, 999), "High" => new Bands(1, 2, 999), _ => new Bands(1, 2, 3) };
        return new Model(c with { Bands = bands, AlertRisk = 1, CriticalNeedsWeight = null, Confidence = c.Confidence with { EvidenceStrong = strong ? 0 : 2, EvidencePartial = 0 } }, Model.Default.Rules);
    }

    private static void Set(Store s, DateTime now, params (string, string)[] kv) =>
        Settings.Set(s, new SettingsRequest(kv.Where(p => !p.Item1.StartsWith("expected:")).ToDictionary(p => p.Item1, p => p.Item2),
            kv.Where(p => p.Item1.StartsWith("expected:")).ToDictionary(p => p.Item1[9..], p => p.Item2)), now);

    private static int Alerts(Store s, DateTime now, Model m) => Incidents.Refresh(s, now, m).Count;

    // ---- defaults, damage, validation ---------------------------------------------------------------------------------

    [Fact]
    public void A_new_install_is_quiet_with_the_documented_feature_defaults_and_no_problems()
    {
        using var t = new TempStore();
        var st = Settings.Read(t.Store, T0);
        Assert.Equal("quiet", st.AlertLevel);
        Assert.True(st.On(Settings.ProcessAudit) && st.On(Settings.EventLogs) && st.On(Settings.MinorEvents));
        Assert.True(st.On(Settings.ListeningPorts));
        Assert.Empty(st.Problems);
        Assert.Null(st.SnoozeUntil);
        Assert.Equal("off", st.Digest);
    }

    [Fact]
    public void An_install_that_already_had_ledger_rows_becomes_balanced_and_an_empty_one_becomes_quiet()
    {
        string Upgraded(bool withHistory)
        {
            var path = Path.Combine(Path.GetTempPath(), $"gf-{Guid.NewGuid():N}.db");
            using (var s = new Store(path))
            {
                s.Exec("DROP TABLE settings; DROP TABLE hybrid_cache; PRAGMA user_version=13;");
                if (withHistory) Ledger.Append(s, "an old row", T0);
            }
            SqliteConnection.ClearAllPools();
            using var t = new TempStore(path);
            Assert.Equal(15, t.Store.SchemaVersion);
            return Settings.Read(t.Store, T0).AlertLevel;
        }
        Assert.Equal("balanced", Upgraded(true));
        Assert.Equal("quiet", Upgraded(false));
    }

    [Fact]
    public void An_install_that_already_had_findings_becomes_balanced()
    {
        var path = Path.Combine(Path.GetTempPath(), $"gf-{Guid.NewGuid():N}.db");
        using (var s = new Store(path)) { SeedFinding(s); s.Exec("DROP TABLE settings; DROP TABLE hybrid_cache; DELETE FROM audit_ledger; PRAGMA user_version=13;"); }
        SqliteConnection.ClearAllPools();
        using var t = new TempStore(path);
        Assert.Equal("balanced", Settings.Read(t.Store, T0).AlertLevel);
    }

    [Fact]
    public void Damaged_and_unknown_values_fall_back_to_the_default_and_are_reported_in_settings_get()
    {
        using var t = new TempStore();
        var s = t.Store;
        s.Exec("INSERT INTO settings(key,value,updated_at) VALUES ('alert_level','loud','x'),('feature.minor_events','maybe','x'),('quiet_hours','25:00-26:00','x'),('colour','red','x')");
        var st = Settings.Read(s, T0);
        Assert.Equal("quiet", st.AlertLevel);
        Assert.True(st.On(Settings.MinorEvents));
        Assert.Equal("", st.Values[Settings.QuietHours]);
        Assert.Equal(4, st.Problems.Count);
        var r = JsonDocument.Parse(IpcApi.Handle(s, """{"v":1,"id":1,"method":"settings.get"}""")).RootElement.GetProperty("result");
        Assert.Equal(4, r.GetProperty("problems").GetArrayLength());
        Assert.Equal("quiet", r.GetProperty("alert_level").GetString());
    }

    [Fact]
    public void A_snooze_without_an_expiry_is_damaged_and_an_expired_one_is_simply_over()
    {
        using var t = new TempStore();
        t.Store.Exec("INSERT INTO settings(key,value,updated_at) VALUES ('snooze_until',$v,'x')", null, ("$v", Store.Iso(T0.AddHours(1))));   // no expires_at
        Assert.Single(Settings.Read(t.Store, T0).Problems);
        t.Store.Exec("UPDATE settings SET expires_at=value");
        Assert.Empty(Settings.Read(t.Store, T0).Problems);
        Assert.NotNull(Settings.Read(t.Store, T0).SnoozeUntil);
        Assert.Null(Settings.Read(t.Store, T0.AddHours(2)).SnoozeUntil);
    }

    [Fact]
    public void A_change_writes_one_ledger_line_per_key_with_old_new_and_expiry_and_shows_in_history()
    {
        using var t = new TempStore();
        var until = Store.Iso(T0.AddHours(1));
        Set(t.Store, T0, ("alert_level", "balanced"), ("snooze_until", until));
        var lines = t.Store.Rows("SELECT payload FROM audit_ledger WHERE payload LIKE 'setting %' ORDER BY seq").Select(r => (string)r[0]!).ToList();
        Assert.Equal(["setting alert_level old=quiet new=balanced expires=-", $"setting snooze_until old=- new={until} expires={until}"], lines);
        Assert.Null(Ledger.Verify(t.Store));
        var h = JsonDocument.Parse(JsonSerializer.Serialize(Settings.History(t.Store))).RootElement;
        Assert.Equal(2, h.GetArrayLength());
        var level = h.EnumerateArray().Single(x => x.GetProperty("what").GetString() == "alert_level");
        Assert.Equal("quiet", level.GetProperty("old").GetString());
        Assert.Equal("balanced", level.GetProperty("new").GetString());
        Settings.Set(t.Store, new SettingsRequest(new Dictionary<string, string> { ["alert_level"] = "balanced" }, new Dictionary<string, string>()), T0);   // no change: no line
        Assert.Equal(2, (long)t.Store.Scalar("SELECT COUNT(*) FROM audit_ledger WHERE payload LIKE 'setting %'")!);
    }

    [Fact]
    public void A_stale_expectation_is_a_conflict_and_nothing_changes()
    {
        using var t = new TempStore();
        var e = Assert.Throws<DecisionError>(() => Set(t.Store, T0, ("alert_level", "thorough"), ("expected:alert_level", "balanced")));
        Assert.Equal("conflict", e.Reason);
        Assert.Equal("quiet", Settings.Read(t.Store, T0).AlertLevel);
        Set(t.Store, T0, ("alert_level", "thorough"), ("expected:alert_level", "quiet"));   // the right expectation goes through
        Assert.Equal("thorough", Settings.Read(t.Store, T0).AlertLevel);
    }

    [Theory]
    [InlineData("feature.listening_ports", "maybe")]
    [InlineData("feature.nonsense", "on")]
    [InlineData("alert_level", "loud")]
    [InlineData("feature.event_logs", "yes")]
    [InlineData("quiet_hours", "22:00-22:00")]
    [InlineData("digest", "9am")]
    [InlineData("snooze_until", "2020-01-01T00:00:00Z")]              // already over
    [InlineData("snooze_until", "2030-01-01T00:00:00Z")]              // longer than a week
    [InlineData("digest_released", "2026-12-20")]                     // internal
    public void Unknown_and_invalid_changes_are_refused_and_nothing_is_written(string key, string value)
    {
        using var t = new TempStore();
        Assert.Throws<DecisionError>(() => Set(t.Store, T0, (key, value)));
        Assert.Equal(0, (long)t.Store.Scalar("SELECT COUNT(*) FROM audit_ledger WHERE payload LIKE 'setting %'")!);
        Assert.Equal(0, (long)t.Store.Scalar("SELECT COUNT(*) FROM settings")!);
    }

    [Fact]
    public void Listening_ports_is_a_real_switch_that_round_trips_and_core_rows_are_locked_in_the_output()
    {
        using var t = new TempStore();
        JsonElement Features() => JsonDocument.Parse(IpcApi.Handle(t.Store, """{"v":1,"id":1,"method":"settings.get"}""")).RootElement.GetProperty("result");
        var f0 = Features().GetProperty("features").EnumerateArray().Single(x => x.GetProperty("key").GetString() == "feature.listening_ports");
        Assert.Equal("on", f0.GetProperty("state").GetString());   // default on
        Assert.False(f0.GetProperty("locked").GetBoolean());
        Set(t.Store, T0, ("feature.listening_ports", "off"));
        Assert.False(Settings.Read(t.Store, T0).On(Settings.ListeningPorts));
        Set(t.Store, T0, ("feature.listening_ports", "on"));
        Assert.True(Settings.Read(t.Store, T0).On(Settings.ListeningPorts));
        Assert.Equal(["setting feature.listening_ports old=on new=off expires=-", "setting feature.listening_ports old=off new=on expires=-"],
            t.Store.Rows("SELECT payload FROM audit_ledger WHERE payload LIKE 'setting %' ORDER BY seq").Select(r => (string)r[0]!));   // one ledger line per change
        Set(t.Store, T0, ("feature.listening_ports", "off"));
        var r = Features();
        var f = r.GetProperty("features").EnumerateArray().ToDictionary(x => x.GetProperty("key").GetString()!);
        Assert.Equal("off", f["feature.listening_ports"].GetProperty("state").GetString());
        Assert.False(f["feature.listening_ports"].GetProperty("locked").GetBoolean());
        Assert.False(f["feature.process_audit"].GetProperty("locked").GetBoolean());
        foreach (var core in new[] { "core.registry_run_keys", "core.services", "core.scheduled_tasks", "core.processes" })
        {
            Assert.True(f[core].GetProperty("locked").GetBoolean());
            Assert.Equal("on", f[core].GetProperty("state").GetString());
            Assert.False(string.IsNullOrEmpty(f[core].GetProperty("reason").GetString()));
        }
        Assert.Equal(JsonValueKind.Null, r.GetProperty("snooze_until").ValueKind);
        Assert.Equal(1, r.GetProperty("schema").GetInt32());
    }

    // ---- alert levels ---------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData("quiet", "Critical", 90, 0.1, true)]
    [InlineData("quiet", "High", 70, 0.1, true)]
    [InlineData("quiet", "Medium", 65, 0.95, false)]
    [InlineData("balanced", "High", 70, 0.1, true)]
    [InlineData("balanced", "Medium", 65, 0.95, true)]    // strong evidence
    [InlineData("balanced", "Medium", 65, 0.5, false)]    // partial evidence
    [InlineData("balanced", "Low", 65, 0.95, false)]
    [InlineData("thorough", "Medium", 65, 0.1, true)]
    [InlineData("thorough", "Low", 65, 0.1, true)]        // today's behaviour: anything at the bar
    [InlineData("thorough", "Medium", 40, 0.95, false)]   // below the existing bar (60)
    [InlineData("quiet", "Critical", 10, 0.1, true)]      // Critical needs no bar
    public void Each_level_maps_onto_the_alert_bar_and_critical_always_passes(string level, string severity, double risk, double confidence, bool expected) =>
        Assert.Equal(expected, Settings.Alertable(level, severity, risk, confidence, Model.Default));

    [Fact]
    public void Quiet_balanced_and_thorough_assign_alert_seq_differently_to_the_same_medium_incident_and_scores_never_change()
    {
        var seen = new Dictionary<string, (double Risk, string Sev, double Conf)>();
        foreach (var (level, strong, expected) in new[] { ("quiet", true, 0), ("balanced", false, 0), ("balanced", true, 1), ("thorough", false, 1) })
        {
            using var t = new TempStore();
            SeedFinding(t.Store);
            if (level != "quiet") Set(t.Store, T0, ("alert_level", level));
            Assert.Equal(expected, Alerts(t.Store, T0.AddMinutes(1), Mk("Medium", strong)));
            var inc = Incidents.List(t.Store).Single();                     // visible in every case
            Assert.Equal("open", inc.Status);
            Assert.Equal(expected == 1, inc.AlertSeq is not null);
            seen[$"{level}/{strong}"] = (inc.Risk, inc.Severity, inc.Confidence);
        }
        Assert.Single(seen.Values.Distinct());                              // identical stored score, severity and confidence under every setting
    }

    [Fact]
    public void Raising_the_level_alerts_a_still_open_incident_that_was_below_the_old_level()
    {
        using var t = new TempStore();
        SeedFinding(t.Store);
        Assert.Equal(0, Alerts(t.Store, T0.AddMinutes(1), Mk("Medium", true)));
        Set(t.Store, T0.AddMinutes(2), ("alert_level", "balanced"));
        Assert.Equal(1, Alerts(t.Store, T0.AddMinutes(3), Mk("Medium", true)));
    }

    [Fact]
    public void Critical_interrupts_at_every_level_and_during_snooze_and_quiet_hours()
    {
        foreach (var hold in new[] { "none", "snooze", "quiet_hours" })
            foreach (var level in Settings.Levels)
            {
                using var t = new TempStore();
                SeedFinding(t.Store);
                Set(t.Store, T0, ("alert_level", level));
                if (hold == "snooze") Set(t.Store, T0, ("snooze_until", Store.Iso(T0.AddHours(3))));
                if (hold == "quiet_hours") Set(t.Store, T0, ("quiet_hours", $"{T0.ToLocalTime().AddHours(-1):HH:mm}-{T0.ToLocalTime().AddHours(1):HH:mm}"));
                Assert.Equal(1, Alerts(t.Store, T0.AddMinutes(1), Mk("Critical", false)));
                Assert.NotNull(Incidents.List(t.Store).Single().AlertSeq);
            }
    }

    // ---- holds: snooze, quiet hours, digest -----------------------------------------------------------------------------

    [Fact]
    public void A_snoozed_non_critical_incident_stays_visible_and_is_alerted_at_the_first_refresh_after_the_snooze_ends()
    {
        using var t = new TempStore();
        SeedFinding(t.Store);
        Set(t.Store, T0, ("alert_level", "thorough"), ("snooze_until", Store.Iso(T0.AddHours(1))));
        var m = Mk("Medium", true);
        Assert.Equal(0, Alerts(t.Store, T0.AddMinutes(1), m));
        var held = Incidents.List(t.Store).Single();
        Assert.Equal("open", held.Status);                       // still in Now / Review / Activity
        Assert.Null(held.AlertSeq);
        Assert.Empty(Incidents.Pending(t.Store, 0));
        Assert.Equal(0, Alerts(t.Store, T0.AddMinutes(59), m));
        Assert.Equal(1, Alerts(t.Store, T0.AddMinutes(61), m));  // expired: not lost
        var after = Incidents.List(t.Store).Single();
        Assert.Equal(1, after.AlertSeq);
        Assert.Equal((held.Risk, held.Severity), (after.Risk, after.Severity));
        Assert.Equal(0, Alerts(t.Store, T0.AddMinutes(62), m));  // and only once
    }

    [Fact]
    public void Quiet_hours_hold_non_critical_alerts_and_release_them_when_the_window_ends()
    {
        using var t = new TempStore();
        SeedFinding(t.Store);
        var local = T0.ToLocalTime();
        Set(t.Store, T0, ("alert_level", "thorough"), ("quiet_hours", $"{local.AddHours(-1):HH:mm}-{local.AddHours(1):HH:mm}"));
        Assert.Equal(0, Alerts(t.Store, T0, Mk("Medium", true)));
        Assert.Equal("open", Incidents.List(t.Store).Single().Status);
        Assert.Equal(1, Alerts(t.Store, T0.AddHours(2), Mk("Medium", true)));
    }

    [Fact]
    public void A_digest_holds_non_critical_alerts_until_its_time_then_releases_them_once_a_day()
    {
        using var t = new TempStore();
        SeedFinding(t.Store);
        var morning = new DateTime(2026, 12, 20, 10, 0, 0, DateTimeKind.Local).ToUniversalTime();
        Set(t.Store, morning, ("alert_level", "thorough"), ("digest", "12:00"));
        var m = Mk("Medium", true);
        Assert.Equal(0, Alerts(t.Store, morning, m));
        Assert.Equal(1, Alerts(t.Store, morning.AddMinutes(150), m));          // 12:30 local
        Assert.Equal("2026-12-20", Settings.Read(t.Store, morning).Values[Settings.DigestReleased]);
    }

    // ---- would_interrupt_7d ---------------------------------------------------------------------------------------------

    [Fact]
    public void Would_interrupt_counts_recorded_incidents_of_the_last_seven_days_per_level()
    {
        using var t = new TempStore();
        void Add(string id, string status, string sev, double risk, double conf, DateTime last) =>
            t.Store.Exec("INSERT INTO incidents(id,status,severity,risk,confidence,first_seen,last_seen,body) VALUES($i,$st,$sv,$r,$c,$l,$l,'{}')", null,
                ("$i", id), ("$st", status), ("$sv", sev), ("$r", risk), ("$c", conf), ("$l", Store.Iso(last)));
        Add("I-A", "open", "Critical", 90, 0.9, T0.AddDays(-1));
        Add("I-B", "resolved", "High", 70, 0.5, T0.AddDays(-2));
        Add("I-C", "open", "Medium", 65, 0.9, T0.AddDays(-3));       // strong evidence
        Add("I-D", "open", "Medium", 65, 0.5, T0.AddDays(-3));
        Add("I-E", "open", "Medium", 40, 0.9, T0.AddDays(-3));       // below the alert bar at every level
        Add("I-F", "resolved", "High", 70, 0.5, T0.AddDays(-10));    // older than a week
        Add("I-G", "merged", "High", 70, 0.5, T0.AddDays(-1));       // merged into another incident
        Assert.Equal((2, 3, 4), Settings.WouldInterrupt7d(t.Store, T0));
        var r = JsonDocument.Parse(IpcApi.Handle(t.Store, """{"v":1,"id":1,"method":"settings.get"}""")).RootElement.GetProperty("result").GetProperty("would_interrupt_7d");   // the wire shape (counted at the real clock)
        Assert.All(new[] { "quiet", "balanced", "thorough" }, k => Assert.Equal(JsonValueKind.Number, r.GetProperty(k).ValueKind));
    }

    // ---- the control pipe -----------------------------------------------------------------------------------------------

    private static (TempStore T, CtlApi Api) Rig()
    {
        var t = new TempStore();
        return (t, new CtlApi(new DecisionBroker(() => Environment.TickCount64), new InlineWriter(t.Store)));
    }

    private static JsonElement Call(CtlApi api, Store s, IClientIdentity who, string method, object p) =>
        JsonDocument.Parse(api.Handle(s, who, JsonSerializer.Serialize(new { v = 1, id = 7, method, @params = p }))).RootElement.Clone();

    private static string? Reason(JsonElement r) => r.TryGetProperty("error", out var e) && e.TryGetProperty("reason", out var x) ? x.GetString() : null;

    [Fact]
    public void Raising_protection_applies_at_once_for_an_administrator_and_is_ledgered()
    {
        var (t, api) = Rig(); using var _ = t;
        var r = Call(api, t.Store, new Person(), "settings.set", new { alert_level = "thorough" });
        Assert.True(r.GetProperty("ok").GetBoolean());
        Assert.Equal("thorough", r.GetProperty("result").GetProperty("alert_level").GetString());
        Assert.Equal(1, (long)t.Store.Scalar("SELECT COUNT(*) FROM audit_ledger WHERE payload LIKE 'setting alert_level old=quiet new=thorough%'")!);
    }

    [Fact]
    public void Lowering_protection_needs_the_preview_and_confirm_flow_and_a_non_administrator_cannot_do_either()
    {
        var (t, api) = Rig(); using var _ = t;
        var patch = new { features = new Dictionary<string, string> { ["feature.minor_events"] = "off" } };
        var direct = Call(api, t.Store, new Person(), "settings.set", patch);
        Assert.False(direct.GetProperty("ok").GetBoolean());
        Assert.Equal("confirm_required", Reason(direct));
        Assert.True(Settings.Read(t.Store, T0).On(Settings.MinorEvents));

        Assert.Equal("not_elevated", Reason(Call(api, t.Store, new Person(Elevated: false), "settings.preview", patch)));
        var pre = Call(api, t.Store, new Person(), "settings.preview", patch).GetProperty("result");
        Assert.Equal("settings", pre.GetProperty("op").GetString());
        var nonce = pre.GetProperty("nonce").GetString();
        var hash = pre.GetProperty("state_hash").GetString();

        Assert.Equal("wrong_identity", Reason(Call(api, t.Store, new Person(Sid: "S-1-5-21-9-9-9-1"), "settings.set", new { nonce, state_hash = hash })));   // burns the nonce
        Assert.True(Settings.Read(t.Store, T0).On(Settings.MinorEvents));

        var pre2 = Call(api, t.Store, new Person(), "settings.preview", patch).GetProperty("result");
        var done = Call(api, t.Store, new Person(), "settings.set", new { nonce = pre2.GetProperty("nonce").GetString(), state_hash = pre2.GetProperty("state_hash").GetString() });
        Assert.True(done.GetProperty("ok").GetBoolean());
        Assert.False(Settings.Read(t.Store, T0).On(Settings.MinorEvents));
        Assert.Equal(1, (long)t.Store.Scalar("SELECT COUNT(*) FROM audit_ledger WHERE payload LIKE 'setting feature.minor_events old=on new=off%'")!);
        Assert.Equal(1, (long)t.Store.Scalar("SELECT COUNT(*) FROM audit_ledger WHERE payload LIKE 'decision % settings done%'")!);
    }

    [Fact]
    public void A_change_made_after_the_preview_is_a_drift_and_a_stale_expectation_a_conflict_on_the_pipe()
    {
        var (t, api) = Rig(); using var _ = t;
        var patch = new { alert_level = "balanced" };
        Assert.Equal("conflict", Reason(Call(api, t.Store, new Person(), "settings.set", new { alert_level = "thorough", expected = new Dictionary<string, string> { ["alert_level"] = "balanced" } })));
        var down = new { features = new Dictionary<string, string> { ["feature.event_logs"] = "off" } };
        var pre = Call(api, t.Store, new Person(), "settings.preview", down).GetProperty("result");
        Set(t.Store, T0, ("feature.event_logs", "off"));                                        // something else got there first
        Assert.Equal("drift", Reason(Call(api, t.Store, new Person(), "settings.set", new { nonce = pre.GetProperty("nonce").GetString(), state_hash = pre.GetProperty("state_hash").GetString() })));
        Assert.True(Call(api, t.Store, new Person(), "settings.set", patch).GetProperty("ok").GetBoolean());
    }

    [Fact]
    public void Switching_listening_ports_off_needs_the_confirm_flow_like_other_protection_and_switching_it_back_on_does_not()
    {
        var (t, api) = Rig(); using var _ = t;
        object Patch(string v) => new { features = new Dictionary<string, string> { ["feature.listening_ports"] = v } };
        Assert.Equal("confirm_required", Reason(Call(api, t.Store, new Person(), "settings.set", Patch("off"))));
        Assert.True(Settings.Read(t.Store, T0).On(Settings.ListeningPorts));
        var pre = Call(api, t.Store, new Person(), "settings.preview", Patch("off")).GetProperty("result");
        Assert.True(Call(api, t.Store, new Person(), "settings.set", new { nonce = pre.GetProperty("nonce").GetString(), state_hash = pre.GetProperty("state_hash").GetString() }).GetProperty("ok").GetBoolean());
        Assert.False(Settings.Read(t.Store, T0).On(Settings.ListeningPorts));
        Assert.True(Call(api, t.Store, new Person(), "settings.set", Patch("on")).GetProperty("ok").GetBoolean());   // raising protection needs no confirmation
        Assert.True(Settings.Read(t.Store, T0).On(Settings.ListeningPorts));
    }

    // ---- feature seams ----------------------------------------------------------------------------------------------------

    [Fact]
    public void Switched_off_features_stop_their_events_from_being_read_and_minor_ones_from_being_kept()
    {
        using var t = new TempStore();
        Set(t.Store, T0, ("feature.process_audit", "off"), ("feature.event_logs", "off"), ("feature.minor_events", "off"));
        var off = Settings.Read(t.Store, T0);
        Assert.False(Settings.Collects(off, new EventDef("Security", 4688, "process_created", Area.Process)));
        Assert.False(Settings.Collects(off, new EventDef("Microsoft-Windows-DNS-Client/Operational", 3008, WinLog.Action)));
        Assert.True(Settings.Collects(off, new EventDef("Security", 1102, "audit_log_cleared", Severe: true)));   // core tamper detection stays on
        var minor = new EventItem(new Observation("System", Category.Event, "task_updated", "event:system:1", T0), Area.Task, null);
        Assert.False(Settings.Keeps(off, minor, Model.Default));
        Assert.True(Settings.Keeps(off, minor with { Finding = new Finding("event:system:1", Category.Event, FindingClass.Tamper, true, ["x"], minor.Obs) }, Model.Default));
        Assert.True(Settings.Keeps(Settings.DefaultState, minor, Model.Default));

        const string xml = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Channel>Security</Channel><EventID>1102</EventID><EventRecordID>5</EventRecordID><TimeCreated SystemTime="2026-12-20T10:00:00.000Z"/></System><EventData/></Event>""";
        Assert.NotNull(EventMap.TryParse(xml, out _, d => Settings.Collects(off, d)));
        Assert.Null(EventMap.TryParse(xml, out _, _ => false));
    }

    // ---- the client -------------------------------------------------------------------------------------------------------

    private sealed class Canned(string reply) : Stream
    {
        private readonly MemoryStream _in = new(Encoding.UTF8.GetBytes(reply + "\n"));
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => _in.Read(buffer, offset, count);
        public override void Write(byte[] buffer, int offset, int count) { }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }

    private static GhostFenceClient Client(params string[] replies)
    {
        var i = 0;
        return new GhostFenceClient(_ => Task.FromResult<Stream>(new Canned(replies[Math.Min(i++, replies.Length - 1)])));
    }

    private static GhostFenceClient Down() => new(_ => throw new FileNotFoundException("no pipe"));

    [Fact]
    public async Task GetSettings_reads_the_contract_and_is_known_only_while_the_monitor_is_fresh()
    {
        using var t = new TempStore();
        Set(t.Store, T0, ("alert_level", "balanced"));
        var settings = IpcApi.Handle(t.Store, """{"v":1,"id":1,"method":"settings.get"}""");
        var status = IpcApi.Handle(t.Store, """{"v":1,"id":1,"method":"status"}""");   // no host heartbeat in this database: the monitor has not reported

        var stale = await Client(settings, status).GetSettings();
        Assert.Equal(ReadingState.Stale, stale.State);                       // never plain Known
        Assert.Equal("balanced", stale.Value!.AlertLevel);
        Assert.Equal(4, stale.Value.Features.Count(f => f.Locked));          // the four core rows; every switchable feature, listening ports included, can be changed
        Assert.Equal(1, stale.Value.Schema);
        Assert.Single(stale.Value.History);

        new Pipeline(t.Store, new Dictionary<Area, ISensor>()).Health("host", "ok", "x", DateTime.UtcNow);
        var fresh = await Client(IpcApi.Handle(t.Store, """{"v":1,"id":1,"method":"settings.get"}"""), IpcApi.Handle(t.Store, """{"v":1,"id":1,"method":"status"}""")).GetSettings();
        Assert.Equal(ReadingState.Known, fresh.State);
        Assert.Equal(0, fresh.Value!.WouldInterrupt7d.Quiet);
    }

    [Fact]
    public async Task Client_failures_are_never_a_plain_success()
    {
        var down = await Down().GetSettings();
        Assert.Equal((ReadingState.Unavailable, Why.Down), (down.State, down.Reason));
        var set = await Down().SetSettings(new SettingsPatch(AlertLevel: "thorough"));
        Assert.Equal((ReadingState.Unavailable, Why.Down), (set.State, set.Reason));
        var preview = await Down().PreviewSettings(new SettingsPatch(AlertLevel: "thorough"));
        Assert.Equal(ReadingState.Unavailable, preview.State);

        var junk = await Client("not json").SetSettings(new SettingsPatch(AlertLevel: "thorough"));
        Assert.Equal((ReadingState.Unavailable, Why.Protocol), (junk.State, junk.Reason));
        var timeoutLike = await new GhostFenceClient(_ => throw new TimeoutException()).SetSettings(new SettingsPatch());
        Assert.Equal((ReadingState.Unavailable, Why.Timeout), (timeoutLike.State, timeoutLike.Reason));
        var denied = await new GhostFenceClient(_ => throw new UnauthorizedAccessException()).GetSettings();
        Assert.Equal(ReadingState.Denied, denied.State);
    }

    [Fact]
    public async Task A_refusal_is_reported_with_its_reason_and_keeps_the_last_known_settings()
    {
        var (t, api) = Rig(); using var _ = t;
        var refused = api.Handle(t.Store, new Person(), JsonSerializer.Serialize(new { v = 1, id = 1, method = "settings.set", @params = new { features = new Dictionary<string, string> { ["feature.minor_events"] = "off" } } }));
        var last = Reading<SettingsInfo>.Known(new SettingsInfo(1, "quiet", [], null, null, "off", new WouldInterrupt(0, 0, 0), []), DateTime.UtcNow);
        var r = await Client(refused).SetSettings(new SettingsPatch(Features: new Dictionary<string, string> { ["feature.minor_events"] = "off" }), last);
        Assert.Equal((ReadingState.Unavailable, "refused:confirm_required"), (r.State, r.Reason));
        Assert.Equal("quiet", r.Value!.AlertLevel);
    }

    [Fact]
    public async Task A_committed_change_comes_back_as_known_effective_settings_and_a_preview_deserializes()
    {
        var (t, api) = Rig(); using var _ = t;
        var set = api.Handle(t.Store, new Person(), JsonSerializer.Serialize(new { v = 1, id = 1, method = "settings.set", @params = new { alert_level = "thorough" } }));
        var r = await Client(set).SetSettings(new SettingsPatch(AlertLevel: "thorough"));
        Assert.Equal(ReadingState.Known, r.State);
        Assert.Equal("thorough", r.Value!.AlertLevel);

        var pre = api.Handle(t.Store, new Person(), JsonSerializer.Serialize(new { v = 1, id = 1, method = "settings.preview", @params = new { alert_level = "quiet" } }));
        var p = await Client(pre).PreviewSettings(new SettingsPatch(AlertLevel: "quiet"));
        Assert.Equal(ReadingState.Known, p.State);
        Assert.Equal("settings", p.Value!.Op);
        Assert.False(string.IsNullOrEmpty(p.Value.Nonce));
    }
}
