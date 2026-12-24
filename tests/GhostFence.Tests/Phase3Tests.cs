using System.Text.Json;
using GhostFence.Engine;

namespace GhostFence.Tests;

public sealed class ScoringTests
{
    private static readonly Model M = Model.Default;

    [Fact]
    public void Shipped_rules_load_and_prove_themselves_with_fixtures()
    {
        Assert.Equal(8, M.Rules.Length);
        Assert.All(M.Rules, r => { Assert.Contains(r.Fixtures, f => f.Expect); Assert.Contains(r.Fixtures, f => !f.Expect); });
    }

    [Fact]
    public void Score_is_noisy_or_then_reducers()
    {
        Assert.Equal(35, M.Score(["unsigned"], []), 0.01);
        Assert.Equal(38.25, M.Score(["unsigned", "new_entity"], []), 0.1);   // 1-(.65*.95)
        Assert.Equal(17.5, M.Score(["unsigned"], ["valid_signature"]), 0.01);
        Assert.Equal(35, M.Score(["unsigned", "unsigned"], []), 0.01);       // a factor counts once
        Assert.Equal("Critical", M.Band(90)); Assert.Equal("High", M.Band(60)); Assert.Equal("Medium", M.Band(30)); Assert.Equal("Low", M.Band(29.9));
    }

    [Fact]
    public void Weak_signals_alone_never_reach_high()
    {
        Assert.True(M.Score(["new_entity", "hash_changed", "no_executable"], []) < M.Cfg.AlertRisk);
    }

    [Fact]
    public void Derived_factors_come_from_the_command_line_and_account()
    {
        var f = new Fact { ExePath = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", User = "NT AUTHORITY\\SYSTEM",
            Cmd = "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=", Reasons = ["persistence"] };
        Assert.Equal(["persistence", "lolbin_target", "encoded_command", "runs_as_system"], M.Factors(f));
        Assert.DoesNotContain("encoded_command", M.Factors(new Fact { Cmd = "powershell.exe -NoProfile -File a.ps1" }));
    }

    [Fact]
    public void Loader_rejects_rules_that_cannot_prove_themselves()
    {
        string One(string extra, string fixtures) => $$"""
            {"rules":[{"id":"r","title":"t","steps":[{"kind":"finding"},{"kind":"finding"}],"within_seconds":60,
              "explanation":"e","actions":[],{{extra}}"fixtures":[{{fixtures}}]}]}
            """;
        const string pos = """{"name":"p","expect":true,"items":[{"key":"a","t":0},{"key":"b","t":1}]}""";
        const string neg = """{"name":"n","expect":false,"items":[{"key":"a","t":0},{"key":"b","t":999}]}""";
        const string wrongNeg = """{"name":"n","expect":false,"items":[{"key":"a","t":0},{"key":"b","t":1}]}""";

        Assert.NotEmpty(RuleSet.Parse(One("", $"{pos},{neg}"), M.Cfg));
        Assert.Contains("negative", Assert.Throws<InvalidDataException>(() => RuleSet.Parse(One("", pos), M.Cfg)).Message);
        Assert.Contains("failed", Assert.Throws<InvalidDataException>(() => RuleSet.Parse(One("", $"{pos},{wrongNeg}"), M.Cfg)).Message);
        Assert.Contains("join key", Assert.Throws<InvalidDataException>(() => RuleSet.Parse(One("\"join\":[\"colour\"],", $"{pos},{neg}"), M.Cfg)).Message);
        Assert.Contains("2 steps", Assert.Throws<InvalidDataException>(() => RuleSet.Parse(
            """{"rules":[{"id":"r","title":"t","steps":[{"kind":"finding"}],"within_seconds":1,"explanation":"e","actions":[],"fixtures":[]}]}""", M.Cfg)).Message);
    }
}

public sealed class CorrelatorTests
{
    private static readonly Model M = Model.Default;
    private static readonly HashSet<string> NoPartial = [];

    private static Fact Persist(string key, string exe, double t = 0) => new()
    {
        Key = key, Category = "Autorun", Label = "NewUnsigned", Reasons = ["persistence", "unsigned", "user_writable_path"],
        ExePath = exe, SigStatus = "Unsigned", T = t,
    };

    [Fact]
    public void Shared_hosts_never_link_unrelated_items()
    {
        var host = @"C:\Windows\System32\rundll32.exe";
        Assert.Equal(2, Correlator.Build(M, [Persist("a", host), Persist("b", host)], _ => false, NoPartial).Count);
        Assert.Single(Correlator.Build(M, [Persist("a", @"C:\Users\bob\x.exe"), Persist("b", @"C:\Users\bob\x.exe")], _ => false, NoPartial));
    }

    [Fact]
    public void Time_proximity_alone_does_not_link()
    {
        Assert.Equal(2, Correlator.Build(M, [Persist("a", @"C:\Users\bob\a.exe", 0), Persist("b", @"C:\Users\bob\b.exe", 1)], _ => false, NoPartial).Count);
    }

    [Fact]
    public void Quiet_signed_changes_make_no_incident()
    {
        var f = new Fact { Key = "s", Category = "Autorun", Label = "NewSigned", Reasons = ["new_entity", "persistence"], ExePath = @"C:\Program Files\A\a.exe", SigStatus = "Valid" };
        Assert.Empty(Correlator.Build(M, [f], _ => true, NoPartial));
    }

    [Fact]
    public void An_unsigned_member_keeps_the_incident_suspicious_even_if_another_is_signed()
    {
        var signed = new Fact { Key = "s", Category = "Executable", Label = "NewSigned", Reasons = ["new_entity"], ExePath = @"C:\Users\bob\x.exe", SigStatus = "Valid" };
        var inc = Assert.Single(Correlator.Build(M, [signed, Persist("p", @"C:\Users\bob\x.exe")], _ => false, NoPartial));
        Assert.Empty(inc.Reducers);
    }

    [Fact]
    public void Confidence_is_separate_from_risk_and_drops_when_a_sensor_is_partial()
    {
        var ev = new Fact { Key = "e", Kind = "event", Category = "Event", Label = "audit_log_cleared" };
        var clean = Assert.Single(Correlator.Build(M, [ev], _ => false, NoPartial));
        Assert.Equal(0.85, clean.Confidence, 0.001);
        var unres = Persist("u", @"C:\Users\bob\u.exe") ; unres = new Fact { Key = "u", Category = "Autorun", Reasons = unres.Reasons, ExePath = unres.ExePath, SigStatus = "Unresolved" };
        var weak = Assert.Single(Correlator.Build(M, [unres], _ => false, NoPartial));
        var partial = Assert.Single(Correlator.Build(M, [unres], _ => false, ["Autorun"]));
        Assert.Equal(weak.Confidence - 0.15, partial.Confidence, 0.001);
        Assert.True(partial.PartialCoverage);
        Assert.InRange(weak.Confidence, 0.05, 0.95);
    }

    [Fact]
    public void Incident_id_is_stable_for_the_same_oldest_member()
    {
        var a = Correlator.Build(M, [Persist("k1", @"C:\Users\bob\x.exe", 5)], _ => false, NoPartial)[0].Id;
        var b = Correlator.Build(M, [Persist("k1", @"C:\Users\bob\x.exe", 5), Persist("k2", @"C:\Users\bob\x.exe", 99)], _ => false, NoPartial)[0].Id;
        Assert.Equal(a, b);
        Assert.Matches("^I-[0-9A-F]{10}$", a);
    }

    [Fact]
    public void Narrative_is_plain_evidence_based_and_never_claims_a_threat_or_an_action()
    {
        var inc = Correlator.Build(M, [Persist("k1", @"C:\Users\bob\x.exe")], _ => false, NoPartial)[0];
        var text = Narrative.Render(inc);
        Assert.Contains(@"C:\Users\bob\x.exe", text);
        Assert.Contains("no valid digital signature", text);
        Assert.Contains("GhostFence has not changed anything", text);
        Assert.Contains("anomaly, not a confirmed threat", text);
        Assert.Equal(text, Narrative.Render(inc)); // deterministic
    }
}

public sealed class IncidentLifecycleTests
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);
    private const string Exe = @"C:\Users\bob\x.exe";

    private static Observation Obs(string key, Category c, DateTime t) =>
        new("test", c, "seen", key, t) { ExecutablePath = Exe, Hash = "H1", SignatureStatus = "Unsigned" };

    private static Finding Fnd(string key, Category c, FindingClass cl, string[] reasons, DateTime t) =>
        new(key, c, cl, true, reasons, Obs(key, c, t));

    private static void Raise(Store s, Finding f, DateTime t) => Findings.Reconcile(s, [f], [], t);

    [Fact]
    public void Dropper_chain_becomes_one_incident_and_one_alert_then_escalates_once()
    {
        using var t = new TempStore();
        var s = t.Store;

        Raise(s, Fnd("exe:x", Category.Executable, FindingClass.NewUnsigned, ["new_entity", "unsigned", "user_writable_path"], T0), T0);
        Assert.Empty(Incidents.Refresh(s, T0.AddMinutes(1)));                       // Medium: stored, not alerted
        var only = Assert.Single(Incidents.List(s));
        Assert.Equal("Medium", only.Severity);

        Raise(s, Fnd("autorun:x", Category.Autorun, FindingClass.NewUnsigned, ["new_entity", "persistence", "unsigned", "user_writable_path"], T0.AddMinutes(2)), T0.AddMinutes(2));
        var alert = Assert.Single(Incidents.Refresh(s, T0.AddMinutes(3)));          // chain -> High -> one alert
        Assert.Equal(only.Id, alert.Id);                                            // same incident, older id kept
        Assert.Equal(2, alert.Members.Count);
        Assert.Contains("chain_program_then_persistence", alert.Chains);
        Assert.Empty(Incidents.Refresh(s, T0.AddMinutes(4)));                       // unchanged state never re-alerts

        s.Insert(new Observation("Security", Category.Event, "audit_log_cleared", "event:security:1", T0.AddMinutes(5)));
        var esc = Assert.Single(Incidents.Refresh(s, T0.AddMinutes(6)));            // band escalated -> alert once more
        Assert.Equal("Critical", esc.Severity);
        Assert.Equal(alert.Id, esc.Id);
        Assert.Empty(Incidents.Refresh(s, T0.AddMinutes(7)));
        Assert.Single(Incidents.List(s));
    }

    [Fact]
    public void A_lone_severe_event_is_an_incident_and_resolves_when_it_ages_out()
    {
        using var t = new TempStore();
        t.Store.Insert(new Observation("Security", Category.Event, "audit_log_cleared", "event:security:7", T0));
        var a = Assert.Single(Incidents.Refresh(t.Store, T0.AddMinutes(1)));
        Assert.Equal("The Security log was erased", a.Title);
        Assert.Empty(Incidents.Refresh(t.Store, T0.AddHours(25)));
        Assert.Empty(Incidents.List(t.Store));
        Assert.Equal("resolved", Assert.Single(Incidents.List(t.Store, all: true)).Status);
    }

    [Fact]
    public void Resolved_persistence_finding_resolves_its_incident()
    {
        using var t = new TempStore();
        var s = t.Store;
        Raise(s, Fnd("autorun:x", Category.Autorun, FindingClass.NewUnsigned, ["persistence", "unsigned", "user_writable_path"], T0), T0);
        Assert.Single(Incidents.Refresh(s, T0.AddMinutes(1)));
        Findings.Reconcile(s, [], [Category.Autorun], T0.AddMinutes(2));            // cause removed, sensor complete
        Incidents.Refresh(s, T0.AddMinutes(3));
        Assert.Empty(Incidents.List(s));
    }

    [Fact]
    public void Incident_body_survives_a_round_trip_and_status_reads_back()
    {
        using var t = new TempStore();
        Raise(t.Store, Fnd("autorun:x", Category.Autorun, FindingClass.NewUnsigned, ["persistence", "unsigned", "user_writable_path"], T0), T0);
        var a = Incidents.Refresh(t.Store, T0.AddMinutes(1))[0];
        var got = Incidents.Get(t.Store, a.Id)!;
        Assert.Equal(a.Risk, got.Risk);
        Assert.Equal(a.Factors, got.Factors);
        Assert.Null(Incidents.Get(t.Store, "I-NOPE"));
        Assert.True(t.Store.SchemaVersion >= 4);
    }
}
