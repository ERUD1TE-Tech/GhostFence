using GhostFence.Engine;

namespace GhostFence.Tests;

public class AuditStateTests
{
    private static readonly DateTime T0 = new(2026, 12, 22, 10, 0, 0, DateTimeKind.Utc);
    private const string Pc = "{0CCE922B-69AE-11D9-BED3-505054503030}", Logon = "{0CCE9215-69AE-11D9-BED3-505054503030}";

    private static string Csv(string processCreation, string logon) =>
        "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\r\n" +
        $"PC,System,Process Creation,{Pc},{processCreation},\r\n" +
        $"PC,System,Logon,{Logon},{logon},\r\n";

    private static EventItem Ev(string action = "audit_policy_changed") =>
        new(new Observation("Security", Category.Event, action, "event:security:1", T0), Area.None,
            new Finding("event:security:1", Category.Event, FindingClass.Tamper, true, [action], null));

    [Fact]
    public void The_first_read_is_a_silent_snapshot_and_a_later_removal_is_named_exactly()
    {
        using var t = new TempStore();
        Assert.Empty(AuditState.Refresh(t.Store, T0, () => Csv("Success", "Success and Failure"))!);        // snapshot, nothing to report
        Assert.Empty(AuditState.Refresh(t.Store, T0.AddMinutes(1), () => Csv("Success", "Success and Failure"))!);   // unchanged

        var changes = AuditState.Refresh(t.Store, T0.AddMinutes(2), () => Csv("No Auditing", "Success and Failure"))!;
        var c = Assert.Single(changes);
        Assert.True(c.Reduced);
        Assert.Equal("Process Creation: success auditing turned off", c.Text);
    }

    [Fact]
    public void Turning_something_on_is_a_strengthening_and_not_reduced()
    {
        using var t = new TempStore();
        AuditState.Refresh(t.Store, T0, () => Csv("No Auditing", "Success"));
        var c = Assert.Single(AuditState.Refresh(t.Store, T0.AddMinutes(1), () => Csv("Success", "Success"))!);
        Assert.False(c.Reduced);
        Assert.Equal("Process Creation: success auditing turned on", c.Text);
    }

    [Fact]
    public void An_unreadable_or_all_off_policy_claims_nothing()
    {
        using var t = new TempStore();
        Assert.Null(AuditState.Refresh(t.Store, T0, () => ""));
        Assert.Null(AuditState.Refresh(t.Store, T0, () => Csv("No Auditing", "No Auditing")));
        Assert.Null(AuditState.Refresh(t.Store, T0, () => throw new InvalidOperationException("auditpol failed")));
        Assert.False(AuditState.HasSnapshot(t.Store));
    }

    [Fact]
    public void An_event_is_resolved_by_state_not_by_its_codes()
    {
        using var t = new TempStore();
        // No snapshot yet: the event keeps its code-based reading.
        Assert.Equal("audit_policy_changed", AuditState.Resolve(t.Store, Ev(), T0, () => Csv("Success", "Success")).Obs.Action);

        // With a snapshot: a removal is "reduced" with a finding that names the setting...
        var reduced = AuditState.Resolve(t.Store, Ev(), T0.AddMinutes(1), () => Csv("No Auditing", "Success"));
        Assert.Equal("audit_policy_reduced", reduced.Obs.Action);
        Assert.NotNull(reduced.Finding);
        Assert.Equal("Process Creation: success auditing turned off", reduced.Obs.CommandLine);

        // ...turning it back on is a strengthening with no finding...
        var back = AuditState.Resolve(t.Store, Ev(), T0.AddMinutes(2), () => Csv("Success", "Success"));
        Assert.Equal("audit_policy_strengthened", back.Obs.Action);
        Assert.Null(back.Finding);

        // ...and an event with no net change (a policy refresh) is "unchanged" and never alerts.
        var same = AuditState.Resolve(t.Store, Ev(), T0.AddMinutes(3), () => Csv("Success", "Success"));
        Assert.Equal("audit_policy_unchanged", same.Obs.Action);
        Assert.Null(same.Finding);
    }
}
