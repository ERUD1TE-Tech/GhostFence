using GhostFence.Engine;

namespace GhostFence.Tests;

public sealed class TrustTests
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);

    private static Finding Fnd(string key, Category c, string hash, string[] reasons, DateTime t) =>
        new(key, c, FindingClass.NewUnsigned, true, reasons,
            new Observation("test", c, "seen", key, t) { ExecutablePath = @"C:\Users\bob\x.exe", Hash = hash, SignatureStatus = "Unsigned" });

    private static void Raise(Store s, string key, Category c, string hash, DateTime t, params string[] reasons) =>
        Findings.Reconcile(s, [Fnd(key, c, hash, reasons, t)], [], t);

    private static string Open(Store s) // an open incident over one autorun finding
    {
        Raise(s, "autorun:x", Category.Autorun, "H1", T0, "persistence", "unsigned", "user_writable_path");
        Incidents.Refresh(s, T0.AddMinutes(1), consumeAlerts: false);
        return Incidents.List(s).Single().Id;
    }

    [Fact]
    public void Preview_changes_nothing_and_add_removes_the_finding_from_queue_and_incident_and_ledgers_it()
    {
        using var t = new TempStore();
        var id = Open(t.Store);
        Assert.Single(Trust.Preview(t.Store, id));
        Assert.Empty(Trust.List(t.Store));
        Assert.Single(Incidents.List(t.Store));

        var made = Trust.Add(t.Store, id, "my tool", T0.AddMinutes(2));
        Assert.Single(made);
        Assert.Empty(Findings.Open(t.Store));
        Incidents.Refresh(t.Store, T0.AddMinutes(3), consumeAlerts: false);
        Assert.Empty(Incidents.List(t.Store));
        Assert.Null(Ledger.Verify(t.Store));
        Assert.Empty(Trust.Add(t.Store, id, "", T0.AddMinutes(4)));          // idempotent: no duplicate decision
    }

    [Fact]
    public void A_changed_fingerprint_resurfaces_a_trusted_item()
    {
        using var t = new TempStore();
        var id = Open(t.Store);
        Trust.Add(t.Store, id, "", T0.AddMinutes(2));
        Raise(t.Store, "autorun:x", Category.Autorun, "H2-different-binary", T0.AddMinutes(5), "persistence", "unsigned", "user_writable_path");
        Assert.Single(Findings.Open(t.Store));
        Incidents.Refresh(t.Store, T0.AddMinutes(6), consumeAlerts: false);
        Assert.Single(Incidents.List(t.Store));
    }

    [Fact]
    public void Revoke_restores_the_item_and_unknown_targets_throw()
    {
        using var t = new TempStore();
        var id = Open(t.Store);
        var row = Trust.Add(t.Store, id, "", T0.AddMinutes(2)).Single();
        Assert.NotNull(Trust.Revoke(t.Store, row.Id, T0.AddMinutes(3))!.RevokedAt);
        Assert.Single(Findings.Open(t.Store));
        Assert.Empty(Trust.List(t.Store));
        Assert.Single(Trust.List(t.Store, all: true));
        Assert.Throws<KeyNotFoundException>(() => Trust.Preview(t.Store, "nope"));
    }

    [Fact]
    public void Event_only_incidents_cannot_be_trusted_but_can_be_acknowledged_until_they_escalate()
    {
        using var t = new TempStore();
        var s = t.Store;
        s.Insert(new Observation("Security", Category.Event, "audit_log_cleared", "event:security:7", T0));
        var id = Assert.Single(Incidents.Refresh(s, T0.AddMinutes(1))).Id;
        Assert.Throws<InvalidOperationException>(() => Trust.Preview(s, id));

        Assert.True(Incidents.Acknowledge(s, id, T0.AddMinutes(2)));
        Assert.False(Incidents.Acknowledge(s, id, T0.AddMinutes(2)));       // only open incidents
        Assert.Empty(Incidents.Refresh(s, T0.AddMinutes(3)));
        Assert.Empty(Incidents.List(s));                                    // hidden
        Assert.Equal("acknowledged", Incidents.Get(s, id)!.Status);
    }

    [Fact]
    public void An_acknowledged_incident_reopens_and_alerts_when_its_severity_band_rises()
    {
        using var t = new TempStore();
        var s = t.Store;
        Raise(s, "exe:x", Category.Executable, "H1", T0, "new_entity", "unsigned", "user_writable_path");
        Assert.Empty(Incidents.Refresh(s, T0.AddMinutes(1)));               // Medium: stored, not alerted
        var id = Incidents.List(s).Single().Id;
        Assert.True(Incidents.Acknowledge(s, id, T0.AddMinutes(2)));
        Assert.Empty(Incidents.Refresh(s, T0.AddMinutes(3)));
        Assert.Equal("acknowledged", Incidents.Get(s, id)!.Status);         // same severity stays quiet

        Raise(s, "autorun:x", Category.Autorun, "H1", T0.AddMinutes(4), "new_entity", "persistence", "unsigned", "user_writable_path");
        var alert = Assert.Single(Incidents.Refresh(s, T0.AddMinutes(5)));  // chain -> High
        Assert.Equal(id, alert.Id);
        Assert.Equal("open", Incidents.Get(s, id)!.Status);
    }

    [Fact]
    public void A_manual_refresh_does_not_consume_the_monitors_pending_alert()
    {
        using var t = new TempStore();
        Raise(t.Store, "autorun:x", Category.Autorun, "H1", T0, "persistence", "unsigned", "user_writable_path");
        Assert.Empty(Incidents.Refresh(t.Store, T0.AddMinutes(1), consumeAlerts: false));
        Assert.Single(Incidents.Refresh(t.Store, T0.AddMinutes(2)));        // the monitor still gets it
        Assert.Empty(Incidents.Refresh(t.Store, T0.AddMinutes(3)));
    }
}
