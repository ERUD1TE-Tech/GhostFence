using GhostFence.Engine;
using Xunit;

namespace GhostFence.Tests;

public class OwnershipRollbackTests
{
    private const string Task = "Microsoft-Windows-TaskScheduler/Operational", Capi = "Microsoft-Windows-CAPI2/Operational";

    private sealed class FakeLogs : WinLog.ILogHost
    {
        public Dictionary<string, bool> On = new() { [Task] = false, [Capi] = false };
        public long Max = 20L * 1024 * 1024;
        public Func<string, bool>? CrashOnEnable;
        public bool IsEnabled(string c) => On.GetValueOrDefault(c, true);
        public void SetEnabled(string c, bool on) { if (on && CrashOnEnable?.Invoke(c) == true) throw new IOException("crash"); On[c] = on; }
        public long SecurityMax() => Max;
        public void SetSecurityMax(long b) => Max = b;
    }

    private sealed class FakeAudit : ProcessAudit.IAuditHost
    {
        public bool Audit, Cmd;
        public ProcessAudit.State Read() => new(Audit, Cmd);
        public void SetAudit(bool on) => Audit = on;
        public void SetCommandLine(bool on) => Cmd = on;
    }

    [Fact]
    public void An_administrator_change_after_enable_is_left_alone_by_off()
    {
        using var t = new TempStore();
        var h = new FakeLogs();
        WinLog.Enable(t.Store, DateTime.UtcNow, h);
        h.Max = 512L * 1024 * 1024;           // administrator raised the Security log further
        h.On[Capi] = false;                   // and switched a log off themselves
        var skipped = new List<string>();
        var undone = WinLog.Disable(t.Store, DateTime.UtcNow, h, skipped);
        Assert.Equal(512L * 1024 * 1024, h.Max);
        Assert.Contains("log:" + Capi, skipped);
        Assert.Contains(skipped, x => x.StartsWith("securitysize:"));
        Assert.DoesNotContain("log:" + Task, skipped);
        Assert.Contains("log:" + Task, undone);
        Assert.False(h.On[Task]);
    }

    [Fact]
    public void Two_enables_then_off_reverts_both()
    {
        using var t = new TempStore();
        var h = new FakeLogs();
        const string Dns = "Microsoft-Windows-DNS-Client/Operational";
        h.On[Capi] = true;                    // already on: not ours
        h.On[Dns] = true;
        WinLog.Enable(t.Store, DateTime.UtcNow, h);                 // takes Task + Security size
        h.On[Dns] = false;
        WinLog.Enable(t.Store, DateTime.UtcNow, h);                 // second enable takes DNS only
        Assert.True(h.On[Dns]);
        var undone = WinLog.Disable(t.Store, DateTime.UtcNow, h);
        Assert.Contains("log:" + Task, undone);
        Assert.Contains("log:" + Dns, undone);
        Assert.False(h.On[Task]);
        Assert.True(h.On[Capi]);
        Assert.Equal(20L * 1024 * 1024, h.Max);
        Assert.Empty(WinLog.OwnedItems(t.Store, "logs"));
    }

    [Fact]
    public void A_crash_between_intent_and_apply_leaves_a_reconcilable_record()
    {
        using var t = new TempStore();
        var h = new FakeLogs { CrashOnEnable = c => c == Capi };
        Assert.Throws<IOException>(() => WinLog.Enable(t.Store, DateTime.UtcNow, h));
        Assert.Contains(Ledger.Tail(t.Store, null, 50), r => r.Payload.StartsWith("logs enable intent=") && r.Payload.Contains(Capi));
        Assert.DoesNotContain(Ledger.Tail(t.Store, null, 50), r => r.Payload.StartsWith("logs enable changed="));
        var skipped = new List<string>();
        var undone = WinLog.Disable(t.Store, DateTime.UtcNow, h, skipped);
        Assert.Contains("log:" + Task, undone);                 // applied before the crash: reverted
        Assert.Contains("log:" + Capi, skipped);                // never applied: reported, not touched
        Assert.Contains("securitysize:" + 20L * 1024 * 1024, skipped);
    }

    [Fact]
    public void More_than_200_unrelated_ledger_rows_do_not_lose_ownership()
    {
        using var t = new TempStore();
        var h = new FakeLogs();
        WinLog.Enable(t.Store, DateTime.UtcNow, h);
        for (var i = 0; i < 450; i++) Ledger.Append(t.Store, "unrelated " + i);
        var undone = WinLog.Disable(t.Store, DateTime.UtcNow, h);
        Assert.Contains("log:" + Task, undone);
        Assert.False(h.On[Task]);
        Assert.Equal(20L * 1024 * 1024, h.Max);
    }

    [Fact]
    public void Process_audit_off_skips_what_an_administrator_changed_and_reverts_the_rest()
    {
        using var t = new TempStore();
        var h = new FakeAudit();
        Assert.Equal(["audit", "cmdline"], ProcessAudit.Enable(t.Store, DateTime.UtcNow, h));
        h.Cmd = false;                          // administrator removed the value themselves
        var skipped = new List<string>();
        Assert.Equal(["audit"], ProcessAudit.Disable(t.Store, DateTime.UtcNow, h, skipped));
        Assert.Equal(["cmdline"], skipped);
        Assert.False(h.Audit);
    }

    [Fact]
    public void Process_audit_walks_all_enable_lines_and_survives_many_rows()
    {
        using var t = new TempStore();
        var h = new FakeAudit { Audit = true };
        ProcessAudit.Enable(t.Store, DateTime.UtcNow, h);       // cmdline only
        for (var i = 0; i < 300; i++) Ledger.Append(t.Store, "unrelated " + i);
        h.Audit = false;
        ProcessAudit.Enable(t.Store, DateTime.UtcNow, h);       // audit only
        Assert.Equal(["cmdline", "audit"], ProcessAudit.Disable(t.Store, DateTime.UtcNow, h));
    }
}
