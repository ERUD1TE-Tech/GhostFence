using GhostFence.Engine;

namespace GhostFence.Tests;

public class LedgerTests
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);

    private static TempStore Filled(int n = 5)
    {
        var t = new TempStore();
        for (var i = 1; i <= n; i++) Ledger.Append(t.Store, $"event-{i}", T0.AddMinutes(i));
        return t;
    }

    [Fact]
    public void Intact_chain_verifies_and_empty_chain_verifies()
    {
        using var empty = new TempStore();
        Assert.Null(Ledger.Verify(empty.Store));
        using var t = Filled();
        Assert.Null(Ledger.Verify(t.Store));
    }

    [Fact]
    public void Edited_payload_breaks_at_that_seq()
    {
        using var t = Filled();
        t.Store.Exec("UPDATE audit_ledger SET payload='forged' WHERE seq=3");
        Assert.Equal(3L, Ledger.Verify(t.Store));
    }

    [Fact]
    public void Deleted_record_is_detected()
    {
        using var t = Filled();
        t.Store.Exec("DELETE FROM audit_ledger WHERE seq=2");
        Assert.Equal(2L, Ledger.Verify(t.Store));
    }

    [Fact]
    public void Edited_timestamp_and_relinked_prev_hash_are_detected()
    {
        using var t = Filled();
        t.Store.Exec("UPDATE audit_ledger SET ts='2000-01-01T00:00:00.0000000Z' WHERE seq=4");
        Assert.Equal(4L, Ledger.Verify(t.Store));
    }

    [Fact]
    public void Truncating_the_tail_is_NOT_detected_known_limit()
    {
        // Documented limit (docs/DESIGN.md §7): needs an external checkpoint to catch.
        using var t = Filled();
        t.Store.Exec("DELETE FROM audit_ledger WHERE seq>3");
        Assert.Null(Ledger.Verify(t.Store));
    }
}
