using System.Text.Json;
using GhostFence.Engine;
using Microsoft.Data.Sqlite;

namespace GhostFence.Tests;

public sealed class TrustLibraryTests
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);

    // Expiry is judged by SQLite's real clock (the NotTrusted predicate is shared SQL), so these tests use real-clock-relative expiries.
    private static string OpenFinding(Store s)
    {
        var o = new Observation("test", Category.Autorun, "seen", "autorun:x", T0) { ExecutablePath = @"C:\Users\bob\x.exe", Hash = "H1", SignatureStatus = "Unsigned" };
        Findings.Reconcile(s, [new Finding("autorun:x", Category.Autorun, FindingClass.NewUnsigned, true, ["persistence", "unsigned"], o)], [], T0);
        Incidents.Refresh(s, T0.AddMinutes(1), consumeAlerts: false);
        return Incidents.List(s).Single().Id;
    }

    [Fact]
    public void Expired_trust_does_not_match_and_the_finding_reopens()
    {
        using var t = new TempStore();
        var id = OpenFinding(t.Store);
        var row = Trust.Add(t.Store, id, "", T0.AddMinutes(2), DateTime.UtcNow.AddDays(-1)).Single();
        Assert.Equal("expired", row.Status(DateTime.UtcNow));
        Assert.Single(Findings.Open(t.Store));
        Assert.False(Trust.IsTrusted(t.Store, "autorun:x", (string)t.Store.Scalar("SELECT fingerprint FROM findings")!, null, (int)(long)t.Store.Scalar("SELECT fp_version FROM findings")!));
        Assert.Null(Ledger.Verify(t.Store));
    }

    [Fact]
    public void Unexpired_and_no_expiry_trust_both_match()
    {
        using var t = new TempStore();
        var id = OpenFinding(t.Store);
        var row = Trust.Add(t.Store, id, "", T0.AddMinutes(2), DateTime.UtcNow.AddDays(30)).Single();
        Assert.Equal("active", row.Status(DateTime.UtcNow));
        Assert.Empty(Findings.Open(t.Store));
        Trust.Revoke(t.Store, row.Id, T0.AddMinutes(3));
        Assert.Single(Findings.Open(t.Store));
        Assert.Null(Trust.Add(t.Store, id, "", T0.AddMinutes(4)).Single().ExpiresAt); // default grant has no expiry
        Assert.Empty(Findings.Open(t.Store));
    }

    [Fact]
    public void Revoke_records_reason_and_ledgers_it()
    {
        using var t = new TempStore();
        var id = OpenFinding(t.Store);
        var row = Trust.Add(t.Store, id, "", T0.AddMinutes(2)).Single();
        var revoked = Trust.Revoke(t.Store, row.Id, T0.AddMinutes(3), null, "installer replaced it")!;
        Assert.Equal("installer replaced it", revoked.RevokedReason);
        Assert.Equal("revoked", revoked.Status(T0));
        Assert.NotNull(t.Store.Scalar("SELECT updated_at FROM trust_decisions WHERE id=$i", null, ("$i", row.Id)));
        Assert.Contains(t.Store.Rows("SELECT payload FROM audit_ledger").Select(r => (string)r[0]!), d => d.Contains($"trust {row.Id} revoked: installer replaced it"));
    }

    [Fact]
    public void Export_has_the_listed_fields_and_no_command_line()
    {
        using var t = new TempStore();
        var id = OpenFinding(t.Store);
        t.Store.Exec("UPDATE findings SET command_line='secret-token-123 --pw hunter2'");
        var exp = DateTime.UtcNow.AddDays(5);
        var row = Trust.Add(t.Store, id, "my tool", T0.AddMinutes(2), exp).Single();
        Trust.Revoke(t.Store, row.Id, T0.AddMinutes(3), null, "done");
        var json = Trust.Export(t.Store);
        Assert.DoesNotContain("hunter2", json);
        Assert.DoesNotContain("secret-token", json);
        var e = JsonDocument.Parse(json).RootElement.EnumerateArray().Single();
        foreach (var f in new[] { "id", "key", "fingerprint", "fp_version", "summary", "note", "created_at", "expires_at", "revoked_at" })
            Assert.True(e.TryGetProperty(f, out _), f);
        Assert.Equal("autorun:x", e.GetProperty("key").GetString());
        Assert.Equal("my tool", e.GetProperty("note").GetString());
        Assert.Equal(Store.Iso(exp), e.GetProperty("expires_at").GetString());
        Assert.NotNull(e.GetProperty("revoked_at").GetString());
    }

    [Fact]
    public void Migration_from_v12_adds_nullable_columns_and_keeps_rows()
    {
        var path = Path.Combine(Path.GetTempPath(), $"gf-{Guid.NewGuid():N}.db");
        using (var s = new Store(path))
        {
            s.Exec("ALTER TABLE trust_decisions DROP COLUMN expires_at; ALTER TABLE trust_decisions DROP COLUMN revoked_reason; ALTER TABLE trust_decisions DROP COLUMN updated_at; DROP TABLE settings; DROP TABLE hybrid_cache; PRAGMA user_version=12;");
            s.Exec("INSERT INTO trust_decisions(key,fingerprint,summary,created_at) VALUES('svc:a','fp','s','t')");
        }
        SqliteConnection.ClearAllPools();
        using var t = new TempStore(path);
        Assert.Equal(15, t.Store.SchemaVersion);
        Assert.Null(t.Store.Scalar("SELECT expires_at FROM trust_decisions") as string);
        var row = Assert.Single(Trust.List(t.Store));
        Assert.Equal("active", row.Status(DateTime.UtcNow));
        Assert.True(Trust.IsTrusted(t.Store, "svc:a", "fp", null, 1));
    }
}
