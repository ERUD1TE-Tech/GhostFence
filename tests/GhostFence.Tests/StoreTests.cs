using GhostFence.Engine;
using Microsoft.Data.Sqlite;

namespace GhostFence.Tests;

public sealed class TempStore : IDisposable
{
    private readonly string _path;
    public Store Store { get; }
    public TempStore(string? path = null) => Store = new Store(_path = path ?? Path.Combine(Path.GetTempPath(), $"gf-{Guid.NewGuid():N}.db"));

    public void Dispose()
    {
        Store.Dispose();
        SqliteConnection.ClearAllPools();
        foreach (var f in Directory.GetFiles(Path.GetTempPath(), Path.GetFileName(_path) + "*"))
            File.Delete(f);
    }
}

public class StoreTests
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void Opens_in_wal_mode_at_latest_schema()
    {
        using var t = new TempStore();
        Assert.Equal(10, t.Store.SchemaVersion);
        Assert.Equal("wal", t.Store.Scalar("PRAGMA journal_mode"));
    }

    [Fact]
    public void Reopening_does_not_remigrate_or_lose_data()
    {
        var path = Path.Combine(Path.GetTempPath(), $"gf-{Guid.NewGuid():N}.db");
        using var t = new TempStore(path);
        t.Store.Insert(new Observation("t", Category.Process, "seen", "k1", T0));
        using var again = new Store(path);
        Assert.Equal(1L, again.Scalar("SELECT COUNT(*) FROM observations"));
    }
    [Fact]
    public void Observation_keeps_schema_version_and_raw_evidence()
    {
        using var t = new TempStore();
        t.Store.Insert(new Observation("proc", Category.Process, "seen", "exe:abc", T0)
            { Hash = "abc", RawPayload = "{\"pid\":4}" });
        Assert.Equal(1L, t.Store.Scalar("SELECT schema_version FROM observations"));
        Assert.Equal("{\"pid\":4}", t.Store.Scalar(
            "SELECT r.data FROM observations o JOIN raw_payload r ON r.id=o.raw_id"));
    }

    [Fact]
    public void Entity_first_seen_is_preserved_and_last_seen_advances()
    {
        using var t = new TempStore();
        t.Store.Insert(new Observation("s", Category.Service, "seen", "svc:x", T0) { Hash = "h1" });
        t.Store.Insert(new Observation("s", Category.Service, "seen", "svc:x", T0.AddHours(1)));
        Assert.Equal(Store.Iso(T0), t.Store.Scalar("SELECT first_seen FROM entities WHERE key='svc:x'"));
        Assert.Equal(Store.Iso(T0.AddHours(1)), t.Store.Scalar("SELECT last_seen FROM entities WHERE key='svc:x'"));
        Assert.Equal("h1", t.Store.Scalar("SELECT hash FROM entities WHERE key='svc:x'")); // null does not erase
    }
}

