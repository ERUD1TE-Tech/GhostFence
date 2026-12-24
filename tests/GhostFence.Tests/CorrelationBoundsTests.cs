using GhostFence.Engine;

namespace GhostFence.Tests;

/// <summary>GF-013: correlation is deterministic, bounded, reports when a bound bites, and does not merge unrelated things.</summary>
public sealed class CorrelationBoundsTests
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);
    private static double Secs(DateTime t) => (t - DateTime.UnixEpoch).TotalSeconds;
    private static readonly string[] Heavy = ["new_entity", "persistence", "unsigned", "user_writable_path"];

    private static Fact F(string key, string? exe, string? hash, DateTime t, string? user = "bob") => new()
    {
        Key = key, Category = "Autorun", Label = nameof(FindingClass.NewUnsigned), Reasons = Heavy, ExePath = exe, Hash = hash, User = user, T = Secs(t),
    };

    private static List<Incident> Build(IReadOnlyList<Fact> facts, Action<string>? note = null, int budget = RuleSet.DefaultBudget) =>
        Correlator.Build(Model.Default, facts, _ => false, [], note, budget);

    private static string Shape(List<Incident> l) =>
        string.Join("|", l.OrderBy(i => i.Id, StringComparer.Ordinal).Select(i => i.Id + ":" + string.Join(",", i.Members.Select(m => m.Key).Order(StringComparer.Ordinal))));

    [Fact]
    public void Delivery_order_does_not_change_incident_ids_or_members()
    {
        var facts = new List<Fact>
        {
            F("a1", @"C:\u\a.exe", "H1", T0), F("a2", @"C:\u\a.exe", "H1", T0.AddMinutes(1)),
            F("b1", @"C:\u\b.exe", "H2", T0), F("b2", null, "H2", T0.AddMinutes(2)),
            F("c1", @"C:\u\c.exe", "H3", T0.AddMinutes(3)),
        };
        var want = Shape(Build(facts));
        Assert.Equal(3, Build(facts).Count);
        var rng = new Random(7);
        for (var n = 0; n < 20; n++)
            Assert.Equal(want, Shape(Build([.. facts.OrderBy(_ => rng.Next())])));
    }

    [Fact]
    public void Same_path_with_changed_fingerprint_does_not_merge()
    {
        var r = Build([F("old", @"C:\u\a.exe", "H1", T0), F("new", @"C:\u\a.exe", "H2", T0.AddMinutes(1))]);
        Assert.Equal(2, r.Count);
    }

    [Fact]
    public void Same_path_far_apart_in_time_does_not_merge_but_close_does()
    {
        Assert.Equal(2, Build([F("x1", @"C:\u\a.exe", "H1", T0), F("x2", @"C:\u\a.exe", "H1", T0.AddDays(30))]).Count);
        Assert.Single(Build([F("y1", @"C:\u\a.exe", "H1", T0), F("y2", @"C:\u\a.exe", "H1", T0.AddHours(3))]));
    }

    [Fact]
    public void Unrelated_users_and_reused_process_slots_do_not_merge()
    {
        // two launches that reuse the same pid-like command line but are different programs for different users
        var a = F("p1", @"C:\u\one.exe", "HA", T0, "alice"); var b = F("p2", @"C:\u\two.exe", "HB", T0.AddSeconds(5), "carol");
        Assert.Equal(2, Build([a, b]).Count);
    }

    [Fact]
    public void Rule_search_budget_truncates_deterministically_and_says_so()
    {
        var rule = Model.Default.Rules.First();
        var facts = Enumerable.Range(0, 500).Select(i => F("k" + i, @"C:\u\" + i + ".exe", "H" + i, T0.AddSeconds(i))).ToList();
        _ = RuleSet.Match(rule, facts, 50, out var cut);
        Assert.True(cut);
        _ = RuleSet.Match(rule, facts, int.MaxValue, out var full);
        Assert.False(full);
        var notes = new List<string>();
        Build(facts, notes.Add, budget: 10);
        Assert.Contains(notes, n => n.Contains("budget"));
        Assert.Equal(Shape(Build(facts, null, 10)), Shape(Build([.. facts.AsEnumerable().Reverse()], null, 10)));    }

    [Fact]
    public void Event_load_work_plateaus_and_minor_traffic_cannot_starve_weighted_events()
    {
        var m = Model.Default;
        var weightedAction = m.Cfg.Risk.Keys.First(k => k == "logon_guessing" || k == "failed_logon" || k == "account_created");
        int Loaded(int minor)
        {
            using var t = new TempStore();
            var s = t.Store;
            var now = T0.AddHours(1);
            s.Insert(new Observation("test", Category.Event, weightedAction, "event:weighted:1", T0));   // the OLDEST event
            for (var i = 0; i < minor; i++) s.Insert(new Observation("test", Category.Event, "zz_minor_traffic", "event:minor:" + i, T0.AddSeconds(1 + i % 3000)));
            var notes = new List<string>();
            var facts = Incidents.LoadFacts(s, now, m, notes.Add);
            Assert.Contains(facts, f => f.Key == "event:weighted:1");
            if (minor > Incidents.MinorEventCap) Assert.Contains(notes, n => n.Contains("minor"));
            return facts.Count;
        }
        var small = Loaded(1000);
        var big = Loaded(3000);
        Assert.Equal(small, big);                       // 3x the history, same work
        Assert.Equal(Incidents.MinorEventCap + 1, big);
    }

    [Fact]
    public void Ipv4_mapped_addresses_are_one_source_and_counts_have_finite_windows()
    {
        Assert.Equal("8.8.8.8", Identity.NormalizeIp("::ffff:8.8.8.8"));
        Assert.Equal("8.8.8.8", Identity.NormalizeIp("8.8.8.8"));
        Assert.Equal("-", Identity.NormalizeIp("-"));

        using var t = new TempStore();
        var s = t.Store;
        void Fail(string ip, DateTime at, string key)
        {
            var o = new Observation("test", Category.Event, "failed_logon", key, at) { CommandLine = $"bob from {ip} (type 3)" };
            s.Insert(o);
            Identity.Correlate(s, o);
        }
        long Guess() => (long)s.Scalar("SELECT COUNT(*) FROM observations WHERE action='logon_guessing'")!;
        for (var i = 0; i < 4; i++) Fail("::ffff:8.8.8.8", T0.AddSeconds(i), "event:f:" + i);   // spelled the mapped way
        Fail("8.8.8.8", T0.AddSeconds(5), "event:f:4");                                       // fifth, plain spelling
        Assert.Equal(1, Guess());

        for (var i = 0; i < 4; i++) Fail("9.9.9.9", T0.AddHours(-3).AddSeconds(i), "event:s:" + i);   // stale failures
        Fail("9.9.9.9", T0, "event:s:9");
        Assert.Equal(1, Guess());                                                                   // old ones did not count
    }
}
