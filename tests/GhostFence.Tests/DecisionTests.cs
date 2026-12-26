using GhostFence.Engine;

namespace GhostFence.Tests;

/// <summary>The decision engine (docs/DESIGN.md 9m, THREAT_MODEL_F4 invariants I1-I8) against a real temp store, a fake clock and fake identities. No pipe.</summary>
public sealed class DecisionTests
{
    internal static readonly DateTime T0 = new(2026, 12, 21, 10, 0, 0, DateTimeKind.Utc);
    private const string Me = "S-1-5-21-1-2-3-1001", Other = "S-1-5-21-1-2-3-1002";

    private sealed record Who(bool Elevated = true, string Sid = Me, string InteractiveSid = Me) : IClientIdentity;

    /// <summary>Runs work inline but one at a time, like the Host loop thread does.</summary>
    private sealed class Inline(Store s) : IWriter
    {
        public Exception? Throw;
        public T Run<T>(Func<Store, T> work)
        {
            lock (this) { if (Throw is { } e) throw e; return work(s); }
        }
    }

    private sealed class Clock { public long Ms = 1_000; public long Now() => Ms; }

    private static Finding Fnd(string key, string hash, string path = @"C:\Users\bob\x.exe") =>
        new(key, Category.Autorun, FindingClass.NewUnsigned, true, ["persistence", "unsigned", "user_writable_path"],
            new Observation("test", Category.Autorun, "seen", key, T0) { ExecutablePath = path, Hash = hash, SignatureStatus = "Unsigned", CommandLine = path + " --run" });

    internal static void Raise(Store s, string key, string hash, string path = @"C:\Users\bob\x.exe") =>
        Findings.Reconcile(s, [Fnd(key, hash, path)], [], T0);

    internal static string OpenIncident(Store s, string key = "autorun:x")
    {
        Raise(s, key, "H1");
        Incidents.Refresh(s, T0.AddMinutes(1), consumeAlerts: false);
        return Incidents.List(s).Single().Id;
    }

    private static (TempStore T, Clock C, Inline W, DecisionBroker B) Rig()
    {
        var t = new TempStore();
        var c = new Clock();
        return (t, c, new Inline(t.Store), new DecisionBroker(c.Now));
    }

    private static List<string> Trail(Store s) => [.. Ledger.Tail(s, null, 200).Select(r => r.Payload)];

    private static DecisionError Refused(Action a) => Assert.Throws<DecisionError>(a);

    [Fact]
    public void Trust_preview_then_confirm_applies_exactly_what_was_shown_and_ledgers_it()
    {
        var (t, c, w, b) = Rig(); using var _ = t;
        var s = t.Store;
        OpenIncident(s);
        var p = b.Preview(new Who(), "trust", ["autorun:x"], s, w);
        Assert.Equal(1, p.Preview.Items);
        Assert.Contains(@"C:\Users\bob\x.exe", p.Preview.Subject[0].Where);
        Assert.Equal("Unsigned", p.Preview.Subject[0].Signature);
        Assert.NotEmpty(Findings.Open(s));                       // preview changes nothing
        Assert.Empty(Trust.List(s));

        c.Ms += 2_500;
        var done = b.Confirm(new Who(), p.Nonce, p.StateHash, w);
        Assert.Equal("done", done.Outcome);
        Assert.Equal(1, done.Changed);
        Assert.Equal("untrust", done.Undo);
        Assert.Empty(Findings.Open(s));
        Assert.Single(Trust.List(s));
        Assert.Null(Ledger.Verify(s));
        var rows = Trail(s);
        Assert.Contains(rows, r => r.StartsWith("trust 1 granted autorun:x"));
        var decision = Assert.Single(rows, r => r.StartsWith("decision d-"));
        Assert.Contains(" trust done", decision);
        Assert.Contains($"by={Me} as={Me}", decision);
        Assert.Contains("dwell_ms=2500", decision);
        Assert.Contains("mode=service", decision);
        Assert.Matches(@"preview=[0-9a-f]{8}", decision);
        Assert.Equal(0, b.Outstanding);
    }

    [Fact]
    public void A_nonce_commits_at_most_once_even_under_concurrent_confirms()
    {
        var (t, c, w, b) = Rig(); using var _ = t;
        OpenIncident(t.Store);
        var p = b.Preview(new Who(), "trust", ["autorun:x"], t.Store, w);
        var results = new List<string>();
        Parallel.For(0, 8, _ =>
        {
            try { b.Confirm(new Who(), p.Nonce, p.StateHash, w); lock (results) results.Add("done"); }
            catch (DecisionError e) { lock (results) results.Add(e.Reason); }
        });
        Assert.Single(results, r => r == "done");
        Assert.Equal(7, results.Count(r => r == "unknown_nonce"));
        Assert.Single(Trust.List(t.Store));
        Assert.Single(Trail(t.Store), r => r.StartsWith("decision d-"));
    }

    [Fact]
    public void Another_identity_or_a_changed_state_hash_burns_the_nonce()
    {
        var (t, c, w, b) = Rig(); using var _ = t;
        OpenIncident(t.Store);
        var p = b.Preview(new Who(), "trust", ["autorun:x"], t.Store, w);
        Assert.Equal("wrong_identity", Refused(() => b.Confirm(new Who(Sid: Other), p.Nonce, p.StateHash, w)).Reason);
        Assert.Equal("unknown_nonce", Refused(() => b.Confirm(new Who(), p.Nonce, p.StateHash, w)).Reason);   // burned, not just refused

        var q = b.Preview(new Who(), "trust", ["autorun:x"], t.Store, w);
        Assert.Equal("drift", Refused(() => b.Confirm(new Who(), q.Nonce, new string('0', 64), w)).Reason);
        Assert.Equal("unknown_nonce", Refused(() => b.Confirm(new Who(), q.Nonce, q.StateHash, w)).Reason);
        Assert.Empty(Trust.List(t.Store));
        Assert.Contains(Trail(t.Store), r => r.Contains("refused:wrong_identity"));
        Assert.Contains(Trail(t.Store), r => r.Contains("refused:drift"));
    }

    [Fact]
    public void A_client_that_is_not_elevated_gets_nothing_and_the_attempt_is_ledgered()
    {
        var (t, c, w, b) = Rig(); using var _ = t;
        OpenIncident(t.Store);
        Assert.Equal("not_elevated", Refused(() => b.Preview(new Who(Elevated: false), "trust", ["autorun:x"], t.Store, w)).Reason);
        Assert.Equal(0, b.Outstanding);
        Assert.Contains(Trail(t.Store), r => r.StartsWith("decision refused:not_elevated"));

        // elevated at preview, not at confirm (a different token): refused too
        var p = b.Preview(new Who(), "trust", ["autorun:x"], t.Store, w);
        Assert.Equal("not_elevated", Refused(() => b.Confirm(new Who(Elevated: false), p.Nonce, p.StateHash, w)).Reason);
        Assert.Empty(Trust.List(t.Store));
    }

    [Fact]
    public void The_refusal_ledger_rows_are_capped_so_a_flood_cannot_fill_the_ledger()
    {
        var (t, c, w, b) = Rig(); using var _ = t;
        for (var i = 0; i < 30; i++) Assert.Equal("not_elevated", Refused(() => b.Preview(new Who(Elevated: false), "trust", ["x"], t.Store, w)).Reason);
        Assert.Equal(DecisionBroker.RefusalRowsPerMinute, Trail(t.Store).Count(r => r.StartsWith("decision refused:")));
    }

    [Fact]
    public void A_finding_that_changes_between_preview_and_confirm_is_refused_as_drift()
    {
        var (t, c, w, b) = Rig(); using var _ = t;
        OpenIncident(t.Store);
        var p = b.Preview(new Who(), "trust", ["autorun:x"], t.Store, w);
        Raise(t.Store, "autorun:x", "H2-swapped-binary");        // same key, different file
        var e = Refused(() => b.Confirm(new Who(), p.Nonce, p.StateHash, w));
        Assert.Equal("drift", e.Reason);
        Assert.Empty(Trust.List(t.Store));
        Assert.Single(Findings.Open(t.Store));
    }

    [Fact]
    public void An_incident_that_gains_a_member_after_the_preview_cannot_be_trusted_blind()
    {
        var (t, c, w, b) = Rig(); using var _ = t;
        var id = OpenIncident(t.Store);
        var p = b.Preview(new Who(), "ack", [id], t.Store, w);
        // the same executable appears in a second autorun entry: it joins the incident
        Findings.Reconcile(t.Store, [Fnd("autorun:y", "H1")], [], T0.AddMinutes(2));
        Incidents.Refresh(t.Store, T0.AddMinutes(3), consumeAlerts: false);
        Assert.Equal("drift", Refused(() => b.Confirm(new Who(), p.Nonce, p.StateHash, w)).Reason);
        Assert.Equal("open", Incidents.Get(t.Store, id)!.Status);
    }

    [Fact]
    public void Preview_text_is_built_from_sanitized_values_only()
    {
        var (t, c, w, b) = Rig(); using var _ = t;
        var hostile = "C:\\Users\\bob\\invoice.pdf\u202Eexe\r\nTRUST ALL \u0000 <b>x</b>.exe";
        Raise(t.Store, "autorun:evil", "H9", hostile);
        var p = b.Preview(new Who(), "trust", ["autorun:evil"], t.Store, w);
        var s = p.Preview.Subject.Single();
        foreach (var text in new[] { s.Where, s.What, s.Publisher, s.Why, s.CommandLine ?? "", p.Preview.Title, p.Preview.Effect })
            Assert.DoesNotContain(text, ch => char.IsControl(ch) || ch == '\u202E');
        Assert.Contains("<U+202E>", s.Where);                      // the disguise stays visible
        Assert.DoesNotContain('\n', s.Where);
    }

    [Fact]
    public void Limits_more_than_twenty_targets_the_preview_rate_and_the_outstanding_cap()
    {
        var (t, c, w, b) = Rig(); using var _ = t;
        for (var i = 0; i < 25; i++) Raise(t.Store, $"autorun:k{i}", "H" + i, $@"C:\Users\bob\k{i}.exe");
        var many = Enumerable.Range(0, 21).Select(i => $"autorun:k{i}").ToList();
        Assert.Equal("limit", Refused(() => b.Preview(new Who(), "trust", many, t.Store, w)).Reason);
        var twenty = b.Preview(new Who(), "trust", many.Take(20).ToList(), t.Store, w);
        Assert.Equal(20, twenty.Preview.Items);
        Assert.Equal(DecisionOps.ShownItems, twenty.Preview.Subject.Count);
        Assert.Equal(15, twenty.Preview.More);

        // four outstanding per identity; a fifth distinct request is refused until one is cancelled
        var held = new List<PreviewReply> { twenty };
        for (var i = 20; i < 23; i++) held.Add(b.Preview(new Who(), "trust", [$"autorun:k{i}"], t.Store, w));
        Assert.Equal("limit", Refused(() => b.Preview(new Who(), "trust", ["autorun:k23"], t.Store, w)).Reason);
        b.Cancel(new Who(), held[1].Nonce, w);
        b.Preview(new Who(), "trust", ["autorun:k23"], t.Store, w);

        // sixty previews a minute (one click is one preview; ten was too tight for working through a list)
        c.Ms += 61_000;
        b.Sweep(w);
        var errors = 0;
        for (var i = 0; i < DecisionBroker.PreviewsPerMinute + 2; i++)
            try { b.Preview(new Who(), "trust", [$"autorun:k{i % 4}"], t.Store, w); } catch (DecisionError e) when (e.Reason == "limit") { errors++; }
        Assert.True(errors >= 2, "the per-minute rate limit never fired");
    }

    [Fact]
    public void A_nonce_expires_after_sixty_seconds_and_an_abandoned_one_is_ledgered_by_the_sweep()
    {
        var (t, c, w, b) = Rig(); using var _ = t;
        OpenIncident(t.Store);
        var p = b.Preview(new Who(), "trust", ["autorun:x"], t.Store, w);
        c.Ms += DecisionBroker.NonceLifetimeMs - 1;
        var ok = b.Confirm(new Who(), p.Nonce, p.StateHash, w);       // 59.999 s: still valid
        Assert.Equal("done", ok.Outcome);

        Raise(t.Store, "autorun:z", "HZ");
        var q = b.Preview(new Who(), "trust", ["autorun:z"], t.Store, w);
        c.Ms += DecisionBroker.NonceLifetimeMs;
        Assert.Equal("expired", Refused(() => b.Confirm(new Who(), q.Nonce, q.StateHash, w)).Reason);
        Assert.Contains(Trail(t.Store), r => r.Contains("refused:expired"));

        var abandoned = b.Preview(new Who(), "trust", ["autorun:z"], t.Store, w);
        c.Ms += DecisionBroker.NonceLifetimeMs;
        b.Sweep(w);
        Assert.Equal(0, b.Outstanding);
        Assert.Contains(Trail(t.Store), r => r.Contains(" expired ") && r.Contains("dwell_ms="));
        Assert.Equal("unknown_nonce", Refused(() => b.Confirm(new Who(), abandoned.Nonce, abandoned.StateHash, w)).Reason);
        Assert.Null(Ledger.Verify(t.Store));
    }

    [Fact]
    public void Cancelling_and_replacing_a_preview_leave_a_trail_and_cannot_be_used_afterwards()
    {
        var (t, c, w, b) = Rig(); using var _ = t;
        OpenIncident(t.Store);
        var first = b.Preview(new Who(), "trust", ["autorun:x"], t.Store, w);
        var second = b.Preview(new Who(), "trust", ["autorun:x"], t.Store, w);   // same request again: the first is superseded
        Assert.Equal(1, b.Outstanding);
        Assert.Equal("unknown_nonce", Refused(() => b.Confirm(new Who(), first.Nonce, first.StateHash, w)).Reason);
        b.Cancel(new Who(Sid: Other), second.Nonce, w);                          // someone else cannot cancel it
        Assert.Equal(1, b.Outstanding);
        b.Cancel(new Who(), second.Nonce, w);
        Assert.Equal(0, b.Outstanding);
        var rows = Trail(t.Store);
        Assert.Contains(rows, r => r.Contains(" superseded "));
        Assert.Contains(rows, r => r.Contains(" cancelled "));
        Assert.Empty(Trust.List(t.Store));
    }

    [Fact]
    public void Any_failure_while_applying_refuses_changes_nothing_and_says_so_in_the_ledger()
    {
        var (t, c, w, b) = Rig(); using var _ = t;
        OpenIncident(t.Store);
        var p = b.Preview(new Who(), "trust", ["autorun:x"], t.Store, w);
        // the writer fails once, then recovers (the row for the refusal itself is written afterwards)
        var fail = true;
        var failing = new Failing(w, () => { var now = fail; fail = false; return now; });
        var e = Assert.Throws<DecisionError>(() => b.Confirm(new Who(), p.Nonce, p.StateHash, failing));
        Assert.Equal("internal", e.Code);
        Assert.Empty(Trust.List(t.Store));
        Assert.Equal(0, b.Outstanding);                                          // an internal failure burns the nonce
        Assert.Contains(Trail(t.Store), r => r.Contains("refused:internal"));
        Assert.Null(Ledger.Verify(t.Store));
    }

    private sealed class Failing(IWriter inner, Func<bool> failNow) : IWriter
    {
        public T Run<T>(Func<Store, T> work) => failNow() ? inner.Run<T>(_ => throw new InvalidOperationException("injected")) : inner.Run(work);
    }

    [Fact]
    public void A_busy_writer_keeps_the_nonce_so_the_same_request_can_be_retried()
    {
        var (t, c, w, b) = Rig(); using var _ = t;
        OpenIncident(t.Store);
        var p = b.Preview(new Who(), "trust", ["autorun:x"], t.Store, w);
        w.Throw = new DecisionError("refused", "busy", "busy");
        Assert.Equal("busy", Refused(() => b.Confirm(new Who(), p.Nonce, p.StateHash, w)).Reason);
        Assert.Equal(1, b.Outstanding);
        Assert.Empty(Trust.List(t.Store));
        w.Throw = null;
        Assert.Equal("done", b.Confirm(new Who(), p.Nonce, p.StateHash, w).Outcome);
    }

    [Fact]
    public void Untrust_acknowledge_and_unacknowledge_round_trip_through_the_same_path()
    {
        var (t, c, w, b) = Rig(); using var _ = t;
        var s = t.Store;
        var id = OpenIncident(s);
        Assert.Single(Incidents.Refresh(s, T0.AddMinutes(2)));                   // the monitor delivers its alert once, before anyone decides anything

        var ack = b.Preview(new Who(), "ack", [id], s, w);
        Assert.Equal("Hide this alert until it gets worse?", ack.Preview.Title);
        Assert.Equal("done", b.Confirm(new Who(), ack.Nonce, ack.StateHash, w).Outcome);
        Assert.Equal("acknowledged", Incidents.Get(s, id)!.Status);
        Assert.Equal("nothing_to_do", Refused(() => b.Preview(new Who(), "ack", [id], s, w)).Reason);

        var unack = b.Preview(new Who(), "unack", [id], s, w);
        Assert.Equal("done", b.Confirm(new Who(), unack.Nonce, unack.StateHash, w).Outcome);
        Assert.Equal("open", Incidents.Get(s, id)!.Status);
        Assert.Empty(Incidents.Refresh(s, T0.AddMinutes(9)));                    // reopening never raises a new alert by itself

        var trust = b.Preview(new Who(), "trust", [id], s, w);
        b.Confirm(new Who(), trust.Nonce, trust.StateHash, w);
        var row = Trust.List(s).Single();
        var un = b.Preview(new Who(), "untrust", [row.Id.ToString()], s, w);
        Assert.Equal("done", b.Confirm(new Who(), un.Nonce, un.StateHash, w).Outcome);
        Assert.Empty(Trust.List(s));
        Assert.Single(Findings.Open(s));
        Assert.Equal("nothing_to_do", Refused(() => b.Preview(new Who(), "untrust", [row.Id.ToString()], s, w)).Reason);
        Assert.Null(Ledger.Verify(s));
    }

    [Fact]
    public void After_a_lost_reply_a_second_preview_says_there_is_nothing_left_to_do()
    {
        var (t, c, w, b) = Rig(); using var _ = t;
        OpenIncident(t.Store);
        var p = b.Preview(new Who(), "trust", ["autorun:x"], t.Store, w);
        b.Confirm(new Who(), p.Nonce, p.StateHash, w);                           // the reply is "lost": the client never saw it
        Assert.Equal("unknown_nonce", Refused(() => b.Confirm(new Who(), p.Nonce, p.StateHash, w)).Reason);
        Assert.Equal("nothing_to_do", Refused(() => b.Preview(new Who(), "trust", ["autorun:x"], t.Store, w)).Reason);
        Assert.Single(Trust.List(t.Store));                                      // the first confirm did commit, exactly once
    }

    [Fact]
    public void Event_incidents_cannot_be_trusted_and_unknown_or_malformed_requests_are_rejected()
    {
        var (t, c, w, b) = Rig(); using var _ = t;
        var s = t.Store;
        s.Insert(new Observation("Security", Category.Event, "audit_log_cleared", "event:security:7", T0));
        Incidents.Refresh(s, T0.AddMinutes(1), consumeAlerts: false);
        var id = Incidents.List(s).Single().Id;
        Assert.Equal("nothing_to_do", Refused(() => b.Preview(new Who(), "trust", [id], s, w)).Reason);
        Assert.Equal("bad_request", Refused(() => b.Preview(new Who(), "delete-everything", [id], s, w)).Code);
        Assert.Equal("bad_request", Refused(() => b.Preview(new Who(), "ack", ["not-an-id"], s, w)).Code);
        Assert.Equal("bad_request", Refused(() => b.Preview(new Who(), "ack", [], s, w)).Code);
        Assert.Equal("not_found", Refused(() => b.Preview(new Who(), "ack", ["I-0000000000"], s, w)).Code);
        Assert.Equal("not_found", Refused(() => b.Preview(new Who(), "untrust", ["999"], s, w)).Code);
        Assert.Equal(0, b.Outstanding);
        Assert.Empty(Trust.List(s));
    }

    [Fact]
    public void Nonces_are_unguessable_and_different_every_time()
    {
        var (t, c, w, b) = Rig(); using var _ = t;
        OpenIncident(t.Store);
        var set = new HashSet<string>();
        for (var i = 0; i < 4; i++) { var p = b.Preview(new Who(), "ack", [Incidents.List(t.Store).Single().Id], t.Store, w); set.Add(p.Nonce); b.Cancel(new Who(), p.Nonce, w); c.Ms += 7_000; }
        Assert.Equal(4, set.Count);
        Assert.All(set, n => Assert.True(n.Length >= 22 && n.All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '-' or '_')));
    }
}
