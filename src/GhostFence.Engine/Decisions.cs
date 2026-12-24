using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using GhostFence.Safety;
using Microsoft.Data.Sqlite;

namespace GhostFence.Engine;

/// <summary>What the service knows about whoever is on the other end of the control pipe. The real one reads the client's token; tests fake it.</summary>
public interface IClientIdentity
{
    bool Elevated { get; }
    string Sid { get; }
    string InteractiveSid { get; }
}

/// <summary>Runs work on the one thread that may write SQLite (the Host loop). Tests run it inline. Throws <see cref="DecisionError"/> "busy" when it cannot.</summary>
public interface IWriter
{
    T Run<T>(Func<Store, T> work);
}

/// <summary>A refusal. <see cref="Code"/> is "refused" (with a <see cref="Reason"/>), "bad_request", "not_found" or "internal".</summary>
public sealed class DecisionError(string code, string reason, string message) : Exception(message)
{
    public string Code { get; } = code;
    public string Reason { get; } = reason;
}

/// <summary>One thing shown to the owner. Every string has already passed through <see cref="Display.Detail"/>; the window may lay it out but not add to it.</summary>
public sealed record Subject(string What, string Where, string Publisher, string Signature, string FirstSeen, string Why, string? CommandLine);

public sealed record Preview(string Op, string Title, int Items, List<Subject> Subject, int More, string Effect, string Undo);

public sealed record PreviewReply(string Nonce, string ExpiresAt, string StateHash, Preview Preview);

/// <param name="UndoTargets">What the undo preview takes: new trust ids (after trust), finding keys (after untrust), the incident id (after ack or unack).</param>
public sealed record ConfirmReply(string Outcome, long Seq, int Changed, string Op, string Undo, IReadOnlyList<string> UndoTargets);

/// <summary>
/// What a decision would change, built only from stored rows (no file or network access). <see cref="Hash"/> covers everything the owner is
/// asked to approve, so a confirm that finds a different hash refuses instead of applying something that was never shown.
/// </summary>
internal sealed record Plan(string Op, List<PlanItem> Items, string Hash, Preview Preview, List<TrustCandidate> Candidates);

internal sealed record PlanItem(string Ref, string Key, string Fingerprint, string State);

public static class DecisionOps
{
    public const string Trust = "trust", Untrust = "untrust", Ack = "ack", Unack = "unack", Settings = "settings";
    public const int MaxTargets = 20, ShownItems = 5;
    internal static readonly string[] All = [Trust, Untrust, Ack, Unack, Settings];
}

/// <summary>Plan building and applying (docs/DESIGN.md 9m). Pure over a <see cref="Store"/>: no pipe, no clock, no randomness.</summary>
internal static class DecisionPlans
{
    private static readonly Regex IncidentId = new("^I-[0-9A-F]{10}$", RegexOptions.CultureInvariant);
    private static readonly Regex Digits = new("^[0-9]{1,18}$", RegexOptions.CultureInvariant);

    public static Plan Build(Store s, string op, IReadOnlyList<string> targets)
    {
        if (!DecisionOps.All.Contains(op)) throw new DecisionError("bad_request", "", "Unknown operation.");
        if (targets.Count == 0) throw new DecisionError("bad_request", "", "At least one target is required.");
        if (targets.Count > DecisionOps.MaxTargets) throw new DecisionError("refused", "limit", $"At most {DecisionOps.MaxTargets} items per decision.");
        if (targets.Any(t => string.IsNullOrEmpty(t) || t.Length > 1024)) throw new DecisionError("bad_request", "", "Invalid target.");
        return op switch
        {
            DecisionOps.Trust => BuildTrust(s, targets),
            DecisionOps.Untrust => BuildUntrust(s, targets),
            DecisionOps.Settings => BuildSettings(s, targets),
            _ => BuildIncidentOp(s, op, targets),
        };
    }

    /// <summary>Targets are "set:key=value" and "expected:key=value". The hash covers key, new value and the value it replaces, so a confirm after anything moved is a drift.</summary>
    private static Plan BuildSettings(Store s, IReadOnlyList<string> targets)
    {
        var (set, expected) = (new Dictionary<string, string>(), new Dictionary<string, string>());
        foreach (var t in targets)
        {
            var (kind, rest) = t.StartsWith("set:", StringComparison.Ordinal) ? (set, t[4..]) : t.StartsWith("expected:", StringComparison.Ordinal) ? (expected, t[9..]) : throw new DecisionError("bad_request", "", "Invalid target.");
            var eq = rest.IndexOf('=');
            if (eq <= 0 || !kind.TryAdd(rest[..eq], rest[(eq + 1)..])) throw new DecisionError("bad_request", "", "Invalid target.");
        }
        var now = DateTime.UtcNow;
        var cur = Settings.Read(s, now);
        var changes = Settings.Plan(cur, new SettingsRequest(set, expected), now);
        if (changes.Count == 0) throw new DecisionError("refused", "nothing_to_do", "Nothing would change.");
        var items = changes.OrderBy(c => c.Key, StringComparer.Ordinal).Select(c => new PlanItem(c.Key, c.Key, c.Value, cur.Values[c.Key])).ToList();
        var subjects = items.Select(i => new Subject(Display.Detail(i.Key, 80), $"{(i.State == "" ? "not set" : i.State)} -> {(i.Fingerprint == "" ? "not set" : i.Fingerprint)}", "", "", "", "", null)).ToList();
        return Finish(DecisionOps.Settings, items, subjects, items.Count, items.Count == 1 ? "Change this setting?" : $"Change these {items.Count} settings?",
            "GhostFence will interrupt you less or watch less, as shown. Critical alerts still interrupt, and everything stays recorded.", "You can put it back from the history.", []);
    }

    private static Plan BuildTrust(Store s, IReadOnlyList<string> targets)
    {
        var all = Trust.Plan(s, targets);
        if (all.Count == 0)
            throw targets.Count == 1 && Incidents.Get(s, targets[0]) is not null
                ? new DecisionError("refused", "nothing_to_do", "This alert has nothing to trust (events such as a cleared log can only be hidden until they get worse).")
                : new DecisionError("not_found", "", "Nothing open matches that.");
        var cands = all.Where(c => !Trust.IsTrusted(s, c.Key, c.Fingerprint, null, c.FpVersion)).ToList();
        if (cands.Count == 0) throw new DecisionError("refused", "nothing_to_do", "Already trusted.");
        if (cands.Count > DecisionOps.MaxTargets) throw new DecisionError("refused", "limit", $"At most {DecisionOps.MaxTargets} items per decision.");
        var items = cands.OrderBy(c => c.Key, StringComparer.Ordinal).Select(c => new PlanItem(c.Key, c.Key, c.Fingerprint, "open")).ToList();
        var subjects = cands.OrderBy(c => c.Key, StringComparer.Ordinal).Select(c => new Subject(
            Display.Detail($"{c.Category} / {c.Class}", 80), Display.Detail(c.Path, 400), Display.Detail(c.Signer ?? "none", 120),
            Display.Detail(c.Signature ?? "unknown", 40), c.FirstSeen, Display.Detail(c.Reasons, 300), c.CommandLine is null ? null : Display.Detail(c.CommandLine, 600))).ToList();
        return Finish(DecisionOps.Trust, items, subjects, cands.Count,
            cands.Count == 1 ? "Trust this item?" : $"Trust these {cands.Count} items?",
            "GhostFence will stop alerting on exactly these items. If one of them changes (the file, its hash or its command line) it comes back for review.",
            "You can undo this at any time.", cands);
    }

    private static Plan BuildUntrust(Store s, IReadOnlyList<string> targets)
    {
        var items = new List<PlanItem>();
        var subjects = new List<Subject>();
        var sawAny = false;
        foreach (var t in targets.Distinct(StringComparer.Ordinal))
        {
            if (!Digits.IsMatch(t) || Trust.Get(s, long.Parse(t)) is not { } row) continue;
            sawAny = true;
            if (row.RevokedAt is not null) continue;
            var fp = (string)s.Scalar("SELECT fingerprint FROM trust_decisions WHERE id=$i", null, ("$i", row.Id))!;
            items.Add(new PlanItem(t, row.Key, fp, "active"));
            subjects.Add(new Subject("Earlier decision", Display.Detail(row.Summary, 400), "", "", row.CreatedAt, "You trusted this.", null));
        }
        if (items.Count == 0)
            throw sawAny ? new DecisionError("refused", "nothing_to_do", "Already not trusted.") : new DecisionError("not_found", "", "No such decision.");
        return Finish(DecisionOps.Untrust, items, subjects, items.Count,
            items.Count == 1 ? "Stop trusting this item?" : $"Stop trusting these {items.Count} items?",
            "They go back to Review and can alert again.", "You can trust them again later.", []);
    }

    private static Plan BuildIncidentOp(Store s, string op, IReadOnlyList<string> targets)
    {
        if (targets.Count != 1 || !IncidentId.IsMatch(targets[0])) throw new DecisionError("bad_request", "", "One alert id is required.");
        var id = targets[0];
        var inc = Incidents.Get(s, id) ?? throw new DecisionError("not_found", "", "No such alert.");
        var want = op == DecisionOps.Ack ? "open" : "acknowledged";
        if (inc.Status != want) throw new DecisionError("refused", "nothing_to_do", op == DecisionOps.Ack ? "This alert is not open." : "This alert is not hidden.");
        var alerted = s.Scalar("SELECT alerted_severity FROM incidents WHERE id=$i", null, ("$i", id)) as string ?? "";
        var members = inc.Members.OrderBy(m => m.Key, StringComparer.Ordinal).ToList();
        var memberState = string.Join(";", members.Select(m => $"{m.Key}={(s.Scalar("SELECT fingerprint FROM findings WHERE key=$k", null, ("$k", m.Key)) as string ?? "")}"));
        var digest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(memberState)));
        var items = new List<PlanItem> { new(id, id, digest, $"{inc.Status}|{inc.Severity}|{alerted}") };
        var subjects = members.Select(m => new Subject(Display.Detail($"{m.Category} / {m.Label}", 80), Display.Detail(m.Target, 400), "", Display.Detail(m.SigStatus ?? "unknown", 40),
            m.Time, Display.Detail(Narrative.Why(inc), 300), null)).ToList();
        return op == DecisionOps.Ack
            ? Finish(op, items, subjects, 1, "Hide this alert until it gets worse?",
                $"The alert stays hidden unless its severity rises above {inc.Severity}. Nothing is trusted; if the items change they can still be found in Review.", "You can show it again at any time.", [])
            : Finish(op, items, subjects, 1, "Show this alert again?",
                "The alert goes back to the open list. It will not notify again unless it gets worse.", "You can hide it again at any time.", []);
    }

    private static Plan Finish(string op, List<PlanItem> items, List<Subject> subjects, int count, string title, string effect, string undo, List<TrustCandidate> cands)
    {
        var shown = subjects.Take(DecisionOps.ShownItems).ToList();
        var preview = new Preview(op, title, count, shown, subjects.Count - shown.Count, effect, undo);
        var canonical = new StringBuilder("v1\n").Append(op).Append('\n');
        foreach (var i in items.OrderBy(i => i.Ref, StringComparer.Ordinal)) canonical.Append($"{i.Ref}|{i.Key}|{i.Fingerprint}|{i.State}\n");
        return new Plan(op, items, Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical.ToString()))), preview, cands);
    }

    /// <summary>Applies exactly the previewed plan inside the caller's transaction. Returns how many things changed and what an undo would take.</summary>
    public static (int Changed, List<string> Undo) Apply(Store s, SqliteTransaction tx, Plan plan, DateTime now)
    {
        switch (plan.Op)
        {
            case DecisionOps.Trust:
                var made = Trust.Apply(s, tx, plan.Candidates, "decision window", now);
                return (made.Count, [.. made.Select(r => r.Id.ToString())]);
            case DecisionOps.Untrust:
                var revoked = plan.Items.Where(i => Trust.Revoke(s, long.Parse(i.Ref), now, tx) is { RevokedAt: not null }).ToList();
                return (revoked.Count, [.. revoked.Select(i => i.Key)]);
            case DecisionOps.Settings:
                var cur = Settings.Read(s, now, tx);
                var done = Settings.Apply(s, tx, cur, plan.Items.ToDictionary(i => i.Key, i => i.Fingerprint), now);
                return (done.Count, [.. plan.Items.SelectMany(i => new[] { $"set:{i.Key}={i.State}", $"expected:{i.Key}={i.Fingerprint}" })]);
            case DecisionOps.Ack when Incidents.Acknowledge(s, plan.Items[0].Ref, now, tx): return (1, [plan.Items[0].Ref]);
            case DecisionOps.Unack when Incidents.Reopen(s, plan.Items[0].Ref, now, tx): return (1, [plan.Items[0].Ref]);
            default: throw new DecisionError("refused", "drift", "Changed while you were looking.");
        }
    }
}

/// <summary>
/// The decision engine's state: single-use nonces, limits and the ledger trail. Everything that touches SQLite for writing goes through
/// <see cref="IWriter"/>, so in the Host it runs on the loop thread (the only writer). All expiry uses a monotonic clock.
/// </summary>
public sealed class DecisionBroker(Func<long> clockMs, string mode = "service", Func<byte[]>? random = null)
{
    public const int NonceLifetimeMs = 60_000, PreviewsPerMinute = 10, OutstandingPerSid = 4, RefusalRowsPerMinute = 6;

    private enum NonceState { Issued, Committing }

    private sealed class Entry(string nonce, string sid, string interactive, string op, string[] targets, string hash, string previewSha, long issued, int items)
    {
        public string Nonce = nonce, Sid = sid, Interactive = interactive, Op = op, Hash = hash, PreviewSha = previewSha;
        public string[] Targets = targets;
        public long Issued = issued;
        public int Items = items;
        public NonceState State;
        public string Did => "d-" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Nonce)))[..8].ToLowerInvariant();
    }

    private readonly object _l = new();
    private readonly Dictionary<string, Entry> _entries = [];
    private readonly Dictionary<string, Queue<long>> _previews = [];
    private long _refusalWindow = long.MinValue;
    private int _refusalRows;
    private readonly Func<byte[]> _random = random ?? (() => RandomNumberGenerator.GetBytes(16));

    private static readonly JsonSerializerOptions Canonical = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };

    /// <summary>Nonces issued and not yet used, cancelled or expired. For tests and the health row.</summary>
    public int Outstanding { get { lock (_l) return _entries.Count; } }

    public PreviewReply Preview(IClientIdentity who, string op, IReadOnlyList<string> targets, Store reader, IWriter writer)
    {
        try
        {
            if (!who.Elevated) throw new DecisionError("refused", "not_elevated", "This needs administrator approval.");
            var now = clockMs();
            lock (_l)
            {
                var q = _previews.TryGetValue(who.Sid, out var found) ? found : _previews[who.Sid] = new Queue<long>();
                while (q.Count > 0 && now - q.Peek() >= 60_000) q.Dequeue();
                if (q.Count >= PreviewsPerMinute) throw new DecisionError("refused", "limit", "Too many requests. Try again in a minute.");
                q.Enqueue(now);
            }
            var plan = DecisionPlans.Build(reader, op, targets);
            var previewSha = Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(plan.Preview, Canonical)))[..8].ToLowerInvariant();
            var entry = new Entry(Convert.ToBase64String(_random()).TrimEnd('=').Replace('+', '-').Replace('/', '_'), who.Sid, who.InteractiveSid, op,
                [.. targets], plan.Hash, previewSha, now, plan.Preview.Items);
            Entry? replaced;
            lock (_l)
            {
                replaced = _entries.Values.FirstOrDefault(e => e.Sid == who.Sid && e.Op == op && e.Targets.SequenceEqual(entry.Targets) && e.State == NonceState.Issued);
                if (_entries.Values.Count(e => e.Sid == who.Sid && e != replaced) >= OutstandingPerSid)
                    throw new DecisionError("refused", "limit", "Too many open requests. Finish or cancel one first.");
                if (replaced is not null) _entries.Remove(replaced.Nonce);
                _entries[entry.Nonce] = entry;
            }
            if (replaced is not null) Row(writer, replaced, "superseded", now);
            return new PreviewReply(entry.Nonce, DateTime.UtcNow.AddMilliseconds(NonceLifetimeMs).ToString("O"), plan.Hash, plan.Preview);
        }
        catch (DecisionError e) when (e.Reason == "not_elevated") { RecordRefusal(writer, who, e.Reason); throw; }
        catch (Exception e) when (e is not DecisionError)
        {
            throw new DecisionError("internal", "", "The decision could not be prepared.");   // fail closed; nothing was issued
        }
    }

    public ConfirmReply Confirm(IClientIdentity who, string nonce, string stateHash, IWriter writer, Func<DateTime>? utcNow = null)
    {
        var now = clockMs();
        Entry e;
        string? reason;
        lock (_l)
        {
            if (!_entries.TryGetValue(nonce, out var found) || found.State == NonceState.Committing)
                throw new DecisionError("refused", "unknown_nonce", "That request is not open any more.");
            e = found;
            reason = e.Sid != who.Sid ? "wrong_identity" : now - e.Issued >= NonceLifetimeMs ? "expired" : !who.Elevated ? "not_elevated"
                : !string.Equals(stateHash, e.Hash, StringComparison.Ordinal) ? "drift" : null;
            if (reason is null) e.State = NonceState.Committing; else _entries.Remove(nonce);   // every refusal burns the nonce
        }
        if (reason is not null)
        {
            Row(writer, e, "refused:" + reason, now);
            throw new DecisionError("refused", reason, reason switch
            {
                "expired" => "That took too long. Start again.",
                "drift" => "This changed while you were looking.",
                "not_elevated" => "This needs administrator approval.",
                _ => "That request belongs to someone else.",
            });
        }

        try
        {
            var done = writer.Run(store => Commit(store, e, now, (utcNow ?? (() => DateTime.UtcNow))()));
            lock (_l) _entries.Remove(nonce);
            return done;
        }
        catch (DecisionError err) when (err.Reason == "busy")
        {
            lock (_l) e.State = NonceState.Issued;     // nothing was committed, so the same request may be retried
            throw;
        }
        catch (DecisionError err)
        {
            lock (_l) _entries.Remove(nonce);
            Row(writer, e, "refused:" + (err.Reason.Length > 0 ? err.Reason : err.Code), now);
            throw;
        }
        catch (Exception)
        {
            lock (_l) _entries.Remove(nonce);
            Row(writer, e, "refused:internal", now);
            throw new DecisionError("internal", "", "The decision could not be applied. Nothing was changed.");
        }
    }

    public void Cancel(IClientIdentity who, string nonce, IWriter writer)
    {
        Entry? e;
        lock (_l)
        {
            if (!_entries.TryGetValue(nonce, out e) || e.Sid != who.Sid || e.State != NonceState.Issued) return;
            _entries.Remove(nonce);
        }
        Row(writer, e, "cancelled", clockMs());
    }

    /// <summary>Writes an "expired unconfirmed" row for every request nobody answered. Called on the Host's heartbeat.</summary>
    public void Sweep(IWriter writer)
    {
        var now = clockMs();
        List<Entry> gone;
        lock (_l)
        {
            gone = [.. _entries.Values.Where(e => e.State == NonceState.Issued && now - e.Issued >= NonceLifetimeMs)];
            foreach (var e in gone) _entries.Remove(e.Nonce);
        }
        foreach (var e in gone) Row(writer, e, "expired", now);
    }

    /// <summary>Runs on the writer thread: rebuild the plan, compare it with what was shown, apply exactly that, ledger it, all in one transaction.</summary>
    private ConfirmReply Commit(Store s, Entry e, long nowMs, DateTime utc)
    {
        for (var attempt = 0; attempt < 3; attempt++)
        {
            var rev = s.Revision;
            Plan plan;
            try { plan = DecisionPlans.Build(s, e.Op, e.Targets); }
            catch (DecisionError) { throw new DecisionError("refused", "drift", "This changed while you were looking."); }
            if (s.Revision != rev) continue;            // another process wrote while the plan was built: build it again
            if (plan.Hash != e.Hash) throw new DecisionError("refused", "drift", "This changed while you were looking.");

            SqliteTransaction tx;
            try { tx = s.Conn.BeginTransaction(deferred: false); }   // take the write lock, then check nothing moved since the plan was built
            catch (SqliteException ex) when (ex.SqliteErrorCode is 5 or 6) { throw new DecisionError("refused", "busy", "GhostFence is busy. Try again."); }
            using var _ = tx;
            if ((long)s.Scalar("SELECT value FROM meta WHERE key='revision'", tx)! != rev) { tx.Rollback(); continue; }
            var (changed, undo) = DecisionPlans.Apply(s, tx, plan, utc);
            var seq = Ledger.Append(s, Line(e, "done", nowMs, $" items={changed}"), utc, tx);
            tx.Commit();
            return new ConfirmReply("done", seq, changed, e.Op, e.Op switch { DecisionOps.Trust => DecisionOps.Untrust, DecisionOps.Ack => DecisionOps.Unack, DecisionOps.Untrust => DecisionOps.Trust, DecisionOps.Settings => DecisionOps.Settings, _ => DecisionOps.Ack }, undo);
        }
        throw new DecisionError("refused", "busy", "GhostFence is busy. Try again.");
    }

    private string Line(Entry e, string outcome, long nowMs, string extra = "")
    {
        var single = e.Targets.Length == 1 && Regex.IsMatch(e.Targets[0], "^(I-[0-9A-F]{10}|[0-9]{1,18})$") ? $" ref={e.Targets[0]}" : "";
        return $"decision {e.Did} {e.Op} {outcome}{single}{extra} by={e.Sid} as={e.Interactive} dwell_ms={Math.Max(0, nowMs - e.Issued)} preview={e.PreviewSha} mode={mode}";
    }

    /// <summary>Best effort: a failed ledger write must not turn a refusal into a crash, and a busy writer must not block the caller.</summary>
    private void Row(IWriter writer, Entry e, string outcome, long nowMs)
    {
        try { writer.Run(s => Ledger.Append(s, Line(e, outcome, nowMs))); }
        catch (Exception) { /* the refusal itself is what matters; the loop records writer problems */ }
    }

    /// <summary>Ledgers a refusal that happened before any nonce existed (not elevated, wrong client path). At most a few rows a minute, so a flood cannot fill the ledger.</summary>
    public void RecordRefusal(IWriter writer, IClientIdentity who, string reason)
    {
        var now = clockMs();
        lock (_l)
        {
            if (now - _refusalWindow >= 60_000) { _refusalWindow = now; _refusalRows = 0; }
            if (_refusalRows++ >= RefusalRowsPerMinute) return;
        }
        try { writer.Run(s => Ledger.Append(s, $"decision refused:{reason} by={who.Sid} as={who.InteractiveSid} mode={mode}")); }
        catch (Exception) { }
    }
}
