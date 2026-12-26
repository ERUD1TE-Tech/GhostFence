using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using GhostFence.Safety;

namespace GhostFence.Engine;

/// <summary>
/// The live findings log (docs/rnd/LIVE_LOG.md): an append-only <c>Reports\live\findings-YYYY-MM-DD.jsonl</c> with a one-line-per-entry twin <c>.log</c>.
/// Event-driven: <see cref="Poll"/> is a two-query check on the monitor loop; only when stored state moved does a low-priority worker diff it against a persisted
/// cursor and append what a person would act on. Redacted only, with the same <see cref="Scrub"/> as the reports (keyed placeholders, so they match across days).
/// Each line carries the SHA-256 of the line before it: tamper-evident, not authentic (someone who can rewrite the folder can rewrite the chain).
/// </summary>
public sealed class LiveLog(string dataDir, string dbPath)
{
    public const int SchemaVersion = 1, MaxPerMinute = 60, SeenKeep = 256;
    public static readonly TimeSpan AliveEvery = TimeSpan.FromMinutes(2), DownGap = TimeSpan.FromMinutes(10), RetryAfter = TimeSpan.FromSeconds(30);
    private static readonly Model M = Model.Default;
    private static readonly Regex Ours = new(@"^findings-(\d{4}-\d{2}-\d{2})\.(jsonl|log)$", RegexOptions.CultureInvariant);

    public static string Dir(string dataDir) => Path.Combine(ReportFolder.Dir(dataDir), "live");
    public static string DayFile(string dataDir, DateTime utc, string ext = "log") => Path.Combine(Dir(dataDir), $"findings-{utc.ToLocalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}.{ext}");

    // ---- what an entry is -------------------------------------------------------------------------------------------------------------

    private sealed record Detail(string What, string[] Where, string[] Why, string Evidence, string[]? Users = null);
    private sealed record Entry(string Kind, string Tag, string? Sev, string? Ref, string Key, int Prio, DateTime At, Func<Detail> Make);
    private sealed record IncState(string Sig, string Sev, string Ev, string Title, string[] Items, string[] Why);
    private sealed class Dup { public string First { get; set; } = ""; public int N { get; set; } = 1; public string Label { get; set; } = ""; }

    private sealed class Cursor
    {
        public int V { get; set; } = 1;
        public long Seq { get; set; }
        public long LedgerSeq { get; set; }
        public long GapId { get; set; }
        public string? Prev { get; set; }
        public string? AliveAt { get; set; }
        public string? OffSince { get; set; }
        public Dictionary<string, IncState> Inc { get; set; } = [];
        public Dictionary<string, string> Health { get; set; } = [];
        public Dictionary<string, Dup> Seen { get; set; } = [];
    }

    private sealed class Wire
    {
        public int SchemaVersion { get; init; } = LiveLog.SchemaVersion;
        public long Seq { get; init; }
        public string Id { get; init; } = "";
        public string TUtc { get; init; } = "";
        public string TLocal { get; init; } = "";
        public string Kind { get; init; } = "";
        public string? Severity { get; init; }
        public string? Ref { get; init; }
        public string What { get; init; } = "";
        public string[]? Where { get; init; }
        public string[]? Why { get; init; }
        public string? Evidence { get; init; }
        public string Prev { get; init; } = "";
    }

    // ---- the monitor loop's side ---------------------------------------------------------------------------------------------------

    private Cursor? _cur;
    private Scrub? _scrub;
    private DateTime _scrubAt, _winStart, _retryAt, _aliveAt;
    private readonly HashSet<string> _extraUsers = new(StringComparer.OrdinalIgnoreCase);
    private int _winCount;
    private long _seenRev = -1, _seenLedger = -1;
    private bool _seenOn = true, _failing;
    private Thread? _run;
    internal Thread? Running => _run;
    private volatile string? _failure;
    private volatile bool _recovered;

    /// <summary>Called from the monitor loop after the incident refresh. Never throws, never waits: a cheap check, and at most one background worker.</summary>
    public void Poll(Store store, DateTime nowUtc)
    {
        try
        {
            if (Interlocked.Exchange(ref _failure, null) is { } err) Diag.Record(store, "error", "livelog", "write_failed", err, nowUtc);
            if (_recovered) { _recovered = false; Diag.Record(store, "info", "livelog", "recovered", "The live findings log is being written again.", nowUtc); }
            if (_run is { IsAlive: true } || nowUtc < _retryAt) return;
            var on = Settings.Read(store, nowUtc).On(Settings.LiveLog);
            var rev = store.Revision;
            var ledger = (long)store.Scalar("SELECT COALESCE(MAX(seq),0) FROM audit_ledger")!;
            if (rev == _seenRev && ledger == _seenLedger && on == _seenOn && (!on || nowUtc - _aliveAt < AliveEvery)) return;
            _run = new Thread(() => Work(nowUtc, rev, ledger, on)) { IsBackground = true, Priority = ThreadPriority.BelowNormal, Name = "ghostfence-livelog" };
            _run.Start();
        }
        catch (Exception e) when (e is Microsoft.Data.Sqlite.SqliteException or InvalidOperationException) { /* the next loop pass asks again */ }
    }

    private void Work(DateTime now, long rev, long ledger, bool on)
    {
        try
        {
            using var ro = new Store(dbPath, readOnly: true);
            Step(ro, now, on);
            (_seenRev, _seenLedger, _seenOn, _aliveAt) = (rev, ledger, on, now);
            if (_failing) { _failing = false; _recovered = true; }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException or Microsoft.Data.Sqlite.SqliteException or JsonException or CryptographicException)
        {
            _retryAt = now + RetryAfter;
            if (!_failing) { _failing = true; _failure = $"{e.GetType().Name}: {e.Message}"; }   // one health line per failure, not one per retry
        }
    }

    // ---- one pass ------------------------------------------------------------------------------------------------------------------------

    internal void Step(Store ro, DateTime now, bool on)
    {
        var dir = Dir(dataDir);
        DataDir.RejectLinks(dir);
        Directory.CreateDirectory(dir);
        var pend = new List<Entry>();
        var cur = _cur ??= LoadCursor(ro, dir, now, pend);
        if (!on)
        {
            if (cur.OffSince is not null) return;
            // The switch itself is the last thing written; everything else waits (and is summarised by a gap line when it is switched on again).
            cur.OffSince = Store.Iso(now);
            foreach (var r in ro.Rows("SELECT seq,ts,payload FROM audit_ledger WHERE seq>$c ORDER BY seq LIMIT 2000", ("$c", cur.LedgerSeq)))
            {
                cur.LedgerSeq = (long)r[0]!;
                if (FromLedger(ro, cur.LedgerSeq, Parse((string)r[1]!), (string)r[2]!) is { Kind: "setting" } e && e.Make().What.Contains("Live findings log")) pend.Add(e);
            }
            Emit(ro, pend, cur, now, dir, true);
            return;
        }
        var dirty = pend.Count > 0 || now - _aliveAt >= AliveEvery;
        var ledgerMax = (long)ro.Scalar("SELECT COALESCE(MAX(seq),0) FROM audit_ledger")!;
        if (cur.OffSince is { } off)
        {
            pend.Add(Note("gap", "GAP", $"off|{off}", now, "The live findings log was switched off.", $"Nothing was logged from {Local(Parse(off))} to {Local(now)}. What is open now is listed below; earlier decisions and settings changes are in the ledger and the reports."));
            (cur.OffSince, cur.LedgerSeq, dirty) = (null, ledgerMax, true);
        }
        else if (cur.AliveAt is { } al && now - Parse(al) > DownGap)
            pend.Add(Note("gap", "GAP", $"down|{al}", now, "GhostFence was not running, so nothing could be logged.", $"No log updates from {Local(Parse(al))} to {Local(now)}. Windows events missed in that time are listed as gaps by the monitor."));
        cur.AliveAt = Store.Iso(now);

        foreach (var r in ro.Rows("SELECT seq,ts,payload FROM audit_ledger WHERE seq>$c ORDER BY seq LIMIT 2000", ("$c", cur.LedgerSeq)))
        {
            cur.LedgerSeq = (long)r[0]!; dirty = true;
            if (FromLedger(ro, cur.LedgerSeq, Parse((string)r[1]!), (string)r[2]!) is { } e) pend.Add(e);
        }
        foreach (var g in ro.Rows("SELECT id,channel,reason,from_time,to_time,lost FROM event_gap WHERE id>$g ORDER BY id LIMIT 500", ("$g", cur.GapId)))
        {
            cur.GapId = (long)g[0]!; dirty = true;
            if ((string)g[2]! == "clock_jump") continue;   // recorded by the monitor, but nothing was lost
            var (ch, why, from, to, lost) = ((string)g[1]!, ((string)g[2]!).Replace('_', ' '), g[3] as string, g[4] as string, g[5] as long?);
            pend.Add(new("gap", "GAP", null, null, "gap|" + g[0], 1, now, () => new($"Windows events were missed on {ch}: {why}.", [], [],
                $"{(lost is { } l ? $"about {l} event(s) lost; " : "")}{(from is null ? "start unknown" : "from " + Short(from))}{(to is null ? "" : " to " + Short(to))}")));
        }
        foreach (var h in ro.Rows("SELECT name,status,detail FROM sensor_health"))
        {
            var (name, status, detail) = ((string)h[0]!, (string)h[1]!, h[2] as string ?? "");
            var was = cur.Health.GetValueOrDefault(name, "ok");
            if (was == status) continue;
            dirty = true;
            if (status == "ok") cur.Health.Remove(name); else cur.Health[name] = status;
            var key = $"health|{name}|{was}>{status}|{cur.Seq}|{pend.Count}";
            pend.Add(status == "ok"
                ? new("health", "RECOVERED", null, name, key, 8, now, () => new($"{name.Replace(':', ' ')} is working again (was {was}).", [], [], "reported ok by the monitor"))
                : new("health", "DEGRADED", null, name, key, 1, now, () => new($"{name.Replace(':', ' ')} is {status}.", [], [], Redact.CommandLine(detail.Length > 300 ? detail[..300] : detail))));
        }
        dirty |= Diff(ro, cur, now, pend);
        Emit(ro, pend, cur, now, dir, dirty);
    }

    private static string Short(string iso) => iso.Length >= 19 ? iso[..10] + " " + iso[11..19] + "Z" : iso;
    private static DateTime Parse(string iso) => DateTime.Parse(iso, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime();
    private static string Local(DateTime utc) => utc.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
    private static string Sha(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s))).ToLowerInvariant();

    private static Entry Note(string kind, string tag, string key, DateTime at, string what, string evidence) =>
        new(kind, tag, null, null, kind + "|" + key, 1, at, () => new(what, [], [], evidence));

    // ---- incidents ------------------------------------------------------------------------------------------------------------------------

    private static double W(string f) => M.Cfg.Risk.GetValueOrDefault(f)?.Weight ?? M.Rules.FirstOrDefault(r => r.Adds?.Id == f)?.Adds!.Weight ?? 0;
    private static IEnumerable<string> Drivers(IEnumerable<string> factors, int n = 4) =>
        factors.Distinct().Select(f => (F: f, W: W(f))).OrderByDescending(x => x.W).ThenBy(x => x.F, StringComparer.Ordinal).Take(n).Select(x => M.Text(x.F));

    private static string Persist(Incident i)
    {
        var how = i.Members.Select(m => m.Category switch
        {
            "Autorun" => "a startup (Run key) entry", "Startup" => "a Startup folder entry", "Service" => "a Windows service", "ScheduledTask" => "a scheduled task", _ => null,
        }).Where(x => x is not null).Distinct().ToList();
        return how.Count == 0 ? "no startup entry seen" : string.Join(" and ", how);
    }

    private static IEnumerable<string> Paths(Incident i, int n = 3) =>
        i.Members.Select(m => m.Target).Where(t => !string.IsNullOrWhiteSpace(t)).Distinct(StringComparer.OrdinalIgnoreCase).Take(n);

    private const char Sep = '\u001f';

    private static IncState State(Incident i, Dictionary<string, string> hashes)
    {
        var items = i.Members.Select(m => $"{m.Key}{Sep}{m.SigStatus}{Sep}{(hashes.TryGetValue(m.Key, out var h) ? h[..Math.Min(8, h.Length)] : "")}").Order(StringComparer.Ordinal).ToArray();
        var why = i.Factors.Distinct().Order(StringComparer.Ordinal).ToArray();
        var ev = M.Evidence(i.Confidence);
        return new(Sha($"{i.Severity}|{ev}|{string.Join(';', items)}|{string.Join(',', why)}")[..12], i.Severity, ev, i.Title.Length > 160 ? i.Title[..160] : i.Title, items, why);
    }

    private static bool Diff(Store ro, Cursor cur, DateTime now, List<Entry> pend)
    {
        var rows = ro.Rows("SELECT id,status,body FROM incidents WHERE status IN ('open','acknowledged')");
        var hashes = ro.Rows("SELECT key,hash FROM findings WHERE status='open' AND hash IS NOT NULL LIMIT 50000").ToDictionary(r => (string)r[0]!, r => (string)r[1]!);
        var next = new Dictionary<string, IncState>(rows.Count);
        var dirty = false;
        foreach (var r in rows)
        {
            var id = (string)r[0]!;
            var inc = JsonSerializer.Deserialize<Incident>((string)r[2]!, Json.Opts)! with { Status = (string)r[1]! };
            var st = State(inc, hashes);
            next[id] = st;
            if (!cur.Inc.TryGetValue(id, out var was))
            {
                dirty = true;
                pend.Add(new("incident_opened", "OPENED", inc.Severity, id, $"inc|{id}|opened|{st.Sig}", 3 + 4 - Model.Rank(inc.Severity), now, () => Opened(ro, inc, st)));
            }
            else if (was.Sig != st.Sig)
            {
                dirty = true;
                var up = Model.Rank(st.Sev) > Model.Rank(was.Sev);
                pend.Add(new(up ? "incident_escalated" : "incident_changed", up ? "ESCALATED" : "CHANGED", inc.Severity, id, $"inc|{id}|{was.Sig}>{st.Sig}",
                    up ? 3 + 4 - Model.Rank(inc.Severity) : 7, now, () => Changed(inc, was, st)));
            }
        }
        foreach (var (id, was) in cur.Inc.Where(x => !next.ContainsKey(x.Key)))
        {
            dirty = true;
            var status = ro.Scalar("SELECT status FROM incidents WHERE id=$i", null, ("$i", id)) as string;
            var why = status switch { "resolved" => "the cause went away", "merged" => "merged into an older incident", _ => "no longer stored (aged out)" };
            pend.Add(new("incident_resolved", "RESOLVED", was.Sev, id, $"inc|{id}|resolved|{was.Sig}", 8, now, () => new($"{was.Title}", [], [], $"was {was.Sev}, {was.Ev} evidence; {why}")));
        }
        cur.Inc = next;
        return dirty;
    }

    private static Detail Opened(Store ro, Incident i, IncState st)
    {
        string? hash = null, signer = null, cmd = null, user = null, sig = i.Members.Select(m => m.SigStatus).FirstOrDefault(s => s is not null);
        foreach (var m in i.Members.Take(5))
        {
            var f = ro.Rows("SELECT hash,sig_status,signer,command_line,user FROM findings WHERE key=$k", ("$k", m.Key)).FirstOrDefault();
            if (f is null) continue;
            (hash, sig, signer, cmd, user) = (f[0] as string, f[1] as string ?? sig, f[2] as string, f[3] as string, f[4] as string);
            if (hash is not null) break;
        }
        var parts = new List<string> { $"{st.Ev} evidence", $"risk {i.Risk:0}" };
        if (hash is not null) parts.Add("sha256 " + hash);
        parts.Add("signature " + (sig ?? "unknown") + (string.IsNullOrEmpty(signer) ? "" : $" ({signer})"));
        parts.Add("persists via " + Persist(i));
        parts.Add("first seen " + Short(i.FirstSeen));
        if (cmd is not null) parts.Add("command " + Redact.CommandLine(cmd.Length > 200 ? cmd[..200] + "..." : cmd));
        if (i.PartialCoverage) parts.Add("partly seen");
        return new(i.Title, [.. Paths(i)], [.. Drivers(i.Factors)], string.Join("; ", parts), user is null ? null : [user]);
    }

    private static Detail Changed(Incident i, IncState was, IncState now)
    {
        var why = new List<string>();
        if (was.Sev != now.Sev) why.Add($"severity {was.Sev} to {now.Sev}");
        if (was.Ev != now.Ev) why.Add($"evidence {was.Ev} to {now.Ev}");
        var old = was.Items.Select(x => x.Split(Sep)).ToDictionary(x => x[0], x => x);
        var added = i.Members.Where(m => !old.ContainsKey(m.Key)).Select(m => m.Target).Distinct().ToList();
        if (added.Count > 0) why.Add("new item: " + string.Join(", ", added.Take(3)) + (added.Count > 3 ? $" and {added.Count - 3} more" : ""));
        var gone = old.Count(o => i.Members.All(m => m.Key != o.Key));
        if (gone > 0) why.Add($"{gone} item(s) no longer part of it");
        foreach (var m in i.Members)
            if (old.TryGetValue(m.Key, out var o))
            {
                var cur = now.Items.First(x => x.StartsWith(m.Key + Sep, StringComparison.Ordinal)).Split(Sep);
                if (o.Length > 1 && cur[1] != o[1]) why.Add($"signature of {m.Target} changed from {(o[1].Length == 0 ? "unknown" : o[1])} to {(cur[1].Length == 0 ? "unknown" : cur[1])}");
                if (o.Length > 2 && cur.Length > 2 && cur[2] != o[2] && o[2].Length > 0) why.Add($"file hash of {m.Target} changed");
            }
        foreach (var f in i.Factors.Except(was.Why).Order(StringComparer.Ordinal).Take(3)) why.Add("new reason: " + M.Text(f));
        if (why.Count == 0) why.Add("the combination of evidence changed");
        return new(i.Title, [.. Paths(i)], [.. why], $"{now.Ev} evidence; risk {i.Risk:0}; persists via {Persist(i)}");
    }

    // ---- the ledger: decisions, settings, critical alerts ----------------------------------------------------------------------

    private static readonly Regex RxSetting = new(@"^setting (\S+) old=(\S+) new=(\S+)", RegexOptions.CultureInvariant),
        RxAck = new(@"^incident (I-\w+) (acknowledged|reopened)$", RegexOptions.CultureInvariant),
        RxTrust = new(@"^trust (\d+) granted (\S+) fingerprint=\S+(?: expires=(\S+))?", RegexOptions.CultureInvariant),
        RxUntrust = new(@"^trust (\d+) revoked(?:: (.*))?$", RegexOptions.CultureInvariant),
        RxAction = new(@"^action (\d+) (?!proposed)(\w+): (.*)$", RegexOptions.CultureInvariant),
        RxCritical = new(@"^incident (I-\w+) Critical risk=(\d+) confidence=(\S+)", RegexOptions.CultureInvariant),
        RxBound = new(@"^correlation bound reached: (.*)$", RegexOptions.CultureInvariant);

    private static string Dash(string v) => v == "-" ? "none" : v;

    private static Entry? FromLedger(Store ro, long seq, DateTime at, string p)
    {
        var key = "ledger|" + seq;
        var proof = $"recorded in the tamper-evident ledger (row {seq})";
        if (RxSetting.Match(p) is { Success: true } s)
        {
            var (k, o, n) = (s.Groups[1].Value, Dash(s.Groups[2].Value), Dash(s.Groups[3].Value));
            var label = Settings.Switchable.FirstOrDefault(f => f.Key == k)?.Label ?? k.Replace('_', ' ');
            return new("setting", "SETTING", null, null, key, 2, at, () => new($"Setting changed: {label} from {o} to {n}", [], [], proof));
        }
        if (RxAck.Match(p) is { Success: true } a)
        {
            var (id, did) = (a.Groups[1].Value, a.Groups[2].Value == "acknowledged" ? "deferred" : "reopened (defer undone)");
            return new("decision", "DECISION", null, id, key, 2, at, () => new($"Owner {did} incident {id}: {Incidents.Get(ro, id)?.Title ?? "(no longer stored)"}", [], [], proof));
        }
        if (RxTrust.Match(p) is { Success: true } t)
        {
            var (id, tk, ex) = (t.Groups[1].Value, t.Groups[2].Value, t.Groups[3].Value);
            return new("decision", "DECISION", null, "T-" + id, key, 2, at, () => new($"Owner trusted: {Summary(ro, id)}", [tk], [], $"scope: this exact item (path, hash and command line); {(ex.Length > 0 ? "expires " + Short(ex) : "no expiry")}; {proof}"));
        }
        if (RxUntrust.Match(p) is { Success: true } u)
        {
            var (id, why) = (u.Groups[1].Value, u.Groups[2].Value);
            return new("decision", "DECISION", null, "T-" + id, key, 2, at, () => new($"Owner removed trust: {Summary(ro, id)}", [], [], (why.Length > 0 ? "reason: " + why + "; " : "") + proof));
        }
        if (RxAction.Match(p) is { Success: true } x)
        {
            var (id, st, detail) = (x.Groups[1].Value, x.Groups[2].Value, x.Groups[3].Value);
            return new("decision", "DECISION", null, "A-" + id, key, 2, at, () => new($"Response action {id} {st}", [], [], (detail.Length > 300 ? detail[..300] : detail) + "; " + proof));
        }
        if (RxCritical.Match(p) is { Success: true } c)
        {
            var (id, risk, conf) = (c.Groups[1].Value, c.Groups[2].Value, c.Groups[3].Value);
            return new("alert", "ALERT", "Critical", id, key, 0, at, () => new($"Critical alert raised for incident {id}: {Incidents.Get(ro, id)?.Title ?? "(no longer stored)"}", [], [], $"risk {risk}, confidence {conf}; {proof}"));
        }
        if (RxBound.Match(p) is { Success: true } b)
        {
            var why = b.Groups[1].Value;
            return new("gap", "GAP", null, null, "bound|" + why + "|" + at.ToLocalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), 1, at, () => new("Some evidence was left out of incident building.", [], [], why));
        }
        return null;
    }

    private static string Summary(Store ro, string id) =>
        ro.Rows("SELECT summary FROM trust_decisions WHERE id=$i", ("$i", long.TryParse(id, out var n) ? n : 0)).FirstOrDefault()?[0] as string ?? "item " + id;

    // ---- selecting, bounding and writing -----------------------------------------------------------------------------------------

    private bool WindowFull(DateTime now)
    {
        if (now - _winStart >= TimeSpan.FromMinutes(1)) (_winStart, _winCount) = (now, 0);
        return _winCount >= MaxPerMinute;
    }

    private void Emit(Store ro, List<Entry> pend, Cursor cur, DateTime now, string dir, bool dirty)
    {
        var send = new List<Entry>();
        var suppressed = new SortedDictionary<string, int>(StringComparer.Ordinal);
        foreach (var e in pend.OrderBy(e => e.Prio).ThenBy(e => e.At).ThenBy(e => e.Key, StringComparer.Ordinal))
        {
            if (cur.Seen.TryGetValue(e.Key, out var d))
            {
                dirty = true;
                if (++d.N is 10 or 100 or 1000 or 10000)   // an identical entry is never written twice; its count is, at 10, 100, 1000 ...
                {
                    var n = d.N; var (first, label) = (d.First, d.Label);
                    send.Add(new("repeat", "REPEATED", null, e.Ref, "repeat|" + e.Key + "|" + n, 8, now, () => new($"Seen {n} times since {Local(Parse(first))}: {label}", [], [], "identical entries are not written again")));
                }
                continue;
            }
            cur.Seen[e.Key] = new Dup { First = Store.Iso(e.At), Label = $"{e.Tag} {e.Ref}".Trim() };
            send.Add(e);
        }
        while (cur.Seen.Count > SeenKeep) cur.Seen.Remove(cur.Seen.MinBy(x => x.Value.First).Key);

        var write = new List<Entry>();
        foreach (var e in send)
        {
            if (WindowFull(now)) { suppressed[e.Kind] = suppressed.GetValueOrDefault(e.Kind) + 1; continue; }
            _winCount++; write.Add(e);
        }
        if (suppressed.Count > 0)
        {
            var total = suppressed.Values.Sum();
            write.Add(Note("suppressed", "SUPPRESSED", Store.Iso(now), now, $"Suppressed {total} similar entries ({string.Join(", ", suppressed.Select(x => $"{x.Key} x{x.Value}"))}) to keep the log readable.",
                $"more than {MaxPerMinute} entries in a minute; the current list is in Alerts and in the findings report"));
        }
        if (write.Count == 0) { if (dirty) SaveCursor(dataDir, cur); return; }

        var details = write.Select(e => e.Make()).ToList();
        var users = details.SelectMany(d => d.Users ?? []).ToList();
        if (_scrub is null || now - _scrubAt > TimeSpan.FromMinutes(5) || users.Any(u => !_extraUsers.Contains(u)))
        {
            _extraUsers.UnionWith(users);
            _scrub = Scrub.ForStore(ro, false, LoadKey(dataDir), _extraUsers);
            _scrubAt = now;
        }
        var sc = _scrub; var jo = sc.JsonOptions();
        var json = new List<string>(); var text = new List<string>();
        for (var i = 0; i < write.Count; i++)
        {
            var (e, d) = (write[i], details[i]);
            var at = new DateTimeOffset(e.At.ToUniversalTime(), TimeSpan.Zero);
            var w = new Wire
            {
                Seq = ++cur.Seq, Id = FindingsReport.Id("E-", e.Key), TUtc = Store.Iso(e.At), TLocal = at.ToLocalTime().ToString("yyyy-MM-ddTHH:mm:sszzz", CultureInfo.InvariantCulture),
                Kind = e.Kind, Severity = e.Sev, Ref = e.Ref, What = d.What, Where = d.Where.Length > 0 ? d.Where : null, Why = d.Why.Length > 0 ? d.Why : null,
                Evidence = d.Evidence.Length > 0 ? d.Evidence : null, Prev = cur.Prev ?? Ledger.Genesis.ToLowerInvariant(),
            };
            var line = JsonSerializer.Serialize(w, jo);
            cur.Prev = Sha(line);
            json.Add(line);
            var human = $"{at.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)} {(e.Sev ?? "-").ToUpperInvariant(),-8} {e.Tag}{(e.Ref is null ? "" : " " + e.Ref)} | {d.What}"
                + (d.Where.Length > 0 ? " | where: " + string.Join("; ", d.Where) : "") + (d.Why.Length > 0 ? " | why: " + string.Join("; ", d.Why) : "") + (d.Evidence.Length > 0 ? " | evidence: " + d.Evidence : "");
            text.Add(Regex.Replace(sc.Apply(human), @"[\r\n\t]+", " "));
        }
        SaveCursor(dataDir, cur);   // first: a crash after this loses entries (reported as a gap on the next start), it never repeats them
        try
        {
            var fresh = !File.Exists(DayFile(dataDir, now, "jsonl"));
            Append(DayFile(dataDir, now, "jsonl"), json);
            Append(DayFile(dataDir, now, "log"), text);
            if (fresh) ReportFolder.Prune(ReportFolder.Dir(dataDir), now.ToLocalTime());
        }
        catch { _cur = null; throw; }   // reload and reconcile with what is really on disk
    }

    private static void Append(string path, List<string> lines)
    {
        using var fs = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read, 1);
        if (fs.Length > 0)
        {
            using var rd = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            rd.Seek(-1, SeekOrigin.End);
            if (rd.ReadByte() != '\n') { fs.WriteByte((byte)'\n'); }   // an interrupted write must not glue two entries together
        }
        foreach (var l in lines) { fs.Write(new UTF8Encoding(false).GetBytes(l + "\n")); fs.Flush(true); }   // every entry is on disk before the next
    }

    // ---- cursor, key, tail ----------------------------------------------------------------------------------------------------------

    /// <summary>The cursor holds raw incident titles and item keys, so it lives with the key in the data folder (SYSTEM and Administrators only), not in Reports where readers can look.</summary>
    private static void SaveCursor(string dataDir, Cursor cur)
    {
        var p = Path.Combine(dataDir, "livelog.cursor.json");
        File.WriteAllBytes(p + ".tmp", JsonSerializer.SerializeToUtf8Bytes(cur));
        File.Move(p + ".tmp", p, overwrite: true);
    }

    private Cursor LoadCursor(Store ro, string dir, DateTime now, List<Entry> pend)
    {
        var cp = Path.Combine(dataDir, "livelog.cursor.json");
        Cursor? cur = null; var damaged = false;
        if (File.Exists(cp)) { try { cur = JsonSerializer.Deserialize<Cursor>(File.ReadAllBytes(cp)); } catch (JsonException) { } damaged = cur is null; }
        var tail = LastLine(dir);
        if (cur is null)
        {
            cur = new Cursor
            {
                LedgerSeq = (long)ro.Scalar("SELECT COALESCE(MAX(seq),0) FROM audit_ledger")!, GapId = (long)ro.Scalar("SELECT COALESCE(MAX(id),0) FROM event_gap")!,
            };
            if (tail is not null || damaged)
                pend.Add(Note("gap", "GAP", "cursor|" + Store.Iso(now), now, "The log's position record was missing or damaged.", "Everything open now is logged again below; entries for changes made while it was missing may be absent."));
        }
        if (tail is { } t)
        {
            var seq = JsonDocument.Parse(t).RootElement.GetProperty("seq").GetInt64();
            if (seq < cur.Seq)
                pend.Add(Note("gap", "GAP", $"lost|{seq}|{cur.Seq}", now, $"{cur.Seq - seq} log entries were not written (the Host stopped while writing).", "They are not repeated. See the findings report for the state at that time."));
            cur.Prev = Sha(t);   // chain from what is really on disk
            if (seq > cur.Seq) cur.Seq = seq;
        }
        return cur;
    }

    /// <summary>The per-install secret that keys the placeholders. It lives in the data folder (above Reports), is created once, and is never written to a log or report.</summary>
    private static byte[] LoadKey(string dataDir)
    {
        var p = Path.Combine(dataDir, "livelog.key");
        if (File.Exists(p)) return File.ReadAllBytes(p) is { Length: 32 } k ? k : throw new InvalidOperationException("livelog.key is damaged; delete it to start a new key (placeholders will change).");
        var key = RandomNumberGenerator.GetBytes(32);
        File.WriteAllBytes(p + ".tmp", key);
        File.Move(p + ".tmp", p, overwrite: true);
        return key;
    }

    /// <summary>The newest complete line of the newest .jsonl, or null.</summary>
    internal static string? LastLine(string dir)
    {
        foreach (var f in Files(dir, "jsonl").OrderByDescending(f => f, StringComparer.Ordinal))
        {
            using var fs = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var n = (int)Math.Min(fs.Length, 65536);
            var buf = new byte[n];
            fs.Seek(-n, SeekOrigin.End);
            fs.ReadExactly(buf);
            var lines = Encoding.UTF8.GetString(buf).Split('\n');
            // The last piece is "" after a final newline or a half-written line otherwise; the first is cut off unless the whole file was read.
            for (var i = lines.Length - 2; i >= (n == fs.Length ? 0 : 1); i--) if (lines[i].Length > 0 && lines[i][0] == '{') return lines[i].TrimEnd('\r');
        }
        return null;
    }

    // ---- reading (CLI, status, verify) ---------------------------------------------------------------------------------------

    /// <summary>The live files GhostFence wrote, oldest first. Anything else in the folder is not ours.</summary>
    public static List<string> Files(string liveDir, string? ext = null) =>
        !Directory.Exists(liveDir) ? [] : [.. Directory.GetFiles(liveDir).Where(f => Ours.Match(Path.GetFileName(f)) is { Success: true } m && (ext is null || m.Groups[2].Value == ext))
            .OrderBy(f => Path.GetFileName(f), StringComparer.Ordinal)];

    public static DateTime? FileDate(string path) =>
        Ours.Match(Path.GetFileName(path)) is { Success: true } m && DateTime.TryParseExact(m.Groups[1].Value, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) ? d : null;

    /// <summary>Problems found by re-reading every live .jsonl: a line that does not follow the line before it (changed, removed, added), bad JSON, a sequence that goes backwards, a twin with a different line count.</summary>
    public static List<string> Verify(string liveDir)
    {
        var problems = new List<string>();
        string? prev = null; long last = -1;
        foreach (var f in Files(liveDir, "jsonl"))
        {
            var name = Path.GetFileName(f);
            var lines = ReadLines(f);
            for (var i = 0; i < lines.Count; i++)
            {
                try
                {
                    using var doc = JsonDocument.Parse(lines[i]);
                    var (p, seq) = (doc.RootElement.GetProperty("prev").GetString(), doc.RootElement.GetProperty("seq").GetInt64());
                    if (prev is not null && p != prev) problems.Add($"{name} line {i + 1}: does not follow the line before it (a line was changed, removed or added).");
                    if (seq <= last) problems.Add($"{name} line {i + 1}: sequence {seq} does not increase.");
                    last = seq;
                }
                catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException) { problems.Add($"{name} line {i + 1}: not a valid entry."); }
                prev = Sha(lines[i]);
            }
            var twin = Path.ChangeExtension(f, "log");
            if (File.Exists(twin) && ReadLines(twin).Count != lines.Count) problems.Add($"{Path.GetFileName(twin)} has {ReadLines(twin).Count} lines but {name} has {lines.Count}.");
        }
        return problems;
    }

    private static List<string> ReadLines(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var sr = new StreamReader(fs, new UTF8Encoding(false));
        var l = new List<string>();
        while (sr.ReadLine() is { } s) if (s.Length > 0) l.Add(s);
        return l;
    }

    /// <summary>Plain lines of the .log twins at or after <paramref name="sinceLocal"/> (the first 19 characters of each line are its local time).</summary>
    public static IEnumerable<string> Since(string liveDir, DateTime sinceLocal)
    {
        foreach (var f in Files(liveDir, "log").Where(f => FileDate(f) is { } d && d >= sinceLocal.Date))
            foreach (var l in ReadLines(f))
                if (l.Length >= 19 && DateTime.TryParseExact(l[..19], "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var t) && t >= sinceLocal) yield return l;
    }

    /// <summary>Prints lines as they are appended (from the end of today's file, or from <paramref name="sinceLocal"/>), across midnight, until cancelled. Read-only.</summary>
    public static void Follow(string liveDir, DateTime? sinceLocal, Action<string> write, CancellationToken ct, TimeSpan? every = null)
    {
        string? path = null; long pos = 0;
        if (sinceLocal is { } s) foreach (var l in Since(liveDir, s)) write(l);
        while (!ct.IsCancellationRequested)
        {
            var today = Path.Combine(liveDir, $"findings-{DateTime.Now.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}.log");
            if (today != path)
            {
                var first = path is null;   // at start only new entries; a new day's file (after midnight) from its first line
                path = today;
                pos = first && File.Exists(today) ? new FileInfo(today).Length : 0;
            }
            if (File.Exists(path))
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                if (fs.Length > pos)
                {
                    fs.Seek(pos, SeekOrigin.Begin);
                    var buf = new byte[fs.Length - pos];
                    fs.ReadExactly(buf);
                    var all = Encoding.UTF8.GetString(buf);
                    var cut = all.LastIndexOf('\n') + 1;   // a half-written line waits for its newline
                    foreach (var l in all[..cut].Split('\n', StringSplitOptions.RemoveEmptyEntries)) write(l);
                    pos += Encoding.UTF8.GetByteCount(all[..cut]);
                }
            }
            if (ct.WaitHandle.WaitOne(every ?? TimeSpan.FromMilliseconds(500))) break;
        }
    }

    /// <summary>For the Settings page: is it on, where is today's file, when was the last entry.</summary>
    public static object Status(string dataDir, Store s, DateTime now)
    {
        var on = Settings.Read(s, now).On(Settings.LiveLog);
        var path = DayFile(dataDir, now);
        string? last = null;
        if (File.Exists(Path.ChangeExtension(path, "jsonl")) && LastLine(Dir(dataDir)) is { } l)
        {
            try { using var d = JsonDocument.Parse(l); last = d.RootElement.GetProperty("t_utc").GetString(); } catch (Exception e) when (e is JsonException or KeyNotFoundException) { }
        }
        var failedAt = s.Scalar("SELECT MAX(last_ts) FROM diag WHERE source='livelog' AND code='write_failed'") as string;
        var okAt = new[] { last, s.Scalar("SELECT MAX(last_ts) FROM diag WHERE source='livelog' AND code='recovered'") as string }.Max(StringComparer.Ordinal) ?? "";
        var state = !on ? "off" : failedAt is not null && string.CompareOrdinal(failedAt, okAt) > 0 ? "problem" : last is null ? "waiting" : "writing";
        return new { enabled = on, state, folder = Dir(dataDir), path, last_entry_at = last };
    }
}
