namespace GhostFence.Engine;

/// <summary>
/// Findings lifecycle: the same (key, fingerprint) never alerts twice; a finding resolves itself
/// when its cause disappears (only if that sensor read everything); a changed fingerprint re-opens
/// and re-alerts. This is what makes "no repeated alert for unchanged state" structural.
/// </summary>
public static class Findings
{
    /// <summary>
    /// Persistence findings resolve when the cause is removed. Executable/event findings do not:
    /// a process exiting is not a remediation, so they stay open as a review queue until approved
    /// or re-baselined, and never re-alert for the same fingerprint.
    /// </summary>
    private static bool AutoResolves(Category c) => c is Category.Service or Category.ScheduledTask or Category.Autorun or Category.Startup or Category.Listener;

    public static string Fingerprint(Finding f) => f.Current?.Fingerprint ?? f.Class.ToString();

    /// <summary>Same state as a stored (fingerprint, version)? A version-1 row is compared by version 1 of the new observation. A finding with no observation (removed) has a class, not a formula.</summary>
    internal static bool Matches(Finding f, string stored, int version) =>
        stored == (f.Current is null ? f.Class.ToString() : version == 1 ? f.Current.FingerprintV1 : f.Current.Fingerprint);

    /// <summary>True when the key sits under something the sensor could not see this scan, so its absence says nothing.</summary>
    public static bool IsUnseen(string key, IReadOnlyList<string>? unseen) =>
        unseen is { Count: > 0 } && unseen.Any(p => key.StartsWith(p, StringComparison.Ordinal));

    /// <summary>Returns the notable findings that are NEW (or newly changed) since last reconcile.</summary>
    public static List<Finding> Reconcile(Store s, IEnumerable<Finding> found, HashSet<Category> complete, DateTime now, IReadOnlyList<string>? unseen = null)
    {
        var raised = new List<Finding>();
        var known = s.Rows("SELECT key,fingerprint,status,category,fp_version FROM findings")
            .ToDictionary(r => (string)r[0]!, r => (Fp: (string)r[1]!, Open: (string)r[2]! == "open", Cat: Enum.Parse<Category>((string)r[3]!), Ver: (int)(long)r[4]!));
        var upgraded = 0;
        var seen = new HashSet<string>();
        using var tx = s.Conn.BeginTransaction();
        var ts = Store.Iso(now);
        foreach (var f in found)
        {
            seen.Add(f.Key);
            var fp = Fingerprint(f);
            if (known.TryGetValue(f.Key, out var k) && k.Open && Matches(f, k.Fp, k.Ver))
            {
                s.Exec("UPDATE findings SET last_seen=$t WHERE key=$k", tx, ("$t", ts), ("$k", f.Key));
                if (k.Ver == 1 && f.Current is not null) { UpgradeRow(s, tx, f.Key, k.Fp, fp); upgraded++; }
                continue;
            }
            Upsert(s, tx, f, fp, ts);
            if (f.Notable) raised.Add(f);
        }
        foreach (var (key, k) in known)
            if (k.Open && !seen.Contains(key) && AutoResolves(k.Cat) && complete.Contains(k.Cat) && !IsUnseen(key, unseen))
                s.Exec("UPDATE findings SET status='resolved', last_seen=$t WHERE key=$k", tx, ("$t", ts), ("$k", key));
        if (upgraded > 0) Ledger.Append(s, $"fingerprint schema upgraded {upgraded} items", now, tx);
        tx.Commit();
        return raised;
    }

    /// <summary>The item is unchanged under version 1: its finding and any active version-1 trust decision on exactly that fingerprint move to version 2 together. Nothing widens: a later version-2 difference no longer matches.</summary>
    private static void UpgradeRow(Store s, Microsoft.Data.Sqlite.SqliteTransaction tx, string key, string oldFp, string newFp)
    {
        s.Exec("UPDATE findings SET fingerprint=$n, fp_version=2 WHERE key=$k AND fp_version=1", tx, ("$n", newFp), ("$k", key));
        s.Exec("UPDATE trust_decisions SET fingerprint=$n, fp_version=2 WHERE key=$k AND fingerprint=$o AND fp_version=1 AND revoked_at IS NULL", tx,
            ("$n", newFp), ("$k", key), ("$o", oldFp));
    }

    public sealed record OpenFinding(string Key, string Class, string Category, string Target, string Reasons, string Since, bool Notable);
    public sealed record HealthRow(string Name, string Status, string Detail, string UpdatedAt);

    /// <summary>State is ok / partial / error from the sensor, "stale" when it has not reported for two heartbeats, "unknown" when it never has, "off" when the person switched its feature off.</summary>
    public sealed record CoverageRow(string Sensor, string State, long? Items, long? Hidden, long? Uninspected, string? UpdatedAt, long? AgeSeconds);
    public sealed record MonitorRow(string State, string? UpdatedAt, long? AgeSeconds);

    /// <summary>The review queue: open findings that no active trust decision covers.</summary>
    public static List<OpenFinding> Open(Store s) =>
        [.. s.Rows($"SELECT key,class,category,COALESCE(exe_path,key),reasons,first_seen,notable FROM findings WHERE status='open' AND {Trust.NotTrusted} ORDER BY notable DESC, first_seen")
            .Select(r => new OpenFinding((string)r[0]!, (string)r[1]!, (string)r[2]!, (string)r[3]!, (string)r[4]!, (string)r[5]!, (long)r[6]! == 1))];

    /// <summary>One row per expected sensor, so a sensor that never reported shows as "unknown", not as absent.</summary>
    public static List<CoverageRow> Coverage(Store s, DateTime now)
    {
        var rows = s.Rows("SELECT name,status,items,hidden,uninspected,updated_at FROM sensor_health WHERE name LIKE 'sensor:%'").ToDictionary(r => (string)r[0]!);
        var listenersOff = !Settings.Read(s, now).On(Settings.ListeningPorts);
        return [.. Correlator.SensorNames.Select(n =>
        {
            var off = n == "sensor:listeners" && listenersOff;   // switched off by the person: a choice, not a fault; what was last read stays visible
            if (!rows.TryGetValue(n, out var r)) return new CoverageRow(n, off ? "off" : "unknown", null, null, null, null, null);
            var age = AgeSeconds((string)r[5]!, now);
            return new CoverageRow(n, off ? "off" : Stale(age) ? "stale" : (string)r[1]!, r[2] as long?, r[3] as long?, r[4] as long?, (string)r[5]!, age);
        })];
    }

    public sealed record GapSummary(long Recent, string? LatestAt, string? LatestReason);

    /// <summary>
    /// Events GhostFence knows it missed in the last 24 hours. A clock jump is recorded but is not a loss, so it is not counted.
    /// A gap is a fact about uncertainty, never a sign that nothing happened in it.
    /// </summary>
    public static GapSummary Gaps(Store s, DateTime now)
    {
        var since = Store.Iso(now.AddHours(-24));
        const string where = "reason<>'clock_jump' AND detected_at>=$s";
        var n = (long)s.Scalar($"SELECT COUNT(*) FROM event_gap WHERE {where}", null, ("$s", since))!;
        if (n == 0) return new(0, null, null);
        var latest = s.Rows($"SELECT detected_at,reason FROM event_gap WHERE {where} ORDER BY detected_at DESC, id DESC LIMIT 1", ("$s", since))[0];
        return new(n, (string)latest[0]!, (string)latest[1]!);
    }

    /// <summary>The Host rewrites its own health row at least every heartbeat; silence means it is not running.</summary>
    public static MonitorRow Monitor(Store s, DateTime now) =>
        s.Scalar("SELECT updated_at FROM sensor_health WHERE name='host'") is string at && AgeSeconds(at, now) is var age
            ? new MonitorRow(Stale(age) ? "stale" : "running", at, age)
            : new MonitorRow("unknown", null, null);

    private static long AgeSeconds(string iso, DateTime now) =>
        (long)(now - DateTime.Parse(iso, null, System.Globalization.DateTimeStyles.RoundtripKind).ToUniversalTime()).TotalSeconds;

    private static bool Stale(long ageSeconds) => ageSeconds > 2 * Pipeline.Heartbeat.TotalSeconds;

    /// <summary>Unhealthy first, so a degraded watcher is the first thing a human sees.</summary>
    public static List<HealthRow> HealthRows(Store s) =>
        [.. s.Rows("SELECT name,status,detail,updated_at FROM sensor_health ORDER BY status='ok', name")
            .Select(r => new HealthRow((string)r[0]!, (string)r[1]!, r[2] as string ?? "", (string)r[3]!))];

    /// <summary>Event findings (log cleared etc.) are one-shot facts; they never auto-resolve.</summary>
    public static void RaiseEvent(Store s, Finding f, DateTime now)
    {
        using var tx = s.Conn.BeginTransaction();
        Upsert(s, tx, f, Fingerprint(f), Store.Iso(now));
        tx.Commit();
    }

    /// <summary>Same, inside the caller's transaction (event ingestion commits it together with the evidence and the bookmark).</summary>
    public static void RaiseEvent(Store s, Finding f, DateTime now, Microsoft.Data.Sqlite.SqliteTransaction tx) =>
        Upsert(s, tx, f, Fingerprint(f), Store.Iso(now));

    private static void Upsert(Store s, Microsoft.Data.Sqlite.SqliteTransaction tx, Finding f, string fp, string ts) =>
        s.Exec("""
            INSERT INTO findings(key,category,class,notable,fingerprint,reasons,exe_path,first_seen,last_seen,status,
              hash,user,signer,sig_status,command_line,fp_version)
            VALUES($k,$c,$cl,$n,$fp,$r,$p,$t,$t,'open',$h,$u,$sg,$ss,$cmd,2)
            ON CONFLICT(key) DO UPDATE SET class=$cl,notable=$n,fingerprint=$fp,fp_version=2,reasons=$r,exe_path=$p,
              first_seen=$t,last_seen=$t,status='open',hash=$h,user=$u,signer=$sg,sig_status=$ss,command_line=$cmd
            """, tx, ("$k", f.Key), ("$c", f.Category.ToString()), ("$cl", f.Class.ToString()),
            ("$n", f.Notable ? 1 : 0), ("$fp", fp), ("$r", string.Join(',', f.Reasons)),
            ("$p", f.Current?.ExecutablePath), ("$t", ts), ("$h", f.Current?.Hash), ("$u", f.Current?.User),
            ("$sg", f.Current?.Signer), ("$ss", f.Current?.SignatureStatus), ("$cmd", f.Current?.CommandLine));
}

/// <summary>One cycle: re-run the hinted sensors, diff against the baseline, reconcile findings, record evidence.</summary>
public sealed class Pipeline(Store store, IReadOnlyDictionary<Area, ISensor> sensors)
{
    public List<Finding> Cycle(Area areas, DateTime now)
    {
        var run = sensors.Where(kv => (areas & kv.Key) != 0).Select(kv => kv.Value).ToList();
        if (run.Count == 0) return [];
        var scan = Inventory.Run(run, now);
        RecordHealth(scan);
        Baseline.Upgrade(store, scan);
        scan = ListenerSeed.Apply(store, scan);   // first complete read of the listener sensor is state, not news
        var raised = Findings.Reconcile(store, Baseline.Diff(store, scan), scan.Complete, now, scan.Unseen);
        foreach (var f in raised) Record(f, now);
        return raised;
    }

    /// <summary>Re-correlate findings + events into incidents; returns those that should alert now (and ledgers them).</summary>
    public List<Incident> Refresh(DateTime now)
    {
        var alerts = Incidents.Refresh(store, now);
        foreach (var i in alerts) Ledger.Append(store, $"incident {i.Id} {i.Severity} risk={i.Risk:0} confidence={i.Confidence:0.00}", now);
        return alerts;
    }

    /// <summary>Test seam: runs after the evidence is written and before the bookmark, inside the transaction.</summary>
    internal Action? FaultBeforeBookmark;

    /// <summary>Stores an event once (dedupe by channel + generation + record id) and raises its finding, if any.</summary>
    public Finding? Ingest(EventItem e, DateTime now) => IngestChunk([e], null, now).FirstOrDefault();

    public const int ChunkSize = 500;

    /// <summary>Ingests in chunks; a chunk that fails leaves its records unbookmarked, writes a gap for them, and the first failure is rethrown after the rest are done.</summary>
    public List<Finding> IngestBatch(IReadOnlyList<EventItem> items, IReadOnlyDictionary<string, (long Rec, DateTime T)>? skips, DateTime now)
    {
        var raised = new List<Finding>();
        System.Runtime.ExceptionServices.ExceptionDispatchInfo? first = null;
        for (var i = 0; i < Math.Max(items.Count, 1); i += ChunkSize)
        {
            var chunk = items.Skip(i).Take(ChunkSize).ToList();
            var last = i + ChunkSize >= items.Count;
            try { raised.AddRange(IngestChunk(chunk, last ? skips : null, now)); }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                first ??= System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(ex);
                foreach (var g in chunk.GroupBy(c => c.Obs.Source))
                {
                    var ids = g.Select(c => c.RecordId).Where(r => r > 0).ToList();
                    RecordGap(g.Key, "ingest_failed", ids.Count > 0 ? ids.Min() : null, ids.Count > 0 ? ids.Max() : null,
                        g.Min(c => c.Obs.TimestampUtc), g.Max(c => c.Obs.TimestampUtc), g.Count(), now);
                }
            }
        }
        first?.Throw();
        return raised;
    }

    private void InTx(Action work)
    {
        using var tx = store.Conn.BeginTransaction();
        store.Ambient = tx;
        try { work(); tx.Commit(); }
        finally { store.Ambient = null; }
    }

    private bool Exists(string key) => (long)store.Scalar("SELECT COUNT(*) FROM entities WHERE key=$k", null, ("$k", key))! > 0;

    /// <summary>A reused record id after a log clear is a new event: generation > 0 goes into the key (generation 0 keeps every old key valid).</summary>
    private static EventItem Rekey(EventItem e)
    {
        var k = e.Obs.EntityKey;
        if (e.Generation <= 0 || !k.StartsWith("event:", StringComparison.Ordinal)) return e;
        var nk = k[..(k.LastIndexOf(':') + 1)] + "g" + e.Generation + ":" + k[(k.LastIndexOf(':') + 1)..];
        return e with { Obs = e.Obs with { EntityKey = nk }, Finding = e.Finding is { } f && f.Key == k ? f with { Key = nk } : e.Finding };
    }

    /// <summary>
    /// One transaction: evidence, findings, their ledger lines, the bookmark (only up to records in this chunk, plus filtered-out records) all commit or none do.
    /// A replay after a failure finds the evidence absent and writes it exactly once; a duplicate delivery is recognised by its key.
    /// </summary>
    public List<Finding> IngestChunk(IReadOnlyList<EventItem> items, IReadOnlyDictionary<string, (long Rec, DateTime T)>? skips, DateTime now)
    {
        var work = new List<(EventItem E, bool IsNew, bool Ours)>();
        var seen = new HashSet<string>();
        foreach (var item in items)
        {
            var e = Rekey(item);
            if (!seen.Add(e.Obs.EntityKey) || Exists(e.Obs.EntityKey)) { work.Add((e, false, false)); continue; }
            if (e.Obs.Action.StartsWith("audit_policy_", StringComparison.Ordinal)) e = AuditState.Resolve(store, e, now);   // state, not codes, decides which way it moved
            var ours = e.Finding is not null && e.Obs.Action is "audit_policy_changed" or "audit_policy_reduced" && ProcessAudit.IsOurs(store, e.Obs);   // our own `audit on/off`: kept as evidence, not an alert
            work.Add((e, true, ours));
        }
        var raised = new List<Finding>();
        InTx(() =>
        {
            var marks = new Dictionary<string, (long Gen, long Rec, DateTime T)>();
            foreach (var (e, isNew, ours) in work)
            {
                if (isNew)
                {
                    store.Insert(e.Obs);
                    Identity.Correlate(store, e.Obs);   // failures from one address, then a success from it
                    if (e.Finding is not null && ours) Ledger.Append(store, $"event {e.Obs.EntityKey} recognised as GhostFence's own audit change", now, store.Ambient);
                    else if (e.Finding is not null)
                    {
                        Findings.RaiseEvent(store, e.Finding, now, store.Ambient!);
                        Ledger.Append(store, $"finding {e.Finding.Key} {e.Finding.Class} [{string.Join(',', e.Finding.Reasons)}]", now, store.Ambient);
                        raised.Add(e.Finding);
                    }
                }
                var ch = e.Obs.Source;
                var m = marks.GetValueOrDefault(ch);
                var gen = Math.Max(m.Gen, e.Generation);
                marks[ch] = (gen, gen > m.Gen ? e.RecordId : Math.Max(m.Rec, e.RecordId), m.T > e.Obs.TimestampUtc ? m.T : e.Obs.TimestampUtc);
            }
            FaultBeforeBookmark?.Invoke();
            foreach (var (ch, m) in marks) WriteBookmark(ch, m.Gen, m.Rec, m.T, now);
            if (skips is not null)
                foreach (var (ch, s) in skips)
                    store.Exec("UPDATE event_bookmark SET last_record_id=MAX(last_record_id,$r), last_time=MAX(last_time,$t), last_commit_at=$n WHERE channel=$c",
                        null, ("$c", ch), ("$r", s.Rec), ("$t", Store.Iso(s.T)), ("$n", Store.Iso(now)));
        });
        return raised;
    }

    private void WriteBookmark(string channel, long gen, long rec, DateTime t, DateTime now) => store.Exec("""
        INSERT INTO event_bookmark(channel,generation,last_record_id,last_time,last_commit_at) VALUES($c,$g,$r,$t,$n)
        ON CONFLICT(channel) DO UPDATE SET
          last_record_id = CASE WHEN $g>generation THEN $r WHEN $g=generation THEN MAX(last_record_id,$r) ELSE last_record_id END,
          last_time = CASE WHEN $g>generation THEN $t ELSE MAX(last_time,$t) END,
          generation = MAX(generation,$g), last_commit_at=$n
        """, null, ("$c", channel), ("$g", gen), ("$r", rec), ("$t", Store.Iso(t)), ("$n", Store.Iso(now)));

    /// <summary>Records a range GhostFence knows it did not see. Moves the UI revision (trigger), so it is visible.</summary>
    public void RecordGap(string channel, string reason, long? fromRecord, long? toRecord, DateTime? fromTime, DateTime? toTime, long? lost, DateTime now) =>
        store.Exec("""
            INSERT INTO event_gap(channel,reason,from_record,to_record,from_time,to_time,lost,detected_at)
            VALUES($c,$why,$f,$e,$ft,$et,$l,$n)
            """, null, ("$c", channel), ("$why", reason), ("$f", fromRecord), ("$e", toRecord),
            ("$ft", fromTime is { } a ? Store.Iso(a) : null), ("$et", toTime is { } b ? Store.Iso(b) : null), ("$l", lost), ("$n", Store.Iso(now)));

    public sealed record Bookmark(long Generation, long RecordId, DateTime LastTime);

    /// <summary>The channel's bookmark. First run returns null and starts it at "now" (no history flood).</summary>
    public Bookmark? GetBookmark(string channel, DateTime now)
    {
        var r = store.Rows("SELECT generation,last_record_id,last_time FROM event_bookmark WHERE channel=$c", ("$c", channel));
        if (r.Count > 0) return new((long)r[0][0]!, (long)r[0][1]!, DateTime.Parse((string)r[0][2]!, null, System.Globalization.DateTimeStyles.RoundtripKind));
        store.Exec("INSERT INTO event_bookmark VALUES($c,0,0,$t,$t)", null, ("$c", channel), ("$t", Store.Iso(now)));
        return null;
    }

    /// <summary>Catch-up lower bound (time) for a channel; null on first run. Kept for callers that only need the time.</summary>
    public DateTime? LastSeen(string channel, DateTime now) => GetBookmark(channel, now)?.LastTime;

    /// <summary>
    /// Compares the bookmark with what the log now holds (<paramref name="oldest"/>..<paramref name="newest"/>, newest 0 = empty) and the clock.
    /// A cleared log starts a new generation; records that rolled off before we read them, and a clock set backwards, each write a gap with the reason.
    /// </summary>
    public Bookmark CheckLog(string channel, long oldest, long newest, DateTime now)
    {
        var b = GetBookmark(channel, now) ?? new Bookmark(0, 0, now);
        InTx(() =>
        {
            if (b.RecordId > 0 && newest < b.RecordId)
            {
                RecordGap(channel, "log_cleared", b.RecordId, null, b.LastTime, now, null, now);
                store.Exec("UPDATE event_bookmark SET generation=generation+1, last_record_id=0 WHERE channel=$c", null, ("$c", channel));
            }
            else if (b.RecordId > 0 && oldest > b.RecordId + 1)
            {
                RecordGap(channel, "stale_bookmark", b.RecordId + 1, oldest - 1, b.LastTime, null, oldest - 1 - b.RecordId, now);
                store.Exec("UPDATE event_bookmark SET last_record_id=$r WHERE channel=$c", null, ("$c", channel), ("$r", oldest - 1));
            }
            if (b.LastTime > now.AddMinutes(5))
            {
                RecordGap(channel, "clock_jump", null, null, b.LastTime, now, null, now);
                store.Exec("UPDATE event_bookmark SET last_time=$t WHERE channel=$c", null, ("$c", channel), ("$t", Store.Iso(now)));
            }
        });
        return GetBookmark(channel, now)!;
    }

    /// <summary>The Host refreshes its own health row at least this often (it is also the staleness unit for coverage).</summary>
    public static readonly TimeSpan Heartbeat = TimeSpan.FromMinutes(10);

    public void Health(string name, string status, string detail, DateTime now, int? items = null, int? hidden = null, int? uninspected = null) =>
        store.Exec("""
            INSERT INTO sensor_health(name,updated_at,status,detail,items,hidden,uninspected) VALUES($n,$t,$s,$d,$i,$h,$u)
            ON CONFLICT(name) DO UPDATE SET updated_at=$t,status=$s,detail=$d,items=$i,hidden=$h,uninspected=$u
            """, null, ("$n", name), ("$t", Store.Iso(now)), ("$s", status), ("$d", detail), ("$i", items), ("$h", hidden), ("$u", uninspected));

    private void RecordHealth(Scan scan)
    {
        foreach (var s in scan.Sensors)
            Health("sensor:" + s.Name, s.Report.Error is not null ? "error" : s.Report.Complete ? "ok" : "partial",
                $"items={s.Collected} hidden={s.Report.Hidden} uninspected={s.Report.Uninspected}{(s.Report.Error is null ? "" : " " + s.Report.Error)}{(s.Report.Note is null ? "" : "; " + s.Report.Note)}", scan.TimeUtc,
                s.Collected, s.Report.Hidden, s.Report.Uninspected);
    }

    // Evidence + tamper-evident record for each alert raised (not for every scan).
    private void Record(Finding f, DateTime now)
    {
        if (f.Current is { } o) store.Insert(o with { Action = "finding:" + f.Class, TimestampUtc = now });
        Ledger.Append(store, $"finding {f.Key} {f.Class} [{string.Join(',', f.Reasons)}]", now);
    }
}
