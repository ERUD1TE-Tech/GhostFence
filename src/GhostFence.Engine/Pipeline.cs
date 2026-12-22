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
    private static bool AutoResolves(Category c) => c is Category.Service or Category.ScheduledTask or Category.Autorun or Category.Startup;

    public static string Fingerprint(Finding f) => f.Current?.Fingerprint ?? f.Class.ToString();

    /// <summary>True when the key sits under something the sensor could not see this scan, so its absence says nothing.</summary>
    public static bool IsUnseen(string key, IReadOnlyList<string>? unseen) =>
        unseen is { Count: > 0 } && unseen.Any(p => key.StartsWith(p, StringComparison.Ordinal));

    /// <summary>Returns the notable findings that are NEW (or newly changed) since last reconcile.</summary>
    public static List<Finding> Reconcile(Store s, IEnumerable<Finding> found, HashSet<Category> complete, DateTime now, IReadOnlyList<string>? unseen = null)
    {
        var raised = new List<Finding>();
        var known = s.Rows("SELECT key,fingerprint,status,category FROM findings")
            .ToDictionary(r => (string)r[0]!, r => (Fp: (string)r[1]!, Open: (string)r[2]! == "open", Cat: Enum.Parse<Category>((string)r[3]!)));
        var seen = new HashSet<string>();
        using var tx = s.Conn.BeginTransaction();
        var ts = Store.Iso(now);
        foreach (var f in found)
        {
            seen.Add(f.Key);
            var fp = Fingerprint(f);
            if (known.TryGetValue(f.Key, out var k) && k.Open && k.Fp == fp)
            {
                s.Exec("UPDATE findings SET last_seen=$t WHERE key=$k", tx, ("$t", ts), ("$k", f.Key));
                continue;
            }
            Upsert(s, tx, f, fp, ts);
            if (f.Notable) raised.Add(f);
        }
        foreach (var (key, k) in known)
            if (k.Open && !seen.Contains(key) && AutoResolves(k.Cat) && complete.Contains(k.Cat) && !IsUnseen(key, unseen))
                s.Exec("UPDATE findings SET status='resolved', last_seen=$t WHERE key=$k", tx, ("$t", ts), ("$k", key));
        tx.Commit();
        return raised;
    }

    public sealed record OpenFinding(string Key, string Class, string Category, string Target, string Reasons, string Since, bool Notable);
    public sealed record HealthRow(string Name, string Status, string Detail, string UpdatedAt);

    /// <summary>State is ok / partial / error from the sensor, "stale" when it has not reported for two heartbeats, "unknown" when it never has.</summary>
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
        return [.. Correlator.SensorNames.Select(n =>
        {
            if (!rows.TryGetValue(n, out var r)) return new CoverageRow(n, "unknown", null, null, null, null, null);
            var age = AgeSeconds((string)r[5]!, now);
            return new CoverageRow(n, Stale(age) ? "stale" : (string)r[1]!, r[2] as long?, r[3] as long?, r[4] as long?, (string)r[5]!, age);
        })];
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

    private static void Upsert(Store s, Microsoft.Data.Sqlite.SqliteTransaction tx, Finding f, string fp, string ts) =>
        s.Exec("""
            INSERT INTO findings(key,category,class,notable,fingerprint,reasons,exe_path,first_seen,last_seen,status,
              hash,user,signer,sig_status,command_line)
            VALUES($k,$c,$cl,$n,$fp,$r,$p,$t,$t,'open',$h,$u,$sg,$ss,$cmd)
            ON CONFLICT(key) DO UPDATE SET class=$cl,notable=$n,fingerprint=$fp,reasons=$r,exe_path=$p,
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

    /// <summary>Stores an event once (dedupe by record id) and raises its finding, if any.</summary>
    public Finding? Ingest(EventItem e, DateTime now)
    {
        if ((long)store.Scalar("SELECT COUNT(*) FROM entities WHERE key=$k", null, ("$k", e.Obs.EntityKey))! > 0) return null;
        if (e.Obs.Action.StartsWith("audit_policy_", StringComparison.Ordinal)) e = AuditState.Resolve(store, e, now);   // state, not codes, decides which way it moved
        store.Insert(e.Obs);
        store.Exec("""
            INSERT INTO event_cursor(channel,last_time) VALUES($c,$t)
            ON CONFLICT(channel) DO UPDATE SET last_time=MAX(last_time,$t)
            """, null, ("$c", e.Obs.Source), ("$t", Store.Iso(e.Obs.TimestampUtc)));
        Identity.Correlate(store, e.Obs);   // failures from one address, then a success from it
        if (e.Finding is null) return null;
        if (e.Obs.Action is "audit_policy_changed" or "audit_policy_reduced" && ProcessAudit.IsOurs(store, e.Obs))   // our own `audit on/off`: kept as evidence, not an alert
        { Ledger.Append(store, $"event {e.Obs.EntityKey} recognised as GhostFence's own audit change", now); return null; }
        Findings.RaiseEvent(store, e.Finding, now);
        Ledger.Append(store, $"finding {e.Finding.Key} {e.Finding.Class} [{string.Join(',', e.Finding.Reasons)}]", now);
        return e.Finding;
    }

    /// <summary>
    /// Catch-up lower bound for a channel. First run returns null and starts the cursor at "now"
    /// (no history flood); after that the cursor advances with each ingested event.
    /// </summary>
    public DateTime? LastSeen(string channel, DateTime now)
    {
        if (store.Scalar("SELECT last_time FROM event_cursor WHERE channel=$c", null, ("$c", channel)) is string v)
            return DateTime.Parse(v, null, System.Globalization.DateTimeStyles.RoundtripKind);
        store.Exec("INSERT INTO event_cursor(channel,last_time) VALUES($c,$t)", null, ("$c", channel), ("$t", Store.Iso(now)));
        return null;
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
