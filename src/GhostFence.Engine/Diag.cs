using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace GhostFence.Engine;

/// <summary>One Host measurement. Counters are cumulative since the Host started; the report takes differences.</summary>
public sealed record HostSample(double CpuSeconds, double WorkingSetMb, double PrivateMb, int Handles, int Threads,
    long Cycles, long Events, long Dropped, long ScanMs, long RefreshMs, long MaxCycleMs);

public sealed record DiagRecent(long Errors, string? LastErrorAt);

/// <summary>
/// Local diagnostics for the weekly review. Everything stays in the database on this machine; nothing is sent anywhere.
/// Errors are aggregated per (day, source, code) with a count and the first sample, so one failing sensor cannot flood the
/// database; health transitions are logged by trigger (migration v8). <see cref="Report"/> is what a reviewer reads.
/// </summary>
public static class Diag
{
    public static readonly TimeSpan SampleEvery = TimeSpan.FromMinutes(5);
    private const int SampleChars = 1500, KeepDays = 60, KeepMetricDays = 30;

    /// <summary>Counts a diagnostic. Never throws: a logger that can crash the monitor is worse than a lost line.</summary>
    public static bool Record(Store s, string level, string source, string code, string message, DateTime now)
    {
        try
        {
            s.Exec("""
                INSERT INTO diag(day,source,code,level,n,first_ts,last_ts,sample) VALUES($d,$s,$c,$l,1,$t,$t,$m)
                ON CONFLICT(day,source,code) DO UPDATE SET n=n+1,last_ts=$t,level=CASE WHEN $l='error' THEN 'error' ELSE level END
                """, null, ("$d", now.ToUniversalTime().ToString("yyyy-MM-dd")), ("$s", source), ("$c", code), ("$l", level),
                ("$t", Store.Iso(now)), ("$m", message.Length > SampleChars ? message[..SampleChars] : message));
            return true;
        }
        catch (Microsoft.Data.Sqlite.SqliteException) { return false; } // ponytail: DB unavailable; the caller's ILogger line is the only fallback
    }

    /// <summary>Exception type, message and the first stack frames; enough to find the line without a debugger.</summary>
    public static bool Error(Store s, string source, string code, Exception e, DateTime now) =>
        Record(s, "error", source, code, string.Join('\n', e.ToString().Split('\n').Take(6).Select(l => l.TrimEnd())), now);

    public static void Sample(Store s, HostSample h, DateTime now) =>
        s.Exec("""
            INSERT OR REPLACE INTO metrics(ts,cpu_s,ws_mb,private_mb,handles,threads,cycles,events,dropped,scan_ms,refresh_ms,max_cycle_ms,db_mb,open_incidents,open_findings,revision)
            VALUES($ts,$cpu,$ws,$pv,$h,$th,$cy,$ev,$dr,$sc,$rf,$mx,
              (SELECT page_count*page_size/1048576.0 FROM pragma_page_count, pragma_page_size),
              (SELECT COUNT(*) FROM incidents WHERE status='open'), (SELECT COUNT(*) FROM findings WHERE status='open'),
              (SELECT value FROM meta WHERE key='revision'))
            """, null, ("$ts", Store.Iso(now)), ("$cpu", h.CpuSeconds), ("$ws", h.WorkingSetMb), ("$pv", h.PrivateMb), ("$h", h.Handles),
            ("$th", h.Threads), ("$cy", h.Cycles), ("$ev", h.Events), ("$dr", h.Dropped), ("$sc", h.ScanMs), ("$rf", h.RefreshMs), ("$mx", h.MaxCycleMs));

    public static void Prune(Store s, DateTime now)
    {
        s.Exec("DELETE FROM diag WHERE day<$d", null, ("$d", now.AddDays(-KeepDays).ToString("yyyy-MM-dd")));
        s.Exec("DELETE FROM metrics WHERE ts<$t", null, ("$t", Store.Iso(now.AddDays(-KeepMetricDays))));
    }

    /// <summary>Errors in the last 24 hours, for the status line ("is something wrong with GhostFence itself?").</summary>
    public static DiagRecent Recent(Store s, DateTime now) =>
        s.Rows("SELECT COALESCE(SUM(n),0),MAX(last_ts) FROM diag WHERE level='error' AND last_ts>=$t", ("$t", Store.Iso(now.AddHours(-24))))
            .Select(r => new DiagRecent((long)r[0]!, r[1] as string)).First();

    private static DateTime T(object? iso) => DateTime.Parse((string)iso!, null, DateTimeStyles.RoundtripKind).ToUniversalTime();
    private static string One(string x, int max = 300) { x = x.Replace('\r', ' ').Replace('\n', ' '); return x.Length > max ? x[..max] + "..." : x; }

    /// <summary>The weekly review as plain text: how it ran, what it alerted, where it is noisy or blind, what failed.</summary>
    public static string Report(Store s, DateTime now, int days)
    {
        var since = Store.Iso(now.AddDays(-days));
        var sb = new StringBuilder();
        sb.AppendLine($"GhostFence review: last {days} day(s), to {now:u}. Schema v{s.SchemaVersion}, revision {s.Revision}, ledger " +
            (Ledger.Verify(s) is { } bad ? $"BROKEN at seq {bad}" : "intact") + ".");
        Runtime(s, sb, since);
        Alerts(s, sb, since, days);
        Decisions(s, sb, since);
        sb.AppendLine().AppendLine("Coverage now");
        foreach (var c in Findings.Coverage(s, now))
            sb.AppendLine($"  {c.Sensor,-16} {c.State,-8} items {c.Items?.ToString() ?? "?"}, hidden {c.Hidden?.ToString() ?? "?"}, uninspected {c.Uninspected?.ToString() ?? "?"}");
        Problems(s, sb, since);
        return sb.ToString();
    }

    /// <summary>
    /// Who changed what, and how much proof of presence there was (docs/DESIGN.md 9m). Control-pipe decisions in service mode had an elevated token
    /// at the desk; console mode is developer mode; the command line has no proof at all. The three are listed apart so a reviewer cannot read one as another.
    /// The command-line count is derived: state-change rows minus the ones control-pipe decisions account for.
    /// </summary>
    private static void Decisions(Store s, StringBuilder sb, string since)
    {
        var rows = s.Rows("SELECT payload FROM audit_ledger WHERE ts>=$t", ("$t", since)).Select(r => (string)r[0]!).ToList();
        var decisions = rows.Where(p => p.StartsWith("decision ", StringComparison.Ordinal))
            .Select(p => { var t = p.Split(' '); return (Outcome: t[1].StartsWith("d-", StringComparison.Ordinal) ? t[3] : t[1], Mode: Regex.Match(p, @"mode=(\w+)").Groups[1].Value, Items: Regex.Match(p, @" items=(\d+)").Groups[1].Value); })
            .ToList();
        var done = decisions.Where(d => d.Outcome == "done").ToList();
        var applied = done.Sum(d => int.TryParse(d.Items, out var n) ? n : 0);
        var changes = rows.Count(p => Regex.IsMatch(p, @"^(trust \d+ (granted|revoked)|incident I-[0-9A-F]+ (acknowledged|reopened))"));
        var refused = decisions.Where(d => d.Outcome.StartsWith("refused:", StringComparison.Ordinal)).GroupBy(d => d.Outcome[8..]).OrderByDescending(g => g.Count()).Select(g => $"{g.Key} {g.Count()}");
        sb.AppendLine().AppendLine("Decisions (who changed what, and with what proof of presence)");
        sb.AppendLine($"  control pipe, service mode (protected):                  {done.Count(d => d.Mode == "service")}");
        sb.AppendLine($"  control pipe, console mode (developer mode, NOT protected): {done.Count(d => d.Mode != "service")}");
        sb.AppendLine($"  command line (NOT protected; derived):                   {Math.Max(0, changes - applied)}");
        sb.AppendLine($"  refused: {(refused.Any() ? string.Join(", ", refused) : "none")}; cancelled {decisions.Count(d => d.Outcome == "cancelled")}, expired {decisions.Count(d => d.Outcome == "expired")}, superseded {decisions.Count(d => d.Outcome == "superseded")}");
    }

    /// <summary>
    /// What the UI processes recorded about themselves (<c>ui-diag-*.jsonl</c>, written by GhostFence.Client's DiagLog): count and
    /// last time per (source, code). Read tolerantly: a half-written or foreign line is skipped, never fatal.
    /// </summary>
    public static string UiSection(string dir, DateTime since)
    {
        var sb = new StringBuilder().AppendLine().AppendLine("UI logs");
        var files = Directory.Exists(dir) ? Directory.GetFiles(dir, "ui-diag-*.jsonl*") : [];
        if (files.Length == 0) return sb.AppendLine($"  none found in {dir}: no UI has run yet, or they log elsewhere (pass --ui-logs DIR).").ToString();
        var agg = new Dictionary<(string, string), (int N, string Last, string Detail)>();
        foreach (var f in files)
        {
            using var rd = new StreamReader(new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite));
            while (rd.ReadLine() is { } line)
            {
                try
                {
                    using var d = System.Text.Json.JsonDocument.Parse(line);
                    var r = d.RootElement;
                    var ts = r.GetProperty("ts").GetString()!;
                    if (T(ts) < since) continue;
                    var key = (r.GetProperty("source").GetString()!, r.GetProperty("code").GetString()!);
                    var detail = r.TryGetProperty("detail", out var de) && de.ValueKind == System.Text.Json.JsonValueKind.String ? de.GetString()! : "";
                    agg[key] = agg.TryGetValue(key, out var o) ? (o.N + 1, string.CompareOrdinal(ts, o.Last) > 0 ? ts : o.Last, o.Detail.Length > 0 ? o.Detail : detail) : (1, ts, detail);
                }
                catch (Exception e) when (e is System.Text.Json.JsonException or KeyNotFoundException or InvalidOperationException or FormatException) { }
            }
        }
        if (agg.Count == 0) return sb.AppendLine("  no events in this period.").ToString();
        foreach (var (k, v) in agg.OrderByDescending(x => x.Value.N).Take(30))
            sb.AppendLine($"  {k.Item1}: {k.Item2}  x{v.N}  last {v.Last}{(v.Detail.Length > 0 ? "\n        " + One(v.Detail) : "")}");
        return sb.ToString();
    }

    private static void Runtime(Store s, StringBuilder sb, string since)
    {
        var m = s.Rows("SELECT ts,cpu_s,ws_mb,private_mb,handles,threads,cycles,events,dropped,scan_ms,refresh_ms,max_cycle_ms,db_mb,open_incidents,open_findings,revision FROM metrics WHERE ts>=$s ORDER BY ts", ("$s", since));
        sb.AppendLine().AppendLine("Runtime");
        if (m.Count < 2) { sb.AppendLine($"  {m.Count} sample(s): too few to judge. Run the monitor longer."); return; }
        double D(int i, int col) => Convert.ToDouble(m[i][col], CultureInfo.InvariantCulture);
        var cpu = new List<double>();
        var gaps = new List<string>();
        int restarts = 0;
        double cycles = 0, scanMs = 0, events = 0, dropped = 0;
        for (var i = 1; i < m.Count; i++)
        {
            var dt = (T(m[i][0]) - T(m[i - 1][0])).TotalSeconds;
            var gap = dt > 3 * SampleEvery.TotalSeconds;                               // nothing was recording for a while
            if (gap) gaps.Add($"{T(m[i - 1][0]):u} for {dt / 60:0} min");
            if (D(i, 1) < D(i - 1, 1)) { restarts++; continue; }                       // CPU counter went backwards: the Host restarted
            if (gap) continue;
            cpu.Add(100 * (D(i, 1) - D(i - 1, 1)) / dt);
            cycles += D(i, 6) - D(i - 1, 6); events += D(i, 7) - D(i - 1, 7); dropped += D(i, 8) - D(i - 1, 8); scanMs += D(i, 9) - D(i - 1, 9);
        }
        cpu.Sort();
        string Pct(double p) => cpu.Count == 0 ? "n/a" : cpu[Math.Min(cpu.Count - 1, (int)Math.Ceiling(p * cpu.Count) - 1)].ToString("0.00");
        sb.AppendLine($"  {m.Count} samples over {(T(m[^1][0]) - T(m[0][0])).TotalHours:0.0} h; {restarts} restart(s); {gaps.Count} gap(s) with no samples" +
            (gaps.Count > 0 ? ": " + string.Join("; ", gaps.Take(5)) : "") + ".");
        sb.AppendLine($"  CPU % of one core per sample interval ({SampleEvery.TotalMinutes:0}-{Pipeline.Heartbeat.TotalMinutes:0} min): mean {(cpu.Count == 0 ? "n/a" : cpu.Average().ToString("0.00"))}, p95 {Pct(0.95)}, max {Pct(1)}. " +
            "Target p95 under 2 on 10-second windows; multi-minute averages hide bursts, so this understates it.");
        sb.AppendLine($"  Memory MB: working set max {Enumerable.Range(0, m.Count).Max(i => D(i, 2)):0.0}, private max {Enumerable.Range(0, m.Count).Max(i => D(i, 3)):0.0}, last {D(m.Count - 1, 2):0.0}. " +
            $"Handles {D(0, 4):0} -> {D(m.Count - 1, 4):0}; threads max {Enumerable.Range(0, m.Count).Max(i => D(i, 5)):0}; database {D(0, 12):0.0} -> {D(m.Count - 1, 12):0.0} MB; " +
            $"open incidents {D(0, 13):0} -> {D(m.Count - 1, 13):0}, open findings {D(0, 14):0} -> {D(m.Count - 1, 14):0} (a queue that only grows is noise). " +
            $"Revision moved {D(m.Count - 1, 15) - D(0, 15):0} times ({(D(m.Count - 1, 15) - D(0, 15)) / Math.Max(0.01, (T(m[^1][0]) - T(m[0][0])).TotalHours):0.0}/h; each move wakes every waiting UI, so a high rate is churn to find).");
        sb.AppendLine($"  Work: {cycles:0} rescans (avg {(cycles > 0 ? scanMs / cycles : 0):0} ms), slowest cycle {Enumerable.Range(0, m.Count).Max(i => D(i, 11)):0} ms, {events:0} events, {dropped:0} dropped.");
    }

    private static void Alerts(Store s, StringBuilder sb, string since, int days)
    {
        var a = s.Rows("SELECT id,severity,alerted_at,status FROM incidents WHERE alerted_at>=$s ORDER BY alerted_at", ("$s", since));
        sb.AppendLine().AppendLine($"Alerts: {a.Count} in {days} day(s) = {(double)a.Count / days:0.0} per day (target under 3). By state now: " +
            (a.Count == 0 ? "none" : string.Join(", ", a.GroupBy(r => (string)r[3]!).Select(g => $"{g.Key} {g.Count()}"))) + ".");
        foreach (var r in a.Take(15))
        {
            var inc = Incidents.Get(s, (string)r[0]!);
            sb.AppendLine($"  {r[2]}  {r[1],-8} {r[3],-12} {r[0]}  {One(inc?.Title ?? "")}  [{string.Join(',', inc?.Factors ?? [])}]");
        }
        var t = s.Rows("SELECT summary,note,created_at,revoked_at FROM trust_decisions WHERE created_at>=$s ORDER BY id", ("$s", since));
        if (t.Count > 0) sb.AppendLine($"  Owner trust decisions ({t.Count}); each is a possible false positive to learn from:");
        foreach (var r in t.Take(15)) sb.AppendLine($"    {r[2]}  {One((string)r[0]!)}{(r[3] is null ? "" : "  (revoked)")}{(((string)r[1]!).Length > 0 ? "  note: " + One((string)r[1]!) : "")}");
        var noisy = s.Rows("SELECT entity_key,COUNT(*) c FROM observations WHERE action LIKE 'finding:%' AND ts>=$s GROUP BY entity_key HAVING c>1 ORDER BY c DESC LIMIT 10", ("$s", since));
        if (noisy.Count > 0) sb.AppendLine("  Findings raised more than once (flapping fingerprint or re-baseline; tuning candidates):");
        foreach (var r in noisy) sb.AppendLine($"    x{r[1]}  {One((string)r[0]!)}");
    }

    private static void Problems(Store s, StringBuilder sb, string since)
    {
        var d = s.Rows("""
            SELECT source,code,SUM(CASE WHEN level='error' THEN n ELSE 0 END),SUM(n),MIN(first_ts),MAX(last_ts),sample
            FROM diag WHERE last_ts>=$s GROUP BY source,code ORDER BY 3 DESC, 4 DESC LIMIT 30
            """, ("$s", since));
        sb.AppendLine().AppendLine(d.Count == 0 ? "Problems: none recorded." : $"Problems ({d.Count} distinct; errors first)");
        foreach (var r in d)
            sb.AppendLine($"  {((long)r[2]! > 0 ? "ERROR" : "note ")} {r[0]}: {r[1]}  x{r[3]}  first {r[4]}  last {r[5]}\n        {One((string)r[6]!)}");
    }
}
