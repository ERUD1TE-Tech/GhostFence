using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using GhostFence.Safety;

namespace GhostFence.Engine;

public sealed record ReportOptions(int Days = 1, bool FullDetail = false);
public sealed record ReportFile(string Name, byte[] Bytes);
public sealed record ReportResult(IReadOnlyList<ReportFile> Files, string ManifestSha256, bool Truncated);

/// <summary>
/// The findings report (docs/rnd/FINDINGS_LOG.md): SUMMARY.md, findings.jsonl and manifest.json derived from stored state through a read-only
/// store. Pure over (database, now, options): the same state and time give the same bytes. Every query is bounded and ordered with tie-breakers.
/// </summary>
public static class FindingsReport
{
    public const int SchemaVersion = 1, SummaryLimit = 24_000, MaxJsonBytes = 8 * 1024 * 1024, EventWindow = 50_000;
    public static readonly string[] FileNames = ["SUMMARY.md", "findings.jsonl", "manifest.json"];
    public const string ZipName = "GhostFence-report.zip", Generator = "GhostFence";
    public const string FullDetailPhrase = "include personal data";
    private const int IncCap = 500, FindCap = 2000, GroupCap = 500, DecCap = 200, LedgerCap = 300, GapCap = 200, DiagCap = 100, MemberCap = 10;

    private sealed record Reason(string Code, string Text);

    public static string Id(string prefix, string key) => prefix + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key)))[..10];
    private static string Sha(byte[] b) => Convert.ToHexString(SHA256.HashData(b)).ToLowerInvariant();
    private static string Short(string? iso) => iso is { Length: >= 19 } ? iso[..10] + " " + iso[11..19] + "Z" : iso ?? "";
    private static string Cmd(string? s, int max = 300) { var r = Redact.CommandLine(s); return r.Length > max ? r[..max] + "..." : r; }
    private static string Offset(DateTime utc) { var o = TimeZoneInfo.Local.GetUtcOffset(utc); return (o < TimeSpan.Zero ? "-" : "+") + o.ToString(@"hh\:mm", CultureInfo.InvariantCulture); }

    private static string Build_()
    {
        var v = typeof(FindingsReport).Assembly.GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
            .Cast<System.Reflection.AssemblyInformationalVersionAttribute>().FirstOrDefault()?.InformationalVersion ?? "unknown";
        return v.Split('+')[0];
    }

    public static ReportResult Build(Store s, DateTime now, ReportOptions o, CancellationToken ct = default)
    {
        now = now.ToUniversalTime();
        var days = Math.Clamp(o.Days, 1, 365);
        var since = Store.Iso(now.AddDays(-days));
        var m = Model.Default;
        var st = Settings.Read(s, now);

        // Names to hide: this machine and account, plus every account recorded in the data.
        var host = Environment.MachineName;
        var sc = Scrub.ForStore(s, o.FullDetail);
        var jo = sc.JsonOptions();

        var lines = new List<string>();
        var emitted = new SortedDictionary<string, long>(StringComparer.Ordinal);
        var totals = new SortedDictionary<string, long>(StringComparer.Ordinal);
        long bytes = 0; var truncated = false;
        void Total(string type, long n) { totals[type] = n; emitted.TryAdd(type, 0); }
        bool Add(string type, object rec)
        {
            var line = JsonSerializer.Serialize(rec, jo);
            if (bytes + line.Length + 1 > MaxJsonBytes) { truncated = true; return false; }
            bytes += line.Length + 1; lines.Add(line); emitted[type] = emitted.GetValueOrDefault(type) + 1;
            return true;
        }
        ct.ThrowIfCancellationRequested();

        // ---- incidents ----
        var incTotals = s.Rows("SELECT status,severity,COUNT(*) FROM incidents WHERE status<>'merged' AND (status IN ('open','acknowledged') OR last_seen>=$s) GROUP BY status,severity ORDER BY status,severity", ("$s", since))
            .Select(r => (Status: (string)r[0]!, Sev: (string)r[1]!, N: (long)r[2]!)).ToList();
        var incRows = s.Rows("SELECT status,body,alert_seq,alerted_at,alerted_severity FROM incidents WHERE status<>'merged' AND (status IN ('open','acknowledged') OR last_seen>=$s) ORDER BY (status IN ('open','acknowledged')) DESC, risk DESC, id LIMIT " + IncCap, ("$s", since));
        var incs = incRows.Select(r => (Inc: JsonSerializer.Deserialize<Incident>((string)r[1]!, Json.Opts)! with { Status = (string)r[0]!, AlertSeq = r[2] as long?, AlertedAt = r[3] as string }, AlertedSev: r[4] as string)).ToList();
        Total("incident", incTotals.Sum(x => x.N));
        List<Reason> Rs(IEnumerable<string> ids) => [.. ids.Select(i => new Reason(i, m.Text(i)))];

        // ---- findings ----
        var fTotals = s.Rows("SELECT status,COUNT(*) FROM findings WHERE status='open' OR last_seen>=$s GROUP BY status ORDER BY status", ("$s", since)).ToDictionary(r => (string)r[0]!, r => (long)r[1]!);
        var fGroups = s.Rows("SELECT status,class,category,notable,reasons,COUNT(*),MIN(first_seen),MAX(last_seen) FROM findings WHERE status='open' OR last_seen>=$s GROUP BY status,class,category,notable,reasons ORDER BY COUNT(*) DESC,status,class,category,notable,reasons LIMIT " + GroupCap, ("$s", since))
            .Select(r => (Status: (string)r[0]!, Class: (string)r[1]!, Cat: (string)r[2]!, Notable: (long)r[3]! == 1, Reasons: (string)r[4]!, N: (long)r[5]!, First: (string)r[6]!, Last: (string)r[7]!)).ToList();
        var finds = s.Rows($"""
            SELECT key,class,category,notable,reasons,first_seen,last_seen,status,exe_path,hash,user,signer,sig_status,command_line,
              CASE WHEN {Trust.NotTrusted} THEN 0 ELSE 1 END
            FROM findings WHERE status='open' OR last_seen>=$s ORDER BY (status='open') DESC,notable DESC,last_seen DESC,key LIMIT {FindCap}
            """, ("$s", since)).Select(r => (Key: (string)r[0]!, Class: (string)r[1]!, Cat: (string)r[2]!, Notable: (long)r[3]! == 1, Reasons: ((string)r[4]!).Split(',', StringSplitOptions.RemoveEmptyEntries),
                First: (string)r[5]!, Last: (string)r[6]!, Status: (string)r[7]!, Path: r[8] as string, Hash: r[9] as string, User: r[10] as string, Signer: r[11] as string, Sig: r[12] as string, Cmd: r[13] as string, Trusted: (long)r[14]! == 1)).ToList();
        Total("finding", fTotals.Values.Sum());
        Total("finding_group", fGroups.Count);

        // ---- repeated events (counted over the newest EventWindow stored events) ----
        var evs = s.Rows($"""
            SELECT action,COUNT(*),MIN(ts),MAX(ts),MAX(command_line) FROM (SELECT action,ts,command_line FROM observations WHERE category='Event' ORDER BY id DESC LIMIT {EventWindow}) WHERE ts>=$s GROUP BY action ORDER BY COUNT(*) DESC,action
            """, ("$s", since)).Select(r => (Action: (string)r[0]!, N: (long)r[1]!, First: (string)r[2]!, Last: (string)r[3]!, Sample: r[4] as string)).ToList();
        Total("event_group", evs.Count);

        // ---- the owner's decisions and settings changes (ledger, newest first, stops at the range start) ----
        var decisions = Trust.List(s, true).Where(t => t.RevokedAt is null || string.CompareOrdinal(t.CreatedAt, since) >= 0 || string.CompareOrdinal(t.RevokedAt, since) >= 0)
            .OrderByDescending(t => t.Id).Take(DecCap).ToList();
        var ledger = new List<(long Seq, string Ts, string Kind, string Text)>();
        long ledgerSeen = 0;
        using (var c = s.Conn.CreateCommand())
        {
            c.CommandText = "SELECT seq,ts,payload FROM audit_ledger ORDER BY seq DESC";
            using var rd = c.ExecuteReader();
            while (rd.Read() && ledger.Count < LedgerCap)
            {
                if (string.CompareOrdinal(rd.GetString(1), since) < 0) break;
                if ((++ledgerSeen & 0xFFF) == 0) ct.ThrowIfCancellationRequested();
                var p = rd.GetString(2);
                var kind = p.StartsWith("setting ", StringComparison.Ordinal) ? "setting_change"
                    : p.StartsWith("decision ", StringComparison.Ordinal) || p.StartsWith("trust ", StringComparison.Ordinal) || (p.StartsWith("incident I-", StringComparison.Ordinal) && (p.EndsWith(" acknowledged", StringComparison.Ordinal) || p.EndsWith(" reopened", StringComparison.Ordinal))) ? "decision"
                    : p.StartsWith("report ", StringComparison.Ordinal) ? "report" : null;
                if (kind is not null) ledger.Add((rd.GetInt64(0), rd.GetString(1), kind, p.Length > 400 ? p[..400] : p));
            }
        }
        Total("decision", decisions.Count + ledger.Count(l => l.Kind == "decision"));
        Total("setting_change", ledger.Count(l => l.Kind == "setting_change"));

        // ---- coverage, health, gaps, diagnostics ----
        var cov = Findings.Coverage(s, now);
        var health = Findings.HealthRows(s);
        var monitor = Findings.Monitor(s, now);
        var gapGroups = s.Rows("SELECT reason,COUNT(*),COALESCE(SUM(lost),0),SUM(open) FROM event_gap WHERE detected_at>=$s GROUP BY reason ORDER BY reason", ("$s", since)).Select(r => (Reason: (string)r[0]!, N: (long)r[1]!, Lost: Convert.ToInt64(r[2]), Open: Convert.ToInt64(r[3]))).ToList();
        var gaps = s.Rows($"SELECT id,channel,reason,from_time,to_time,lost,detected_at,open FROM event_gap WHERE detected_at>=$s ORDER BY id DESC LIMIT {GapCap}", ("$s", since)).ToList();
        var diag = s.Rows($"SELECT day,source,code,level,n,first_ts,last_ts,sample FROM diag WHERE last_ts>=$s ORDER BY (level='error') DESC,n DESC,day,source,code LIMIT {DiagCap}", ("$s", since)).ToList();
        var historyStart = s.Scalar("SELECT ts FROM observations ORDER BY id LIMIT 1") as string;
        var verify = Ledger.VerifyBounded(s, 500_000, ct);
        Total("coverage", cov.Count); Total("health", health.Count); Total("gap", gaps.Count); Total("diag", diag.Count);
        var empty = incTotals.Count == 0 && fTotals.Count == 0 && evs.Count == 0 && ledger.Count == 0 && decisions.Count == 0;
        var openIncs = incTotals.Where(x => x.Status == "open").Sum(x => x.N);

        var limits = new List<string>
        {
            "GhostFence compares this computer with a baseline taken when it first ran. The baseline records what existed then; it does not prove that anything was safe.",
            "It reads startup entries, services, scheduled tasks, running programs and selected Windows logs. It does not see network traffic, file contents, browser activity or other devices.",
            "A program that starts and stops between two scans can be missed unless Windows logged it.",
            $"Repeated events are counted over the newest {EventWindow:N0} stored events only; weak events are grouped, not listed one by one.",
            "Only each incident's current state and when it was alerted are stored. There is no per-incident revision history, so earlier wording or scores cannot be shown.",
            "Some Windows log settings need an administrator to enable; a sensor without that access is listed under coverage, not hidden.",
            historyStart is null ? "No events are stored, so there is no history to show." : $"Stored events begin at {Short(historyStart)}; nothing earlier can be shown.",
            "Redaction is best effort: it hides names it knows about and common patterns. Read the files before sharing them.",
        };
        foreach (var c in cov.Where(c => c.State != "ok")) limits.Add($"Sensor {c.Sensor} is {c.State}: what it covers may be missing or out of date.");
        foreach (var f in Settings.Switchable.Where(f => !st.On(f.Key))) limits.Add($"The setting \"{f.Label}\" is off: {f.Description}");
        if (monitor.State != "running") limits.Add($"The monitor was {monitor.State} at generation time, so recent changes may not be stored yet.");
        if (gapGroups.Count > 0) limits.Add($"{gapGroups.Sum(g => g.N)} stretch(es) of Windows events were missed in this range (see gaps).");
        if (incs.Any(i => i.Inc.PartialCoverage)) limits.Add("Some incidents were built from parts of the computer that could only be partly seen, so their evidence is weaker.");
        if (verify.BrokenAt is not null) limits.Add($"The tamper-evident ledger is broken at row {verify.BrokenAt}; stored history may have been altered.");
        else if (verify.Partial) limits.Add($"The ledger was checked for {verify.Checked:N0} of {verify.Total:N0} rows only.");
        foreach (var p in st.Problems) limits.Add("A stored setting was damaged and replaced by its default: " + p);

        // ---- findings.jsonl ----
        var mode = o.FullDetail ? "full_detail" : "redacted";
        var header = new
        {
            schema_version = SchemaVersion, type = "report", id = "report", generator = Generator, build = Build_(), db_schema = s.SchemaVersion, db_revision = s.Revision,
            generated_at = Store.Iso(now), tz_offset = Offset(now), range_from = since, range_to = Store.Iso(now), days, mode, host,
            settings = new { alert_level = st.AlertLevel, features = Settings.Switchable.ToDictionary(f => f.Key, f => st.On(f.Key) ? "on" : "off"), digest = st.Digest, quiet_hours = st.Values[Settings.QuietHours], snooze_until = st.Values[Settings.Snooze] },
            ledger = verify.Summary, history_starts = historyStart, nothing_recorded = empty,
            note = o.FullDetail ? "FULL DETAIL: contains personal data." : "Redacted: best effort, not a guarantee.",
        };
        Add("report", header);
        foreach (var (i, alertedSev) in incs)
            Add("incident", new
            {
                schema_version = SchemaVersion, type = "incident", id = i.Id, severity = i.Severity, status = i.Status, risk = i.Risk, confidence = i.Confidence, evidence = m.Evidence(i.Confidence),
                title = i.Title, first_seen = i.FirstSeen, last_seen = i.LastSeen, alert_seq = i.AlertSeq, alerted_at = i.AlertedAt, alerted_severity = alertedSev, partial_coverage = i.PartialCoverage,
                reasons = Rs(i.Factors), reducers = Rs(i.Reducers), explanations = i.Explanations, chains = i.Chains, member_count = i.Members.Count,
                members = i.Members.Take(MemberCap).Select(x => new { kind = x.Kind, category = x.Category, label = x.Label, target = x.Target, time = x.Time, signature = x.SigStatus }),
            });
        foreach (var g in incTotals)
            Add("incident_group", new { schema_version = SchemaVersion, type = "incident_group", id = $"IG-{g.Status}-{g.Sev}", status = g.Status, severity = g.Sev, count = g.N });
        foreach (var f in finds)
            Add("finding", new
            {
                schema_version = SchemaVersion, type = "finding", id = Id("F-", f.Key), key = f.Key, status = f.Status, @class = f.Class, category = f.Cat, notable = f.Notable, trusted = f.Trusted,
                reasons = Rs(f.Reasons), first_seen = f.First, last_seen = f.Last, path = f.Path, hash = f.Hash, user = f.User, signer = f.Signer, signature = f.Sig, command_line = f.Cmd is null ? null : Cmd(f.Cmd),
            });
        foreach (var g in fGroups)
            Add("finding_group", new
            {
                schema_version = SchemaVersion, type = "finding_group", id = Id("FG-", $"{g.Status}|{g.Class}|{g.Cat}|{g.Notable}|{g.Reasons}"), status = g.Status, @class = g.Class, category = g.Cat, notable = g.Notable,
                reasons = Rs(g.Reasons.Split(',', StringSplitOptions.RemoveEmptyEntries)), count = g.N, first_seen = g.First, last_seen = g.Last,
            });
        foreach (var e in evs)
            Add("event_group", new { schema_version = SchemaVersion, type = "event_group", id = "E-" + e.Action, action = e.Action, text = m.Text(e.Action), count = e.N, first_seen = e.First, last_seen = e.Last, sample_command_line = e.Sample is null ? null : Cmd(e.Sample) });
        foreach (var t in decisions)
            Add("decision", new
            {
                schema_version = SchemaVersion, type = "decision", id = "T-" + t.Id, kind = "trust", status = t.Status(now), key = t.Key, summary = t.Summary, note = t.Note,
                created_at = t.CreatedAt, expires_at = t.ExpiresAt, revoked_at = t.RevokedAt, revoked_reason = t.RevokedReason,
            });
        foreach (var l in ledger)
            Add(l.Kind, new { schema_version = SchemaVersion, type = l.Kind, id = "L-" + l.Seq, ledger_seq = l.Seq, at = l.Ts, text = l.Text });
        foreach (var c in cov) Add("coverage", new { schema_version = SchemaVersion, type = "coverage", id = c.Sensor, sensor = c.Sensor, state = c.State, items = c.Items, hidden = c.Hidden, uninspected = c.Uninspected, updated_at = c.UpdatedAt });
        foreach (var h in health) Add("health", new { schema_version = SchemaVersion, type = "health", id = "H-" + h.Name, name = h.Name, status = h.Status, detail = Cmd(h.Detail, 400), updated_at = h.UpdatedAt });
        foreach (var g in gaps)
            Add("gap", new { schema_version = SchemaVersion, type = "gap", id = "G-" + g[0], channel = (string)g[1]!, reason = (string)g[2]!, from_time = g[3] as string, to_time = g[4] as string, lost = g[5] as long?, detected_at = (string)g[6]!, open = Convert.ToInt64(g[7]) == 1 });
        foreach (var d in diag)
            Add("diag", new { schema_version = SchemaVersion, type = "diag", id = $"D-{d[0]}-{d[1]}-{d[2]}", day = (string)d[0]!, source = (string)d[1]!, code = (string)d[2]!, level = (string)d[3]!, count = (long)d[4]!, first_ts = (string)d[5]!, last_ts = (string)d[6]!, sample = Cmd((string)d[7]!, 400) });
        for (var i = 0; i < limits.Count; i++) Add("limitation", new { schema_version = SchemaVersion, type = "limitation", id = $"X-{i + 1}", text = limits[i] });
        foreach (var (type, total) in totals)
            if (emitted.GetValueOrDefault(type) < total) truncated = true;
        Add("truncation", new
        {
            schema_version = SchemaVersion, type = "truncation", id = "truncation", truncated,
            records = totals.Select(t => new { type = t.Key, shown = emitted.GetValueOrDefault(t.Key), total = t.Value }),
            note = "Detail records are capped; the *_group records and counts cover everything in range up to the stated windows.",
        });
        var jsonl = new UTF8Encoding(false).GetBytes(string.Join("\n", lines) + "\n");

        // ---- SUMMARY.md: shrink the row caps until it fits ----
        string md = "";
        for (var div = 1; div <= 16; div *= 2)
        {
            md = Summary(div);
            if (md.Length <= SummaryLimit) break;
        }
        if (md.Length > SummaryLimit) md = md[..SummaryLimit] + "\n\n[Cut here to fit the size limit. findings.jsonl has the rest.]\n";

        string Summary(int div)
        {
            int Cap(int n) => Math.Max(3, n / div);
            var sb = new StringBuilder();
            sb.AppendLine("# GhostFence findings report");
            sb.AppendLine();
            if (o.FullDetail) sb.AppendLine("> **FULL DETAIL. This report contains personal data (account names, computer name, file paths, network addresses). Do not share it unless you accept that.**").AppendLine();
            else sb.AppendLine("> Redacted: account names, the computer name, network addresses and profile folder names are replaced by labels such as USER-1 and HOST-1. This is best effort, not a guarantee. Read the files before you share them.").AppendLine();
            sb.AppendLine("## Read this first");
            sb.AppendLine("GhostFence is a local monitor for one Windows computer. It writes this report from its own stored records. It saw only what its sensors can see (see \"What GhostFence could not see\"). A finding is something that differs from this computer's own baseline or matches a known risky pattern. It is not proof of an attack.");
            sb.AppendLine();
            sb.AppendLine("- **Severity** (Low, Medium, High, Critical): how risky the combined signals are, from a 0-100 score. Critical is rare and needs at least one strong signal.");
            sb.AppendLine("- **Evidence** (strong, partial, thin): how well the evidence supports the incident. A heuristic, not a probability.");
            sb.AppendLine("- **Status**: open = needs a look; acknowledged = the owner chose Defer, so it stays hidden until it gets worse; resolved = the cause went away; merged = folded into an older incident.");
            sb.AppendLine("- **Acknowledge** (owner decision): \"I looked, this is fine.\" It trusts the exact item (path, hash and command line). Any change brings it back. It may have an expiry.");
            sb.AppendLine("- **Defer** (owner decision): \"not now.\" The incident is hidden until its severity goes up. Nothing is trusted.");
            sb.AppendLine("- **What this log cannot show**: anything outside the sensors, the time before the stored history, per-incident revision history, and whether a finding is actually harmful.");
            sb.AppendLine();
            sb.AppendLine("Questions worth asking:");
            sb.AppendLine("1. Which open incidents look unusual for a personal computer, and what would you check first for each?");
            sb.AppendLine("2. Do any repeated events or findings look like a pattern (the same program, folder or time of day)?");
            sb.AppendLine("3. Do the coverage gaps mean any conclusion here should be treated as uncertain?");
            sb.AppendLine();
            sb.AppendLine("## Report facts");
            sb.AppendLine($"- Generated {Short(Store.Iso(now))} (UTC); this computer's local offset is {Offset(now)}. All times below are UTC.");
            sb.AppendLine($"- Range: last {days} day(s), from {Short(since)}. Open items are always included.");
            sb.AppendLine($"- Build {Build_()}, database schema {s.SchemaVersion}, revision {s.Revision}. Mode: {(o.FullDetail ? "full detail" : "redacted")}.");
            sb.AppendLine($"- Settings: alert level {st.AlertLevel}; {string.Join(", ", Settings.Switchable.Select(f => $"{f.Label} {(st.On(f.Key) ? "on" : "off")}"))}; digest {st.Digest}.");
            sb.AppendLine($"- Ledger: {verify.Summary}. Monitor: {monitor.State}.");
            sb.AppendLine();
            if (empty)
            {
                sb.AppendLine("## Nothing was recorded");
                sb.AppendLine("No incidents, findings, events or decisions are stored for this range. That does not mean the computer is safe: it can also mean GhostFence was not running or could not see. Check the coverage section.");
                sb.AppendLine();
            }
            sb.AppendLine("## Incidents");
            sb.AppendLine(incTotals.Count == 0 ? "None in range." : $"{incTotals.Sum(x => x.N)} in range ({openIncs} open): " + string.Join(", ", incTotals.Select(x => $"{x.N} {x.Sev} {x.Status}")) + ".");
            foreach (var (i, _) in incs.Take(Cap(25)))
            {
                var why = string.Join("; ", i.Factors.Take(6).Select(f => m.Text(f)));
                sb.AppendLine($"- {i.Id} {i.Severity} (risk {i.Risk:0}, evidence {m.Evidence(i.Confidence)}), {i.Status}, {Short(i.FirstSeen)} to {Short(i.LastSeen)}: {i.Title}. {i.Members.Count} item(s). Why: {why}.{(i.PartialCoverage ? " Partly seen." : "")}");
            }
            if (incs.Count > Cap(25)) sb.AppendLine($"(Showing {Cap(25)} of {incTotals.Sum(x => x.N)}; findings.jsonl has up to {IncCap}.)");
            sb.AppendLine();
            sb.AppendLine("## Findings");
            sb.AppendLine(fTotals.Count == 0 ? "None in range." : $"{fTotals.GetValueOrDefault("open")} open, {fTotals.GetValueOrDefault("resolved")} recently resolved. Grouped by kind and reasons:");
            foreach (var g in fGroups.Take(Cap(25)))
                sb.AppendLine($"- {g.N}x {g.Status} {g.Class} ({g.Cat}{(g.Notable ? ", notable" : "")}): {string.Join("; ", g.Reasons.Split(',', StringSplitOptions.RemoveEmptyEntries).Select(r => m.Text(r)))}. {Short(g.First)} to {Short(g.Last)}.");
            sb.AppendLine("Open notable findings:");
            var openNotable = finds.Where(f => f.Status == "open" && f.Notable && !f.Trusted).ToList();
            foreach (var f in openNotable.Take(Cap(30)))
                sb.AppendLine($"- {Id("F-", f.Key)} {f.Class} {f.Cat}: {f.Path ?? f.Key} [{string.Join(", ", f.Reasons)}] since {Short(f.First)}{(f.Cmd is null ? "" : "; command: " + Cmd(f.Cmd, 120))}");
            if (openNotable.Count == 0) sb.AppendLine("- none");
            else if (openNotable.Count > Cap(30)) sb.AppendLine($"(Showing {Cap(30)} of {openNotable.Count} loaded.)");
            sb.AppendLine();
            sb.AppendLine("## Repeated events");
            if (evs.Count == 0) sb.AppendLine("None in range.");
            foreach (var e in evs.Take(Cap(25))) sb.AppendLine($"- {e.N}x {m.Text(e.Action)} ({e.Action}), {Short(e.First)} to {Short(e.Last)}");
            if (evs.Count > Cap(25)) sb.AppendLine($"(Showing {Cap(25)} of {evs.Count} kinds.)");
            sb.AppendLine();
            sb.AppendLine("## Owner decisions and settings changes");
            if (decisions.Count == 0 && ledger.Count(l => l.Kind != "report") == 0) sb.AppendLine("None in range.");
            foreach (var t in decisions.Take(Cap(15))) sb.AppendLine($"- Acknowledge/trust {t.Id} ({t.Status(now)}): {t.Summary}{(t.Note.Length > 0 ? " note: " + t.Note : "")}; created {Short(t.CreatedAt)}{(t.ExpiresAt is null ? "" : ", expires " + Short(t.ExpiresAt))}{(t.RevokedAt is null ? "" : ", revoked " + Short(t.RevokedAt))}");
            foreach (var l in ledger.Where(l => l.Kind != "report").Take(Cap(25))) sb.AppendLine($"- {Short(l.Ts)} {l.Text}");
            sb.AppendLine();
            sb.AppendLine("## Coverage and health");
            foreach (var c in cov) sb.AppendLine($"- {c.Sensor}: {c.State}; items {c.Items?.ToString() ?? "?"}, hidden {c.Hidden?.ToString() ?? "?"}, uninspected {c.Uninspected?.ToString() ?? "?"}");
            foreach (var h in health.Where(h => h.Status != "ok").Take(Cap(15))) sb.AppendLine($"- health {h.Name}: {h.Status}. {Cmd(h.Detail, 160)}");
            foreach (var g in gapGroups) sb.AppendLine($"- missed events ({g.Reason}): {g.N} gap(s), about {g.Lost} event(s) lost, {g.Open} still open");
            foreach (var d in diag.Where(d => (string)d[3]! != "info").Take(Cap(10))) sb.AppendLine($"- {d[3]} {d[1]}/{d[2]} x{d[4]} (last {Short((string)d[6]!)}): {Cmd((string)d[7]!, 120)}");
            sb.AppendLine();
            sb.AppendLine("## What GhostFence could not see");
            foreach (var l in limits) sb.AppendLine("- " + l);
            sb.AppendLine();
            sb.AppendLine("## Truncation");
            sb.AppendLine(truncated ? "Some detail was cut to keep the files small. Counts above still cover everything in range, up to the windows stated." : "Nothing was cut in findings.jsonl. This summary shows only the top rows of each section.");
            return sc.Apply(sb.ToString());
        }

        var mdBytes = new UTF8Encoding(false).GetBytes(md);
        var files = new List<object>
        {
            new { name = FileNames[0], bytes = mdBytes.Length, sha256 = Sha(mdBytes) },
            new { name = FileNames[1], bytes = jsonl.Length, sha256 = Sha(jsonl) },
        };
        var manifest = new
        {
            schema_version = SchemaVersion, generator = Generator, build = Build_(), generated_at = Store.Iso(now), tz_offset = Offset(now),
            range = new { from = since, to = Store.Iso(now), days }, redaction = o.FullDetail ? "none (full detail: contains personal data)" : "best-effort placeholders (USER-n, HOST-n, IP-n, SID-n)",
            db_schema = s.SchemaVersion, db_revision = s.Revision, files, truncated, nothing_recorded = empty,
            counts = totals.Select(t => new { type = t.Key, shown = emitted.GetValueOrDefault(t.Key), total = t.Value }),
            note = "This file cannot hash itself. When the Host writes a report it records this file's SHA-256 in the tamper-evident ledger.",
        };
        var manBytes = new UTF8Encoding(false).GetBytes(JsonSerializer.Serialize(manifest, new JsonSerializerOptions(jo) { WriteIndented = true }) + "\n");
        return new([new(FileNames[0], mdBytes), new(FileNames[1], jsonl), new(FileNames[2], manBytes)], Sha(manBytes), truncated);
    }
}
