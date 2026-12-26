using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace GhostFence.Engine;

public sealed record Member(string Key, string Kind, string Category, string Label, string Target, string Time,
    string[] Factors, string[] Reducers, string? SigStatus);

/// <summary>The only alert unit. Stored as JSON: factors are kept, the score is derived (Model.Score).</summary>
public sealed record Incident(string Id, string Severity, double Risk, double Confidence, string Title,
    string FirstSeen, string LastSeen, List<Member> Members, List<string> Factors, List<string> Reducers,
    List<string> Chains, List<string> Explanations, List<string> Actions, bool PartialCoverage)
{
    public string Status { get; init; } = "open";
    /// <summary>Set by the Host when it raises an alert (migration v7); null until then. Orders alerts for a UI that missed some.</summary>
    public long? AlertSeq { get; init; }
    public string? AlertedAt { get; init; }
}

internal static class Correlator
{
    private static readonly Dictionary<string, Category[]> SensorCategories = new()
    {
        ["sensor:process"] = [Category.Executable], ["sensor:service"] = [Category.Service],
        ["sensor:task"] = [Category.ScheduledTask], ["sensor:autorun"] = [Category.Autorun, Category.Startup],
        ["sensor:listeners"] = [Category.Listener],
    };

    internal static IEnumerable<string> SensorNames => SensorCategories.Keys;

    internal static HashSet<string> PartialCategories(Store s) =>
        s.Rows("SELECT name FROM sensor_health WHERE status<>'ok'")
            .SelectMany(r => SensorCategories.GetValueOrDefault((string)r[0]!) ?? [])
            .Select(c => c.ToString()).ToHashSet();

    /// <summary>
    /// Group facts into incidents. Facts link only by a shared executable or hash (never a shared host
    /// like rundll32) or by being in the same rule hit. Time proximity alone never links.
    /// </summary>
    /// <summary>Two facts sharing a path or hash link only if they are this close in time (chained): an old sighting never merges with a new one.</summary>
    internal static readonly TimeSpan LinkWindow = TimeSpan.FromDays(7);

    internal static List<Incident> Build(Model m, IReadOnlyList<Fact> input, Func<string?, bool> knownPublisher, HashSet<string> partial,
        Action<string>? note = null, int ruleBudget = RuleSet.DefaultBudget)
    {
        // One fixed order, whatever order the evidence arrived in: ids, members and union roots no longer depend on delivery order.
        var facts = input.OrderBy(f => f.T).ThenBy(f => f.Kind, StringComparer.Ordinal).ThenBy(f => f.Key, StringComparer.Ordinal).ToList();
        var idx = new Dictionary<Fact, int>();
        for (var i = 0; i < facts.Count; i++) idx[facts[i]] = i;
        var parent = Enumerable.Range(0, facts.Count).ToArray();
        int Find(int x) { while (parent[x] != x) x = parent[x] = parent[parent[x]]; return x; }
        void Union(int a, int b) => parent[Find(a)] = Find(b);

        void LinkBy(Func<Fact, string?> key, bool checkHash)
        {
            foreach (var g in facts.Where(f => key(f) is not null && !m.IsSharedHost(f.ExePath)).GroupBy(f => key(f)!.ToLowerInvariant()))
            {
                Fact? prev = null;   // g is already in time order
                foreach (var f in g)
                {
                    var sameThing = prev is null || (f.T - prev.T <= LinkWindow.TotalSeconds
                        && !(checkHash && prev.Hash is not null && f.Hash is not null && !string.Equals(prev.Hash, f.Hash, StringComparison.OrdinalIgnoreCase)));
                    if (sameThing && prev is not null) Union(idx[prev], idx[f]);
                    prev = f;
                }
            }
        }
        LinkBy(f => f.ExePath, true);    // same path but a different fingerprint is a different binary
        LinkBy(f => f.Hash, false);

        var hits = new List<(Rule Rule, Fact[] Picks)>();
        foreach (var r in m.Rules)
        {
            var found = RuleSet.Match(r, facts, ruleBudget, out var cut);
            if (cut) note?.Invoke($"rule {r.Id}: combination search stopped at its budget of {ruleBudget} steps; later combinations were not examined");
            foreach (var h in found) { hits.Add((r, h)); foreach (var f in h) Union(idx[h[0]], idx[f]); }
        }

        var result = new List<Incident>();
        foreach (var comp in facts.Select((f, i) => (f, i)).GroupBy(x => Find(x.i)))
        {
            var members = comp.Select(x => x.f).OrderBy(f => f.T).ThenBy(f => f.Key, StringComparer.Ordinal).ToList();
            var rules = hits.Where(h => Find(idx[h.Picks[0]]) == comp.Key).Select(h => h.Rule).DistinctBy(r => r.Id).ToList();

            var scoring = members.Select(f => (F: f, Fac: m.Factors(f), Red: m.Reducers(f, knownPublisher))).Where(x => x.Fac.Count > 0).ToList();
            var factors = scoring.SelectMany(x => x.Fac).Concat(rules.Where(r => r.Adds is not null).Select(r => r.Adds!.Id)).Distinct().ToList();
            // A reducer only counts if every scored member earned it: one unsigned member keeps the incident suspicious.
            var reducers = scoring.Count == 0 ? [] : scoring.Select(x => x.Red).Aggregate((a, b) => [.. a.Intersect(b)]);
            var risk = m.CapForCoverageGap(scoring.Select(x => x.F), factors, m.Score(factors, reducers));
            if (risk < m.Cfg.MinIncidentRisk) continue;

            var c = m.Cfg.Confidence;
            var quality = members.Average(f => f.Kind == "event" ? c.QualityEvent
                : f.SigStatus is not null && f.SigStatus != nameof(SigStatus.Unresolved) ? c.QualityResolved : c.QualityUnresolved);
            var isPartial = members.Any(f => partial.Contains(f.Category));
            var confidence = Math.Clamp(quality + Math.Min(c.CorroborationCap, c.CorroborationEach * (members.Count - 1))
                + rules.Sum(r => r.ConfidenceBonus) - (isPartial ? c.PartialSensorPenalty : 0), 0.05, 0.95);

            var lead = rules.OrderByDescending(r => r.Adds?.Weight ?? 0).FirstOrDefault();
            var top = scoring.OrderByDescending(x => m.Score(x.Fac, x.Red)).First().F;
            var title = lead?.Title ?? (top.Kind == "event" ? m.Cfg.EventTitles?.GetValueOrDefault(top.Label) : null)
                ?? m.Cfg.Titles.GetValueOrDefault(top.Label == nameof(FindingClass.KnownButChanged) ? "Changed" : top.Category, "Something on this computer changed");
            var actions = (lead is not null ? rules.SelectMany(r => r.Actions) : DefaultActions(top)).Append("export_incident").Distinct().ToList();

            result.Add(new Incident(
                Id: "I-" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(members[0].Key)))[..10],
                Severity: m.Band(risk), Risk: risk, Confidence: Math.Round(confidence, 2), Title: title,
                FirstSeen: Stamp(members[0].T), LastSeen: Stamp(members[^1].T),
                Members: [.. members.Select(f => new Member(f.Key, f.Kind, f.Category, f.Label, f.ExePath ?? f.Key, Stamp(f.T),
                    [.. m.Factors(f)], [.. m.Reducers(f, knownPublisher)], f.SigStatus))],
                Factors: factors, Reducers: [.. reducers], Chains: [.. rules.Where(r => r.Adds is not null).Select(r => r.Adds!.Id)],
                Explanations: [.. rules.Select(r => r.Explanation)], Actions: actions, PartialCoverage: isPartial));
        }
        return result;
    }

    private static IEnumerable<string> DefaultActions(Fact top) => top.Category switch
    {
        "Service" => ["inspect_service", "inspect_executable"],
        "ScheduledTask" => ["inspect_task", "inspect_executable"],
        "Autorun" or "Startup" => ["inspect_autorun", "inspect_executable"],
        "Listener" => ["inspect_listener", "inspect_executable"],
        "Event" => ["check_audit_policy", "review_event_log"],
        _ => ["inspect_executable"],
    };

    internal static readonly HashSet<string> IdentityEvents = ["remote_logon", "remote_logon_internet", "network_logon_internet", "network_logon_lan", "reconnect_logon", "reconnect_logon_internet", "failed_logon",
        "logon_guessing", "logon_after_failures", "explicit_credentials", "account_created", "account_enabled", "account_disabled", "account_deleted", "password_reset", "group_member_added",
        "admin_group_member_added", "account_lockout", "time_changed"];

    internal static string Stamp(double t) => DateTime.UnixEpoch.AddSeconds(t).ToString("O");
}

public static class Incidents
{
    private static readonly TimeSpan EventLookback = TimeSpan.FromHours(24);

    /// <summary>
    /// Rebuild incidents from open findings + the last 24 h of events. Returns the incidents that should
    /// alert now: risk at or above the alert line AND a severity band higher than any already alerted.
    /// </summary>
    /// <param name="consumeAlerts">False for manual CLI refreshes: they update state but must never mark an alert as
    /// delivered, or the monitor would never log it.</param>
    public static List<Incident> Refresh(Store s, DateTime now, Model? model = null, bool consumeAlerts = true)
    {
        var m = model ?? Model.Default;
        var known = new Dictionary<string, bool>();
        bool KnownPublisher(string? signer) => signer is not null && (known.TryGetValue(signer, out var k) ? k
            : known[signer] = (long)s.Scalar("SELECT COUNT(*) FROM baseline_state WHERE signer=$s", null, ("$s", signer))! >= 3);

        void Note(string why) => Ledger.Append(s, "correlation bound reached: " + why, now);
        var built = Correlator.Build(m, LoadFacts(s, now, m, Note), KnownPublisher, Correlator.PartialCategories(s), Note);
        var prior = s.Rows("SELECT id,status,first_seen,alerted_severity,body,severity FROM incidents ORDER BY id")
            .Select(r => (Id: (string)r[0]!, Status: (string)r[1]!, First: (string)r[2]!, Alerted: r[3] as string, Severity: (string)r[5]!,
                Keys: JsonSerializer.Deserialize<Incident>((string)r[4]!, Json.Opts)!.Members.Select(x => x.Key).ToHashSet()))
            .ToList();

        var toAlert = new List<Incident>();
        var claimed = new HashSet<string>();
        // Settings only decide who gets an alert_seq now. A held (snoozed / quiet hours / before the digest) non-critical incident keeps its open status and is
        // listed everywhere; because alerted_severity stays unset, the first refresh after the hold ends alerts it. Scores and severities are never touched.
        var settings = Settings.Read(s, now);
        var held = Settings.Held(settings, now, out var releasingDigest);
        using var tx = s.Conn.BeginTransaction();
        foreach (var built1 in built)
        {
            var keys = built1.Members.Select(x => x.Key).ToHashSet();
            // A merge adopts the oldest id; the others are marked merged so history stays traceable.
            var overlap = prior.Where(p => p.Status is "open" or "acknowledged" && !claimed.Contains(p.Id) && p.Keys.Overlaps(keys)).OrderBy(p => p.First, StringComparer.Ordinal).ThenBy(p => p.Id, StringComparer.Ordinal).ToList();
            var id = overlap.Count > 0 ? overlap[0].Id : built1.Id;
            claimed.Add(id);
            foreach (var o in overlap.Skip(1)) { s.Exec("UPDATE incidents SET status='merged' WHERE id=$i", tx, ("$i", o.Id)); claimed.Add(o.Id); }
            var inc = built1 with { Id = id };

            var alerted = prior.Where(p => p.Id == id || overlap.Any(o => o.Id == p.Id)).Select(p => p.Alerted)
                .OrderByDescending(Model.Rank).FirstOrDefault();
            // An acknowledged incident stays quiet until its severity band ESCALATES; then it reopens (and can alert).
            (string Status, string Severity)? was = overlap.Count > 0 ? (overlap[0].Status, overlap[0].Severity)
                : prior.Where(p => p.Id == id).Select(p => ((string, string)?)(p.Status, p.Severity)).FirstOrDefault();
            var status = was is { Status: "acknowledged" } w && Model.Rank(inc.Severity) <= Model.Rank(w.Severity) ? "acknowledged" : "open";
            s.Exec("""
                INSERT INTO incidents(id,status,severity,risk,confidence,first_seen,last_seen,alerted_severity,body)
                VALUES($i,$st,$sv,$r,$c,$f,$l,$a,$b)
                ON CONFLICT(id) DO UPDATE SET status=$st,severity=$sv,risk=$r,confidence=$c,first_seen=$f,last_seen=$l,
                  alerted_severity=$a,body=$b
                """, tx, ("$i", id), ("$st", status), ("$sv", inc.Severity), ("$r", inc.Risk), ("$c", inc.Confidence), ("$f", inc.FirstSeen),
                ("$l", inc.LastSeen), ("$a", alerted), ("$b", JsonSerializer.Serialize(inc, Json.Opts)));
            if (consumeAlerts && status == "open" && Model.Rank(inc.Severity) > Model.Rank(alerted)
                && Settings.Alertable(settings.AlertLevel, inc.Severity, inc.Risk, inc.Confidence, m) && (inc.Severity == "Critical" || !held))
            {
                var seq = s.Insert("UPDATE meta SET value=value+1 WHERE key='alert_seq' RETURNING value", tx);
                s.Exec("UPDATE incidents SET alerted_severity=$a, alert_seq=$q, alerted_at=$t WHERE id=$i", tx,
                    ("$a", inc.Severity), ("$q", seq), ("$t", Store.Iso(now)), ("$i", id));
                toAlert.Add(inc with { AlertSeq = seq, AlertedAt = Store.Iso(now) });
            }
        }
        foreach (var p in prior.Where(p => p.Status is "open" or "acknowledged" && !claimed.Contains(p.Id)))
            s.Exec("UPDATE incidents SET status='resolved' WHERE id=$i", tx, ("$i", p.Id));
        if (consumeAlerts && releasingDigest) Settings.MarkDigestReleased(s, tx, now);
        tx.Commit();
        return toAlert;
    }

    /// <summary>Marks an open incident as seen by a person. It stays quiet until its severity escalates.</summary>
    public static bool Acknowledge(Store s, string id, DateTime now, Microsoft.Data.Sqlite.SqliteTransaction? tx = null)
    {
        if (s.Scalar("SELECT status FROM incidents WHERE id=$i", tx, ("$i", id)) as string != "open") return false;
        s.Exec("UPDATE incidents SET status='acknowledged' WHERE id=$i", tx, ("$i", id));
        Ledger.Append(s, $"incident {id} acknowledged", now, tx);
        return true;
    }

    /// <summary>Undo of <see cref="Acknowledge"/>: an acknowledged incident goes back to open. It never re-alerts by itself (alerted_severity is untouched).</summary>
    public static bool Reopen(Store s, string id, DateTime now, Microsoft.Data.Sqlite.SqliteTransaction? tx = null)
    {
        if (s.Scalar("SELECT status FROM incidents WHERE id=$i", tx, ("$i", id)) as string != "acknowledged") return false;
        s.Exec("UPDATE incidents SET status='open' WHERE id=$i", tx, ("$i", id));
        Ledger.Append(s, $"incident {id} reopened", now, tx);
        return true;
    }

    private const string Cols = "status,body,alert_seq,alerted_at";

    private static Incident Load(object?[] r) =>
        JsonSerializer.Deserialize<Incident>((string)r[1]!, Json.Opts)! with { Status = (string)r[0]!, AlertSeq = r[2] as long?, AlertedAt = r[3] as string };

    public static List<Incident> List(Store s, bool all = false) =>
        [.. s.Rows($"SELECT {Cols} FROM incidents {(all ? "" : "WHERE status='open'")} ORDER BY risk DESC, first_seen").Select(Load)];

    public static Incident? Get(Store s, string id) =>
        s.Rows($"SELECT {Cols} FROM incidents WHERE id=$i", ("$i", id)).Select(Load).FirstOrDefault();

    /// <summary>Open incidents alerted after <paramref name="afterSeq"/>, oldest first: what a UI that was not running missed.</summary>
    public static List<Incident> Pending(Store s, long afterSeq) =>
        [.. s.Rows($"SELECT {Cols} FROM incidents WHERE status='open' AND alert_seq>$a ORDER BY alert_seq", ("$a", afterSeq)).Select(Load)];

    internal const int FindingCap = 2000, MinorEventCap = 500, WeightedEventCap = 2000;

    internal static double Weight(Model m, Fact f) => m.Factors(f).Select(id => m.Cfg.Risk.GetValueOrDefault(id)?.Weight ?? 0).DefaultIfEmpty(0).Max();

    /// <summary>
    /// Findings: all open ones are read, then the heaviest-weighted come first (key breaks ties) and only the FindingCap cut applies.
    /// Events: ones whose label carries a weight load first (cap WeightedEventCap), minor traffic only fills MinorEventCap, so it cannot starve evidence.
    /// Every cut is reported through <paramref name="note"/>.
    /// </summary>
    internal static List<Fact> LoadFacts(Store s, DateTime now, Model m, Action<string>? note = null)
    {
        static double Secs(string iso) => (DateTime.Parse(iso, null, System.Globalization.DateTimeStyles.RoundtripKind).ToUniversalTime() - DateTime.UnixEpoch).TotalSeconds;
        var all = s.Rows($"""
            SELECT key,category,class,reasons,exe_path,hash,user,signer,sig_status,command_line,first_seen
            FROM findings WHERE status='open' AND category<>'Event' AND {Trust.NotTrusted} ORDER BY key
            """).Select(r => new Fact
        {
            Key = (string)r[0]!, Kind = "finding", Category = (string)r[1]!, Label = (string)r[2]!,
            Reasons = ((string)r[3]!).Split(',', StringSplitOptions.RemoveEmptyEntries), ExePath = r[4] as string,
            Hash = r[5] as string, User = r[6] as string, Signer = r[7] as string, SigStatus = r[8] as string,
            Cmd = r[9] as string, T = Secs((string)r[10]!),
        }).OrderByDescending(f => Weight(m, f)).ThenBy(f => f.Key, StringComparer.Ordinal).ToList();
        if (all.Count > FindingCap) note?.Invoke($"{all.Count} open findings; only the {FindingCap} highest-weighted were correlated");
        var facts = all.Take(FindingCap).ToList();

        // Events come from stored observations (every mapped event, severe or not), never from event findings.
        var weighted = string.Join(",", m.Cfg.Risk.Keys.Select(k => "'" + k.Replace("'", "''") + "'"));
        List<Fact> Events(bool isWeighted, int cap)
        {
            var rows = s.Rows($"""
                SELECT entity_key,action,exe_path,user,ts,hash,command_line FROM observations
                WHERE category='Event' AND ts>=$since AND action {(isWeighted ? "IN" : "NOT IN")} ({(weighted.Length > 0 ? weighted : "''")})
                ORDER BY ts DESC, entity_key, action LIMIT {cap + 1}
                """, ("$since", Store.Iso(now - EventLookback))).Select(r => new Fact
            {
                Key = (string)r[0]!, Kind = "event", Category = "Event", Label = (string)r[1]!,
                ExePath = r[2] as string, User = r[3] as string, T = Secs((string)r[4]!), Hash = r[5] as string, Cmd = r[6] as string,
            }).ToList();
            if (rows.Count > cap) { note?.Invoke($"more than {cap} {(isWeighted ? "weighted" : "minor")} events in the last 24 h; the newest {cap} were correlated"); rows.RemoveAt(cap); }
            return rows;
        }
        facts.AddRange(Events(true, WeightedEventCap));
        facts.AddRange(Events(false, MinorEventCap));
        return facts;
    }
}

/// <summary>Deterministic text over stored factors and rule wording. No model, no guessing.</summary>
public static class Narrative
{
    public static string Render(Incident i, Model? model = null)
    {
        var m = model ?? Model.Default;
        var sb = new StringBuilder();
        sb.AppendLine($"{i.Title}");
        sb.AppendLine($"{i.Severity} - risk {i.Risk:0}/100, confidence {i.Confidence:P0} (a heuristic about the evidence, not a probability)   [{i.Id}]");
        sb.AppendLine().AppendLine("What happened");
        var told = new HashSet<string>();
        static string When(string iso) => DateTime.TryParse(iso, null, System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out var t)
            ? t.ToLocalTime().ToString("d MMM yyyy, HH:mm") : iso;   // local time, never a raw ISO stamp
        // Several members can name the same target (a program and the entry that starts it): one line each target, with every kind it was seen as.
        foreach (var g in i.Members.Where(x => x.Kind != "event").GroupBy(x => x.Target, StringComparer.OrdinalIgnoreCase))
            sb.AppendLine($"  - {g.Key} ({string.Join(", ", g.Select(x => x.Category).Distinct())}, {string.Join(", ", g.Select(x => x.Label).Distinct())}) ({When(g.Min(x => x.Time)!)})");
        foreach (var x in i.Members.Where(x => x.Kind == "event"))
        {
            told.Add(Cap(m.Text(x.Label)));
            sb.AppendLine($"  - {Cap(m.Text(x.Label))}{(x.Target.StartsWith("event:", StringComparison.Ordinal) ? "" : $" ({x.Target})")} ({When(x.Time)})");   // an event says what happened in words, never as a raw code
        }        sb.AppendLine().AppendLine("Why it matters");
        foreach (var f in i.Factors.Where(f => !told.Contains(Cap(m.Text(f))))) sb.AppendLine($"  - {Cap(m.Text(f))}");   // not the same sentence twice
        foreach (var e in i.Explanations) sb.AppendLine($"  {e}");
        if (i.Reducers.Count > 0)
        {
            sb.AppendLine().AppendLine("Reasons for less concern");
            foreach (var r in i.Reducers) sb.AppendLine($"  - {Cap(m.Text(r))}");
        }
        sb.AppendLine().AppendLine("Safest next step");
        foreach (var a in i.Actions) sb.AppendLine($"  - {m.Cfg.Actions.GetValueOrDefault(a, a)}");
        sb.AppendLine();
        if (i.PartialCoverage) sb.AppendLine("Some parts of this computer could only be partly seen, so confidence is lower.");
        sb.AppendLine("GhostFence has not changed anything on this computer. This is an anomaly, not a confirmed threat.");
        return sb.ToString();
    }

    /// <summary>One plain sentence for a card: the matched rule's explanation, else the heaviest factor, else the title.</summary>
    public static string Why(Incident i, Model? model = null)
    {
        var m = model ?? Model.Default;
        if (i.Explanations.Count > 0) return i.Explanations[0];
        var top = i.Factors.OrderByDescending(f => m.Cfg.Risk.GetValueOrDefault(f)?.Weight ?? 0).FirstOrDefault();
        return top is null ? i.Title : Cap(m.Text(top));
    }

    private static string Cap(string s) => s.Length == 0 ? s : char.ToUpperInvariant(s[0]) + s[1..] + ".";
}
