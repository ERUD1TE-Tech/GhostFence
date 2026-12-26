using System.Globalization;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;

namespace GhostFence.Engine;

/// <summary>
/// Effective settings. <see cref="Values"/> maps every key to a canonical string ("" = absent); <see cref="Problems"/> lists stored values that were
/// damaged or unknown and replaced by their default.
/// </summary>
public sealed record SettingsState(IReadOnlyDictionary<string, string> Values, IReadOnlyList<string> Problems)
{
    public string AlertLevel => Values[Settings.AlertLevel];
    public bool On(string featureKey) => Values[featureKey] == "on";
    public string Digest => Values[Settings.Digest];
    public DateTime? SnoozeUntil => Values[Settings.Snooze] is { Length: > 0 } v ? DateTime.Parse(v, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind) : null;
}

/// <summary>A requested change: key to new value ("" clears snooze or quiet hours) and, optionally, the old value the caller saw (compare-and-swap).</summary>
public sealed record SettingsRequest(IReadOnlyDictionary<string, string> Set, IReadOnlyDictionary<string, string> Expected);

/// <summary>
/// What GhostFence interrupts you about and which optional sensors run (docs/rnd/SETTINGS_DESIGN.md). Nothing here changes what is detected, recorded
/// or scored. Only the Host writes (through the control pipe, <see cref="DecisionBroker"/> op "settings", or the offline CLI behind its write guard).
/// Stored in table <c>settings</c> (migration 14); an absent row means the default.
/// </summary>
public static class Settings
{
    public const string AlertLevel = "alert_level", Snooze = "snooze_until", QuietHours = "quiet_hours", Digest = "digest",
        ProcessAudit = "feature.process_audit", EventLogs = "feature.event_logs", MinorEvents = "feature.minor_events", ListeningPorts = "feature.listening_ports",
        LiveLog = "feature.live_log", OnlineCheck = "feature.online_check",
        DigestReleased = "digest_released";   // internal: the local day the daily digest last released held alerts

    /// <summary>The default for every key. Existing installs get alert_level=balanced written by migration 14, so only new installs are Quiet.</summary>
    private static readonly Dictionary<string, string> Defaults = new()
    {
        [AlertLevel] = "quiet", [ProcessAudit] = "on", [EventLogs] = "on", [MinorEvents] = "on", [ListeningPorts] = "off", [LiveLog] = "on", [OnlineCheck] = "off",
        [Snooze] = "", [QuietHours] = "", [Digest] = "off", [DigestReleased] = "",
    };

    private static readonly Regex Hhmm = new(@"^([01]\d|2[0-3]):[0-5]\d$", RegexOptions.CultureInvariant);
    private static readonly Regex Range = new(@"^([01]\d|2[0-3]):[0-5]\d-([01]\d|2[0-3]):[0-5]\d$", RegexOptions.CultureInvariant);
    public static readonly string[] Levels = ["quiet", "balanced", "thorough"];

    public sealed record Feature(string Key, string Label, string Description);

    public static readonly Feature[] Switchable =
    [
        new(ProcessAudit, "Program starts", "Reads Windows' record of every program that starts, so a suspicious launch can be noticed."),
        new(EventLogs, "Windows event logs", "Reads the extra Windows logs (tasks, DNS, PowerShell and others). Sign-in and log-clearing events stay on."),
        new(MinorEvents, "Minor events", "Keeps the weak signals that never alert on their own, so they can be reviewed in Activity."),
        new(ListeningPorts, "Listening ports", "Watches which programs wait for network connections."),
        new(LiveLog, "Live findings log", "Appends each new finding, decision and health change to a daily log file as it happens. Names, addresses and secrets are hidden."),
        new(OnlineCheck, "Online file check", "Lets you look up a file's reputation online, only when you press Check reputation. Only the file's SHA-256 fingerprint is sent, never its name, path or contents. Needs a Hybrid Analysis key below."),
    ];

    private static readonly Feature[] Core =
    [
        new("core.registry_run_keys", "Startup entries", "Watches the registry run keys and startup folders."),
        new("core.services", "Windows services", "Watches installed and changed services."),
        new("core.scheduled_tasks", "Scheduled tasks", "Watches new and changed scheduled tasks."),
        new("core.processes", "Running programs", "Watches the programs that are running."),
    ];

    /// <summary>Why a key cannot be switched, or null. Listening ports are stored but not wired to the monitor yet.</summary>
    private static string? LockedReason(string key) => key == ListeningPorts ? "not available yet" : null;

    /// <summary>The canonical form of <paramref name="value"/> for <paramref name="key"/>, or null when it is not valid.</summary>
    private static string? Normalize(string key, string value, DateTime nowUtc)
    {
        switch (key)
        {
            case AlertLevel: return Levels.Contains(value) ? value : null;
            case ProcessAudit or EventLogs or MinorEvents or ListeningPorts or LiveLog or OnlineCheck: return value is "on" or "off" ? value : null;
            case QuietHours: return value == "" || (Range.IsMatch(value) && value[..5] != value[6..]) ? value : null;
            case Digest: return value == "off" || Hhmm.IsMatch(value) ? value : null;
            case Snooze:
                if (value == "") return value;
                return DateTime.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var t)
                    ? Store.Iso(t) : null;
            default: return null;
        }
    }

    public static SettingsState DefaultState => new(new Dictionary<string, string>(Defaults), []);

    public static SettingsState Read(Store s, DateTime nowUtc, SqliteTransaction? tx = null)
    {
        var values = new Dictionary<string, string>(Defaults);
        var problems = new List<string>();
        foreach (var r in s.Rows(tx, "SELECT key,value,expires_at FROM settings ORDER BY key"))
        {
            var (key, raw, expires) = ((string)r[0]!, r[1] as string ?? "", r[2] as string);
            if (!Defaults.ContainsKey(key)) { problems.Add($"{key}: unknown setting ignored"); continue; }
            if (key == DigestReleased) { values[key] = raw; continue; }
            var v = Normalize(key, raw, nowUtc);
            if (v is null || (key == Snooze && v != "" && expires is null)) { problems.Add($"{key}: damaged value replaced by the default"); continue; }
            if (key == Snooze && DateTime.Parse(v, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind) <= nowUtc) continue;   // an expired snooze is simply over
            values[key] = v;
        }
        return new SettingsState(values, problems);
    }

    // ---- what a level interrupts about -------------------------------------------------------------------------------

    /// <summary>
    /// Does an incident of this severity, risk and confidence earn an alert at this level? Critical always does. Otherwise the existing alert bar applies, then
    /// Quiet keeps High and above, Balanced adds Medium with strong evidence, Thorough keeps everything at the bar. Nothing stored changes.
    /// </summary>
    public static bool Alertable(string level, string severity, double risk, double confidence, Model m) =>
        severity == "Critical" || (risk >= m.Cfg.AlertRisk && level switch
        {
            "quiet" => Model.Rank(severity) >= 3,
            "balanced" => Model.Rank(severity) >= 3 || (severity == "Medium" && m.Evidence(confidence) == "strong"),
            _ => true,
        });

    private static bool InQuietHours(SettingsState st, DateTime localNow)
    {
        if (st.Values[QuietHours] is not { Length: > 0 } q) return false;
        var (from, to, t) = (TimeOnly.Parse(q[..5], CultureInfo.InvariantCulture), TimeOnly.Parse(q[6..], CultureInfo.InvariantCulture), TimeOnly.FromDateTime(localNow));
        return from < to ? t >= from && t < to : t >= from || t < to;
    }

    /// <summary>
    /// True while a NON-critical alert must wait: snoozed, inside quiet hours, or before today's digest time. The incident stays open and visible; only its
    /// alert_seq is withheld, so the next refresh after the hold ends alerts it (at most one heartbeat later). <paramref name="releasing"/> is set when
    /// this refresh is today's digest release; the caller records <see cref="DigestReleased"/> once it has alerted.
    /// </summary>
    public static bool Held(SettingsState st, DateTime nowUtc, out bool releasing)
    {
        var local = nowUtc.ToLocalTime();
        releasing = st.Digest != "off" && st.Values[DigestReleased] != local.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)
            && TimeOnly.Parse(st.Digest, CultureInfo.InvariantCulture) <= TimeOnly.FromDateTime(local);
        var held = (st.SnoozeUntil is { } u && u > nowUtc) || InQuietHours(st, local) || (st.Digest != "off" && !releasing);
        if (held) releasing = false;   // a digest due during a snooze or quiet window waits for it to end
        return held;
    }

    public static void MarkDigestReleased(Store s, SqliteTransaction tx, DateTime nowUtc) =>
        Upsert(s, tx, DigestReleased, nowUtc.ToLocalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), null, nowUtc);

    // ---- feature seams the Host consults --------------------------------------------------------------------------------

    /// <summary>Should this event definition be read at all? Off means the Host stops collecting it (what was recorded stays).</summary>
    public static bool Collects(SettingsState st, EventDef d) =>
        d.Action switch { "process_created" => st.On(ProcessAudit), WinLog.Action => st.On(EventLogs), _ => true };

    /// <summary>With minor events off, a weak event that is no finding is not stored. Its hint (rescan) is still honoured by the caller.</summary>
    public static bool Keeps(SettingsState st, EventItem e, Model m) =>
        st.On(MinorEvents) || e.Finding is not null || (m.Cfg.Risk.GetValueOrDefault(e.Obs.Action)?.Weight ?? 0) * 100 >= m.Cfg.MinIncidentRisk;

    // ---- writing ----------------------------------------------------------------------------------------------------------

    private static void Upsert(Store s, SqliteTransaction tx, string key, string value, string? expires, DateTime now) =>
        s.Exec("""
            INSERT INTO settings(key,value,updated_at,expires_at) VALUES($k,$v,$t,$e)
            ON CONFLICT(key) DO UPDATE SET value=$v,updated_at=$t,expires_at=$e
            """, tx, ("$k", key), ("$v", value), ("$t", Store.Iso(now)), ("$e", expires));

    /// <summary>Checks a patch against the current state (unknown key, bad value, locked feature, stale expectation) and returns the real changes, key to canonical new value.</summary>
    public static Dictionary<string, string> Plan(SettingsState cur, SettingsRequest patch, DateTime now)
    {
        var changes = new Dictionary<string, string>();
        foreach (var (key, raw) in patch.Set)
        {
            if (key == DigestReleased || !Defaults.ContainsKey(key)) throw new DecisionError("bad_request", "", $"Unknown setting '{key}'.");
            var v = Normalize(key, raw, now) ?? throw new DecisionError("bad_request", "", $"'{raw}' is not a valid value for {key}.");
            if (LockedReason(key) is { } why && v != Defaults[key]) throw new DecisionError("refused", "locked", $"{key} cannot be switched: {why}.");
            if (key == Snooze && v != "" && (DateTime.Parse(v, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind) <= now || DateTime.Parse(v, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind) > now.AddDays(7).AddMinutes(5)))
                throw new DecisionError("bad_request", "", "A snooze must end within the next 7 days.");
            if (patch.Expected.TryGetValue(key, out var old) && old != cur.Values[key])
                throw new DecisionError("refused", "conflict", $"{key} changed since you looked ({cur.Values[key]}).");
            if (v != cur.Values[key]) changes[key] = v;
        }
        return changes;
    }

    /// <summary>Does this change reduce what GhostFence interrupts about or watches (a lower level, a feature off, a snooze)? Those need the decision confirmation.</summary>
    public static bool Lowers(SettingsState cur, IReadOnlyDictionary<string, string> changes) => changes.Any(c => c.Key switch
    {
        AlertLevel => Array.IndexOf(Levels, c.Value) < Array.IndexOf(Levels, cur.AlertLevel),
        Snooze => c.Value != "",
        ProcessAudit or EventLogs or MinorEvents or ListeningPorts or LiveLog => c.Value == "off",
        _ => false,
    });

    /// <summary>Applies already-planned changes inside the caller's transaction, one ledger line each (old, new, expiry). Returns the changed keys.</summary>
    public static List<string> Apply(Store s, SqliteTransaction tx, SettingsState cur, IReadOnlyDictionary<string, string> changes, DateTime now)
    {
        foreach (var (key, v) in changes)
        {
            var expires = key == Snooze && v != "" ? v : null;
            Upsert(s, tx, key, v, expires, now);
            Ledger.Append(s, $"setting {key} old={Dash(cur.Values[key])} new={Dash(v)} expires={Dash(expires ?? "")}", now, tx);
        }
        return [.. changes.Keys];
    }

    /// <summary>The offline path (CLI, tests): plan, apply and commit in one transaction. Returns the changed keys.</summary>
    public static List<string> Set(Store s, SettingsRequest patch, DateTime now)
    {
        using var tx = s.Conn.BeginTransaction(deferred: false);
        var cur = Read(s, now, tx);
        var done = Apply(s, tx, cur, Plan(cur, patch, now), now);
        tx.Commit();
        return done;
    }

    private static string Dash(string v) => v == "" ? "-" : v;

    // ---- reading for the API ------------------------------------------------------------------------------------------

    private static readonly Regex Line = new(@"^setting (\S+) old=(\S+) new=(\S+)", RegexOptions.CultureInvariant);

    /// <summary>The last 10 settings changes, newest first. Old/New are the values to put back or re-apply ("" = absent).</summary>
    public static List<object> History(Store s) =>
        [.. s.Rows("SELECT ts,payload FROM audit_ledger WHERE payload LIKE 'setting %' ORDER BY seq DESC LIMIT 10")
            .Select(r => (At: (string)r[0]!, M: Line.Match((string)r[1]!)))
            .Where(x => x.M.Success)
            .Select(x => (object)new { at = x.At, what = x.M.Groups[1].Value, old = x.M.Groups[2].Value == "-" ? "" : x.M.Groups[2].Value, @new = x.M.Groups[3].Value == "-" ? "" : x.M.Groups[3].Value })];

    /// <summary>For each level: how many incidents recorded in the last 7 days it would have alerted (the Host's own count over stored incidents).</summary>
    public static (int Quiet, int Balanced, int Thorough) WouldInterrupt7d(Store s, DateTime now, Model? model = null)
    {
        var m = model ?? Model.Default;
        var rows = s.Rows("SELECT severity,risk,confidence FROM incidents WHERE status<>'merged' AND last_seen>=$since", ("$since", Store.Iso(now.AddDays(-7))))
            .Select(r => (Sev: (string)r[0]!, Risk: Convert.ToDouble(r[1]), Conf: Convert.ToDouble(r[2]))).ToList();
        int N(string level) => rows.Count(r => Alertable(level, r.Sev, r.Risk, r.Conf, m));
        return (N("quiet"), N("balanced"), N("thorough"));
    }

    /// <summary>The `settings.get` result: effective state only, with a reason wherever something is locked or damaged.</summary>
    public static object Get(Store s, DateTime now)
    {
        var st = Read(s, now);
        var features = Switchable.Select(f => new { f.Key, f.Label, f.Description, State = st.Values[f.Key], Locked = LockedReason(f.Key) is not null, Reason = LockedReason(f.Key) })
            .Concat(Core.Select(f => new { f.Key, f.Label, f.Description, State = "on", Locked = true, Reason = (string?)"core protection, always on" }));
        var w = WouldInterrupt7d(s, now);
        return new
        {
            schema = 1, alert_level = st.AlertLevel, features,
            snooze_until = st.Values[Snooze] is { Length: > 0 } sn ? sn : null, quiet_hours = st.Values[QuietHours] is { Length: > 0 } q ? q : null, digest = st.Digest,
            would_interrupt_7d = new { quiet = w.Quiet, balanced = w.Balanced, thorough = w.Thorough }, history = History(s), problems = st.Problems,
        };
    }
}
