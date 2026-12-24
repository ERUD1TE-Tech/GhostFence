using System.Diagnostics.Eventing.Reader;
using System.Text.Json;
using System.Xml.Linq;

namespace GhostFence.Engine;

/// <param name="Hint">Sensor to re-run when this event appears (state stays the source of truth).</param>
/// <param name="Severe">The event itself is a finding (a security control was tampered with).</param>
/// <param name="DataFilter">Optional XPath predicate on EventData to keep high-volume events narrow.</param>
public sealed record EventDef(string Channel, int Id, string Action, Area Hint = Area.None,
    bool Severe = false, string? DataFilter = null);

/// <summary>Detection knowledge as data, not scattered Event-ID conditionals.</summary>
public static class EventMap
{
    private const string TaskOps = "Microsoft-Windows-TaskScheduler/Operational";
    private const string Sysmon = "Microsoft-Windows-Sysmon/Operational";

    private static readonly EventDef[] Core =
    [
        new("System", 7045, "service_installed", Area.Service),
        new("System", 7040, "service_start_type_changed", Area.Service),
        new("System", 104, "system_log_cleared", Severe: true),
        new("Security", 1102, "audit_log_cleared", Severe: true),
        new("Security", 4719, "audit_policy_changed", Severe: true),
        new("Security", 4697, "service_installed", Area.Service),
        new("Security", 4698, "task_created", Area.Task),
        new("Security", 4699, "task_deleted", Area.Task),
        new("Security", 4702, "task_updated", Area.Task),
        // Who signed in and who changed which account (Identity.cs). Windows only writes these when the Logon, Account Management and
        // Security State Change audit categories are on; they are on by default on this PC. Type 3 = network, 7 = unlock or reconnect, 10 = Remote Desktop.
        new("Security", 4624, "logon", DataFilter: "EventData[Data[@Name='LogonType']='3' or Data[@Name='LogonType']='7' or Data[@Name='LogonType']='10']"),
        new("Security", 4625, "failed_logon"),
        new("Security", 4648, "explicit_credentials"),
        new("Security", 4720, "account_created"),
        new("Security", 4722, "account_enabled"),
        new("Security", 4725, "account_disabled"),
        new("Security", 4726, "account_deleted"),
        new("Security", 4724, "password_reset"),
        new("Security", 4732, "group_member_added"),
        new("Security", 4740, "account_lockout"),
        new("Security", 4616, "time_changed"),
        new(TaskOps, 106, "task_registered", Area.Task),
        new(TaskOps, 140, "task_updated", Area.Task),
        new(TaskOps, 141, "task_deleted", Area.Task),
        // Process starts: Windows' own audit event (needs "Audit Process Creation"; `ghostfence audit` turns it on) and,
        // optionally, Sysmon. Both go through the same launch filter in Parse.
        new("Security", 4688, "process_created", Area.Process),
        new(Sysmon, 1, "process_created", Area.Process),
    ];

    public static readonly EventDef[] Defs = [.. Core, .. WinLog.Defs(Core)];

    private static readonly Dictionary<(string, int), EventDef> Index =
        Defs.ToDictionary(d => (d.Channel.ToLowerInvariant(), d.Id));

    private static readonly XNamespace Ns = "http://schemas.microsoft.com/win/2004/08/events/event";

    /// <summary>Pure: event XML to evidence (+ hint, + finding when severe). Null if we don't care.</summary>
    public static EventItem? Parse(string xml) => TryParse(xml, out _);

    /// <summary>Largest event XML read (characters). Real events are a few KB; anything bigger is rejected, not parsed.</summary>
    public const int MaxXmlChars = 64 * 1024;

    /// <summary>Like <see cref="Parse"/>, but says why it returned null for oversized or malformed XML (a DOCTYPE or external entity counts as malformed). Never throws on bad input.</summary>
    internal static EventItem? TryParse(string xml, out string? rejected, Func<EventDef, bool>? collects = null)
    {
        rejected = null;
        if (xml.Length > MaxXmlChars) { rejected = $"oversized event xml ({xml.Length} chars)"; return null; }
        XDocument doc;
        try
        {
            using var sr = new StringReader(xml);
            using var xr = System.Xml.XmlReader.Create(sr, new System.Xml.XmlReaderSettings { DtdProcessing = System.Xml.DtdProcessing.Prohibit, XmlResolver = null });
            doc = XDocument.Load(xr);
        }
        catch (System.Xml.XmlException e) { rejected = "bad event xml: " + e.Message; return null; }
        var sys = doc.Root?.Element(Ns + "System");
        var channel = (string?)sys?.Element(Ns + "Channel");
        if (channel is null || !int.TryParse((string?)sys?.Element(Ns + "EventID"), out var id)
            || !Index.TryGetValue((channel.ToLowerInvariant(), id), out var def)) return null;
        if (collects is not null && !collects(def)) return null;   // switched off in settings: read, not evidence (the bookmark passes it)

        var rec = (string?)sys!.Element(Ns + "EventRecordID") ?? "0";
        var stamp = DateTime.TryParse((string?)sys.Element(Ns + "TimeCreated")?.Attribute("SystemTime"),
            null, System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out var t)
            ? t : DateTime.UtcNow;
        var data = doc.Root!.Descendants(Ns + "Data").Where(d => d.Attribute("Name") is not null)
            .GroupBy(d => (string)d.Attribute("Name")!).ToDictionary(g => g.Key, g => g.First().Value);

        string? Pick(params string[] names) => names.Select(n => data.GetValueOrDefault(n)).FirstOrDefault(v => !string.IsNullOrEmpty(v));
        if (def.Action == "process_created")
        {
            // Sysmon logs every launch. Keep only the ones that matter; the rest never reach SQLite or trigger a rescan.
            var (img, cmd) = (Pick("Image", "NewProcessName"), Pick("CommandLine"));
            var parent = Pick("ParentImage", "ParentProcessName");
            if (Model.Default.LaunchLabel(img, cmd, parent) is not { } label) return null;
            var sha = (Pick("Hashes") ?? "").Split(',').FirstOrDefault(h => h.StartsWith("SHA256=", StringComparison.OrdinalIgnoreCase));
            return new EventItem(new Observation(channel, Category.Event, label, $"event:{channel.ToLowerInvariant()}:{rec}", stamp)
            {
                ExecutablePath = img, CommandLine = cmd, ParentKey = parent, User = Pick("User", "SubjectUserName"), Hash = sha?[7..].ToUpperInvariant(),
                RawPayload = xml.Length > 8192 ? xml[..8192] : xml,
            }, def.Hint, null);
        }
        if (def.Action == WinLog.Action)
        {
            var label = WinLog.Label(channel, id);
            if (!WinLog.Allow(label, stamp)) return null;
            return new EventItem(new Observation(channel, Category.Event, label, $"event:{channel.ToLowerInvariant()}:{rec}", stamp)
            {
                CommandLine = $"Recorded from the {channel} Windows log.",
            }, def.Hint, null);
        }
        if (Identity.Handles(def.Action)) return Identity.From(def, channel, rec, stamp, data, xml) is { } who ? new EventItem(who, def.Hint, null) : null;
        var action = def.Action == "audit_policy_changed" ? AuditDirection(Pick("AuditPolicyChanges")) : def.Action;
        var image = Pick("ImagePath", "ServiceFileName");
        var obs = new Observation(channel, Category.Event, action, $"event:{channel.ToLowerInvariant()}:{rec}", stamp)
        {
            ExecutablePath = PathRules.ExtractExe(image),
            CommandLine = image ?? Pick("TaskName"),
            User = Pick("SubjectUserName", "TargetUserName", "AccountName", "UserID") ?? (string?)sys.Element(Ns + "Security")?.Attribute("UserID"),
            RawPayload = xml.Length > 8192 ? xml[..8192] : xml,
        };
        var finding = def.Severe && action != "audit_policy_strengthened"
            ? new Finding(obs.EntityKey, Category.Event, FindingClass.Tamper, true, [action], obs)
            : null;
        return new EventItem(obs, def.Hint, finding);
    }

    /// <summary>
    /// Event 4719 says which way the audit policy moved. %%8448 and %%8450 are "Success removed" and "Failure removed" (Microsoft's event 4719 page);
    /// %%8449 is "Success added". A change made only of additions is a strengthening and never alerts. Any code not listed here stays "changed":
    /// still reported, but as direction unknown rather than guessed.
    /// </summary>
    internal static string AuditDirection(string? changes)
    {
        var codes = System.Text.RegularExpressions.Regex.Matches(changes ?? "", @"%%\d+").Select(m => m.Value).ToList();
        return codes.Any(c => c is "%%8448" or "%%8450") ? "audit_policy_reduced"
            : codes.Count > 0 && codes.All(c => c == "%%8449") ? "audit_policy_strengthened"
            : "audit_policy_changed";
    }

    /// <summary>XPath for one (channel, filter) group; <paramref name="sinceUtc"/> makes it a catch-up query.</summary>
    internal static string Query(IEnumerable<EventDef> defs, DateTime? sinceUtc, long afterRecord = 0)
    {
        var ids = string.Join(" or ", defs.Select(d => $"EventID={d.Id}"));
        var time = afterRecord > 0 ? $" and EventRecordID>{afterRecord}"
            : sinceUtc is null ? "" : $" and TimeCreated[@SystemTime>='{sinceUtc.Value.ToUniversalTime():yyyy-MM-ddTHH:mm:ss.fffZ}']";
        var filter = defs.First().DataFilter;
        return $"*[System[({ids}){time}]{(filter is null ? "" : " and " + filter)}]";
    }

    internal static IEnumerable<(string Channel, EventDef[] Defs)> Groups() =>
        // Windows rejects an XPath with more than 22 operators, so a big log is watched as several queries of 20 ids.
        Defs.GroupBy(d => (d.Channel, d.DataFilter)).SelectMany(g => g.Chunk(20).Select(c => (g.Key.Channel, c)));
}

/// <summary>
/// Live subscription + restart catch-up. Callbacks only parse and enqueue (never touch SQLite).
/// Channels that need elevation or are disabled become health entries, not alerts.
/// </summary>
public sealed class EventLogSource(HintBus bus) : IDisposable
{
    private readonly List<EventLogWatcher> _watchers = [];

    /// <summary>What the owner switched on or off. Set by the Host loop (the only place that reads SQLite); event callbacks only read it.</summary>
    public volatile SettingsState Current = Settings.DefaultState;

    public void Start()
    {
        foreach (var (channel, defs) in EventMap.Groups())
        {
            var st = WinLog.State(channel);
            if (st is "absent" or "off")
            {
                bus.Report("events:" + channel, "unavailable", st == "off" ? "this Windows log is switched off (ghostfence logs on)" : "this Windows log does not exist on this PC");
                continue;
            }
            try
            {
                // EventLogWatcher does NOT throw when access is denied: it would claim to watch a channel
                // it cannot see. Probe with a synchronous read first so health tells the truth.
                using (var probe = new EventLogReader(new EventLogQuery(channel, PathType.LogName, EventMap.Query(defs, null))))
                    probe.ReadEvent()?.Dispose();
                var w = new EventLogWatcher(new EventLogQuery(channel, PathType.LogName, EventMap.Query(defs, null)));
                w.EventRecordWritten += (_, e) =>
                {
                    if (e.EventRecord is null) { bus.Report("events:" + channel, "error", e.EventException?.Message ?? "unknown"); return; }
                    using (e.EventRecord) Enqueue(e.EventRecord, channel);
                };
                w.Enabled = true;
                _watchers.Add(w);
                bus.Report("events:" + channel, "ok", "subscribed");
            }
            catch (Exception e) when (e is EventLogException or UnauthorizedAccessException)
            {
                bus.Report("events:" + channel, "unavailable", e.GetType().Name + (e is UnauthorizedAccessException ? " (needs elevation)" : ": " + e.Message));
            }
        }
    }

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, long> _gen = new();   // log generation per channel, set by CatchUp

    /// <summary>
    /// Events written while the service was down, read from the bookmarked record id (time only when no id is known yet). First the log is
    /// compared with the bookmark: a cleared log, records that rolled off, or a clock set backwards are written as a gap with the reason.
    /// Ingestion dedupes by key.
    /// </summary>
    public void CatchUp(Pipeline pipeline, DateTime now)
    {
        var checkedChannels = new HashSet<string>();
        foreach (var (channel, defs) in EventMap.Groups())
        {
            if (pipeline.GetBookmark(channel, now) is not { } b) { checkedChannels.Add(channel); continue; } // first run: no history flood
            if (checkedChannels.Add(channel))
            {
                try
                {
                    using var session = new EventLogSession();
                    var info = session.GetLogInformation(channel, PathType.LogName);
                    var (oldest, count) = (info.OldestRecordNumber ?? 0, info.RecordCount ?? 0);
                    b = pipeline.CheckLog(channel, oldest, count > 0 ? oldest + count - 1 : 0, now);
                }
                catch (Exception e) when (e is EventLogException or UnauthorizedAccessException) { /* reported by Start */ }
                _gen[channel] = b.Generation;
            }
            else b = pipeline.GetBookmark(channel, now) ?? b;
            try
            {
                using var r = new EventLogReader(new EventLogQuery(channel, PathType.LogName, EventMap.Query(defs, b.LastTime, b.RecordId)));
                for (var rec = r.ReadEvent(); rec is not null; rec = r.ReadEvent())
                    using (rec) Enqueue(rec, channel);
            }
            catch (Exception e) when (e is EventLogException or UnauthorizedAccessException) { /* reported by Start */ }
        }
    }

    private void Enqueue(EventRecord rec, string channel)
    {
        var id = rec.RecordId ?? 0;
        try
        {
            var when = rec.TimeCreated?.ToUniversalTime() ?? DateTime.UtcNow;
            var st = Current;
            if (EventMap.TryParse(rec.ToXml(), out var rejected, d => Settings.Collects(st, d)) is { } item)
            {
                if (Settings.Keeps(st, item, Model.Default)) bus.Enqueue(item with { RecordId = id, Generation = _gen.GetValueOrDefault(channel) });
                else { if (item.Hint != Area.None) bus.Raise(item.Hint); bus.Skip(channel, id, when); }   // minor events off: not stored, but the rescan it asks for still happens
            }
            else if (rejected is not null) bus.Reject(channel, id, when, rejected);   // unreadable, so lost: a gap and a health line, never skipped silently
            else bus.Skip(channel, id, when);   // read, not evidence: the bookmark may pass it
        }
        catch (System.Xml.XmlException e) { bus.Report("events:" + channel, "error", "bad event xml: " + e.Message); }
    }

    public void Dispose() { foreach (var w in _watchers) { w.Enabled = false; w.Dispose(); } }
}
