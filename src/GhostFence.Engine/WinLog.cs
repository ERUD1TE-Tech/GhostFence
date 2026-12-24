using System.Diagnostics.Eventing.Reader;
using System.Text.Json;

namespace GhostFence.Engine;

/// <summary>
/// "And all Windows logs": every security-relevant (log, event id) pair that the SigmaHQ rules read (Detection Rule License 1.1;
/// only the pair, the rule title and rule ids are kept, see THIRD_PARTY_NOTICES.md). Each one is recorded as a minor event
/// (weight 0) so it shows up on Minor events and in the Activity record, never as an alert on its own.
/// </summary>
public static class WinLog
{
    public sealed record Entry(string Channel, int Id, string Note);

    public static readonly Entry[] Catalogue = Load();

    private static Entry[] Load()
    {
        using var s = typeof(WinLog).Assembly.GetManifestResourceStream("winlog_catalogue.json");
        if (s is null) return [];
        using var doc = JsonDocument.Parse(s);
        return [.. doc.RootElement.GetProperty("events").EnumerateArray()
            .Select(e => new Entry(e.GetProperty("channel").GetString()!, e.GetProperty("id").GetInt32(), e.GetProperty("note").GetString() ?? ""))];
    }

    /// <summary>Catalogue entries not already handled by a hand-written definition.</summary>
    public static EventDef[] Defs(IEnumerable<EventDef> core)
    {
        var have = core.Select(d => (d.Channel.ToLowerInvariant(), d.Id)).ToHashSet();
        return [.. Catalogue.Where(e => have.Add((e.Channel.ToLowerInvariant(), e.Id))).Select(e => new EventDef(e.Channel, e.Id, Action))];
    }

    public const string Action = "winlog";

    public static string Label(string channel, int id)
    {
        var name = channel.Split('/')[0].Replace("Microsoft-Windows-", "");
        return $"{name} log, event {id}";
    }

    public static string Note(string channel, int id) =>
        Catalogue.FirstOrDefault(e => e.Id == id && e.Channel.Equals(channel, StringComparison.OrdinalIgnoreCase))?.Note ?? "";

    /// <summary>Is the log present and recording? Used for honest health: a log that is off cannot be watched.</summary>
    public static string State(string channel)
    {
        try { using var c = new EventLogConfiguration(channel); return c.IsEnabled ? "on" : "off"; }
        catch (EventLogNotFoundException) { return "absent"; }
        catch (Exception e) when (e is EventLogException or UnauthorizedAccessException) { return "unreadable"; }
    }

    private static readonly string[] Wanted =
    [
        "Microsoft-Windows-TaskScheduler/Operational", "Microsoft-Windows-CAPI2/Operational", "Microsoft-Windows-DNS-Client/Operational",
        "Microsoft-Windows-DriverFrameworks-UserMode/Operational", "Microsoft-Windows-LSA/Operational",
    ];
    private const string Line = "logs enable changed=";
    private const string IntentLine = "logs enable intent=";
    private const long BigSecurity = 128L * 1024 * 1024;

    /// <summary>The Windows settings WinLog touches; a fake in tests, the real event-log configuration otherwise.</summary>
    public interface ILogHost
    {
        bool IsEnabled(string channel);
        void SetEnabled(string channel, bool on);
        long SecurityMax();
        void SetSecurityMax(long bytes);
    }

    private sealed class SystemLogHost : ILogHost
    {
        public bool IsEnabled(string channel) { using var t = new EventLogConfiguration(channel); return t.IsEnabled; }
        public void SetEnabled(string channel, bool on) { using var t = new EventLogConfiguration(channel); t.IsEnabled = on; t.SaveChanges(); }
        public long SecurityMax() { using var t = new EventLogConfiguration("Security"); return t.MaximumSizeInBytes; }
        public void SetSecurityMax(long bytes) { using var t = new EventLogConfiguration("Security"); t.MaximumSizeInBytes = bytes; t.SaveChanges(); }
    }

    /// <summary>
    /// Switches on the task log if it is off and grows a full-size-limited Security log to 128 MB. The intent (with the old values) is
    /// ledgered before the change and the applied line after, so a crash in between leaves a record `off` can reconcile.
    /// </summary>
    public static List<string> Enable(Store s, DateTime nowUtc, ILogHost? host = null)
    {
        host ??= new SystemLogHost();
        var plan = new List<string>();
        foreach (var ch in Wanted) if (!host.IsEnabled(ch)) plan.Add("log:" + ch);
        var max = host.SecurityMax();
        if (max < BigSecurity) plan.Add("securitysize:" + max);
        if (plan.Count > 0) Ledger.Append(s, IntentLine + string.Join(',', plan), nowUtc);
        foreach (var c in plan)
        {
            if (c.StartsWith("log:")) host.SetEnabled(c[4..], true);
            else host.SetSecurityMax(BigSecurity);
        }
        Ledger.Append(s, Line + string.Join(',', plan), nowUtc);
        return plan;
    }

    /// <summary>
    /// Items GhostFence still owns: every enable intent/applied line since the last disable (all rows, not just the newest).
    /// For a repeated key the earliest value wins, since that is the administrator's original setting.
    /// </summary>
    internal static List<string> OwnedItems(Store s, string domain)
    {
        var rows = new List<Ledger.Row>();
        long? before = null;
        while (Ledger.Tail(s, before, 500) is { Count: > 0 } page) { rows.AddRange(page); before = page[^1].Seq; }
        var owned = new List<string>();
        for (var i = rows.Count - 1; i >= 0; i--)   // oldest first
        {
            var p = rows[i].Payload;
            if (p.StartsWith(domain + " disable", StringComparison.Ordinal)) { owned.Clear(); continue; }
            foreach (var pre in new[] { domain + " enable changed=", domain + " enable intent=" })
                if (p.StartsWith(pre, StringComparison.Ordinal))
                    foreach (var c in p[pre.Length..].Split(',', StringSplitOptions.RemoveEmptyEntries))
                        if (!owned.Any(o => Key(o) == Key(c))) owned.Add(c);
        }
        return owned;
        static string Key(string c) => c.StartsWith("securitysize:", StringComparison.Ordinal) ? "securitysize" : c;
    }

    /// <summary>Reverts only the owned items whose current state is still what GhostFence set; the rest are left alone and listed in <paramref name="skipped"/>.</summary>
    public static List<string> Disable(Store s, DateTime nowUtc, ILogHost? host = null, List<string>? skipped = null)
    {
        host ??= new SystemLogHost();
        var undone = new List<string>();
        skipped ??= [];
        foreach (var c in OwnedItems(s, "logs"))
        {
            if (c.StartsWith("log:", StringComparison.Ordinal) && host.IsEnabled(c[4..])) { host.SetEnabled(c[4..], false); undone.Add(c); }
            else if (c.StartsWith("securitysize:", StringComparison.Ordinal) && long.TryParse(c[13..], out var old) && host.SecurityMax() == BigSecurity)
            { host.SetSecurityMax(old); undone.Add(c); }
            else skipped.Add(c);   // an administrator changed it since, or it was never applied
        }
        Ledger.Append(s, "logs disable reverted=" + string.Join(',', undone) + (skipped.Count > 0 ? " skipped=" + string.Join(',', skipped) : ""), nowUtc);
        return undone;
    }

    private static readonly Dictionary<string, (DateTime Hour, int N)> Seen = new();

    /// <summary>At most 200 stored events per kind per hour; a flood is counted by the caller, not written.</summary>
    public static bool Allow(string label, DateTime now)
    {
        lock (Seen)
        {
            var hour = new DateTime(now.Year, now.Month, now.Day, now.Hour, 0, 0, DateTimeKind.Utc);
            var cur = Seen.TryGetValue(label, out var v) && v.Hour == hour ? v.N : 0;
            Seen[label] = (hour, cur + 1);
            return cur < 200;
        }
    }
}
