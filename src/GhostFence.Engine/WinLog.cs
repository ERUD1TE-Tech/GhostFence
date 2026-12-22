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
    private const long BigSecurity = 128L * 1024 * 1024;

    /// <summary>Switches on the task log if it is off and grows a full-size-limited Security log to 128 MB. Ledgered with the old values so `off` restores them.</summary>
    public static List<string> Enable(Store s, DateTime nowUtc)
    {
        var changed = new List<string>();
        foreach (var ch in Wanted)
        {
            using var t = new EventLogConfiguration(ch);
            if (!t.IsEnabled) { t.IsEnabled = true; t.SaveChanges(); changed.Add("log:" + ch); }
        }
        using (var sec = new EventLogConfiguration("Security"))
            if (sec.MaximumSizeInBytes < BigSecurity) { changed.Add("securitysize:" + sec.MaximumSizeInBytes); sec.MaximumSizeInBytes = BigSecurity; sec.SaveChanges(); }
        Ledger.Append(s, Line + string.Join(',', changed), nowUtc);
        return changed;
    }

    public static List<string> Disable(Store s, DateTime nowUtc)
    {
        var undone = new List<string>();
        foreach (var row in Ledger.Tail(s, null, 200))
        {
            if (row.Payload.StartsWith("logs disable", StringComparison.Ordinal)) break;
            if (!row.Payload.StartsWith(Line, StringComparison.Ordinal)) continue;
            foreach (var c in row.Payload[Line.Length..].Split(',', StringSplitOptions.RemoveEmptyEntries))
            {
                if (c.StartsWith("log:")) { using var t = new EventLogConfiguration(c[4..]); t.IsEnabled = false; t.SaveChanges(); undone.Add(c); }
                else if (c.StartsWith("securitysize:") && long.TryParse(c[13..], out var old))
                { using var sec = new EventLogConfiguration("Security"); sec.MaximumSizeInBytes = old; sec.SaveChanges(); undone.Add(c); }
            }
            break;
        }
        Ledger.Append(s, "logs disable reverted=" + string.Join(',', undone), nowUtc);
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
