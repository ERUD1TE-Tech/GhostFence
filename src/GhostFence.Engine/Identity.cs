using System.Net;
using System.Text.RegularExpressions;

namespace GhostFence.Engine;

/// <summary>
/// Who signed in or changed an account, and from where. Pure parsing of Windows sign-in and account events into observations whose labels
/// say exactly what happened (docs/GAP_METHODS.md, gaps 1, 2 and 11). Nothing here alerts by itself: the label's weight in scoring.json decides
/// whether it is an alert or only a line in the Seen list.
/// </summary>
internal static partial class Identity
{
    private static readonly HashSet<string> Actions = ["logon", "failed_logon", "explicit_credentials", "account_created", "account_enabled", "account_disabled",
        "account_deleted", "password_reset", "group_member_added", "account_lockout", "time_changed"];

    public static bool Handles(string action) => Actions.Contains(action);

    /// <summary>"local" (this PC), "lan" (private or link-local address) or "internet" (anything else).</summary>
    internal static string Origin(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip) || ip == "-") return "local";
        if (!IPAddress.TryParse(ip.Split('%')[0], out var a)) return "lan";   // a computer name rather than an address: stays in the quiet list
        if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
        if (IPAddress.IsLoopback(a)) return "local";
        if (a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            return a.IsIPv6LinkLocal || (a.GetAddressBytes()[0] & 0xFE) == 0xFC ? "lan" : "internet";
        var b = a.GetAddressBytes();
        return b[0] == 10 || b[0] == 192 && b[1] == 168 || b[0] == 172 && b[1] is >= 16 and <= 31 || b[0] == 169 && b[1] == 254 || b[0] == 100 && b[1] is >= 64 and <= 127
            ? "lan" : "internet";
    }

    /// <summary>One spelling per address: "::ffff:10.0.0.5" becomes "10.0.0.5", so the same source is never counted as two. Names and "-" pass through.</summary>
    internal static string? NormalizeIp(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip)) return ip;
        var scope = ip.IndexOf('%');
        var core = scope < 0 ? ip : ip[..scope];
        return IPAddress.TryParse(core, out var a) && a.IsIPv4MappedToIPv6 ? a.MapToIPv4().ToString() : ip;
    }

    private const string AdministratorsSid = "S-1-5-32-544";

    /// <summary>The observation for one event, or null when it is routine and not worth keeping (this PC's own sign-ins, small clock corrections, machine accounts).</summary>
    public static Observation? From(EventDef def, string channel, string rec, DateTime stamp, IReadOnlyDictionary<string, string> data, string xml)
    {
        string? Get(string n) => data.GetValueOrDefault(n) is { Length: > 0 } v && v != "-" ? v : null;
        var (user, who, ip, type) = (Get("TargetUserName"), Get("SubjectUserName"), NormalizeIp(Get("IpAddress")), Get("LogonType"));
        string action, detail;
        switch (def.Action)
        {
            case "logon":
                var origin = Origin(ip);
                if (user is null || user.EndsWith('$') || (origin == "local" && type != "10")) return null;   // this PC talking to itself, or a computer account
                var net = origin == "internet";
                action = type switch { "10" => net ? "remote_logon_internet" : "remote_logon", "3" => net ? "network_logon_internet" : "network_logon_lan", _ => net ? "reconnect_logon_internet" : "reconnect_logon" };
                detail = $"{user} from {ip ?? "an unknown address"} (type {type})";
                break;
            case "failed_logon":
                action = "failed_logon";
                detail = $"{user ?? "unknown account"} {(Origin(ip) == "local" ? "at this PC" : $"from {ip}")} (type {type})";
                break;
            case "explicit_credentials":
                (action, user) = (def.Action, Get("TargetUserName"));
                detail = $"{who ?? "an account"} used the password of {user ?? "another account"}{(Get("ProcessName") is { } p ? $" in {Path.GetFileName(p)}" : "")}";
                break;
            case "group_member_added":
                var admin = Get("TargetSid") == AdministratorsSid;
                action = admin ? "admin_group_member_added" : "group_member_added";
                detail = $"{Get("MemberName") ?? Get("MemberSid") ?? "an account"} added to {user ?? "a group"} by {who ?? "unknown"}";
                break;
            case "time_changed":
                if (!DateTime.TryParse(Get("PreviousTime"), out var before) || !DateTime.TryParse(Get("NewTime"), out var now)) return null;
                var minutes = (int)Math.Abs((now - before).TotalMinutes);
                if (minutes < 5) return null;   // ordinary time-sync corrections
                (action, detail) = (def.Action, $"the clock moved {minutes} minutes{(now < before ? " back" : " forward")}, changed by {who ?? "unknown"}");
                break;
            default:   // account created / enabled / disabled / deleted, password reset, lockout
                action = def.Action;
                detail = def.Action == "account_lockout" ? $"{user ?? "an account"} was locked out after too many wrong passwords" : $"{user ?? "an account"} {Verb(def.Action)} by {who ?? "unknown"}";
                break;
        }
        return new Observation(channel, Category.Event, action, $"event:{channel.ToLowerInvariant()}:{rec}", stamp)
        { User = user, CommandLine = detail, RawPayload = xml.Length > 8192 ? xml[..8192] : xml };
    }

    private static string Verb(string action) => action switch
    {
        "account_created" => "was created", "account_enabled" => "was turned on", "account_disabled" => "was turned off",
        "account_deleted" => "was deleted", "password_reset" => "had its password reset", _ => "was changed",
    };

    [GeneratedRegex(@" from (\S+) \(")] private static partial Regex FromAddress();

    /// <summary>
    /// A run of failures from one address is a guessing attempt, and a success right after failures is the worst case. Both are recorded as
    /// their own events so the same scoring, Seen list and alert path apply. Called after the observation is stored.
    /// </summary>
    internal static void Correlate(Store s, Observation o)
    {
        if (FromAddress().Match(o.CommandLine ?? "") is not { Success: true } m || Origin(m.Groups[1].Value) == "local") return;
        var src = NormalizeIp(m.Groups[1].Value)!;
        var pattern = $"% from {src} (%";
        var mapped = $"% from ::ffff:{src} (%";   // rows stored before addresses were normalised
        // Finite window: [at - window, at]. Failures after this event, or older than the window, never count.
        long Count(TimeSpan window) => (long)s.Scalar("SELECT COUNT(*) FROM observations WHERE category='Event' AND action='failed_logon' AND (command_line LIKE $p OR command_line LIKE $q) AND ts>=$t AND ts<=$u", null,
            ("$p", pattern), ("$q", mapped), ("$t", Store.Iso(o.TimestampUtc - window)), ("$u", Store.Iso(o.TimestampUtc)))!;
        if (o.Action == "failed_logon")
        {
            var n = Count(TimeSpan.FromMinutes(10));
            if (n is 5 or 25 or 100)   // once per step, not once per attempt
                s.Insert(new Observation(o.Source, Category.Event, "logon_guessing", $"event:guess:{src}:{n}", o.TimestampUtc)
                { CommandLine = $"{n} failed sign-in attempts from {src} within 10 minutes" });
        }
        else if (o.Action is "remote_logon" or "remote_logon_internet" or "network_logon_lan" or "network_logon_internet" && Count(TimeSpan.FromMinutes(30)) is { } f and >= 3)
            s.Insert(new Observation(o.Source, Category.Event, "logon_after_failures", $"event:guessok:{o.EntityKey}", o.TimestampUtc)
            { User = o.User, CommandLine = $"{o.User} signed in from {src} after {f} failed attempts from the same address" });
    }
}
