using System.Globalization;
using System.Text.RegularExpressions;
using GhostFence.Safety;

namespace GhostFence.Engine;

/// <summary>One labelled fact. Format: "text", "mono", "hash" (a SHA-256, offered for copying) or "time" (an ISO UTC stamp the client shows in local time).</summary>
public sealed record SheetRow(string Label, string Value, string Format = "text");

/// <summary>One distinct target of an incident. Path is the raw path (null for an event or entry that names no file); Instances is how many members of the incident name it.</summary>
public sealed record SheetItem(string Title, string? Path, int Instances, List<SheetRow> Rows);

/// <summary>
/// What a person needs to decide about an incident, read from what GhostFence stored (findings, file_cache, event observations). Nothing is read
/// from the disk or the network, no score is computed here, and a fact that was not stored is left out (SHA-256 and signature say "Not recorded").
/// Wire contract: the "sheet" field of incidents.get, version 1; fields are only ever added.
/// </summary>
public sealed record Sheet(int Version, List<SheetItem> Items, int Omitted, List<string> Drivers, List<string> Relief,
    string Verdict, string Reference, List<string> Checks, string? Note);

public static class EvidenceSheet
{
    public const int Version = 1, MaxItems = 25, MaxDrivers = 4, MaxChecks = 4, KeysPerItem = 20, CommandMax = 600;

    private sealed record Stored(string? Hash, string? User, string? Signer, string? Sig, string? Cmd, string First, string Last);

    public static Sheet Build(Store s, Incident i, Model? model = null)
    {
        var m = model ?? Model.Default;
        var groups = i.Members.GroupBy(x => x.Kind == "event" ? "e|" + x.Label + "|" + x.Target : "f|" + x.Target, StringComparer.OrdinalIgnoreCase).ToList();
        var items = groups.Take(MaxItems).Select(g => Item(s, m, g.ToList())).ToList();
        return new Sheet(Version, items, Math.Max(0, groups.Count - MaxItems), Drivers(i, m),
            [.. i.Reducers.Select(r => Cap(m.Text(r))).Distinct()],
            $"{i.Severity}, {m.Evidence(i.Confidence)} evidence", string.Create(CultureInfo.InvariantCulture, $"Risk {i.Risk:0}/100 · {i.Id}"),
            Checks(i, items), i.PartialCoverage ? "Part of this could not be read." : null);
    }

    private static SheetItem Item(Store s, Model m, List<Member> g)
    {
        var first = g[0];
        var rows = new List<SheetRow>();
        void Add(string label, string? value, string format = "text") { if (!string.IsNullOrWhiteSpace(value)) rows.Add(new SheetRow(label, value, format)); }

        if (first.Kind == "event")
        {
            var obs = s.Rows("SELECT user,command_line,exe_path,parent_key FROM observations WHERE category='Event' AND entity_key=$k AND action=$a ORDER BY id DESC LIMIT 1",
                ("$k", first.Key), ("$a", first.Label)).FirstOrDefault();
            var times = g.Select(x => x.Time).Order(StringComparer.Ordinal).ToList();
            if (g.Count > 1) { Add("First seen", times[0], "time"); Add("Last seen", times[^1], "time"); } else Add("When", times[0], "time");
            Add("Account", Text(IpcApi.AccountName(obs?[0] as string), 200));
            Add("Command", Command(obs?[1] as string), "mono");
            Add("Started by", obs?[3] as string is { Length: > 0 } pk ? Text(pk, 400) : null, "mono");
            if (Regex.Match(first.Key, @"^event:([^:]+):(\d+)$") is { Success: true } e && !e.Groups[1].Value.StartsWith("guess", StringComparison.Ordinal))
                Add("Recorded in", $"{char.ToUpperInvariant(e.Groups[1].Value[0])}{e.Groups[1].Value[1..]} log, record {e.Groups[2].Value}");
            return new SheetItem(Cap(m.Cfg.EventTitles?.GetValueOrDefault(first.Label) ?? m.Text(first.Label)).TrimEnd('.'),
                IsPath(first.Target) ? first.Target : null, g.Count, rows);
        }

        var isPath = IsPath(first.Target);
        var stored = g.Take(KeysPerItem).Select(x => Finding(s, x.Key)).OfType<Stored>().ToList();
        var cache = isPath ? s.Rows("SELECT size,mtime_ticks,hash,sig_status,signer FROM file_cache WHERE path=$p", ("$p", first.Target.ToLowerInvariant())).FirstOrDefault() : null;
        var hash = stored.Select(x => x.Hash).FirstOrDefault(h => !string.IsNullOrEmpty(h)) ?? cache?[2] as string;
        var sig = stored.Select(x => x.Sig).FirstOrDefault(x => x is not null) ?? cache?[3] as string;
        var signer = stored.Select(x => x.Signer).FirstOrDefault(x => x is not null) ?? cache?[4] as string;

        rows.Add(new SheetRow("SHA-256", string.IsNullOrEmpty(hash) ? "Not recorded" : hash.ToLowerInvariant(), string.IsNullOrEmpty(hash) ? "text" : "hash"));
        rows.Add(new SheetRow("Signature", Signature(sig, signer)));
        if (cache is not null)
        {
            Add("Size", Size((long)cache[0]!));
            Add("Modified", new DateTime((long)cache[1]!, DateTimeKind.Utc).ToString("O"), "time");
        }
        Add("First seen", stored.Select(x => x.First).Order(StringComparer.Ordinal).FirstOrDefault(), "time");
        Add("Last seen", stored.Select(x => x.Last).OrderDescending(StringComparer.Ordinal).FirstOrDefault(), "time");
        foreach (var x in g.Select(x => x.Key).Distinct().Take(KeysPerItem))
            if (x.StartsWith("listen:", StringComparison.Ordinal)) { foreach (var r in ListenerRows(s, x)) Add(r.Label, r.Value); }
            else if (HowItRuns(x) is { } how) Add(how.Label, Text(how.Where, 400), "mono");
        foreach (var cmd in stored.Select(x => Command(x.Cmd)).Where(c => c.Length > 0 && !string.Equals(c.Trim('"'), first.Target, StringComparison.OrdinalIgnoreCase)).Distinct())
            Add("Starts with", cmd, "mono");
        Add("User", Text(IpcApi.AccountName(stored.Select(x => x.User).FirstOrDefault(x => !string.IsNullOrEmpty(x))), 200));
        if (isPath && PathRules.IsUserWritable(first.Target)) Add("Folder", "A folder that ordinary programs can write to");
        return new SheetItem(isPath ? Text(System.IO.Path.GetFileName(first.Target), 120) : Text(first.Target, 120), isPath ? first.Target : null, g.Count, rows);
    }

    private static Stored? Finding(Store s, string key) =>
        s.Rows("SELECT hash,user,signer,sig_status,command_line,first_seen,last_seen FROM findings WHERE key=$k", ("$k", key))
            .Select(r => new Stored(r[0] as string, r[1] as string, r[2] as string, r[3] as string, r[4] as string, (string)r[5]!, (string)r[6]!)).FirstOrDefault();

    /// <summary>The kind of place an entity key names (docs/rnd/DETAILS_SHEET.md); a plain "exe:" key is a running program and says nothing more.</summary>
    internal static (string Label, string Where)? HowItRuns(string key) => key.Split(':', 2) is [var p, var rest] ? p switch
    {
        "run" => ("Run key", rest), "hijack" => ("Registry hook", rest), "svc" => ("Service", rest), "task" => ("Scheduled task", rest), "startup" => ("Startup folder", rest), _ => null,
    } : null;

    /// <summary>
    /// Where a listener listens and how far that reaches. The key names protocol, scope and port; the stored evidence adds the exact address and the
    /// owner's name (with the Windows services a shared host runs). The bind address is not proof anyone can connect: a firewall may still block it.
    /// </summary>
    private static List<SheetRow> ListenerRows(Store s, string key)
    {
        var part = key["listen:".Length..].Split('|');   // tcp|anyaddress|8080|c:\path (the path never matters here)
        var raw = s.Rows("SELECT r.data FROM observations o JOIN raw_payload r ON r.id=o.raw_id WHERE o.entity_key=$k ORDER BY o.id DESC LIMIT 1", ("$k", key)).FirstOrDefault()?[0] as string;
        string? Field(string name)
        {
            try { return raw is null ? null : System.Text.Json.JsonDocument.Parse(raw).RootElement.TryGetProperty(name, out var v) ? v.ToString() : null; }
            catch (System.Text.Json.JsonException) { return null; }
        }
        var proto = part[0].ToUpperInvariant();
        var port = part[2] == "dyn" ? "a port Windows picks (49152 or higher)" : part[2];
        var rows = new List<SheetRow> { new("Listening on", Field("address") is { } a && Field("port") is { } p ? $"{proto} {a}:{p}" : $"{proto}, {(part[2] == "dyn" ? port : "port " + port)}") };
        rows.Add(new("Reaches", part[1] switch { "loopback" => "This PC only", "anyaddress" => "Any network this PC is on", _ => "One network address, not only this PC" }));
        if (Field("owner") is { Length: > 0 } owner) rows.Add(new("Program", Text(owner, 200)));
        return rows;
    }

    private static string Command(string? cmd) => string.IsNullOrWhiteSpace(cmd) ? "" : Display.Detail(Redact.CommandLine(cmd), CommandMax);

    private static string Text(string? s, int max) => Display.Detail(s, max);

    private static bool IsPath(string t) => t.Length > 3 && (t[1] == ':' && t[2] == '\\' || t.StartsWith(@"\\", StringComparison.Ordinal));

    internal static string Signature(string? status, string? signer)
    {
        var by = string.IsNullOrEmpty(signer) ? "" : ", " + Text(signer, 200);
        return status switch
        {
            null or "" => "Not recorded",
            nameof(SigStatus.Valid) => "Valid" + (by.Length > 0 ? " · signed by " + by[2..] : ""),
            nameof(SigStatus.Expired) => "Certificate expired" + by,
            nameof(SigStatus.Unsigned) => "Not signed",
            nameof(SigStatus.Invalid) => "Signature does not match the file or is not trusted" + by,
            nameof(SigStatus.Packaged) => "Part of an installed app package" + by,
            nameof(SigStatus.Unresolved) => "Could not be checked",
            _ => Text(status, 40),
        };
    }

    private static string Size(long b) => b < 1024 ? $"{b} bytes" : string.Create(CultureInfo.InvariantCulture, $"{(b < 1 << 20 ? $"{b / 1024.0:N1} KB" : b < 1 << 30 ? $"{b / 1048576.0:N1} MB" : $"{b / 1073741824.0:N1} GB")} ({b:N0} bytes)");

    private static string Cap(string s) => s.Length == 0 ? s : char.ToUpperInvariant(s[0]) + s[1..] + (s.EndsWith('.') ? "" : ".");

    /// <summary>The heaviest distinct reasons by their configured weight (a rule's chain counts too), in plain words. The weights are only read, never changed.</summary>
    private static List<string> Drivers(Incident i, Model m) =>
        [.. i.Factors.Select(f => (Text: Cap(m.Text(f)), W: m.Cfg.Risk.GetValueOrDefault(f)?.Weight ?? m.Rules.FirstOrDefault(r => r.Adds?.Id == f)?.Adds!.Weight ?? 0))
            .Where(x => x.W > 0).OrderByDescending(x => x.W).ThenBy(x => x.Text, StringComparer.Ordinal)
            .Select(x => x.Text).Distinct().Take(MaxDrivers)];

    private static readonly string[] AuditEvents = ["audit_log_cleared", "system_log_cleared"];

    /// <summary>Two to four concrete steps for the kind of evidence. No external links, no network lookups, nothing about other security products.</summary>
    private static List<string> Checks(Incident i, List<SheetItem> items)
    {
        var events = i.Members.Select(x => x.Label).Distinct().ToList();
        if (i.Members.Count > 0 && i.Members.All(x => x.Kind == "event"))
        {
            return events.Any(AuditEvents.Contains)
                ? ["Check who had administrator access to this computer at that time.", "Ask whether you or your IT person cleared the log on purpose.", "Read the Windows events from just before it was cleared, if you have a copy."]
                : events.Any(e => e.StartsWith("audit_policy", StringComparison.Ordinal))
                ? ["Check whether you or your IT person changed audit settings at that time.", "Run auditpol /get /category:* in an administrator command prompt to see what Windows records now.", "Check which programs or updates were installed around then."]
                : events.Any(e => e.StartsWith("launch_", StringComparison.Ordinal))
                ? ["Check which program started it and whether you ran it.", "Check where that program is stored and who made it.", "Look at what else starts from that folder."]
                : events.Any(Correlator.IdentityEvents.Contains)
                ? ["Check that you recognise the account and the time.", "If it came from another computer, check that you know where that computer is.", "If you do not recognise it, change that account's password."]
                : ["Check the time against what you were doing.", "Read the Windows events around that time."];
        }
        var keys = i.Members.Select(x => x.Key).ToList();
        var steps = new List<string>();
        if (i.Factors.Contains("network_path")) steps.Add("Check who controls the network share it runs from.");
        if (keys.Any(k => k.StartsWith("run:", StringComparison.Ordinal) || k.StartsWith("hijack:", StringComparison.Ordinal))) steps.Add("Open the Run key in Registry Editor and read what it launches.");
        else if (keys.Any(k => k.StartsWith("svc:", StringComparison.Ordinal))) steps.Add("Open the service in the Services app and read which file it starts.");
        else if (keys.Any(k => k.StartsWith("task:", StringComparison.Ordinal))) steps.Add("Open the task in Task Scheduler and read its trigger and the program it runs.");
        else if (keys.Any(k => k.StartsWith("startup:", StringComparison.Ordinal))) steps.Add("Open the Startup folder and check what the item points to.");
        if (keys.Any(k => k.StartsWith("listen:", StringComparison.Ordinal)))
        {
            steps.Add("Check that you expect this program to wait for connections.");
            steps.Add("Open Resource Monitor, then Network, to see it under Listening Ports.");
        }
        steps.Add("Check where the file came from and who made it.");
        if (items.Any(x => x.Rows.Any(r => r.Format == "hash"))) steps.Add("Compare its SHA-256 with the one the maker publishes.");
        if (items.Any(x => x.Rows.Any(r => r.Label == "Folder"))) steps.Add("Look at what else starts from that folder.");
        return [.. steps.Take(MaxChecks)];
    }
}
