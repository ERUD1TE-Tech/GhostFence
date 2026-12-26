using System.Diagnostics;
using GhostFence.Engine;

// ghostfence inventory|baseline|diff [--db PATH] [--all]
// Exit codes: 0 ok / nothing notable, 1 notable findings (diff), 2 usage or no baseline.
var cmd = args.FirstOrDefault() ?? "";
var all = args.Contains("--all");
var dbIx = Array.IndexOf(args, "--db");
var db = dbIx >= 0 && dbIx + 1 < args.Length ? args[dbIx + 1]
    : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "GhostFence", "ghostfence.db");

if (cmd is not ("inventory" or "baseline" or "diff" or "status" or "incidents" or "incident" or "propose" or "approve" or "undo" or "actions" or "ipc" or "trust" or "untrust" or "trusted" or "ack" or "diag" or "self" or "audit" or "logs" or "ports" or "settings" or "report" or "log"))
{
    Console.Error.WriteLine("usage: ghostfence log [--since 2h|30m|1d|\"2026-12-25 10:00\"] [--follow] [--db PATH] | report --days N [--out FOLDER] [--db PATH] [--full-detail --confirm TEXT] | report --verify FOLDER [--db PATH]|settings [set key=value...]|ports|inventory|baseline|diff|status|diag [--days N] [--ui-logs DIR]|incidents|incident <id>|propose <incident>|approve <action>|undo <action>|actions [incident]|trust <incident|key> [--note T] [--yes]|untrust <id>|trusted|ack <incident>|ipc <method> [key=value...] [--db PATH] [--pipe NAME] [--all]");
    return 2;
}

if (cmd == "ports") // ghostfence ports : current TCP listeners + UDP endpoints (read-only snapshot; bind address is not remote reachability)
{
    var read = new NativeListenerSource().Read();
    foreach (var l in read.Rows.OrderBy(l => l.Protocol).ThenBy(l => l.Port)) Console.WriteLine(Listeners.Describe(l));
    if (read.FailedTables > 0) Console.Error.WriteLine($"{read.FailedTables} of 4 listener tables could not be read; the list above is partial.");
    return 0;
}

// ghostfence log [--since T] [--follow]: the live findings log (docs/rnd/LIVE_LOG.md), read-only. The folder is Reports\live next to the database.
if (cmd == "log")
{
    var sinceArg = Array.IndexOf(args, "--since") is var si and >= 0 && si + 1 < args.Length ? args[si + 1] : null;
    var liveDir = LiveLog.Dir(Path.GetDirectoryName(Path.GetFullPath(db))!);
    if (!Directory.Exists(liveDir) && Array.IndexOf(args, "--db") < 0 && Directory.Exists(LiveLog.Dir(DataDir.Default(true)))) liveDir = LiveLog.Dir(DataDir.Default(true));   // the service keeps its own
    DateTime? since = null;
    if (sinceArg is not null)
    {
        var m = System.Text.RegularExpressions.Regex.Match(sinceArg, @"^(\d+)([mhd])$");
        if (m.Success) since = DateTime.Now - (m.Groups[2].Value switch { "m" => TimeSpan.FromMinutes(int.Parse(m.Groups[1].Value)), "h" => TimeSpan.FromHours(int.Parse(m.Groups[1].Value)), _ => TimeSpan.FromDays(int.Parse(m.Groups[1].Value)) });
        else if (DateTime.TryParse(sinceArg, System.Globalization.CultureInfo.CurrentCulture, System.Globalization.DateTimeStyles.None, out var t)) since = t;
        else { Console.Error.WriteLine("--since needs a time like 2h, 30m, 1d or \"2026-12-25 10:00\"."); return 2; }
    }
    if (!Directory.Exists(liveDir)) { Console.Error.WriteLine($"No live log at {liveDir}. Use --db PATH (the service keeps its own, and reading it needs an Administrator)."); return 2; }
    try
    {
        if (!args.Contains("--follow")) { foreach (var l in LiveLog.Since(liveDir, since ?? DateTime.Today)) Console.WriteLine(l); return 0; }
        using var stop = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Cancel(); };
        LiveLog.Follow(liveDir, since, Console.WriteLine, stop.Token);
        return 0;
    }
    catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Console.Error.WriteLine("Could not read the live log: " + e.Message); return 2; }
}

if (cmd == "ipc") // reference client for the running monitor's read-only local API
{
    var ipcPipeIx = Array.IndexOf(args, "--pipe");
    var ipcPipe = ipcPipeIx >= 0 && ipcPipeIx + 1 < args.Length ? args[ipcPipeIx + 1] : "ghostfence";
    var ipcMethod = args.Skip(1).FirstOrDefault(a => !a.StartsWith("--") && a != ipcPipe);
    if (ipcMethod is null) { Console.Error.WriteLine("usage: ghostfence ipc <method> [key=value...]   e.g. incidents.list all=true"); return 2; }
    var ipcParams = args.Skip(2).Where(a => !a.StartsWith("--") && a.Contains('=')).Select(a => a.Split('=', 2))
        .ToDictionary(p => p[0], p => p[1] is "true" or "false" ? (object)(p[1] == "true") : long.TryParse(p[1], out var num) ? num : p[1]);
    using var ipcClient = new System.IO.Pipes.NamedPipeClientStream(".", ipcPipe, System.IO.Pipes.PipeDirection.InOut);
    try { ipcClient.Connect(3000); }
    catch (Exception e) when (e is TimeoutException or UnauthorizedAccessException or IOException)
    {
        Console.Error.WriteLine($"Could not reach the monitor on pipe '{ipcPipe}' ({e.GetType().Name}). Is it running, and are you allowed to connect (service mode needs an Administrator)?");
        return 3;
    }
    var ipcUtf8 = new System.Text.UTF8Encoding(false);
    using var ipcWriter = new StreamWriter(ipcClient, ipcUtf8, 4096, leaveOpen: true) { AutoFlush = true, NewLine = "\n" };
    using var ipcReader = new StreamReader(ipcClient, ipcUtf8, false, 4096, leaveOpen: true);
    ipcWriter.WriteLine(System.Text.Json.JsonSerializer.Serialize(new { v = IpcApi.Version, id = 1, method = ipcMethod, @params = ipcParams }));
    var ipcReply = ipcReader.ReadLine();
    Console.WriteLine(ipcReply ?? "(no reply)");
    return ipcReply is not null && ipcReply.Contains("\"ok\":true") ? 0 : 1;
}

var sub0 = args.Skip(1).FirstOrDefault(a => !a.StartsWith("--") && a != db);
var writes = cmd switch
{
    "audit" or "logs" => sub0 is "on" or "off",
    "self" or "settings" => sub0 == "set",
    "trust" => args.Contains("--yes"),
    "untrust" or "ack" or "baseline" or "propose" or "approve" or "undo" => true,
    _ => false,
};
if (writes && CliWriteGuard.Refusal(db, args.Contains(CliWriteGuard.OfflineFlag), CliWriteGuard.HostRunning) is { } refused)
{ Console.Error.WriteLine(refused); return 2; }

// ghostfence report: the findings report (SUMMARY.md, findings.jsonl, manifest.json, and a zip) for the last N days. Read-only on the database; local files only.
if (cmd == "report")
{
    string? Arg(string n) { var i = Array.IndexOf(args, n); return i >= 0 && i + 1 < args.Length ? args[i + 1] : null; }
    if (!File.Exists(db)) { Console.Error.WriteLine($"No database at {db}. Use --db PATH (the service keeps its own, and reading it needs an Administrator)."); return 2; }
    try
    {
        using var ro = new Store(db, readOnly: true);
        if (Arg("--verify") is { } vdir)
        {
            // The live log sits in Reports\live: inside the folder given (the Reports folder itself) or beside it (a report folder).
            var liveV = Path.Combine(vdir, "live") is var inside && Directory.Exists(inside) ? inside : Path.Combine(Path.GetDirectoryName(Path.GetFullPath(vdir)) ?? "", "live");
            var hasManifest = File.Exists(Path.Combine(vdir, "manifest.json"));
            string? msha = null;
            var bad = hasManifest || !Directory.Exists(liveV) ? ReportFolder.Verify(vdir, out msha) : new List<string>();
            foreach (var b in bad) Console.WriteLine("  PROBLEM: " + b);
            if (msha is not null) Console.WriteLine(ReportFolder.InLedger(ro, msha) ? "Manifest hash is recorded in the ledger." : "Manifest hash is NOT in this database's ledger (reports made by the command line are not recorded there).");
            if (hasManifest || !Directory.Exists(liveV)) Console.WriteLine(bad.Count == 0 ? "Files match the manifest." : "Files do NOT match the manifest.");
            if (Directory.Exists(liveV) && LiveLog.Files(liveV, "jsonl").Count > 0)
            {
                var liveBad = LiveLog.Verify(liveV);
                foreach (var b in liveBad) Console.WriteLine("  PROBLEM: " + b);
                Console.WriteLine(liveBad.Count == 0 ? "Live log: every line follows the one before it (a hash chain: it shows edits and removals, it does not prove who wrote it; the newest line is only checked once another follows)." : "Live log: the chain is BROKEN.");
                bad.AddRange(liveBad);
            }
            return bad.Count == 0 ? 0 : 1;
        }
        var rDays = Arg("--days") is { } ds ? (int.TryParse(ds, out var dn0) && dn0 is >= 1 and <= 365 ? dn0 : 0) : 7;
        if (rDays == 0) { Console.Error.WriteLine("--days needs a whole number from 1 to 365."); return 2; }
        var full = args.Contains("--full-detail");
        if (full)
        {
            Console.Error.WriteLine("WARNING: full detail includes personal data: account names, the computer name, file paths and network addresses. Only share it with someone you trust.");
            var said = Arg("--confirm") ?? (Console.IsInputRedirected ? null : PromptLine($"Type \"{FindingsReport.FullDetailPhrase}\" to continue: "));
            if (!string.Equals(said?.Trim(), FindingsReport.FullDetailPhrase, StringComparison.OrdinalIgnoreCase)) { Console.Error.WriteLine("Not confirmed. Nothing was written."); return 2; }
        }
        var outDir = Path.GetFullPath(Arg("--out") ?? $"GhostFence-report-{DateTime.Now:yyyyMMdd-HHmmss}");
        var res = FindingsReport.Build(ro, DateTime.UtcNow, new ReportOptions(rDays, full));
        ReportFolder.Write(outDir, res, zip: true);
        Console.WriteLine($"Wrote {FindingsReport.FileNames.Length} files and {FindingsReport.ZipName} to {outDir}{(res.Truncated ? " (some detail was cut to keep it small; see the truncation section)" : "")}.");
        foreach (var e in ReportFolder.Describe(res.Files)) Console.WriteLine($"  {e.Name,-15} {e.Bytes,10:N0} bytes  sha256 {e.Sha256}");
        return 0;
    }
    catch (Exception e) when (e is Microsoft.Data.Sqlite.SqliteException or IOException or UnauthorizedAccessException or InvalidOperationException)
    { Console.Error.WriteLine("Could not make the report: " + e.Message); return 2; }
    static string? PromptLine(string p) { Console.Error.Write(p); return Console.ReadLine(); }
}

Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(db))!);
using var store = new Store(db);

if (cmd == "diag") // the weekly review: how the monitor ran, what it alerted, where it is noisy or blind, what failed
{
    var dayIx = Array.IndexOf(args, "--days");
    var days = dayIx >= 0 && dayIx + 1 < args.Length && int.TryParse(args[dayIx + 1], out var dn) && dn > 0 ? dn : 7;
    var uiIx = Array.IndexOf(args, "--ui-logs");
    var uiDir = uiIx >= 0 && uiIx + 1 < args.Length ? args[uiIx + 1]
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "GhostFence");   // where the UI processes log
    Console.Write(Diag.Report(store, DateTime.UtcNow, days));
    Console.Write(Diag.UiSection(uiDir, DateTime.UtcNow.AddDays(-days)));
    return 0;
}

if (cmd == "self") // ghostfence self set --dir <install folder> | show : the installer records GhostFence's own files so an update does not alert about itself
{
    var sub = args.Skip(1).FirstOrDefault() ?? "";
    var dirIx = Array.IndexOf(args, "--dir");
    try
    {
        if (sub == "set" && dirIx >= 0 && dirIx + 1 < args.Length)
        { Console.WriteLine($"Recorded {SelfFiles.Set(store, args[dirIx + 1], DateTime.UtcNow)} GhostFence file(s) as itself."); return 0; }
        if (sub == "check" && dirIx >= 0 && dirIx + 1 < args.Length)   // read-only: is each file in a place only administrators can change?
        { foreach (var n in SelfFiles.Names) { var f = Path.Combine(args[dirIx + 1], n); if (File.Exists(f)) Console.WriteLine($"  {(GhostFence.Safety.PathTrust.IsAdminOnly(f, out var why) ? "admin-only" : "NOT admin-only: " + why)}  {f}"); } return 0; }
        if (sub == "show") { foreach (var r in SelfFiles.Load(store)) Console.WriteLine($"  {r.Value[..12]}  {r.Key}"); return 0; }
    }
    catch (InvalidOperationException e) { Console.Error.WriteLine(e.Message); return 2; }
    Console.Error.WriteLine("usage: ghostfence self set --dir <folder> [--db PATH] | self show");
    return 2;
}

if (cmd == "audit") // ghostfence audit [status|on|off] : Windows' record of every program start, with its command line (needs an administrator)
{
    var sub = args.Skip(1).FirstOrDefault(a => !a.StartsWith("--") && a != db) ?? "status";
    try
    {
        if (sub == "on") Console.WriteLine(ProcessAudit.Enable(store, DateTime.UtcNow) is { Count: > 0 } c ? "Turned on: " + string.Join(", ", c) : "Already on. Nothing changed.");
        else if (sub == "off") Console.WriteLine(ProcessAudit.Disable(store, DateTime.UtcNow) is { Count: > 0 } r ? "Turned off: " + string.Join(", ", r) : "GhostFence had not turned anything on. Nothing changed.");
        else if (sub != "status") { Console.Error.WriteLine("usage: ghostfence audit [status|on|off]"); return 2; }
        var st = ProcessAudit.Read();
        Console.WriteLine($"Process-start auditing: {(st.Audit ? "on" : "off")}; command lines: {(st.CommandLine ? "on" : "off")}");
        return 0;
    }
    catch (Exception e) when (e is InvalidOperationException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
    { Console.Error.WriteLine(e.Message); return 2; }
}

if (cmd == "logs") // ghostfence logs [status|on|off] : make sure the Windows logs GhostFence reads are recording (needs an administrator)
{
    var sub = args.Skip(1).FirstOrDefault(a => !a.StartsWith("--") && a != db) ?? "status";
    try
    {
        if (sub == "on") Console.WriteLine(WinLog.Enable(store, DateTime.UtcNow) is { Count: > 0 } c ? "Changed: " + string.Join(", ", c) : "Already set. Nothing changed.");
        else if (sub == "off") Console.WriteLine(WinLog.Disable(store, DateTime.UtcNow) is { Count: > 0 } r ? "Put back: " + string.Join(", ", r) : "GhostFence had not changed anything. Nothing changed.");
        else if (sub != "status") { Console.Error.WriteLine("usage: ghostfence logs [status|on|off]"); return 2; }
        foreach (var g in WinLog.Catalogue.GroupBy(e => e.Channel).OrderBy(g => g.Key))
            Console.WriteLine($"{WinLog.State(g.Key),-10} {g.Key} ({g.Count()} events)");
        return 0;
    }
    catch (Exception e) when (e is InvalidOperationException or UnauthorizedAccessException or System.Diagnostics.Eventing.Reader.EventLogException)
    { Console.Error.WriteLine(e.Message); return 2; }
}

if (cmd == "settings") // ghostfence settings | settings set key=value... (alert_level, feature.*, snooze_until, quiet_hours, digest; "" clears; expected:key=old is a compare-and-swap)
{
    if (sub0 == "set")
    {
        var pairs = args.Skip(2).Where(a => !a.StartsWith("--") && a != db && a.Contains('=')).Select(a => a.Split('=', 2)).ToList();
        if (pairs.Count == 0) { Console.Error.WriteLine("usage: ghostfence settings set key=value... [expected:key=old]"); return 2; }
        try
        {
            var changed = Settings.Set(store, new SettingsRequest(
                pairs.Where(p => !p[0].StartsWith("expected:")).ToDictionary(p => p[0], p => p[1]),
                pairs.Where(p => p[0].StartsWith("expected:")).ToDictionary(p => p[0][9..], p => p[1])), DateTime.UtcNow);
            Console.WriteLine(changed.Count > 0 ? "Changed: " + string.Join(", ", changed) : "Nothing changed.");
        }
        catch (DecisionError e) { Console.Error.WriteLine(e.Message); return 2; }
    }
    Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(Settings.Get(store, DateTime.UtcNow), new System.Text.Json.JsonSerializerOptions { WriteIndented = true, PropertyNamingPolicy = System.Text.Json.JsonNamingPolicy.SnakeCaseLower }));
    return 0;
}

if (cmd == "incidents") // the alert unit: grouped, scored, explained
{
    var list = Incidents.List(store, all);
    if (list.Count == 0) Console.WriteLine("No incidents. Nothing notable found.");
    foreach (var i in list)
        Console.WriteLine($"  {i.Id}  {i.Severity,-8} risk {i.Risk,5:0.#}  conf {i.Confidence:0.00}  {i.Status,-8} {i.Title}  ({i.Members.Count} item(s), since {i.FirstSeen})");
    return 0;
}
var arg = args.Skip(1).FirstOrDefault(a => !a.StartsWith("--") && a != db);
if (cmd == "incident")
{
    if (arg is null || Incidents.Get(store, arg) is not { } inc) { Console.Error.WriteLine("No such incident. Run `ghostfence incidents`."); return 2; }
    Console.Write(Narrative.Render(inc));
    return 0;
}

// Trust / acknowledge: a person's decision. Manual refreshes never consume a pending monitor alert.
if (cmd is "trust" or "untrust" or "trusted" or "ack")
{
    var noteIx = Array.IndexOf(args, "--note");
    var note = noteIx >= 0 && noteIx + 1 < args.Length ? args[noteIx + 1] : "";
    string? Opt(string name) { var i = Array.IndexOf(args, name); return i >= 0 && i + 1 < args.Length ? args[i + 1] : null; }
    var days = Opt("--days"); var outFile = Opt("--out"); var reason = Opt("--reason") ?? "";
    var target = args.Skip(1).FirstOrDefault(a => !a.StartsWith("--") && a != db && a != note && a != days && a != outFile && a != reason);
    var now = DateTime.UtcNow;
    DateTime? expires = null;
    if (cmd == "trust" && days is not null)
    {
        if (!int.TryParse(days, out var nDays) || nDays < 1) { Console.Error.WriteLine("--days needs a whole number of days, 1 or more."); return 2; }
        expires = now.AddDays(nDays);
    }
    if (cmd == "trust" && target == "export")
    {
        var json = Trust.Export(store);
        if (outFile is null) Console.WriteLine(json); else { File.WriteAllText(Path.GetFullPath(outFile), json); Console.WriteLine($"Wrote trust export to {Path.GetFullPath(outFile)}."); }
        return 0;
    }
    try
    {
        switch (cmd)
        {
            case "trusted":
                var rows = Trust.List(store, true).Where(t => all || t.Status(now) == "active").ToList();
                if (rows.Count == 0) Console.WriteLine("No trust decisions.");
                foreach (var t in rows)
                    Console.WriteLine($"  trust {t.Id}  {t.Status(now),-7} created {t.CreatedAt[..10]}"
                        + (t.ExpiresAt is null ? "" : $"  expires {t.ExpiresAt[..10]}")
                        + (t.RevokedAt is null ? "" : $"  revoked {t.RevokedAt[..10]}{(t.RevokedReason is { Length: > 0 } rr ? " (" + rr + ")" : "")}")
                        + $"  {t.Summary}{(t.Note.Length > 0 ? "  note: " + t.Note : "")}");
                if (!all) Console.WriteLine("Showing active only. Add --all for expired and revoked.");
                return 0;
            case "ack":
                if (target is null) { Console.Error.WriteLine("usage: ghostfence ack <incident id>"); return 2; }
                if (!Incidents.Acknowledge(store, target, now)) { Console.Error.WriteLine("No open incident with that id."); return 2; }
                Console.WriteLine("Acknowledged. It stays hidden unless its severity escalates.");
                return 0;
            case "untrust":
                if (!long.TryParse(target, out var tid) || Trust.Revoke(store, tid, now, null, reason) is null) { Console.Error.WriteLine("usage: ghostfence untrust <trust id> [--reason \"...\"] (see `ghostfence trusted`)"); return 2; }
                Incidents.Refresh(store, now, consumeAlerts: false);
                Console.WriteLine($"Trust {tid} revoked. The item is back in review.");
                return 0;
            default:
                if (target is null) { Console.Error.WriteLine("usage: ghostfence trust <incident id | finding key> [--note \"...\"] [--yes]"); return 2; }
                var preview = Trust.Preview(store, target);
                foreach (var p in preview) Console.WriteLine($"  {p.Category,-12} {p.Summary}");
                if (!args.Contains("--yes"))
                {
                    Console.WriteLine("Nothing has been changed. Trust binds to these exact files/settings (path, hash, command line); any change resurfaces them. To record: add --yes");
                    return 0;
                }
                var made = Trust.Add(store, target, note, now, expires);
                Incidents.Refresh(store, now, consumeAlerts: false);
                Console.WriteLine($"Recorded {made.Count} trust decision(s). Undo with `ghostfence untrust <id>`.");
                return 0;
        }
    }
    catch (Exception e) when (e is KeyNotFoundException or InvalidOperationException) { Console.Error.WriteLine(e.Message); return 2; }
}

// Response: GhostFence proposes, a person approves. Nothing here runs from the always-on service.
var responder = new Responder(store, Path.Combine(Path.GetDirectoryName(Path.GetFullPath(db))!, "quarantine"));
if (cmd is "approve" or "undo")   // an action a crash left in flight is settled against the real state first, here, in the context that ran it
    foreach (var settled in responder.Reconcile(DateTime.UtcNow)) Console.WriteLine($"  settled earlier action {settled.Id}: {settled.Status}");
void Show(ResponseAction a) => Console.WriteLine($"  action {a.Id}  {a.Status,-9} {a.Preview}{(a.Detail.Length > 0 ? "\n             " + a.Detail : "")}");
switch (cmd)
{
    case "propose":
        if (arg is null || Incidents.Get(store, arg) is not { } target) { Console.Error.WriteLine("No such incident. Run `ghostfence incidents`."); return 2; }
        var made = responder.Propose(target, DateTime.UtcNow);
        if (made.Count == 0) Console.WriteLine("No safe, reversible action is available (GhostFence only offers to disable Run-key entries and Startup-folder items).");
        foreach (var a in made) Show(a);
        if (made.Count > 0) Console.WriteLine("Nothing has been changed. To apply one: ghostfence approve <action>");
        return 0;
    case "approve" or "undo":
        if (!long.TryParse(arg, out var aid)) { Console.Error.WriteLine($"usage: ghostfence {cmd} <action id>"); return 2; }
        try
        {
            var done = cmd == "approve" ? responder.Approve(aid, DateTime.UtcNow) : responder.Undo(aid, DateTime.UtcNow);
            Show(done);
            return done.Status is "applied" or "undone" ? 0 : 1;
        }
        catch (KeyNotFoundException e) { Console.Error.WriteLine(e.Message); return 2; }
    case "actions":
        var rows = Responder.List(store, arg);
        if (rows.Count == 0) Console.WriteLine("No actions.");
        foreach (var a in rows) Show(a);
        return 0;
}

if (cmd == "status") // what the monitor knows: open findings, sensor/watcher health, ledger integrity
{
    var open = Findings.Open(store);
    var notable = open.Count(f => f.Notable);
    Console.WriteLine(notable == 0 ? "Nothing notable open." : $"{notable} notable open finding(s):");
    if (open.Count > notable && !all) Console.WriteLine($"  ({open.Count - notable} lower-signal item(s) in the review queue; --all to show)");
    foreach (var f in open.Where(f => all || f.Notable)) Console.WriteLine($"  {f.Class,-16} {f.Category,-13} {f.Target}  [{f.Reasons}]  since {f.Since}");
    var inc = Incidents.List(store);
    Console.WriteLine(inc.Count == 0 ? "No open incidents." : $"{inc.Count} open incident(s) (ghostfence incidents):");
    foreach (var i in inc) Console.WriteLine($"  {i.Id}  {i.Severity,-8} risk {i.Risk:0}  {i.Title}");
    foreach (var h in Findings.HealthRows(store))
        Console.WriteLine($"  health {h.Name,-62} {h.Status,-12} {h.Detail}");
    Console.WriteLine("Ledger: " + (Ledger.Verify(store) is { } bad ? $"BROKEN at seq {bad}" : "intact"));
    return 0;
}
var fi = new FileInspector(store);
var sw = Stopwatch.StartNew();
var scan = Inventory.Run([new ProcessSensor(fi), new ServiceSensor(fi), new TaskSensor(fi), new AutorunSensor(fi), new ListenerSensor(fi, new NativeListenerSource())]);
var scanMs = sw.ElapsedMilliseconds;

void Health()
{
    foreach (var s in scan.Sensors)
        Console.WriteLine($"  sensor {s.Name,-8} {s.Collected,5} items" +
            (s.Report.Complete ? "" : $"  PARTIAL (hidden {s.Report.Hidden}, uninspected {s.Report.Uninspected}{(s.Report.Error is null ? "" : ", " + s.Report.Error)})"));
    Console.WriteLine($"  scan {scanMs} ms, {fi.Computed} files hashed/verified (rest from cache)");
}

switch (cmd)
{
    case "inventory":
        var exes = scan.Observations.Where(o => o.Category == Category.Executable).ToList();
        var procs = scan.Observations.Where(o => o.Category == Category.Process).ToDictionary(o => o.EntityKey);
        Console.WriteLine($"{procs.Count} processes, {exes.Count} distinct executables, " +
            $"{scan.Observations.Count(o => o.Category == Category.Service)} services, " +
            $"{scan.Observations.Count(o => o.Category == Category.ScheduledTask)} tasks, " +
            $"{scan.Observations.Count(o => o.Category is Category.Autorun or Category.Startup)} autoruns/startup");
        foreach (var o in exes.Where(o => all || o.SignatureStatus != "Valid" || PathRules.IsUserWritable(o.ExecutablePath))
                              .OrderBy(o => o.SignatureStatus).ThenBy(o => o.ExecutablePath))
        {
            var launchers = procs.Values.Where(p => p.ExecutablePath == o.ExecutablePath)
                .Select(p => p.ParentKey is not null && procs.TryGetValue(p.ParentKey, out var par) ? Path.GetFileName(par.ExecutablePath) : "?")
                .Distinct();
            Console.WriteLine($"  {o.SignatureStatus,-10} {o.Signer ?? "-",-24} {o.ExecutablePath}  <- {string.Join(',', launchers)}");
        }
        if (!all) Console.WriteLine("  (showing only unsigned/invalid/user-writable; --all for everything)");
        Health();
        return 0;

    case "baseline":
        var n = Baseline.Take(store, scan);
        Console.WriteLine($"Baseline recorded: {n} entities (seen now, not proven good). Ledger: " +
            (Ledger.Verify(store) is null ? "intact" : "BROKEN"));
        Health();
        return 0;

    default: // diff
        if (!Baseline.Exists(store)) { Console.Error.WriteLine("No baseline yet: run `ghostfence baseline` first."); return 2; }
        var findings = Baseline.Diff(store, ListenerSeed.ForDiff(store, scan));   // a read-only look: listeners are not judged until the monitor has seeded them
        var notable = findings.Where(f => f.Notable).ToList();
        if (notable.Count == 0) Console.WriteLine("Nothing notable found.");
        foreach (var f in findings.Where(f => all || f.Notable))
            Console.WriteLine($"  {(f.Notable ? "!" : " ")} {f.Class,-16} {f.Category,-13} {f.Current?.ExecutablePath ?? f.Key}  [{string.Join(", ", f.Reasons)}]");
        var quiet = findings.Count - notable.Count;
        if (quiet > 0 && !all) Console.WriteLine($"  ({quiet} lower-signal change(s) hidden; --all to show)");
        if (Ledger.Verify(store) is { } bad) Console.WriteLine($"  LEDGER INTEGRITY FAILURE at seq {bad}");
        Health();
        return notable.Count > 0 ? 1 : 0;
}
