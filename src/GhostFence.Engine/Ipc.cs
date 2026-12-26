using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace GhostFence.Engine;

internal sealed class IpcError(string code, string message) : Exception(message)
{
    public string Code { get; } = code;
}

/// <summary>
/// Local, read-only API. One JSON object per line in, one per line out:
/// {"v":1,"id":any,"method":"incidents.list","params":{...}} -> {"v":1,"id":any,"ok":true,"result":...}
/// or {"ok":false,"error":{"code":"...","message":"..."}}. No method changes anything; approving or undoing
/// a response stays in the CLI until a UI has an authenticated, confirmed approval flow of its own.
/// </summary>
public static class IpcApi
{
    public const int Version = 1, MaxList = 200, MaxRequestChars = 64 * 1024, MaxWaitMs = 30_000, PollMs = 1000;

    public static string Handle(Store s, string line, CancellationToken ct = default, ReportExporter? export = null)
    {
        JsonElement? id = null;
        try
        {
            using var doc = JsonDocument.Parse(line);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return Error(null, "bad_request", "A request must be a JSON object.");
            if (root.TryGetProperty("id", out var idEl)) id = idEl.Clone();
            if (!root.TryGetProperty("v", out var v) || !v.TryGetInt32(out var ver) || ver != Version)
                return Error(id, "unsupported_version", $"Only protocol version {Version} is supported.");
            if (!root.TryGetProperty("method", out var m) || m.ValueKind != JsonValueKind.String)
                return Error(id, "bad_request", "'method' is required.");
            var p = root.TryGetProperty("params", out var pe) && pe.ValueKind == JsonValueKind.Object ? pe : default;
            return JsonSerializer.Serialize(new { v = Version, id, ok = true, result = Dispatch(s, m.GetString()!, p, ct, export) }, Json.Opts);
        }
        catch (JsonException) { return Error(id, "bad_request", "Invalid JSON."); }
        catch (IpcError e) { return Error(id, e.Code, e.Message); }
        catch (Microsoft.Data.Sqlite.SqliteException) { return Error(id, "internal", "The local database could not be read."); }
    }

    public static string Error(JsonElement? id, string code, string message, string? reason = null) =>
        JsonSerializer.Serialize(new { v = Version, id, ok = false, error = reason is null ? (object)new { code, message } : new { code, message, reason } }, Json.Opts);

    /// <summary>
    /// What a UI needs in one cheap call. `revision` moves only when something a person could see changed, so a client
    /// refetches on a new revision instead of polling lists. Coverage is one row per expected sensor, "unknown" if it never reported.
    /// </summary>
    private static object Status(Store s)
    {
        var now = DateTime.UtcNow;
        var open = Findings.Open(s);
        return new
        {
            protocol = Version, schema = s.SchemaVersion, revision = s.Revision,
            alert_seq = (long)s.Scalar("SELECT value FROM meta WHERE key='alert_seq'")!,
            now = Store.Iso(now),
            monitor = Findings.Monitor(s, now),
            open_incidents = Incidents.List(s).Count,
            notable_findings = open.Count(f => f.Notable),
            review_items = open.Count,
            coverage = Findings.Coverage(s, now),
            gaps = Findings.Gaps(s, now),
            diag = Diag.Recent(s, now),
            health = Findings.HealthRows(s),
        };
    }

    /// <summary>The card a list or a notification needs; the evidence word is the confidence heuristic, not a probability.</summary>
    private static object Card(Incident i) => new
    {
        i.Id, i.Severity, i.Risk, i.Confidence, Evidence = Model.Default.Evidence(i.Confidence), Why = Narrative.Why(i), i.Title, i.Status,
        i.FirstSeen, i.LastSeen, Members = i.Members.Count, i.AlertSeq, i.AlertedAt, i.PartialCoverage,
    };

    /// <summary>Long poll: returns at once if the revision already differs from `since`, else when it moves or the timeout passes.</summary>
    private static object Wait(Store s, JsonElement p, CancellationToken ct)
    {
        var since = Number(p, "since") ?? throw new IpcError("bad_request", "'since' (a revision) is required.");
        var end = Environment.TickCount64 + Math.Clamp(Number(p, "timeout_ms") ?? MaxWaitMs, 0, MaxWaitMs);
        var rev = s.Revision;
        // ponytail: polls the database revision once a second from a pool thread (at most MaxClients of them). Add an in-process
        // wake-up from the Host loop if one second of latency ever matters.
        long left;
        while (rev == since && (left = end - Environment.TickCount64) > 0 && !ct.IsCancellationRequested)
        {
            ct.WaitHandle.WaitOne((int)Math.Min(PollMs, left));
            rev = s.Revision;
        }
        return new { revision = rev, changed = rev != since };
    }

    /// <summary>The audit ledger, newest first; page back by passing the last `seq` as `before_seq`.</summary>
    private static object RecordList(Store s, JsonElement p)
    {
        var rows = Ledger.Tail(s, Number(p, "before_seq"), MaxList + 1);
        return new { items = rows.Take(MaxList), truncated = rows.Count > MaxList };
    }

    /// <summary>
    /// Recorded events too weak to be an alert on their own, grouped so the same thing happening fifty times is one row with a count. A group is "usual"
    /// when it happens often or has been going on for days (this PC's normal background), "new" otherwise. Nothing is dropped: every event stays in the
    /// database, and a group's example detail is the newest event.
    /// </summary>
    private static object SeenList(Store s, JsonElement p)
    {
        var m = Model.Default;
        var rows = s.Rows("SELECT id,ts,action,user,command_line,exe_path,parent_key,source,raw_id FROM observations WHERE category='Event' ORDER BY id DESC LIMIT 3000");
        var groups = rows.Where(r => (m.Cfg.Risk.GetValueOrDefault((string)r[2]!)?.Weight ?? 0) * 100 < m.Cfg.MinIncidentRisk)
            .GroupBy(r => $"{r[2]}|{r[3]}|{r[5] ?? r[4]}|{r[6]}")
            .Select(g =>
            {
                var newest = g.First();   // rows are newest first
                var label = (string)newest[2]!;
                var (first, last) = ((string)g.Last()[1]!, (string)newest[1]!);
                var (exePath, parentPath) = (newest[5] as string, newest[6] as string is { Length: > 0 } pr ? pr : null);
                var (exe, parent) = (exePath is null ? null : Path.GetFileName(exePath), parentPath is null ? null : Path.GetFileName(parentPath));
                var isLaunch = label.StartsWith("launch_", StringComparison.Ordinal);
                // A routine start is named for what happened, not for the technique that made it worth a note ("started like a downloader" would alarm).
                var title = isLaunch && exe is not null ? (parent is not null ? $"{exe} was started by {parent}" : $"{exe} was started") : m.Cfg.EventTitles?.GetValueOrDefault(label) ?? PlainTitle(label);
                var what = isLaunch ? label switch { "launch_from_user_writable_path" => "Runs from a folder in your user profile", "launch_encoded_command" => "Started with an encoded command", _ => "Started with a script-style command" }
                    : newest[4] as string ?? "";
                var days = (DateTime.Parse(last, null, System.Globalization.DateTimeStyles.RoundtripKind) - DateTime.Parse(first, null, System.Globalization.DateTimeStyles.RoundtripKind)).TotalDays;
                var (extra, builtIn) = isLaunch ? (null, false) : EventFacts(s, newest);
                return new { title, label, what, detail = newest[4] as string, program = exePath, started_by = parentPath, user = AccountName(newest[3] as string),
                    meaning = m.Cfg.EventMeanings?.GetValueOrDefault(label) ?? PlainMeaning(label, builtIn), extra, count = g.Count(), first_ts = first, last_ts = last, usual = g.Count() >= 25 || days >= 3 };
            })            .OrderByDescending(x => x.last_ts).Take(MaxList).ToList();
        return new { items = groups, truncated = false, next_before = 0L };
    }

    private static string PlainTitle(string label) => label switch
    {
        "task_updated" => "A scheduled task was changed", "task_created" or "task_registered" => "A scheduled task was added", "task_deleted" => "A scheduled task was removed",
        "service_installed" => "A Windows service was installed", "service_start_type_changed" => "A Windows service's start setting was changed",
        _ => label,
    };

    private static string? PlainMeaning(string label, bool builtIn) => label switch
    {
        "task_updated" or "task_created" or "task_registered" or "task_deleted" => builtIn
            ? "This is one of Windows' own maintenance tasks. Windows re-registers these itself, so it is normally routine."
            : "A task that Windows runs on a schedule or at sign-in was changed. If you did not install or update software around this time, check the task's command below.",
        "service_installed" or "service_start_type_changed" => "Programs install services as part of setup or updates. If you did not install or update anything around this time, check the service's file below.",
        _ => null,
    };

    /// <summary>S-1-5-18 and friends as a name a person recognises; an unknown account stays as it was recorded.</summary>
    internal static string? AccountName(string? user)
    {
        if (user is null || !user.StartsWith("S-1-", StringComparison.Ordinal)) return user;
        try { return new System.Security.Principal.SecurityIdentifier(user).Translate(typeof(System.Security.Principal.NTAccount)).Value; }
        catch (Exception e) when (e is System.Security.Principal.IdentityNotMappedException or ArgumentException or InvalidOperationException)
        { return user switch { "S-1-5-18" => "SYSTEM", "S-1-5-19" => "LOCAL SERVICE", "S-1-5-20" => "NETWORK SERVICE", _ => user }; }
    }

    /// <summary>Extra lines for the Details window, read from the original Windows event: where it was logged, the task's command and who it runs as, the service file.</summary>
    private static (string? Extra, bool BuiltIn) EventFacts(Store s, object?[] row)
    {
        var lines = new List<string> { $"Logged in: {row[7]}" };
        var builtIn = false;
        if (row[8] is long rawId && s.Scalar("SELECT data FROM raw_payload WHERE id=$i", null, ("$i", rawId)) is string xml)
        {
            try
            {
                var doc = System.Xml.Linq.XDocument.Parse(xml);
                string? V(string name) => doc.Descendants().FirstOrDefault(e => e.Name.LocalName == name)?.Value;
                var task = V("TaskName") ?? (row[4] as string);
                builtIn = task?.StartsWith(@"\Microsoft\Windows\", StringComparison.OrdinalIgnoreCase) == true;
                if (V("Command") is { Length: > 0 } cmd) lines.Add("Task runs: " + (V("Arguments") is { Length: > 0 } a ? cmd + " " + a : cmd));
                if (V("UserId") is { Length: > 0 } who) lines.Add("Task runs as: " + AccountName(who));
                else if (V("SubjectUserName") is { Length: > 0 } subj) lines.Add("Changed by: " + subj);
                if (V("Author") is { Length: > 0 } author && !author.StartsWith("$(")) lines.Add("Task author: " + author);
                if (V("ServiceName") is { Length: > 0 } svc) lines.Add("Service: " + svc);
                if (V("ImagePath") is { Length: > 0 } img) lines.Add("Service file: " + img);
                if (V("ServiceType") is { Length: > 0 } || V("StartType") is { Length: > 0 }) lines.Add("Start setting: " + V("StartType"));
            }
            catch (System.Xml.XmlException) { /* a damaged record: show what we have */ }
        }
        // The task log names the task but not what it runs; the task's own definition file has the command.
        if (row[4] is string name && name.StartsWith('\\') && !lines.Any(l => l.StartsWith("Task runs:", StringComparison.Ordinal)))
        {
            try
            {
                var file = Path.GetFullPath(Path.Combine(Environment.SystemDirectory, "Tasks", name.TrimStart('\\')));
                if (file.StartsWith(Path.Combine(Environment.SystemDirectory, "Tasks") + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) && File.Exists(file))
                {
                    var def = System.Xml.Linq.XDocument.Load(file);
                    string? V(string n) => def.Descendants().FirstOrDefault(e => e.Name.LocalName == n)?.Value;
                    if (V("Command") is { Length: > 0 } cmd) lines.Add("Task runs: " + (V("Arguments") is { Length: > 0 } a ? cmd + " " + a : cmd));
                    if (V("UserId") is { Length: > 0 } who) lines.Add("Task runs as: " + AccountName(who));
                    if (V("Author") is { Length: > 0 } author && !author.StartsWith("$(")) lines.Add("Task author: " + author);
                }
            }
            catch (Exception e) when (e is IOException or System.Xml.XmlException or UnauthorizedAccessException) { /* the definition is not readable: show what we have */ }
        }
        if (builtIn) lines.Add("Type: built-in Windows task");
        return (string.Join('\n', lines), builtIn);
    }
    /// <summary>Added to incidents.get in sheet version 1. If a stored value cannot be read, the sheet is null and a client falls back to the narrative: the rest of the answer is never lost.</summary>
    private static Sheet? SheetOf(Store s, Incident inc)
    {
        try { return EvidenceSheet.Build(s, inc); }
        catch (Exception e) when (e is InvalidCastException or FormatException or ArgumentException) { return null; }
    }

    private static object Dispatch(Store s, string method, JsonElement p, CancellationToken ct, ReportExporter? export = null) => method switch
    {
        "status" => Status(s),
        "events.wait" => Wait(s, p, ct),
        "incidents.list" => Capped(Incidents.List(s, Flag(p, "all")).Select(Card)),
        "incidents.pending" => Capped(Incidents.Pending(s, Number(p, "after_seq") ?? 0).Select(Card)),
        "incidents.get" => Incidents.Get(s, Text(p, "id") ?? throw new IpcError("bad_request", "'id' is required."))
            is { } inc ? new { incident = inc, evidence = Model.Default.Evidence(inc.Confidence), why = Narrative.Why(inc), narrative = Narrative.Render(inc), sheet = SheetOf(s, inc) }
            : throw new IpcError("not_found", "No such incident."),
        "record.list" => RecordList(s, p),
        "seen.list" => SeenList(s, p),
        "findings.open" => Capped(Findings.Open(s).Where(f => Flag(p, "all") || f.Notable)),
        "health" => Findings.HealthRows(s),
        "actions.list" => Capped(Responder.List(s, Text(p, "incident"))),
        "trust.list" => Capped(Trust.List(s, Flag(p, "all"))),
        "ledger.verify" => LedgerVerify(s, p),
        "settings.get" => Settings.Get(s, DateTime.UtcNow),
        "livelog.status" => (export ?? throw new IpcError("unavailable", "Reports are not available here.")).LiveStatus(s, DateTime.UtcNow),
        "hybrid.status" => (export ?? throw new IpcError("unavailable", "Reports are not available here.")).HybridStatus(s, DateTime.UtcNow),
        "hybrid.result" => new { result = HybridService.Stored(s, Text(p, "sha256")) },   // the last stored answer; never a network call
        "report.export" => (export ?? throw new IpcError("unavailable", "Reports are not available here.")).Export(s, (int)(Number(p, "days") ?? 0), DateTime.UtcNow, ct),
        _ => throw new IpcError("unknown_method", $"Unknown method '{method}'."),
    };

    /// <summary>Without max_rows: full check. With it: oldest max_rows rows only; a partial result is never "intact" (intact=false, partial=true, status says how far it got).</summary>
    private static object LedgerVerify(Store s, JsonElement p)
    {
        var r = Ledger.VerifyBounded(s, Number(p, "max_rows") is { } n and > 0 ? n : long.MaxValue);
        return new { intact = r.Intact, broken_at = r.BrokenAt, partial = r.Partial, @checked = r.Checked, total = r.Total, status = r.Summary };
    }

    internal static object Capped<T>(IEnumerable<T> all, int max = MaxList)
    {
        var list = all.ToList();
        return new { items = list.Take(max), total = list.Count, truncated = list.Count > max };
    }

    internal static string? Text(JsonElement p, string name) =>
        p.ValueKind == JsonValueKind.Object && p.TryGetProperty(name, out var e) && e.ValueKind == JsonValueKind.String ? e.GetString() : null;

    private static long? Number(JsonElement p, string name) =>
        p.ValueKind == JsonValueKind.Object && p.TryGetProperty(name, out var e) && e.ValueKind == JsonValueKind.Number && e.TryGetInt64(out var n) ? n : null;

    private static bool Flag(JsonElement p, string name) =>
        p.ValueKind == JsonValueKind.Object && p.TryGetProperty(name, out var e) && e.ValueKind == JsonValueKind.True;

    internal static async Task<string?> ReadLineCapped(TextReader r, int max, CancellationToken ct)
    {
        var sb = new StringBuilder();
        var one = new char[1];
        while (true)
        {
            if (await r.ReadAsync(one.AsMemory(), ct) == 0) return sb.Length == 0 ? null : sb.ToString();
            if (one[0] == '\n') return sb.ToString();
            if (one[0] != '\r') sb.Append(one[0]);
            if (sb.Length > max) throw new IpcError("too_large", $"A request may be at most {max} characters.");
        }
    }
}

/// <summary>
/// Named-pipe host for <see cref="IpcApi"/>. Restricted (service) = SYSTEM + Administrators only; otherwise the current
/// user only. Network clients are always denied. Each request uses its own read-only database connection.
/// </summary>
public sealed class IpcServer(string dbPath, string pipeName, bool restricted, Action<string, string, string>? report = null, IReadOnlyList<string>? readers = null, ReportExporter? export = null)
{
    public const int MaxClients = 4;
    private static readonly TimeSpan IdleTimeout = TimeSpan.FromSeconds(30);

    public Task RunAsync(CancellationToken ct) => PipeListener.RunAsync(pipeName, restricted, MaxClients, "ipc", "read-only", report, Serve, ct, readers);

    private async Task Serve(NamedPipeServerStream pipe, CancellationToken ct)
    {
        var utf8 = new UTF8Encoding(false);
        using var reader = new StreamReader(pipe, utf8, false, 4096, leaveOpen: true);
        await using var writer = new StreamWriter(pipe, utf8, 4096, leaveOpen: true) { AutoFlush = true, NewLine = "\n" };
        while (pipe.IsConnected && !ct.IsCancellationRequested)
        {
            using var idle = CancellationTokenSource.CreateLinkedTokenSource(ct);
            idle.CancelAfter(IdleTimeout);
            string? line;
            try { line = await IpcApi.ReadLineCapped(reader, IpcApi.MaxRequestChars, idle.Token); }
            catch (IpcError e) { await writer.WriteLineAsync(IpcApi.Error(null, e.Code, e.Message)); return; }
            catch (OperationCanceledException) { return; }
            catch (IOException) { return; }
            if (line is null) return;
            string reply;
            using (var ro = new Store(dbPath, readOnly: true)) reply = IpcApi.Handle(ro, line, ct, export);
            await writer.WriteLineAsync(reply.AsMemory(), ct);
        }
    }
}

/// <summary>
/// The accept loop both pipe servers share: a first instance nobody else may hold (Windows refuses a squatted name), a client cap that refuses
/// instead of queueing, and one task per client whose failure becomes health, never a crash. Network clients are always denied.
/// </summary>
internal static class PipeListener
{
    public static async Task RunAsync(string pipeName, bool restricted, int maxClients, string health, string what, Action<string, string, string>? report,
        Func<NamedPipeServerStream, CancellationToken, Task> serve, CancellationToken ct, IReadOnlyList<string>? readers = null)
    {
        var slots = new SemaphoreSlim(maxClients);
        var first = true;
        report?.Invoke(health, "ok", $"listening on \\\\.\\pipe\\{pipeName} ({(restricted ? "SYSTEM and Administrators" + (readers is { Count: > 0 } ? $" and {readers.Count} reader account(s)" : "") : "current user")} only, {what})");
        while (!ct.IsCancellationRequested)
        {
            var pipe = Create(pipeName, restricted, maxClients, first, readers);
            first = false;
            try { await pipe.WaitForConnectionAsync(ct); }
            catch (OperationCanceledException) { pipe.Dispose(); break; }
            if (!slots.Wait(0)) { pipe.Dispose(); continue; } // too many clients: refuse, never queue unboundedly
            _ = Task.Run(async () =>
            {
                try { await serve(pipe, ct); }
                catch (Exception e) when (e is not OperationCanceledException)
                { report?.Invoke(health, "degraded", $"{e.GetType().Name}: {e.Message}"); } // task boundary: surface as health, never crash the host
                finally { pipe.Dispose(); slots.Release(); }
            }, CancellationToken.None);
        }
    }

    internal static NamedPipeServerStream Create(string pipeName, bool restricted, int maxClients, bool first, IReadOnlyList<string>? readers = null)
    {
        var sec = new PipeSecurity();
        void Allow(IdentityReference who, PipeAccessRights r) => sec.AddAccessRule(new PipeAccessRule(who, r, AccessControlType.Allow));
        if (restricted)
        {
            Allow(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl);
            Allow(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.FullControl);
            foreach (var sid in readers ?? []) Allow(new SecurityIdentifier(sid), PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize);   // enough to connect and ask, not to create an instance or change the ACL
        }
        else Allow(WindowsIdentity.GetCurrent().User!, PipeAccessRights.FullControl); // ReadWrite alone omits rights a client needs to connect
        sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        // FirstPipeInstance on the first one: Windows refuses it (access denied / IOException) if the name is already taken.
        return NamedPipeServerStreamAcl.Create(pipeName, PipeDirection.InOut, maxClients + 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | (first ? PipeOptions.FirstPipeInstance : PipeOptions.None), 0, 0, sec);
    }
}
