using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using GhostFence.Safety;
using Microsoft.Win32.SafeHandles;

namespace GhostFence.Engine;

/// <summary>
/// The control pipe's requests (docs/DESIGN.md 9m): `ctl.preview`, `ctl.confirm`, `ctl.cancel`, same envelope as the read pipe. This is the only
/// place a request becomes a <see cref="DecisionBroker"/> call; it takes the caller's identity as an argument, so tests need no pipe.
/// </summary>
public sealed class CtlApi(DecisionBroker broker, IWriter writer, HybridService? hybrid = null)
{
    public const int MaxRequestChars = 16 * 1024;

    /// <param name="gate">A refusal decided before the request is read (the client image is not where it must be); the attempt is ledgered and refused.</param>
    public string Handle(Store reader, IClientIdentity who, string line, string? gate = null)
    {
        JsonElement? id = null;
        try
        {
            using var doc = JsonDocument.Parse(line);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return IpcApi.Error(null, "bad_request", "A request must be a JSON object.");
            if (root.TryGetProperty("id", out var idEl)) id = idEl.Clone();
            if (!root.TryGetProperty("v", out var v) || !v.TryGetInt32(out var ver) || ver != IpcApi.Version)
                return IpcApi.Error(id, "unsupported_version", $"Only protocol version {IpcApi.Version} is supported.");
            if (!root.TryGetProperty("method", out var m) || m.ValueKind != JsonValueKind.String) return IpcApi.Error(id, "bad_request", "'method' is required.");
            var p = root.TryGetProperty("params", out var pe) && pe.ValueKind == JsonValueKind.Object ? pe : default;
            if (gate is not null)
            {
                broker.RecordRefusal(writer, who, gate);
                throw new DecisionError("refused", gate, "This program may not make decisions.");
            }
            object result = m.GetString() switch
            {
                "ctl.preview" => Wire(broker.Preview(who, IpcApi.Text(p, "op") ?? "", Targets(p), reader, writer)),
                "ctl.confirm" => Wire(broker.Confirm(who, IpcApi.Text(p, "nonce") ?? "", IpcApi.Text(p, "state_hash") ?? "", writer)),
                "ctl.cancel" => Cancel(who, IpcApi.Text(p, "nonce") ?? ""),
                "settings.preview" => Wire(broker.Preview(who, DecisionOps.Settings, SettingsTargets(p), reader, writer)),
                "settings.set" => SettingsSet(who, p, reader),
                "hybrid.key.set" => HybridKeySet(who, IpcApi.Text(p, "key")),
                "hybrid.key.clear" => HybridKeyClear(who),
                "hybrid.lookup" => Hybrid(who).Lookup(reader, writer, IpcApi.Text(p, "sha256")),
                var other => throw new IpcError("unknown_method", $"Unknown method '{other}'."),
            };
            return JsonSerializer.Serialize(new { v = IpcApi.Version, id, ok = true, result }, Json.Opts);
        }
        catch (JsonException) { return IpcApi.Error(id, "bad_request", "Invalid JSON."); }
        catch (IpcError e) { return IpcApi.Error(id, e.Code, e.Message); }
        catch (DecisionError e) { return IpcApi.Error(id, e.Code, e.Message, e.Code == "refused" ? e.Reason : null); }
        catch (Exception) { return IpcApi.Error(id, "internal", "The decision could not be processed."); }   // fail closed: nothing was applied
    }

    /// <summary>The online file check and its key: administrator only, like every other control call. The key is read once from the request and never echoed, logged or ledgered.</summary>
    private HybridService Hybrid(IClientIdentity who) =>
        !who.Elevated ? throw new DecisionError("refused", "not_elevated", "This needs administrator approval.") : hybrid ?? throw new IpcError("unavailable", "The online file check is not available here.");

    private object HybridKeySet(IClientIdentity who, string? key)
    {
        Hybrid(who).SetKey(key ?? "", writer);
        return new { key_saved = true };
    }

    private object HybridKeyClear(IClientIdentity who)
    {
        Hybrid(who).ClearKey(writer);
        return new { key_saved = false };
    }

    private object Cancel(IClientIdentity who, string nonce)
    {
        broker.Cancel(who, nonce, writer);
        return new { outcome = "cancelled" };
    }

    /// <summary>
    /// A change that only raises or keeps protection is applied at once (still administrator-only, still ledgered). One that lowers it (a lower alert level, a
    /// feature off, a snooze) is refused with "confirm_required" unless it carries the nonce and state_hash of a `settings.preview` of the same patch.
    /// Returns the new effective settings.
    /// </summary>
    private object SettingsSet(IClientIdentity who, JsonElement p, Store reader)
    {
        if (IpcApi.Text(p, "nonce") is { } nonce) broker.Confirm(who, nonce, IpcApi.Text(p, "state_hash") ?? "", writer);
        else
        {
            var targets = SettingsTargets(p);
            var now = DateTime.UtcNow;
            var cur = Settings.Read(reader, now);
            var changes = Settings.Plan(cur, Patch(targets), now);
            if (Settings.Lowers(cur, changes)) throw new DecisionError("refused", "confirm_required", "Lowering protection needs a confirmation.");
            if (!who.Elevated) throw new DecisionError("refused", "not_elevated", "This needs administrator approval.");
            var pre = broker.Preview(who, DecisionOps.Settings, targets, reader, writer);
            broker.Confirm(who, pre.Nonce, pre.StateHash, writer);
        }
        return Settings.Get(reader, DateTime.UtcNow);
    }

    private static SettingsRequest Patch(List<string> targets)
    {
        Dictionary<string, string> Pick(string prefix) => targets.Where(t => t.StartsWith(prefix, StringComparison.Ordinal)).Select(t => t[prefix.Length..].Split('=', 2)).ToDictionary(x => x[0], x => x[1]);
        return new SettingsRequest(Pick("set:"), Pick("expected:"));
    }

    /// <summary>The wire patch (alert_level, features, snooze_until, quiet_hours, digest, expected) as broker targets; null properties mean "no change".</summary>
    private static List<string> SettingsTargets(JsonElement p)
    {
        var t = new List<string>();
        void Add(string prefix, string key, JsonElement e) { if (e.ValueKind == JsonValueKind.String) t.Add($"{prefix}{key}={e.GetString()}"); else if (e.ValueKind != JsonValueKind.Null) throw new DecisionError("bad_request", "", "Values must be strings."); }
        if (p.ValueKind != JsonValueKind.Object) throw new DecisionError("bad_request", "", "A settings change is required.");
        foreach (var (wire, key) in new[] { ("alert_level", Settings.AlertLevel), ("snooze_until", Settings.Snooze), ("quiet_hours", Settings.QuietHours), ("digest", Settings.Digest) })
            if (p.TryGetProperty(wire, out var e)) Add("set:", key, e);
        foreach (var (wire, prefix) in new[] { ("features", "set:"), ("expected", "expected:") })
            if (p.TryGetProperty(wire, out var o) && o.ValueKind == JsonValueKind.Object) foreach (var kv in o.EnumerateObject()) Add(prefix, kv.Name, kv.Value);
        return t.Count > 0 ? t : throw new DecisionError("bad_request", "", "A settings change is required.");
    }

    private static List<string> Targets(JsonElement p) =>
        p.ValueKind == JsonValueKind.Object && p.TryGetProperty("targets", out var t) && t.ValueKind == JsonValueKind.Array
            ? [.. t.EnumerateArray().Select(e => e.ValueKind == JsonValueKind.String ? e.GetString()! : throw new DecisionError("bad_request", "", "Targets must be strings."))]
            : throw new DecisionError("bad_request", "", "'targets' is required.");

    private static object Wire(PreviewReply r) => new
    {
        r.Nonce, r.ExpiresAt, r.StateHash, r.Preview.Op, r.Preview.Items, r.Preview.Title, r.Preview.Subject, r.Preview.More, r.Preview.Effect, r.Preview.Undo,
    };

    private static object Wire(ConfirmReply r) => new { r.Outcome, r.Seq, r.Changed, Undo = new { Op = r.Undo, Targets = r.UndoTargets } };
}

/// <summary>What the service reads from the connected client's own token and process. Nothing in a request can claim to be elevated.</summary>
public sealed record PipeIdentity(bool Elevated, string Sid, string InteractiveSid, string? ImagePath) : IClientIdentity
{
    private const string Unknown = "unknown";

    /// <summary>Reads the client of a pipe that has already received a message (Windows allows impersonation only then). Any failure is "not elevated".</summary>
    public static PipeIdentity Read(NamedPipeServerStream pipe)
    {
        var elevated = false;
        var sid = Unknown;
        try
        {
            pipe.RunAsClient(() =>
            {
                using var id = WindowsIdentity.GetCurrent();
                sid = id.User?.Value ?? Unknown;
                elevated = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);   // true only for a token that is actually elevated
            });
        }
        catch (Exception e) when (e is IOException or InvalidOperationException or UnauthorizedAccessException) { elevated = false; }
        string? image = null, interactive = null;
        if (GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var pid))
        {
            image = ImageOf(pid);
            interactive = InteractiveUser(pid);
        }
        return new PipeIdentity(elevated, sid, interactive ?? Unknown, image);
    }

    /// <summary>The service-mode path rule: the client must be a program in the Host's own directory, and that place must be changeable only by administrators.</summary>
    public static string? PathGate(PipeIdentity who, string hostImage, Func<string, bool>? adminOnly = null)
    {
        if (who.ImagePath is not { } image || !Path.IsPathRooted(image)) return "path";
        var here = Path.GetDirectoryName(Path.GetFullPath(hostImage));
        var there = Path.GetDirectoryName(Path.GetFullPath(image));
        if (here is null || !string.Equals(here, there, StringComparison.OrdinalIgnoreCase)) return "path";
        return (adminOnly ?? PathTrust.IsAdminOnly)(image) ? null : "path";
    }

    private static string? ImageOf(uint pid)
    {
        using var h = OpenProcess(0x1000, false, pid);          // PROCESS_QUERY_LIMITED_INFORMATION
        if (h.IsInvalid) return null;
        var sb = new StringBuilder(1024);
        var n = (uint)sb.Capacity;
        return QueryFullProcessImageNameW(h, 0, sb, ref n) ? sb.ToString() : null;
    }

    /// <summary>Who is sitting at the machine: the user of the client's session. Needs SeTcbPrivilege, which the service has and a console Host does not (then "unknown").</summary>
    private static string? InteractiveUser(uint pid)
    {
        if (!ProcessIdToSessionId(pid, out var session) || !WTSQueryUserToken(session, out var token)) return null;
        try { using var id = new WindowsIdentity(token); return id.User?.Value; }
        catch (Exception e) when (e is ArgumentException or UnauthorizedAccessException or Win32Exception) { return null; }
        finally { CloseHandle(token); }
    }

    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetNamedPipeClientProcessId(SafePipeHandle h, out uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool QueryFullProcessImageNameW(SafeProcessHandle h, uint flags, StringBuilder name, ref uint size);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool ProcessIdToSessionId(uint pid, out uint session);
    [DllImport("wtsapi32.dll", SetLastError = true)] private static extern bool WTSQueryUserToken(uint session, out IntPtr token);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(IntPtr h);
}

/// <summary>
/// `\\.\pipe\ghostfence-ctl`. Service mode: SYSTEM + Administrators only (a filtered administrator token cannot even open it) and the path rule applies;
/// console mode ("developer mode", D15): the current user, with the elevation check as the only gate. Two clients, 16 KB requests, 30 s idle.
/// </summary>
public sealed class CtlServer(string dbPath, string pipeName, bool service, CtlApi api, string? hostImage = null, Action<string, string, string>? report = null)
{
    public const int MaxClients = 2;
    private static readonly TimeSpan IdleTimeout = TimeSpan.FromSeconds(30);
    private readonly string _host = hostImage ?? Environment.ProcessPath ?? "";

    public Task RunAsync(CancellationToken ct) =>
        PipeListener.RunAsync(pipeName, service, MaxClients, "ctl", service ? "decisions" : "decisions, developer mode", report, Serve, ct);

    private async Task Serve(NamedPipeServerStream pipe, CancellationToken ct)
    {
        var utf8 = new UTF8Encoding(false);
        using var reader = new StreamReader(pipe, utf8, false, 4096, leaveOpen: true);
        await using var writer = new StreamWriter(pipe, utf8, 4096, leaveOpen: true) { AutoFlush = true, NewLine = "\n" };
        PipeIdentity? who = null;
        string? gate = null;
        while (pipe.IsConnected && !ct.IsCancellationRequested)
        {
            using var idle = CancellationTokenSource.CreateLinkedTokenSource(ct);
            idle.CancelAfter(IdleTimeout);
            string? line;
            try { line = await IpcApi.ReadLineCapped(reader, CtlApi.MaxRequestChars, idle.Token); }
            catch (IpcError e) { await writer.WriteLineAsync(IpcApi.Error(null, e.Code, e.Message)); return; }
            catch (OperationCanceledException) { return; }
            catch (IOException) { return; }
            if (line is null) return;
            if (who is null) { who = PipeIdentity.Read(pipe); gate = service ? PipeIdentity.PathGate(who, _host) : null; }   // after the first message: Windows allows impersonation only then
            string reply;
            using (var ro = new Store(dbPath, readOnly: true)) reply = api.Handle(ro, who, line, gate);   // a confirm blocks this client's own task while the loop thread commits
            await writer.WriteLineAsync(reply.AsMemory(), ct);
        }
    }
}
