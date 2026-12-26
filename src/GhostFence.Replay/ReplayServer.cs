using System.Diagnostics;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace GhostFence.Replay;

/// <summary>
/// A scenario: what the monitor says over time. Each step replaces the answers from <c>at_ms</c> after the server starts (or
/// when a test calls <see cref="ReplayServer.Jump"/>); <c>status.revision</c> in a step is what <c>events.wait</c> watches.
/// The faults are the failure matrix of docs/FRONTEND_BUILD_PHASES.md F2: slow replies (delay_ms), a connection dropped mid-stream (drop_after_ms), an
/// incompatible protocol. "Service down" is simply no server; "access denied" is a client seam test (a pipe ACL is not fakeable here).
/// </summary>
public sealed class Scenario
{
    public string Name { get; set; } = "";
    public List<Step> Steps { get; set; } = [];
    public int DelayMs { get; set; }
    public int DropAfterMs { get; set; }         // >0: after a request arrives, wait this long, then close the connection without answering
    public bool RejectVersion { get; set; }      // answer every request with unsupported_version

    public static readonly JsonSerializerOptions Opts = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower, PropertyNameCaseInsensitive = true };
    public static Scenario Load(string path) =>
        JsonSerializer.Deserialize<Scenario>(File.ReadAllText(path), Opts) is { Steps.Count: > 0 } s ? s : throw new InvalidDataException($"{path}: a scenario needs at least one step.");
}

public sealed class Step
{
    public int AtMs { get; set; }
    public Dictionary<string, JsonNode?> Results { get; set; } = [];
    /// <summary>A method answered with an error instead of a result, e.g. <c>"ctl.confirm": {"code":"refused","reason":"drift","message":"..."}</c>. Wins over <see cref="Results"/>.</summary>
    public Dictionary<string, ReplayError> Errors { get; set; } = [];
}

public sealed class ReplayError
{
    public string Code { get; set; } = "internal";
    public string? Reason { get; set; }
    public string Message { get; set; } = "";
}

public sealed class ReplayServer(string pipeName, Scenario scenario)
{
    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private volatile int _forced = -1;
    public const int MaxClients = 4;

    /// <summary>The step answering right now: forced by a test, else the last one whose time has come.</summary>
    public int Current => _forced >= 0 ? _forced : Math.Max(0, scenario.Steps.FindLastIndex(s => s.AtMs <= _clock.ElapsedMilliseconds));
    public void Jump(int step) => _forced = step;

    private long Revision(int step) =>
        scenario.Steps[step].Results.TryGetValue("status", out var st) && st?["revision"] is { } r ? r.GetValue<long>() : 0;

    public async Task RunAsync(CancellationToken ct)
    {
        var slots = new SemaphoreSlim(MaxClients);
        var first = true;
        while (!ct.IsCancellationRequested)
        {
            var pipe = new NamedPipeServerStream(pipeName, PipeDirection.InOut, MaxClients + 1, PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous | (first ? PipeOptions.FirstPipeInstance : PipeOptions.None));
            first = false;
            try { await pipe.WaitForConnectionAsync(ct); }
            catch (OperationCanceledException) { pipe.Dispose(); break; }
            if (!slots.Wait(0)) { pipe.Dispose(); continue; }     // the real server also refuses the fifth client
            _ = Task.Run(async () =>
            {
                try { await Serve(pipe, ct); }
                catch (Exception e) when (e is IOException or OperationCanceledException or ObjectDisposedException) { }
                finally { pipe.Dispose(); slots.Release(); }
            }, CancellationToken.None);
        }
    }

    private async Task Serve(NamedPipeServerStream pipe, CancellationToken ct)
    {
        var utf8 = new UTF8Encoding(false);
        using var reader = new StreamReader(pipe, utf8, false, 4096, leaveOpen: true);
        await using var writer = new StreamWriter(pipe, utf8, 4096, leaveOpen: true) { AutoFlush = true, NewLine = "\n" };
        while (pipe.IsConnected && !ct.IsCancellationRequested)
        {
            var line = await reader.ReadLineAsync(ct);
            if (line is null) return;
            if (scenario.DropAfterMs > 0) { await Task.Delay(scenario.DropAfterMs, ct); return; }    // mid-stream disconnect
            if (scenario.DelayMs > 0) await Task.Delay(scenario.DelayMs, ct);
            await writer.WriteLineAsync((await Reply(line, ct)).AsMemory(), ct);
        }
    }

    private static string Error(JsonNode? id, string code, string message, string? reason = null) =>
        new JsonObject { ["v"] = 1, ["id"] = id?.DeepClone(), ["ok"] = false, ["error"] = new JsonObject { ["code"] = code, ["message"] = message, ["reason"] = reason } }.ToJsonString();

    private async Task<string> Reply(string line, CancellationToken ct)
    {
        JsonNode? id = null;
        try
        {
            if (JsonNode.Parse(line) is not JsonObject req) return Error(null, "bad_request", "A request must be a JSON object.");
            id = req["id"];
            if (scenario.RejectVersion || req["v"]?.GetValue<int>() != 1) return Error(id, "unsupported_version", "Only protocol version 1 is supported.");
            var method = req["method"]?.GetValue<string>() ?? "";
            object? result;
            if (method == "events.wait") result = await Wait(req["params"]?["since"]?.GetValue<long>() ?? 0, req["params"]?["timeout_ms"]?.GetValue<int>() ?? 30_000, ct);
            else if (scenario.Steps[Current].Errors.TryGetValue(method, out var err)) return Error(id, err.Code, err.Message, err.Reason);
            else if (method is "settings.get" or "settings.set" or "settings.preview" && Settings() is { } settings)
            {
                var (value, refusal) = SettingsCall(method, settings, req["params"] as JsonObject);
                if (refusal is { } r) return Error(id, "refused", r.Message, r.Reason);
                result = value;
            }
            else if (method is "hybrid.status" or "hybrid.key.set" or "hybrid.key.clear") result = HybridKey(method);
            else if (scenario.Steps[Current].Results.TryGetValue(method, out var node)) result = node?.DeepClone();
            else return Error(id, "unknown_method", $"Unknown method '{method}'.");
            return new JsonObject { ["v"] = 1, ["id"] = id?.DeepClone(), ["ok"] = true, ["result"] = JsonSerializer.SerializeToNode(result) }.ToJsonString();
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or FormatException) { return Error(id, "bad_request", "Invalid request."); }
    }

    // ---- online file check: whether a key is saved is remembered here (seeded by the fixture's "hybrid.status"); the switch is read from the settings state. The key itself is
    // never kept. "hybrid.lookup" is a plain fixture answer: this server makes no network call.
    private bool? _keySaved;

    private JsonNode HybridKey(string method)
    {
        lock (_settingsLock)
        {
            _keySaved ??= scenario.Steps.Select(s => s.Results.GetValueOrDefault("hybrid.status")).OfType<JsonObject>().FirstOrDefault()?["key_saved"]?.GetValue<bool>() ?? false;
            if (method != "hybrid.status") _keySaved = method == "hybrid.key.set";
            var on = Settings()?["features"] is JsonArray fs && fs.OfType<JsonObject>().Any(f => Text(f["key"]) == "feature.online_check" && Text(f["state"]) == "on");
            return method == "hybrid.status" ? new JsonObject { ["online_check"] = on, ["key_saved"] = _keySaved } : new JsonObject { ["key_saved"] = _keySaved };
        }
    }

    // ---- settings: the one stateful method. The first step that has "settings.get" seeds it. It follows the real contract: stored keys ("feature.x",
    // "on"/"off"), compare-and-swap ("expected"), a history line per change, "locked" for core rows, and a change that lowers protection (a lower level, a
    // feature off, a snooze) is refused with "confirm_required" until "settings.preview" has given a nonce that "settings.set" then carries. An Errors entry still wins.
    private JsonObject? _settings;
    private readonly Dictionary<string, (JsonObject Patch, string Hash)> _pending = [];
    private readonly object _settingsLock = new();

    private JsonObject? Settings()
    {
        lock (_settingsLock)
            return _settings ??= scenario.Steps.Select(s => s.Results.GetValueOrDefault("settings.get")).OfType<JsonObject>().FirstOrDefault()?.DeepClone() as JsonObject;
    }

    private static string Text(JsonNode? n) => n is JsonValue v && v.TryGetValue<string>(out var s) ? s : "";

    private static string ValueOf(JsonObject s, string key) =>
        key.StartsWith("feature.", StringComparison.Ordinal)
            ? s["features"] is JsonArray fs && fs.OfType<JsonObject>().FirstOrDefault(f => Text(f["key"]) == key) is { } f ? Text(f["state"]) : ""
            : Text(s[key]);

    private static readonly string[] Levels = ["quiet", "balanced", "thorough"];

    /// <summary>The real changes a patch would make, or the refusal.</summary>
    private static (List<(string Key, string Old, string New)>? Changes, (string Message, string Reason)? Refusal) Plan(JsonObject s, JsonObject p)
    {
        var wanted = new List<(string, string)>();
        foreach (var key in new[] { "alert_level", "snooze_until", "quiet_hours", "digest" })
            if (p[key] is { } v) wanted.Add((key, Text(v)));
        if (p["features"] is JsonObject fe) foreach (var (k, v) in fe) wanted.Add((k, Text(v)));
        if (wanted.Count == 0) return (null, ("A settings change is required.", "invalid"));
        var changes = new List<(string, string, string)>();
        foreach (var (key, value) in wanted)
        {
            var feature = key.StartsWith("feature.", StringComparison.Ordinal);
            if (feature ? (s["features"] as JsonArray)?.OfType<JsonObject>().FirstOrDefault(f => Text(f["key"]) == key) is null : s[key] is null && key != "snooze_until" && key != "quiet_hours") return (null, ($"Unknown setting '{key}'.", "invalid"));
            if (key == "alert_level" && !Levels.Contains(value) || feature && value is not ("on" or "off")) return (null, ("Not a valid value.", "invalid"));
            var cur = ValueOf(s, key);
            if (feature && (s["features"] as JsonArray)!.OfType<JsonObject>().First(f => Text(f["key"]) == key)["locked"]?.GetValue<bool>() == true && value != cur) return (null, ("That cannot be switched.", "locked"));
            if (p["expected"] is JsonObject ex && ex.ContainsKey(key) && Text(ex[key]) != cur) return (null, ("Changed since you looked.", "conflict"));
            if (value != cur) changes.Add((key, cur, value));
        }
        return (changes, null);
    }

    private static bool Lowers(JsonObject s, List<(string Key, string Old, string New)> c) => c.Any(x =>
        x.Key == "alert_level" ? Array.IndexOf(Levels, x.New) < Array.IndexOf(Levels, Text(s["alert_level"])) : x.Key == "snooze_until" ? x.New != "" : x.Key.StartsWith("feature.", StringComparison.Ordinal) && x.New == "off");

    private void Apply(JsonObject s, List<(string Key, string Old, string New)> changes)
    {
        foreach (var (key, _, now) in changes)
            if (key.StartsWith("feature.", StringComparison.Ordinal)) ((JsonArray)s["features"]!).OfType<JsonObject>().First(f => Text(f["key"]) == key)["state"] = now;
            else s[key] = now == "" ? null : now;
        if (s["history"] is not JsonArray h) s["history"] = h = [];
        foreach (var (key, old, now) in changes.AsEnumerable().Reverse())
            h.Insert(0, new JsonObject { ["at"] = DateTime.UtcNow.ToString("o"), ["what"] = key, ["old"] = old, ["new"] = now });
        while (h.Count > 20) h.RemoveAt(h.Count - 1);
    }

    /// <returns>The result to send, or a refusal.</returns>
    private (JsonNode? Result, (string Message, string Reason)? Refusal) SettingsCall(string method, JsonObject s, JsonObject? p)
    {
        lock (_settingsLock)
        {
            p ??= [];
            if (method == "settings.get") return (s.DeepClone(), null);
            if (method == "settings.set" && Text(p["nonce"]) is { Length: > 0 } nonce)
            {
                if (!_pending.Remove(nonce, out var pend) || pend.Hash != Text(p["state_hash"])) return (null, ("That request ran out.", "unknown_nonce"));
                if (s.ToJsonString() != pend.Hash) return (null, ("This changed while you were looking.", "drift"));
                var (planned, why) = Plan(s, pend.Patch);
                if (why is not null) return (null, why);
                Apply(s, planned!);
                return (s.DeepClone(), null);
            }
            var (changes, refusal) = Plan(s, p);
            if (refusal is not null) return (null, refusal);
            if (method == "settings.preview")
            {
                var id = Guid.NewGuid().ToString("N");
                var hash = s.ToJsonString();
                _pending[id] = ((JsonObject)p.DeepClone(), hash);
                return (new JsonObject
                {
                    ["nonce"] = id, ["expires_at"] = DateTime.UtcNow.AddMinutes(2).ToString("o"), ["state_hash"] = hash, ["op"] = "settings", ["items"] = changes!.Count,
                    ["title"] = "Lower what GhostFence interrupts you about?",
                    ["subject"] = new JsonArray(), ["more"] = 0,
                    ["effect"] = "GhostFence will interrupt you less, or watch less. Critical alerts still interrupt, and everything already recorded stays in Activity.",
                    ["undo"] = "You can change this back in Settings at any time.",
                }, null);
            }
            if (Lowers(s, changes!)) return (null, ("Lowering protection needs a confirmation.", "confirm_required"));
            Apply(s, changes!);
            return (s.DeepClone(), null);
        }
    }
    /// <summary>Same contract as the real long poll: back at once if the revision differs from <c>since</c>, else when the scenario's revision moves or the time is up.</summary>
    private async Task<object> Wait(long since, int timeoutMs, CancellationToken ct)
    {
        var end = _clock.ElapsedMilliseconds + Math.Clamp(timeoutMs, 0, 30_000);
        while (Revision(Current) == since && _clock.ElapsedMilliseconds < end && !ct.IsCancellationRequested) await Task.Delay(20, ct);
        return new { revision = Revision(Current), changed = Revision(Current) != since };
    }
}
