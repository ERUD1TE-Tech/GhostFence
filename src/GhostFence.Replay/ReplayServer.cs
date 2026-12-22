using System.Diagnostics;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace GhostFence.Replay;

/// <summary>
/// A scenario: what the monitor says over time. Each step replaces the answers from <c>at_ms</c> after the server starts (or
/// when a test calls <see cref="ReplayServer.Jump"/>); <c>status.revision</c> in a step is what <c>events.wait</c> watches.
/// The faults: slow replies (delay_ms), a connection dropped mid-stream (drop_after_ms), an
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
            else if (scenario.Steps[Current].Results.TryGetValue(method, out var node)) result = node?.DeepClone();
            else return Error(id, "unknown_method", $"Unknown method '{method}'.");
            return new JsonObject { ["v"] = 1, ["id"] = id?.DeepClone(), ["ok"] = true, ["result"] = JsonSerializer.SerializeToNode(result) }.ToJsonString();
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or FormatException) { return Error(id, "bad_request", "Invalid request."); }
    }

    /// <summary>Same contract as the real long poll: back at once if the revision differs from <c>since</c>, else when the scenario's revision moves or the time is up.</summary>
    private async Task<object> Wait(long since, int timeoutMs, CancellationToken ct)
    {
        var end = _clock.ElapsedMilliseconds + Math.Clamp(timeoutMs, 0, 30_000);
        while (Revision(Current) == since && _clock.ElapsedMilliseconds < end && !ct.IsCancellationRequested) await Task.Delay(20, ct);
        return new { revision = Revision(Current), changed = Revision(Current) != since };
    }
}
