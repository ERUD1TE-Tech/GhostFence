using System.IO.Pipes;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;

namespace GhostFence.Client;

/// <summary>The monitor answered with an error object, or something that is not the contract.</summary>
public sealed class ContractException(string code, string message, string? reason = null) : Exception(message)
{
    public string Code { get; } = code;
    /// <summary>For a refusal (<c>code "refused"</c>): the machine-readable why, such as "drift" or "not_elevated".</summary>
    public string? Reason { get; } = reason;
}

/// <summary>The program on the other end of the pipe is not the installed GhostFence Host. Nothing was sent to it.</summary>
public sealed class UntrustedServerException() : Exception("The program answering is not the installed GhostFence monitor.");

/// <summary>
/// Pipe client for the read-only API (docs/DESIGN.md sections 9 and 9k). One short connection per request: the server
/// closes idle connections after 30 s and allows only 4 at once, so a held connection would only be something to repair.
/// Every failure becomes a <see cref="Reading{T}"/> state; nothing here throws into a UI thread.
/// </summary>
public sealed class GhostFenceClient(Func<CancellationToken, Task<Stream>> connect)
{
    public const int Version = 1, WaitMs = 30_000, MaxReplyChars = 1024 * 1024;
    private static readonly JsonSerializerOptions Opts = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower, PropertyNameCaseInsensitive = true };
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(2);
    private int _id;

    /// <param name="requireImage">Decision pipes set this: a server known only by its pipe owner is refused, since it is not authenticated.</param>
    public GhostFenceClient(string pipeName = "ghostfence", bool requireImage = false) : this(async ct =>
    {
        var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            await pipe.ConnectAsync((int)ConnectTimeout.TotalMilliseconds, ct);
            if (ServerIdentity.Check(pipe) is var v && (v == ServerIdentity.Verdict.Refused || (requireImage && v == ServerIdentity.Verdict.VerifiedByOwnerOnly))) throw new UntrustedServerException();   // before a single byte is sent
            return pipe;
        }
        catch (TimeoutException) { pipe.Dispose(); throw new FileNotFoundException("No GhostFence monitor is listening."); } // a missing pipe also times out
        catch { pipe.Dispose(); throw; }
    }) { }

    /// <summary>One request, one reply. Throws <see cref="ContractException"/>, <see cref="UnauthorizedAccessException"/>, <see cref="IOException"/> or <see cref="TimeoutException"/>.</summary>
    public async Task<T> CallAsync<T>(string method, object? args, CancellationToken ct, int replyTimeoutMs = 10_000)
    {
        await using var pipe = await connect(ct);
        var id = Interlocked.Increment(ref _id);
        using var sw = new StreamWriter(pipe, new UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true, NewLine = "\n" };
        await sw.WriteLineAsync(JsonSerializer.Serialize(new { v = Version, id, method, @params = args ?? new { } }, Opts).AsMemory(), ct);
        using var sr = new StreamReader(pipe, new UTF8Encoding(false), false, 4096, leaveOpen: true);
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(replyTimeoutMs);
        string? line;
        try { line = await ReadCappedAsync(sr, limit.Token); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { throw new TimeoutException("The monitor did not answer in time."); }
        if (line is null) throw new IOException("The monitor closed the connection.");
        using var doc = ParseReply(line);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("ok", out var ok)) throw new ContractException(Why.Protocol, "Not a GhostFence reply.");
        if (ok.ValueKind != JsonValueKind.True)
        {
            var e = root.TryGetProperty("error", out var er) && er.ValueKind == JsonValueKind.Object ? er : default;
            string S(string n) => e.ValueKind == JsonValueKind.Object && e.TryGetProperty(n, out var x) && x.ValueKind == JsonValueKind.String ? x.GetString()! : "";
            throw new ContractException(S("code") is { Length: > 0 } c ? c : Why.Protocol, S("message"), S("reason") is { Length: > 0 } r ? r : null);
        }
        if (!root.TryGetProperty("result", out var result)) throw new ContractException(Why.Protocol, "Reply has no result.");
        try { return result.Deserialize<T>(Opts) ?? throw new ContractException(Why.Protocol, "Empty result."); }
        catch (JsonException) { throw new ContractException(Why.Protocol, "Result does not match the contract."); }
    }

    /// <summary>One line, at most <see cref="MaxReplyChars"/>: a hostile or broken server cannot make a UI allocate without limit.</summary>
    private static async Task<string?> ReadCappedAsync(TextReader r, CancellationToken ct)
    {
        var sb = new StringBuilder();
        var one = new char[1];
        while (await r.ReadAsync(one.AsMemory(), ct) != 0)
        {
            if (one[0] == '\n') return sb.ToString();
            if (one[0] != '\r') sb.Append(one[0]);
            if (sb.Length > MaxReplyChars) throw new ContractException(Why.Protocol, "The reply is too large.");
        }
        return sb.Length == 0 ? null : sb.ToString();
    }

    private static JsonDocument ParseReply(string line)
    {
        try { return JsonDocument.Parse(line); }
        catch (JsonException) { throw new ContractException(Why.Protocol, "Not a GhostFence reply."); }
    }

    /// <summary>Maps any failure to what the UI may truthfully say; <paramref name="last"/> is kept so it can show last-known data.</summary>
    public static Reading<T> Failed<T>(Exception e, Reading<T>? last = null)
    {
        var prior = last ?? Reading<T>.Unknown();
        return e switch
        {
            UnauthorizedAccessException => prior.AsDenied(),
            ContractException { Code: "unsupported_version" } => prior.Lost(Why.Version),
            ContractException => prior.Lost(Why.Protocol),
            UntrustedServerException => prior.Lost(Why.Untrusted),
            TimeoutException => prior.Lost(Why.Timeout),
            FileNotFoundException => prior.Lost(Why.Down),    // no such pipe: the monitor is not running
            _ => prior.Lost(Why.Lost),
        };
    }

    public async Task<Reading<T>> ReadAsync<T>(string method, object? args, Reading<T>? last, CancellationToken ct)
    {
        try { return Reading<T>.Known(await CallAsync<T>(method, args, ct), DateTime.UtcNow); }
        catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested) { return Failed(e, last); }
    }

    /// <summary>Status, but never a plain known value while the monitor is stale (it went quiet) or unknown (it has not reported yet).</summary>
    public async Task<Reading<StatusInfo>> StatusAsync(Reading<StatusInfo>? last, CancellationToken ct)
    {
        var r = await ReadAsync<StatusInfo>("status", null, last, ct);
        return r is { State: ReadingState.Known, Value.Monitor.State: "stale" or "unknown" }
            ? r with { State = ReadingState.Stale, Reason = r.Value.Monitor.State == "stale" ? Why.Stale : Why.NoReport } : r;
    }

    /// <summary>Settings from the read pipe, but never a plain known value while the monitor is stale or unknown (the same rule as <see cref="StatusAsync"/>).</summary>
    public async Task<Reading<SettingsInfo>> GetSettings(Reading<SettingsInfo>? last = null, CancellationToken ct = default)
    {
        var r = await ReadAsync<SettingsInfo>("settings.get", null, last, ct);
        if (r.State != ReadingState.Known) return r;
        var st = await StatusAsync(null, ct);
        return st.State == ReadingState.Known ? r : r with { State = st.State, Reason = st.Reason };
    }

    /// <summary>
    /// Changes settings through the control pipe (build this client with the ctl pipe name and <c>requireImage: true</c>). Known = the monitor committed it and
    /// this is the new effective state. A refusal is Unavailable with Reason "refused:&lt;why&gt;": "confirm_required" means call <see cref="PreviewSettings"/>, show it,
    /// then pass it back as <paramref name="confirmed"/>. A monitor that is not running cannot execute the change, so it is never a plain success.
    /// </summary>
    public Task<Reading<SettingsInfo>> SetSettings(SettingsPatch patch, Reading<SettingsInfo>? last = null, DecisionPreview? confirmed = null, CancellationToken ct = default) =>
        WriteAsync<SettingsInfo>("settings.set", confirmed is null ? patch : new { nonce = confirmed.Nonce, state_hash = confirmed.StateHash }, last, ct);

    /// <summary>What a settings change would do, with the nonce to confirm it. Needed when the change lowers protection.</summary>
    public Task<Reading<DecisionPreview>> PreviewSettings(SettingsPatch patch, CancellationToken ct = default) => WriteAsync<DecisionPreview>("settings.preview", patch, null, ct);

    private async Task<Reading<T>> WriteAsync<T>(string method, object args, Reading<T>? last, CancellationToken ct)
    {
        try { return Reading<T>.Known(await CallAsync<T>(method, args, ct, 15_000), DateTime.UtcNow); }
        catch (ContractException c) when (c.Code == "refused") { return (last ?? Reading<T>.Unknown()).Lost("refused:" + (c.Reason ?? "unknown")); }
        catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested) { return Failed(e, last); }
    }

    /// <summary>Asks the monitor to write a redacted findings report for the last 1, 7 or 30 days. Known = the files exist in the returned folder; a refusal is Unavailable with Reason "export:&lt;code&gt;" (busy, timeout, write_failed, bad_request, unavailable).</summary>
    public async Task<Reading<ExportResult>> ExportReport(int days, CancellationToken ct)
    {
        try { return Reading<ExportResult>.Known(await CallAsync<ExportResult>("report.export", new { days }, ct, 30_000), DateTime.UtcNow); }
        catch (ContractException c) { return Reading<ExportResult>.Unknown().Lost("export:" + c.Code); }
        catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested) { return Failed<ExportResult>(e); }
    }

    /// <summary>Where today's live log file is and when it last grew. Null from a monitor that does not have it.</summary>
    public async Task<LiveLogInfo?> GetLiveLog(CancellationToken ct)
    {
        try { return await CallAsync<LiveLogInfo>("livelog.status", null, ct); }
        catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested) { return null; }
    }

    /// <summary>Switch and key state from the read pipe (never the key).</summary>
    public async Task<HybridStatusInfo?> GetHybridStatus(CancellationToken ct)
    {
        try { return await CallAsync<HybridStatusInfo>("hybrid.status", null, ct); }
        catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested) { return null; }
    }

    /// <summary>The last stored answer for a hash, from the read pipe: no network call anywhere. Null when there is none.</summary>
    public async Task<HybridResultInfo?> GetHybridResult(string sha256, CancellationToken ct)
    {
        try { return (await CallAsync<HybridStored>("hybrid.result", new { sha256 }, ct)).Result; }
        catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested) { return null; }
    }

    /// <summary>Control pipe client. The key is sent once and not kept; a refusal is Unavailable with Reason "refused:&lt;why&gt;".</summary>
    public Task<Reading<HybridKeyState>> SetHybridKey(string key, CancellationToken ct = default) => WriteAsync<HybridKeyState>("hybrid.key.set", new { key }, null, ct);
    public Task<Reading<HybridKeyState>> ClearHybridKey(CancellationToken ct = default) => WriteAsync<HybridKeyState>("hybrid.key.clear", new { }, null, ct);

    /// <summary>Control pipe client. Only the SHA-256 is sent. Known = the Host answered (look at Status); refusals: "refused:off", "refused:no_key", "refused:not_elevated".</summary>
    public async Task<Reading<HybridResultInfo>> HybridLookup(string sha256, CancellationToken ct = default)
    {
        try { return Reading<HybridResultInfo>.Known(await CallAsync<HybridResultInfo>("hybrid.lookup", new { sha256 }, ct, 30_000), DateTime.UtcNow); }
        catch (ContractException c) when (c.Code == "refused") { return Reading<HybridResultInfo>.Unknown().Lost("refused:" + (c.Reason ?? "unknown")); }
        catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested) { return Failed<HybridResultInfo>(e); }
    }

    public Task<WaitResult> WaitAsync(long since, int timeoutMs, CancellationToken ct) =>
        CallAsync<WaitResult>("events.wait", new { since, timeout_ms = timeoutMs }, ct, timeoutMs + 5_000);

    public Task<Page<AlertCard>> AlertsAsync(bool all, CancellationToken ct) => CallAsync<Page<AlertCard>>("incidents.list", new { all }, ct);
    public Task<Page<AlertCard>> PendingAlertsAsync(long afterSeq, CancellationToken ct) => CallAsync<Page<AlertCard>>("incidents.pending", new { after_seq = afterSeq }, ct);
    public Task<SeenPage> SeenAsync(CancellationToken ct) => CallAsync<SeenPage>("seen.list", null, ct);
    public Task<LedgerPage> RecordAsync(long? beforeSeq, CancellationToken ct) => CallAsync<LedgerPage>("record.list", beforeSeq is { } b ? new { before_seq = b } : null, ct);

    /// <summary>
    /// The one loop every UI process runs: yields the current status, then a new one each time the revision moves or the
    /// 30 s wait ends (so ages and staleness stay current even when nothing changes). After a
    /// failure it yields the failure (keeping the last known data) and retries with exponential backoff plus jitter, so a
    /// stopped monitor costs one connection attempt every 30 s, not a spin.
    /// </summary>
    public async IAsyncEnumerable<Reading<StatusInfo>> WatchAsync([EnumeratorCancellation] CancellationToken ct, Func<TimeSpan, Task>? delay = null)
    {
        delay ??= d => Task.Delay(d, ct);
        var last = Reading<StatusInfo>.Unknown();
        var failures = 0;
        while (!ct.IsCancellationRequested)
        {
            var next = await StatusAsync(last, ct);
            if (ct.IsCancellationRequested) yield break;
            yield return last = next;
            if (next.State is ReadingState.Known or ReadingState.Stale)
            {
                failures = 0;
                Exception? lost = null;                                   // a yield is not allowed inside a catch block
                try { await WaitAsync(next.Value!.Revision, WaitMs, ct); continue; }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { yield break; }
                catch (Exception e) { lost = e; }
                yield return last = Failed(lost, last);
            }
            failures++;
            try { await delay(Backoff(failures)); } catch (OperationCanceledException) { yield break; }
        }
    }

    /// <summary>1 s, 2 s, 4 s ... capped at 30 s, plus up to 25 % jitter so several UI processes do not retry in step.</summary>
    public static TimeSpan Backoff(int failures, Random? rng = null)
    {
        var s = Math.Min(30, Math.Pow(2, Math.Clamp(failures - 1, 0, 5)));
        return TimeSpan.FromSeconds(s * (1 + 0.25 * (rng ?? Random.Shared).NextDouble()));
    }
}
