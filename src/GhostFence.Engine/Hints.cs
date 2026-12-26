using System.Threading.Channels;

namespace GhostFence.Engine;

/// <summary>Which sensor a hint wants re-run. One bit per sensor.</summary>
[Flags]
public enum Area { None = 0, Process = 1, Service = 2, Task = 4, Autorun = 8, Listener = 16, All = 31 }

/// <summary>An event-log record turned into evidence, an optional re-scan hint, and an optional direct finding.</summary>
/// <param name="RecordId">The log's own record number (0 = unknown). With the channel (<c>Obs.Source</c>) and <paramref name="Generation"/> it names one record for ever.</param>
/// <param name="Generation">Bumped when a log is cleared, so a reused record id is a new event. 0 keeps the original key format.</param>
public sealed record EventItem(Observation Obs, Area Hint, Finding? Finding, long RecordId = 0, long Generation = 0);

/// <summary>Events the bus had to drop on one channel: the record-id range and time span lost, and how many.</summary>
public sealed record BusGap(string Channel, long FromRecord, long ToRecord, DateTime FromTime, DateTime ToTime, int Lost);

/// <summary>
/// The only thing watcher threads touch. They enqueue; ONE loop thread drains and owns SQLite
/// and the file inspector (no locks elsewhere). Bounded by construction: hints coalesce into a
/// flags value, the signal channel holds one item, the event list is capped, and at most
/// <see cref="MaxCommands"/> commands wait. A command is how the control pipe writes: it runs on the loop thread
/// (<see cref="RunCommands"/>) so SQLite still has exactly one writer inside this process.
/// </summary>
public sealed class HintBus : IWriter
{
    private const int MaxEvents = 5000;
    public const int MaxCommands = 8;
    public static readonly TimeSpan CommandWait = TimeSpan.FromSeconds(5);
    private readonly List<ICommand> _commands = [];
    private bool _closed;
    private readonly object _l = new();
    private Area _pending;
    private List<EventItem> _events = [];
    private List<EventItem> _critical = [];
    public const int MaxCritical = 256;
    private const int MaxHealth = 256;
    private readonly Dictionary<string, (string Status, string Detail)> _health = [];   // latest report per name, so a chatty source cannot grow it
    private readonly Dictionary<string, BusGap> _drops = [];                            // per channel; bounded by the number of channels
    private readonly Dictionary<string, (long Rec, DateTime T)> _skips = [];            // highest record seen but not kept, per channel
    private readonly Channel<bool> _signal =
        Channel.CreateBounded<bool>(new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.DropWrite });

    public int DroppedEvents { get; private set; }

    private interface ICommand { bool TryStart(); bool TryCancel(); void Execute(Store s); }

    /// <summary>One piece of work for the loop thread. Queued, Running, Done or Cancelled; every change is a compare-and-swap, so a caller that gives up and a loop that starts the work cannot both win.</summary>
    private sealed class Command<T>(Func<Store, T> work) : ICommand
    {
        private int _state;                                  // 0 queued, 1 running, 2 done, 3 cancelled
        private T? _result;
        private Exception? _error;
        private readonly ManualResetEventSlim _done = new(false);
        public bool TryStart() => Interlocked.CompareExchange(ref _state, 1, 0) == 0;
        public bool TryCancel()
        {
            if (Interlocked.CompareExchange(ref _state, 3, 0) != 0) return false;
            _error = Busy(); _done.Set(); return true;
        }
        public void Execute(Store s)
        {
            try { _result = work(s); } catch (Exception e) { _error = e; }
            Volatile.Write(ref _state, 2); _done.Set();
        }
        public bool Wait(TimeSpan t) => _done.Wait(t);
        public T Result() { _done.Wait(); return _error is null ? _result! : throw _error; }   // a Running command is awaited to its end, so "busy" always means nothing happened
    }

    private static DecisionError Busy() => new("refused", "busy", "GhostFence is busy. Try again.");

    /// <summary>Runs <paramref name="work"/> on the loop thread and returns its result. Throws "busy" if the queue is full, the loop does not get to it within <see cref="CommandWait"/>, or the bus is closed.</summary>
    public T Run<T>(Func<Store, T> work) => Run(work, CommandWait);

    public T Run<T>(Func<Store, T> work, TimeSpan wait)
    {
        var cmd = new Command<T>(work);
        lock (_l)
        {
            if (_closed || _commands.Count >= MaxCommands) throw Busy();
            _commands.Add(cmd);
        }
        _signal.Writer.TryWrite(true);
        if (!cmd.Wait(wait) && cmd.TryCancel()) lock (_l) _commands.Remove(cmd);
        return cmd.Result();
    }

    /// <summary>Loop thread only: runs everything queued, oldest first. Returns how many ran.</summary>
    public int RunCommands(Store s)
    {
        var ran = 0;
        while (true)
        {
            ICommand c;
            lock (_l) { if (_commands.Count == 0) return ran; c = _commands[0]; _commands.RemoveAt(0); }
            if (c.TryStart()) { c.Execute(s); ran++; }
        }
    }

    /// <summary>Loop is stopping: callers waiting for a command get "busy" now instead of after their timeout.</summary>
    public void Close()
    {
        lock (_l) { _closed = true; foreach (var c in _commands) c.TryCancel(); _commands.Clear(); }
    }

    internal int QueuedCommands { get { lock (_l) return _commands.Count; } }
    private bool HasCommands => QueuedCommands > 0;

    /// <summary>
    /// Minimum time between delivered rescans of the two noisy areas. A Process hint is raised by every new PID; a Service hint by any value
    /// written anywhere under the Services registry key, which Windows does constantly (measured 2026-12-22: ~30 hints a minute on an idle machine).
    /// Other areas are never delayed; a deferred hint stays pending and is delivered the moment the gap elapses. Zero = no limit. Set by the loop thread only.
    /// </summary>
    public TimeSpan ProcessGap { get => _gap[0]; set => _gap[0] = value; }
    public TimeSpan ServiceGap { get => _gap[1]; set => _gap[1] = value; }
    private readonly TimeSpan[] _gap = new TimeSpan[2];
    private readonly long[] _last = [long.MinValue, long.MinValue];   // Stopwatch timestamp of the last delivered hint per gapped area
    private readonly long[] _raised = new long[4];   // hints received per area (Process, Service, Task, Autorun): what keeps the loop busy
    private void Count(Area a) { for (var i = 0; i < 4; i++) if (((int)a & (1 << i)) != 0) _raised[i]++; }

    /// <summary>"P12 S340 T0 A3": how many hints each area has raised since start, so a noisy source shows in the health row.</summary>
    public string HintCounts { get { lock (_l) return $"P{_raised[0]} S{_raised[1]} T{_raised[2]} A{_raised[3]}"; } }

    public void Raise(Area area)
    {
        lock (_l) { _pending |= area; Count(area); }
        _signal.Writer.TryWrite(true);
    }

    public void Enqueue(EventItem e)
    {
        lock (_l)
        {
            // Critical events (they carry a finding, e.g. a log cleared) have their own small queue, so routine floods never evict them.
            var q = e.Finding is not null ? _critical : _events;
            if (q.Count >= (e.Finding is not null ? MaxCritical : MaxEvents)) { NoteDrop(q[0]); q.RemoveAt(0); DroppedEvents++; }
            q.Add(e);
            _pending |= e.Hint; Count(e.Hint);
        }
        _signal.Writer.TryWrite(true);
    }

    /// <summary>An event that could not be read (oversized or malformed XML): counted as lost on its channel and reported as health, so it is a recorded gap rather than silence.</summary>
    public void Reject(string channel, long recordId, DateTime time, string why)
    {
        lock (_l) { NoteDrop(channel, time, recordId); DroppedEvents++; if (_health.ContainsKey("events:" + channel) || _health.Count < MaxHealth) _health["events:" + channel] = ("error", why); }
        _signal.Writer.TryWrite(true);
    }

    private void NoteDrop(EventItem d) => NoteDrop(d.Obs.Source, d.Obs.TimestampUtc, d.RecordId);

    private void NoteDrop(string ch, DateTime t, long r)
    {
        _drops[ch] = _drops.TryGetValue(ch, out var g)
            ? g with { FromRecord = r > 0 && (g.FromRecord == 0 || r < g.FromRecord) ? r : g.FromRecord, ToRecord = Math.Max(g.ToRecord, r),
                FromTime = t < g.FromTime ? t : g.FromTime, ToTime = t > g.ToTime ? t : g.ToTime, Lost = g.Lost + 1 }
            : new BusGap(ch, r, r, t, t, 1);
    }

    /// <summary>A record that was read but is not evidence (filtered out). Only the highest per channel is kept; it lets the bookmark pass records that were never going to be stored.</summary>
    public void Skip(string channel, long recordId, DateTime time)
    {
        if (recordId <= 0) return;
        lock (_l) if (!_skips.TryGetValue(channel, out var s) || recordId > s.Rec) _skips[channel] = (recordId, time);
        _signal.Writer.TryWrite(true);
    }

    /// <summary>Watcher failures are health data, never user-facing alerts.</summary>
    public void Report(string name, string status, string detail)
    {
        lock (_l) if (_health.ContainsKey(name) || _health.Count < MaxHealth) _health[name] = (status, detail);
        _signal.Writer.TryWrite(true);
    }

    public sealed record Batch(Area Areas, List<EventItem> Events, List<(string Name, string Status, string Detail)> Health,
        List<BusGap>? Gaps = null, Dictionary<string, (long Rec, DateTime T)>? Skips = null);

    private long _lastBeat = System.Diagnostics.Stopwatch.GetTimestamp();   // when every area was last delivered together

    private Area Beat() { _lastBeat = System.Diagnostics.Stopwatch.GetTimestamp(); return Area.All; }

    /// <summary>
    /// Waits for a hint (then a quiet <paramref name="debounce"/>). Every area is delivered together once <paramref name="heartbeat"/> has passed
    /// since the last time they were, measured from that delivery, not from this call: on a busy machine hints arrive more often than the heartbeat,
    /// and a timer restarted by each one would never fire, so the areas that raise no hints (startup entries, tasks) would go stale.
    /// </summary>
    public async Task<Batch> NextAsync(TimeSpan debounce, TimeSpan heartbeat, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var wait = _signal.Reader.WaitToReadAsync(cts.Token).AsTask();
        var untilBeat = heartbeat - System.Diagnostics.Stopwatch.GetElapsedTime(_lastBeat);
        if (untilBeat < TimeSpan.Zero) untilBeat = TimeSpan.Zero;
        var due = DueIn();
        var beatFirst = !(due is { } d && d < untilBeat);
        var done = await Task.WhenAny(wait, Task.Delay(beatFirst ? untilBeat : due!.Value, cts.Token));
        cts.Cancel();
        ct.ThrowIfCancellationRequested();
        if (done != wait) return Drain(beatFirst ? Beat() : Area.None); // the heartbeat covers everything; a due timer only releases the deferred Process hint
        if (!HasCommands) await Task.Delay(debounce, ct);    // a decision waits for the loop, so it is never held back to coalesce hints
        _signal.Reader.TryRead(out _);
        return Drain(System.Diagnostics.Stopwatch.GetElapsedTime(_lastBeat) >= heartbeat ? Beat() : Area.None);
    }

    /// <summary>Time until a deferred hint of a gapped area may be delivered, or null if none is waiting.</summary>
    private TimeSpan? DueIn()
    {
        lock (_l)
        {
            TimeSpan? soonest = null;
            for (var i = 0; i < 2; i++)
            {
                if (((int)_pending & (1 << i)) == 0 || _gap[i] <= TimeSpan.Zero || _last[i] == long.MinValue) continue;
                var left = _gap[i] - System.Diagnostics.Stopwatch.GetElapsedTime(_last[i]);
                var d = left > TimeSpan.Zero ? left : TimeSpan.Zero;
                if (soonest is null || d < soonest) soonest = d;
            }
            return soonest;
        }
    }

    private Batch Drain(Area extra)
    {
        lock (_l)
        {
            var take = _pending | extra;
            var keep = Area.None;
            // Defer (not drop) a rescan that arrives inside its area's gap; an explicit request (heartbeat) is never deferred.
            for (var i = 0; i < 2; i++)
            {
                var bit = (Area)(1 << i);
                if ((take & bit) != 0 && (extra & bit) == 0 && _gap[i] > TimeSpan.Zero && _last[i] != long.MinValue
                    && System.Diagnostics.Stopwatch.GetElapsedTime(_last[i]) < _gap[i])
                { take &= ~bit; keep |= bit; }
                if ((take & bit) != 0) _last[i] = System.Diagnostics.Stopwatch.GetTimestamp();
            }
            var b = new Batch(take, [.. _events, .. _critical], [.. _health.Select(h => (h.Key, h.Value.Status, h.Value.Detail))], [.. _drops.Values], _skips.Count == 0 ? null : new(_skips));
            _pending = keep; _events = []; _critical = []; _health.Clear(); _drops.Clear(); _skips.Clear();
            return b;
        }
    }
}
/// <summary>For code already on the loop thread: the same <see cref="IWriter"/> contract, run in place.</summary>
public sealed class InlineWriter(Store s) : IWriter
{
    public T Run<T>(Func<Store, T> work) => work(s);
}
