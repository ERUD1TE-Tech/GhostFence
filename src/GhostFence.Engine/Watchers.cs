using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace GhostFence.Engine;

/// <summary>
/// Blocks on RegNotifyChangeKeyValue (no polling). One dedicated thread owns every registration
/// (the notification is tied to the registering thread) and re-arms each key after it fires.
/// </summary>
public sealed class RegistryWatcher : IDisposable
{
    [DllImport("advapi32.dll")]
    private static extern int RegNotifyChangeKeyValue(SafeRegistryHandle key, bool subtree, uint filter, SafeWaitHandle evt, bool async);

    private const uint Filter = 0x1 | 0x2 | 0x4 | 0x8; // name, attributes, last-set, security
    private readonly Thread _thread;
    private readonly ManualResetEvent _stop = new(false);

    public RegistryWatcher(IEnumerable<(RegistryKey Hive, string Path, bool Subtree, Area Area)> keys,
        Action<Area> raise, Action<string, string, string> report)
    {
        var list = keys.ToList();
        _thread = new Thread(() => Run(list, raise, report)) { IsBackground = true, Name = "registry-watch" };
        _thread.Start();
    }

    private void Run(List<(RegistryKey Hive, string Path, bool Subtree, Area Area)> keys,
        Action<Area> raise, Action<string, string, string> report)
    {
        var open = new List<(RegistryKey Key, bool Subtree, Area Area, string Path, ManualResetEvent Evt)>();
        foreach (var (hive, path, subtree, area) in keys)
        {
            var k = hive.OpenSubKey(path);
            if (k is null) { report("registry:" + path, "unavailable", "key missing or denied"); continue; }
            var evt = new ManualResetEvent(false);
            if (RegNotifyChangeKeyValue(k.Handle, subtree, Filter, evt.SafeWaitHandle, true) != 0)
            { report("registry:" + path, "error", "RegNotifyChangeKeyValue failed"); k.Dispose(); evt.Dispose(); continue; }
            open.Add((k, subtree, area, path, evt));
            report("registry:" + path, "ok", "watching");
        }
        try
        {
            while (open.Count > 0)
            {
                var handles = open.Select(o => (WaitHandle)o.Evt).Append(_stop).ToArray();
                var i = WaitHandle.WaitAny(handles);
                if (i == open.Count) return;
                var o = open[i];
                raise(o.Area);
                o.Evt.Reset();
                if (RegNotifyChangeKeyValue(o.Key.Handle, o.Subtree, Filter, o.Evt.SafeWaitHandle, true) != 0)
                { report("registry:" + o.Path, "error", "re-arm failed (key deleted?)"); open.RemoveAt(i); o.Key.Dispose(); o.Evt.Dispose(); }
            }
        }
        finally { foreach (var o in open) { o.Key.Dispose(); o.Evt.Dispose(); } }
    }

    public void Dispose() { _stop.Set(); _thread.Join(2000); _stop.Dispose(); }
}

/// <summary>FileSystemWatcher wrapper: any create/change/delete/rename under the folder is a hint.</summary>
public sealed class DirectoryWatcher : IDisposable
{
    private readonly FileSystemWatcher? _w;

    public DirectoryWatcher(string path, bool subtree, Area area, Action<Area> raise, Action<string, string, string> report)
    {
        if (!Directory.Exists(path)) { report("dir:" + path, "unavailable", "missing"); return; }
        try
        {
            _w = new FileSystemWatcher(path) { IncludeSubdirectories = subtree, InternalBufferSize = 64 * 1024,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size };
            void Hit(object? s, FileSystemEventArgs e) => raise(area);
            _w.Created += Hit; _w.Changed += Hit; _w.Deleted += Hit; _w.Renamed += (s, e) => raise(area);
            // A buffer overflow means events were lost: fall back to a full re-scan of that area.
            _w.Error += (s, e) => { raise(area); report("dir:" + path, "error", e.GetException().Message); };
            _w.EnableRaisingEvents = true;
            report("dir:" + path, "ok", "watching");
        }
        catch (Exception e) when (e is ArgumentException or UnauthorizedAccessException or IOException)
        {
            // FileSystemWatcher reports an unreadable directory (access denied) as FileNotFoundException; say what it means.
            report("dir:" + path, "unavailable", e is IOException && Directory.Exists(path) ? "cannot read directory (needs elevation?)" : e.GetType().Name);
        }
    }

    public void Dispose() => _w?.Dispose();
}

/// <summary>
/// Watches other people's persistence points (F4d) by comparing a cheap fingerprint on a timer, not by holding registry handles in their hives:
/// an open handle can delay or force the unload of a hive when its owner signs out. Also notices someone signing in or out. A change is only a
/// hint; the autorun sensor does the real read. Detection latency is the interval.
/// </summary>
public sealed class PeoplePoller : IDisposable
{
    private readonly Timer _timer;
    private string? _last;

    public PeoplePoller(TimeSpan interval, Func<string> fingerprint, Action<Area> raise, Action<string, string, string> report)
    {
        string? Read()
        {
            try { return fingerprint(); }
            catch (Exception e) { report("people", "error", e.GetType().Name + ": " + e.Message); return null; }   // a timer callback must never throw
        }
        _last = Read();
        report("people", _last is null ? "error" : "ok", _last is null ? "first read failed" : $"polling every {interval.TotalSeconds:0} s");
        _timer = new Timer(_ =>
        {
            var now = Read();
            if (now is null || now == _last) return;
            _last = now;
            raise(Area.Autorun);
        }, null, interval, interval);
    }

    public void Dispose() => _timer.Dispose();
}

/// <summary>
/// Cheap new-process detector: a PID-only toolhelp snapshot (no OpenProcess, no hashing) on a timer.
/// Gap, by design: a process that starts and exits between ticks is missed until ETW/Sysmon (Phase 4).
/// </summary>
public sealed class ProcessPoller : IDisposable
{
    private readonly Timer _timer;
    private HashSet<uint> _known;

    public ProcessPoller(TimeSpan interval, Action<Area> raise)
    {
        _known = ProcessSensor.SnapshotPids();
        _timer = new Timer(_ =>
        {
            var now = ProcessSensor.SnapshotPids();
            var fresh = now.Any(p => !_known.Contains(p));
            _known = now;
            if (fresh) raise(Area.Process);
        }, null, interval, interval);
    }

    public void Dispose() => _timer.Dispose();
}
