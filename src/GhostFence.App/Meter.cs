using System.Runtime.InteropServices;

namespace GhostFence.App;

/// <summary>
/// Live CPU and memory of GhostFence's own two programs (the background service and this window), read from the Windows
/// performance counters, which an ordinary user may read even for a service running as SYSTEM.
/// </summary>
internal sealed class Meter : IDisposable
{
    [DllImport("pdh.dll", CharSet = CharSet.Unicode)] private static extern uint PdhOpenQuery(string? src, nint user, out nint q);
    [DllImport("pdh.dll", CharSet = CharSet.Unicode)] private static extern uint PdhAddEnglishCounterW(nint q, string path, nint user, out nint c);
    [DllImport("pdh.dll")] private static extern uint PdhCollectQueryData(nint q);
    [DllImport("pdh.dll")] private static extern uint PdhGetFormattedCounterValue(nint c, uint fmt, out uint type, out Value v);
    [DllImport("pdh.dll")] private static extern uint PdhCloseQuery(nint q);

    [StructLayout(LayoutKind.Explicit)] private struct Value { [FieldOffset(0)] public uint Status; [FieldOffset(8)] public double D; }
    private const uint Double = 0x200;

    private nint _q;
    private readonly List<nint> _cpu = [], _mem = [];

    public Meter()
    {
        if (PdhOpenQuery(null, 0, out _q) != 0) { _q = 0; return; }
        foreach (var p in new[] { "GhostFence.Host", "GhostFence.App" })
        {
            if (PdhAddEnglishCounterW(_q, $@"\Process({p})\% Processor Time", 0, out var c) == 0) _cpu.Add(c);
            if (PdhAddEnglishCounterW(_q, $@"\Process({p})\Working Set - Private", 0, out var m) == 0) _mem.Add(m);
        }
        PdhCollectQueryData(_q);
    }

    /// <summary>CPU as a percentage of one core and memory in MB, summed over both programs. Null when the counters are unreadable.</summary>
    public (double Cpu, double Mb)? Read()
    {
        if (_q == 0 || PdhCollectQueryData(_q) != 0) return null;
        double Sum(List<nint> l) => l.Sum(c => PdhGetFormattedCounterValue(c, Double, out _, out var v) == 0 && v.Status == 0 ? v.D : 0);
        return (Sum(_cpu), Sum(_mem) / 1048576);
    }

    public void Dispose() { if (_q != 0) PdhCloseQuery(_q); _q = 0; }
}
