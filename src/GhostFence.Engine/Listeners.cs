using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace GhostFence.Engine;

public enum ListenerProtocol { Tcp, Udp }

/// <summary>How wide the local bind is. This is a property of the bind address only.</summary>
public enum BindScope { Loopback, AnyAddress, Specific }

/// <summary>
/// One listening TCP socket or bound UDP endpoint, as the OS reports it at the instant of the read.
/// HONEST LIMITS: the bind address is NOT remote accessibility (the Windows firewall, NAT, a router or
/// a VPN may block or expose it regardless); a snapshot is NOT a flow log (it shows who is listening, never
/// who connected, and a listener that opens and closes between two reads is invisible); firewall and NAT
/// state are unknown to this type. UDP has no "listening" state, so a UDP row means "bound", nothing more.
/// <see cref="ImagePath"/> is null when the owner could not be resolved (exited, protected, access denied, or its PID was reused):
/// that is "owner not visible", not "suspicious". <see cref="Services"/> names the Windows services a shared host (svchost) runs under this PID.
/// </summary>
public sealed record Listener(ListenerProtocol Protocol, IPAddress Address, int Port, int Pid, string? ImagePath, string[]? Services = null)
{
    /// <summary>Ports from here up are the OS's pick-any range: a program's port there changes every run, so the port is not part of its identity.</summary>
    internal const int DynamicFrom = 49152;

    public BindScope Scope => Address.IsIPv4MappedToIPv6 ? Classify(Address.MapToIPv4()) : Classify(Address);

    public string ProcessName => ImagePath is null ? "unresolved"
        : Pid is 0 or 4 && ImagePath == "System" ? "System" : Path.GetFileName(ImagePath);

    /// <summary>"svchost.exe (Dnscache)": the program, plus the services a shared host runs here.</summary>
    public string Owner => Services is { Length: > 0 } s ? $"{ProcessName} ({string.Join(", ", s.Take(3))}{(s.Length > 3 ? $" +{s.Length - 3}" : "")})" : ProcessName;

    /// <summary>
    /// What makes a listener "the same one" next time: protocol, bind scope (not the exact address: IPv4 and IPv6 any-address are one), port (one
    /// "dynamic" bucket from 49152, where the OS picks) and the owner's image path. The PID is deliberately not in it, so a restart is not a change.
    /// </summary>
    public string Key => $"listen:{(Protocol == ListenerProtocol.Tcp ? "tcp" : "udp")}|{Scope.ToString().ToLowerInvariant()}|{(Port >= DynamicFrom ? "dyn" : Port.ToString())}|{(ImagePath ?? "?").ToLowerInvariant()}";

    static BindScope Classify(IPAddress a) =>
        IPAddress.IsLoopback(a) ? BindScope.Loopback
        : a.Equals(IPAddress.Any) || a.Equals(IPAddress.IPv6Any) ? BindScope.AnyAddress
        : BindScope.Specific;
}

public sealed record ListenerDiff(IReadOnlyList<Listener> Opened, IReadOnlyList<Listener> Closed);

/// <summary>What one read returned. <paramref name="FailedTables"/> counts OS tables that could not be read (of 4): rows may then be missing, so the read is partial.</summary>
public sealed record ListenerRead(IReadOnlyList<Listener> Rows, int FailedTables = 0);

/// <summary>Seam so tests never touch the real network stack.</summary>
public interface IListenerSource { ListenerRead Read(); }

public static class Listeners
{
    /// <summary>Opened = in <paramref name="after"/> but not <paramref name="before"/>; Closed = the reverse. Keyed by <see cref="Listener.Key"/>;
    /// PID changes are ignored. Duplicate keys (several workers sharing a port) collapse.</summary>
    public static ListenerDiff Diff(IEnumerable<Listener> before, IEnumerable<Listener> after)
    {
        var b = before.GroupBy(l => l.Key).ToDictionary(g => g.Key, g => g.First());
        var a = after.GroupBy(l => l.Key).ToDictionary(g => g.Key, g => g.First());
        return new ListenerDiff(
            a.Where(p => !b.ContainsKey(p.Key)).Select(p => p.Value).ToList(),
            b.Where(p => !a.ContainsKey(p.Key)).Select(p => p.Value).ToList());
    }

    public static string Describe(Listener l) =>
        $"{(l.Protocol == ListenerProtocol.Tcp ? "TCP" : "UDP")} {Fmt(l.Address)}:{l.Port}  {l.Scope,-10} pid {l.Pid}  {l.Owner}" +
        (l.ImagePath is { } p && p != l.ProcessName ? $"  [{p}]" : "");

    public static string Fmt(IPAddress a) => a.AddressFamily == AddressFamily.InterNetworkV6 ? $"[{a}]" : a.ToString();
}

/// <summary>
/// The "Listening ports" sensor (docs/rnd/LISTENERS_DESIGN.md). One Listener entity per distinct <see cref="Listener.Key"/>, enriched with the owner
/// file's hash and signature like every other sensor, so the normal baseline, findings and scoring decide what it means. Listeners whose owner cannot
/// be seen are counted as Uninspected (a coverage gap listed in the health detail) and produce no entity at all, so they can never be scored.
/// A read that failed or returned nothing is an Error: it does not seed, and nothing may be called gone because of it.
/// </summary>
public sealed class ListenerSensor(FileInspector fi, IListenerSource source) : ISensor
{
    /// <summary>Bounds the rows one scan can produce; what is beyond it is counted Hidden (the scan is then partial).</summary>
    internal const int MaxEntities = 1024;

    public string Name => "listeners";
    public Category[] Covers => [Category.Listener];

    public IEnumerable<Observation> Collect(DateTime now, SensorReport rep)
    {
        // Below-normal for the whole read: this runs on the monitor loop's thread, which must stay available for the people waiting on it.
        var thread = Thread.CurrentThread;
        var was = thread.Priority;
        thread.Priority = ThreadPriority.BelowNormal;
        try { return Read(now, rep); }
        finally { thread.Priority = was; }
    }

    private List<Observation> Read(DateTime now, SensorReport rep)
    {
        var read = source.Read();
        if (read.FailedTables > 0) rep.Error = $"{read.FailedTables} of 4 listener tables could not be read";
        else if (read.Rows.Count == 0) rep.Error = "no listeners were read";
        var found = new Dictionary<string, Observation>();
        var blind = 0;
        foreach (var l in read.Rows.OrderBy(l => l.Address.ToString(), StringComparer.Ordinal).ThenBy(l => l.Pid))
        {
            if (l.ImagePath is null) { rep.Uninspected++; blind++; continue; }
            if (found.ContainsKey(l.Key)) continue;
            if (found.Count >= MaxEntities) { rep.Hidden++; continue; }
            // PID 4 is the kernel: its image is ntoskrnl.exe, which can be checked like any file.
            var path = l.ImagePath == "System" ? Path.Combine(Environment.SystemDirectory, "ntoskrnl.exe") : l.ImagePath;
            found[l.Key] = Sensing.Enrich(new Observation("listeners", Category.Listener, "seen", l.Key, now)
            {
                ExecutablePath = path,
                RawPayload = JsonSerializer.Serialize(new
                {
                    protocol = l.Protocol == ListenerProtocol.Tcp ? "TCP" : "UDP", address = Listeners.Fmt(l.Address), port = l.Port,
                    scope = l.Scope.ToString(), pid = l.Pid, owner = l.Owner, services = l.Services ?? [],
                }),
            }, fi, rep);
        }
        if (blind > 0) rep.Note = $"owner not visible for {blind} listener(s); they are counted, not judged";
        return [.. found.Values];
    }
}

/// <summary>
/// Per-sensor silent seeding. The marker is a row in <c>meta</c> (no migration). Until it exists, a COMPLETE first read is written to the baseline as
/// state (no finding, no alert, one ledger line) and the marker is set; an incomplete read seeds nothing and gives no verdicts. Every sensor that
/// already had a baseline keeps it untouched.
/// </summary>
public static class ListenerSeed
{
    private const string Marker = "seeded:listeners";

    public static bool Seeded(Store s) => s.Scalar("SELECT 1 FROM meta WHERE key=$k", null, ("$k", Marker)) is not null;

    private static SensorResult? Of(Scan scan) => scan.Sensors.FirstOrDefault(x => x.Name == "listeners");

    /// <summary>What a diff may look at: without the marker the listeners are not judged at all (no baseline to compare with, so each would look new).</summary>
    public static Scan ForDiff(Store s, Scan scan) =>
        Of(scan) is null || Seeded(s) ? scan : scan with { Observations = [.. scan.Observations.Where(o => o.Category != Category.Listener)] };

    /// <summary>Seeds from this scan if the sensor ran, was never seeded and read everything. Returns the scan to diff.</summary>
    public static Scan Apply(Store s, Scan scan)
    {
        if (Of(scan) is { } r && !Seeded(s) && r.Report.Complete)
        {
            var items = scan.Observations.Where(o => o.Category == Category.Listener).ToList();
            using var tx = s.Conn.BeginTransaction();
            Baseline.Put(s, tx, items, scan.TimeUtc);
            Mark(s, tx, items.Count, scan.TimeUtc);
            tx.Commit();
        }
        return ForDiff(s, scan);
    }

    /// <summary>After a full re-baseline (which replaced every baseline row): the marker follows what the baseline now holds.</summary>
    internal static void AfterTake(Store s, Microsoft.Data.Sqlite.SqliteTransaction tx, Scan scan)
    {
        s.Exec("DELETE FROM meta WHERE key=$k", tx, ("$k", Marker));
        if (Of(scan) is { } r && r.Report.Complete) Mark(s, tx, scan.Observations.Count(o => o.Category == Category.Listener), scan.TimeUtc);
    }

    private static void Mark(Store s, Microsoft.Data.Sqlite.SqliteTransaction tx, int count, DateTime now)
    {
        s.Exec("INSERT OR REPLACE INTO meta(key,value) VALUES($k,1)", tx, ("$k", Marker));
        Ledger.Append(s, $"listening ports baseline: {count} listeners", now, tx);
    }
}

/// <summary>Read-only P/Invoke source: GetExtendedTcpTable (listeners only) and GetExtendedUdpTable, IPv4 and IPv6.
/// No admin needed. Owner image paths use PROCESS_QUERY_LIMITED_INFORMATION (the Host runs as LocalSystem, so this is where protected owners resolve),
/// bound to the process start time so a recycled PID is not mis-attributed; svchost owners also get their service names from the service control manager.</summary>
public sealed class NativeListenerSource : IListenerSource
{
    const int AfInet = 2, AfInet6 = 23, TcpListenerClass = 3, UdpClass = 1;
    const uint QueryLimited = 0x1000;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int af, int cls, uint reserved);
    [DllImport("iphlpapi.dll", SetLastError = true)]
    static extern uint GetExtendedUdpTable(IntPtr table, ref int size, bool sort, int af, int cls, uint reserved);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool QueryFullProcessImageNameW(IntPtr h, uint flags, char[] name, ref uint size);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetProcessTimes(IntPtr h, out long created, out long exited, out long kernel, out long user);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern IntPtr OpenSCManagerW(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool CloseServiceHandle(IntPtr h);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool EnumServicesStatusExW(IntPtr scm, int infoLevel, uint type, uint state, IntPtr buf, uint size, out uint needed, out uint returned, ref uint resume, string? group);

    [StructLayout(LayoutKind.Sequential)]
    struct ServiceRow
    {
        public IntPtr Name, Display;
        public uint Type, State, Controls, ExitCode, SpecificExit, Checkpoint, WaitHint, Pid, Flags;
    }

    delegate uint TableFn(IntPtr t, ref int size, bool sort, int af, int cls, uint r);

    public ListenerRead Read()
    {
        // Anything that started after this instant cannot be what the tables below list: a process with a listed PID but a later start is a reused PID.
        var readAt = DateTime.UtcNow.ToFileTimeUtc();
        var names = new Dictionary<int, string?>();
        var rows = new List<Listener>();
        // Row sizes: TCP4 24 (state,la,lp,ra,rp,pid), TCP6 56, UDP4 12 (addr,port,pid), UDP6 28.
        var failed = 0;
        if (!Table(GetExtendedTcpTable, AfInet, TcpListenerClass, 24, (p, o) => new Listener(ListenerProtocol.Tcp,
            new IPAddress((uint)Marshal.ReadInt32(p, o + 4)), Port(Marshal.ReadInt32(p, o + 8)), Marshal.ReadInt32(p, o + 20), null), rows, names, readAt)) failed++;
        if (!Table(GetExtendedTcpTable, AfInet6, TcpListenerClass, 56, (p, o) => V6(ListenerProtocol.Tcp, p, o, o + 20, o + 52), rows, names, readAt)) failed++;
        if (!Table(GetExtendedUdpTable, AfInet, UdpClass, 12, (p, o) => new Listener(ListenerProtocol.Udp,
            new IPAddress((uint)Marshal.ReadInt32(p, o)), Port(Marshal.ReadInt32(p, o + 4)), Marshal.ReadInt32(p, o + 8), null), rows, names, readAt)) failed++;
        if (!Table(GetExtendedUdpTable, AfInet6, UdpClass, 28, (p, o) => V6(ListenerProtocol.Udp, p, o, o + 20, o + 24), rows, names, readAt)) failed++;
        return new ListenerRead(AttachServices(rows), failed);
    }

    static Listener V6(ListenerProtocol proto, IntPtr p, int o, int portOff, int pidOff)
    {
        var b = new byte[16]; Marshal.Copy(p + o, b, 0, 16);
        return new Listener(proto, new IPAddress(b, Marshal.ReadInt32(p, o + 16) & 0xFFFFFFFF), Port(Marshal.ReadInt32(p, portOff)), Marshal.ReadInt32(p, pidOff), null);
    }

    static int Port(int raw) => ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF);

    static bool Table(TableFn fn, int af, int cls, int rowSize, Func<IntPtr, int, Listener> row, List<Listener> into, Dictionary<int, string?> names, long readAt)
    {
        int size = 0;
        for (var attempt = 0; attempt < 5; attempt++)
        {
            var buf = Marshal.AllocHGlobal(Math.Max(size, 4));
            try
            {
                var rc = fn(buf, ref size, false, af, cls, 0);
                if (rc == 122) continue; // ERROR_INSUFFICIENT_BUFFER: size now holds the required length, table grew; retry
                if (rc != 0) return false; // this table is skipped and reported, the others still report
                var n = Marshal.ReadInt32(buf);
                for (var i = 0; i < n; i++)
                {
                    var l = row(buf, 4 + i * rowSize);
                    if (!names.TryGetValue(l.Pid, out var path)) names[l.Pid] = path = ImagePath(l.Pid, readAt);
                    into.Add(l with { ImagePath = path });
                }
                return true;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        return false;
    }

    /// <summary>The owner's image path, or null if it cannot be read or it started after <paramref name="notAfter"/> (a reused PID). PID 0 and 4 are "System".</summary>
    internal static string? ImagePath(int pid, long notAfter)
    {
        if (pid is 0 or 4) return "System";
        var h = OpenProcess(QueryLimited, false, (uint)pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            if (!GetProcessTimes(h, out var created, out _, out _, out _) || created > notAfter) return null;
            var sb = new char[1024]; uint len = (uint)sb.Length;
            return QueryFullProcessImageNameW(h, 0, sb, ref len) ? new string(sb, 0, (int)len) : null;
        }
        finally { CloseHandle(h); }
    }

    /// <summary>Names the services each svchost owner hosts (one SCM call, only when such an owner exists). A failed lookup just leaves the plain program name.</summary>
    static IReadOnlyList<Listener> AttachServices(List<Listener> rows)
    {
        if (!rows.Any(l => l.ImagePath is { } p && p.EndsWith(@"\svchost.exe", StringComparison.OrdinalIgnoreCase))) return rows;
        var byPid = ServicesByPid();
        return [.. rows.Select(l => l.ImagePath is { } p && p.EndsWith(@"\svchost.exe", StringComparison.OrdinalIgnoreCase) && byPid.TryGetValue((uint)l.Pid, out var s)
            ? l with { Services = [.. s.Order(StringComparer.OrdinalIgnoreCase)] } : l)];
    }

    internal static Dictionary<uint, List<string>> ServicesByPid()
    {
        var map = new Dictionary<uint, List<string>>();
        var scm = OpenSCManagerW(null, null, 0x4 /*SC_MANAGER_ENUMERATE_SERVICE*/);
        if (scm == IntPtr.Zero) return map;
        try
        {
            uint size = 0, resume = 0;
            for (var attempt = 0; attempt < 3; attempt++)
            {
                var buf = Marshal.AllocHGlobal(Math.Max((int)size, 8));
                try
                {
                    // SC_ENUM_PROCESS_INFO, SERVICE_WIN32 (0x30), SERVICE_ACTIVE (1)
                    var ok = EnumServicesStatusExW(scm, 0, 0x30, 1, buf, size, out var needed, out var returned, ref resume, null);
                    if (!ok && needed > size) { size = needed; resume = 0; continue; }
                    if (!ok) return map;
                    var step = Marshal.SizeOf<ServiceRow>();
                    for (var i = 0; i < returned; i++)
                    {
                        var r = Marshal.PtrToStructure<ServiceRow>(buf + i * step);
                        if (r.Pid != 0 && Marshal.PtrToStringUni(r.Name) is { } name)
                            (map.TryGetValue(r.Pid, out var l) ? l : map[r.Pid] = []).Add(name);
                    }
                    return map;
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
            return map;
        }
        finally { CloseServiceHandle(scm); }
    }
}
