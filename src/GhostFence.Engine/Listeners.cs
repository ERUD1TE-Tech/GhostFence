using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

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
/// <see cref="ImagePath"/> is null when the owner could not be resolved (exited, protected, or access denied):
/// that is "unresolved", not "suspicious".
/// </summary>
public sealed record Listener(ListenerProtocol Protocol, IPAddress Address, int Port, int Pid, string? ImagePath)
{
    public BindScope Scope => Address.IsIPv4MappedToIPv6 ? Classify(Address.MapToIPv4()) : Classify(Address);

    public string ProcessName => ImagePath is null ? "unresolved"
        : Pid is 0 or 4 && ImagePath == "System" ? "System" : Path.GetFileName(ImagePath);

    /// <summary>Identity for diffing: deliberately excludes the PID so a restart of the same program is not a change.</summary>
    public (ListenerProtocol, string, int, string) Key => (Protocol, Address.ToString(), Port, ImagePath ?? "(unresolved)");

    static BindScope Classify(IPAddress a) =>
        IPAddress.IsLoopback(a) ? BindScope.Loopback
        : a.Equals(IPAddress.Any) || a.Equals(IPAddress.IPv6Any) ? BindScope.AnyAddress
        : BindScope.Specific;
}

public sealed record ListenerDiff(IReadOnlyList<Listener> Opened, IReadOnlyList<Listener> Closed);

/// <summary>Seam so tests never touch the real network stack.</summary>
public interface IListenerSource { IReadOnlyList<Listener> Read(); }

public static class Listeners
{
    /// <summary>Opened = in <paramref name="after"/> but not <paramref name="before"/>; Closed = the reverse. Keyed by
    /// (protocol, address, port, image path); PID changes are ignored. Duplicate keys (several workers sharing a port) collapse.</summary>
    public static ListenerDiff Diff(IEnumerable<Listener> before, IEnumerable<Listener> after)
    {
        var b = before.GroupBy(l => l.Key).ToDictionary(g => g.Key, g => g.First());
        var a = after.GroupBy(l => l.Key).ToDictionary(g => g.Key, g => g.First());
        return new ListenerDiff(
            a.Where(p => !b.ContainsKey(p.Key)).Select(p => p.Value).ToList(),
            b.Where(p => !a.ContainsKey(p.Key)).Select(p => p.Value).ToList());
    }

    public static string Describe(Listener l) =>
        $"{(l.Protocol == ListenerProtocol.Tcp ? "TCP" : "UDP")} {Fmt(l.Address)}:{l.Port}  {l.Scope,-10} pid {l.Pid}  {l.ProcessName}" +
        (l.ImagePath is { } p && p != l.ProcessName ? $"  [{p}]" : "");

    static string Fmt(IPAddress a) => a.AddressFamily == AddressFamily.InterNetworkV6 ? $"[{a}]" : a.ToString();
}

/// <summary>Read-only P/Invoke source: GetExtendedTcpTable (listeners only) and GetExtendedUdpTable, IPv4 and IPv6.
/// No admin needed. Owner image paths use PROCESS_QUERY_LIMITED_INFORMATION and are cached per call.</summary>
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

    delegate uint TableFn(IntPtr t, ref int size, bool sort, int af, int cls, uint r);

    public IReadOnlyList<Listener> Read()
    {
        var names = new Dictionary<int, string?>();
        var rows = new List<Listener>();
        // Row sizes: TCP4 24 (state,la,lp,ra,rp,pid), TCP6 56, UDP4 12 (addr,port,pid), UDP6 28.
        Table(GetExtendedTcpTable, AfInet, TcpListenerClass, 24, (p, o) => new Listener(ListenerProtocol.Tcp,
            new IPAddress((uint)Marshal.ReadInt32(p, o + 4)), Port(Marshal.ReadInt32(p, o + 8)), Marshal.ReadInt32(p, o + 20), null), rows, names);
        Table(GetExtendedTcpTable, AfInet6, TcpListenerClass, 56, (p, o) => V6(ListenerProtocol.Tcp, p, o, o + 20, o + 52), rows, names);
        Table(GetExtendedUdpTable, AfInet, UdpClass, 12, (p, o) => new Listener(ListenerProtocol.Udp,
            new IPAddress((uint)Marshal.ReadInt32(p, o)), Port(Marshal.ReadInt32(p, o + 4)), Marshal.ReadInt32(p, o + 8), null), rows, names);
        Table(GetExtendedUdpTable, AfInet6, UdpClass, 28, (p, o) => V6(ListenerProtocol.Udp, p, o, o + 20, o + 24), rows, names);
        return rows;
    }

    static Listener V6(ListenerProtocol proto, IntPtr p, int o, int portOff, int pidOff)
    {
        var b = new byte[16]; Marshal.Copy(p + o, b, 0, 16);
        return new Listener(proto, new IPAddress(b, Marshal.ReadInt32(p, o + 16) & 0xFFFFFFFF), Port(Marshal.ReadInt32(p, portOff)), Marshal.ReadInt32(p, pidOff), null);
    }

    static int Port(int raw) => ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF);

    static void Table(TableFn fn, int af, int cls, int rowSize, Func<IntPtr, int, Listener> row, List<Listener> into, Dictionary<int, string?> names)
    {
        int size = 0;
        for (var attempt = 0; attempt < 5; attempt++)
        {
            var buf = Marshal.AllocHGlobal(Math.Max(size, 4));
            try
            {
                var rc = fn(buf, ref size, false, af, cls, 0);
                if (rc == 122) continue; // ERROR_INSUFFICIENT_BUFFER: size now holds the required length, table grew; retry
                if (rc != 0) return;     // failure-tolerant: this table is skipped, the others still report
                var n = Marshal.ReadInt32(buf);
                for (var i = 0; i < n; i++)
                {
                    var l = row(buf, 4 + i * rowSize);
                    if (!names.TryGetValue(l.Pid, out var path)) names[l.Pid] = path = ImagePath(l.Pid);
                    into.Add(l with { ImagePath = path });
                }
                return;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
    }

    static string? ImagePath(int pid)
    {
        if (pid is 0 or 4) return "System";
        var h = OpenProcess(QueryLimited, false, (uint)pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var sb = new char[1024]; uint len = (uint)sb.Length;
            return QueryFullProcessImageNameW(h, 0, sb, ref len) ? new string(sb, 0, (int)len) : null;
        }
        finally { CloseHandle(h); }
    }
}
