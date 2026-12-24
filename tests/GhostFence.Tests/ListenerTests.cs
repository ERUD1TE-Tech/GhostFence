using System.Net;
using GhostFence.Engine;

namespace GhostFence.Tests;

public class ListenerTests
{
    sealed class Fake(params Listener[] rows) : IListenerSource { public IReadOnlyList<Listener> Read() => rows; }

    static Listener L(string ip, int port, int pid = 100, string? img = @"C:\app\a.exe", ListenerProtocol p = ListenerProtocol.Tcp) =>
        new(p, IPAddress.Parse(ip), port, pid, img);

    [Theory]
    [InlineData("127.0.0.1", BindScope.Loopback)]
    [InlineData("::1", BindScope.Loopback)]
    [InlineData("0.0.0.0", BindScope.AnyAddress)]
    [InlineData("::", BindScope.AnyAddress)]
    [InlineData("192.168.1.5", BindScope.Specific)]
    [InlineData("fe80::1", BindScope.Specific)]
    [InlineData("::ffff:127.0.0.1", BindScope.Loopback)]
    public void Scope_classifies_bind_address(string ip, BindScope expected) =>
        Assert.Equal(expected, L(ip, 80).Scope);

    [Fact]
    public void Diff_reports_opened_and_closed()
    {
        var keep = L("0.0.0.0", 80);
        var gone = L("127.0.0.1", 9000);
        var fresh = L("::", 443, img: @"C:\app\b.exe");
        var d = Listeners.Diff(new Fake(keep, gone).Read(), new Fake(keep, fresh).Read());
        Assert.Equal([fresh], d.Opened);
        Assert.Equal([gone], d.Closed);
    }

    [Fact]
    public void Pid_change_for_same_listener_is_no_change()
    {
        var d = Listeners.Diff([L("0.0.0.0", 80, pid: 1)], [L("0.0.0.0", 80, pid: 999)]);
        Assert.Empty(d.Opened); Assert.Empty(d.Closed);
    }

    [Fact]
    public void Same_port_by_different_image_or_protocol_is_a_different_listener()
    {
        var d = Listeners.Diff([L("0.0.0.0", 80)], [L("0.0.0.0", 80, img: @"C:\evil.exe"), L("0.0.0.0", 80, p: ListenerProtocol.Udp)]);
        Assert.Equal(2, d.Opened.Count); Assert.Single(d.Closed);
    }

    [Fact]
    public void Unresolved_owner_is_labelled_not_suspicious_and_diffs_stably()
    {
        var u = L("0.0.0.0", 5, img: null);
        Assert.Equal("unresolved", u.ProcessName);
        Assert.Contains("unresolved", Listeners.Describe(u));
        var d = Listeners.Diff([u], [u with { Pid = 7 }]);
        Assert.Empty(d.Opened); Assert.Empty(d.Closed);
    }

    [Fact]
    public void Real_machine_read_returns_rows_with_valid_ports()
    {
        var rows = new NativeListenerSource().Read();
        Assert.All(rows, r => Assert.InRange(r.Port, 1, 65535));
    }
}
