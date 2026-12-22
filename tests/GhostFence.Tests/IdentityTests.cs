using GhostFence.Engine;

namespace GhostFence.Tests;

public class IdentityTests
{
    private static readonly DateTime T0 = new(2026, 12, 22, 12, 0, 0, DateTimeKind.Utc);

    private static string Ev(int id, params (string Name, string Value)[] data) => $"""
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System><EventID>{id}</EventID><Channel>Security</Channel><EventRecordID>{Guid.NewGuid().GetHashCode() & 0xFFFFFF}</EventRecordID>
            <TimeCreated SystemTime="2026-12-22T12:00:00.000Z"/></System>
          <EventData>{string.Concat(data.Select(d => $"<Data Name=\"{d.Name}\">{d.Value}</Data>"))}</EventData>
        </Event>
        """;

    [Theory]
    [InlineData("-", "local")] [InlineData("::1", "local")] [InlineData("127.0.0.1", "local")] [InlineData("", "local")]
    [InlineData("192.168.1.20", "lan")] [InlineData("10.4.5.6", "lan")] [InlineData("172.20.0.1", "lan")] [InlineData("172.32.0.1", "internet")]
    [InlineData("100.100.1.1", "lan")] [InlineData("fe80::1", "lan")] [InlineData("fd00::5", "lan")] [InlineData("::ffff:192.168.1.5", "lan")]
    [InlineData("203.0.113.9", "internet")] [InlineData("2001:db8::1", "internet")]
    public void An_address_is_local_lan_or_internet(string ip, string expected) => Assert.Equal(expected, Identity.Origin(ip));

    [Theory]
    [InlineData("10", "203.0.113.9", "remote_logon_internet")]
    [InlineData("10", "192.168.1.20", "remote_logon")]
    [InlineData("3", "203.0.113.9", "network_logon_internet")]
    [InlineData("3", "192.168.1.20", "network_logon_lan")]
    [InlineData("7", "203.0.113.9", "reconnect_logon_internet")]
    [InlineData("3", "-", null)]            // this PC talking to itself
    [InlineData("3", "::1", null)]
    public void A_successful_logon_is_labelled_by_type_and_origin(string type, string ip, string? expected)
    {
        var item = EventMap.Parse(Ev(4624, ("TargetUserName", "bob"), ("LogonType", type), ("IpAddress", ip)));
        Assert.Equal(expected, item?.Obs.Action);
        if (expected is not null) Assert.Contains($"bob from {ip}", item!.Obs.CommandLine);
    }

    [Fact]
    public void A_computer_account_and_a_local_remote_desktop_session_are_handled()
    {
        Assert.Null(EventMap.Parse(Ev(4624, ("TargetUserName", "PC$"), ("LogonType", "3"), ("IpAddress", "192.168.1.9"))));
        Assert.Equal("remote_logon", EventMap.Parse(Ev(4624, ("TargetUserName", "bob"), ("LogonType", "10"), ("IpAddress", "-")))?.Obs.Action);   // type 10 is always kept
    }

    [Fact]
    public void Account_events_name_the_account_and_who_did_it_and_only_the_administrators_group_is_serious()
    {
        var made = EventMap.Parse(Ev(4720, ("TargetUserName", "backdoor"), ("SubjectUserName", "bob")))!.Obs;
        Assert.Equal("account_created", made.Action);
        Assert.Equal("backdoor was created by bob", made.CommandLine);
        Assert.Equal("admin_group_member_added", EventMap.Parse(Ev(4732, ("TargetUserName", "Administrators"), ("TargetSid", "S-1-5-32-544"), ("MemberName", "backdoor"), ("SubjectUserName", "bob")))!.Obs.Action);
        Assert.Equal("group_member_added", EventMap.Parse(Ev(4732, ("TargetUserName", "Users"), ("TargetSid", "S-1-5-32-545"), ("SubjectUserName", "bob")))!.Obs.Action);
    }

    [Fact]
    public void A_clock_change_is_kept_only_when_it_is_large()
    {
        Assert.Null(EventMap.Parse(Ev(4616, ("PreviousTime", "2026-12-22T12:00:00Z"), ("NewTime", "2026-12-22T12:00:02Z"), ("SubjectUserName", "LOCAL SERVICE"))));
        var big = EventMap.Parse(Ev(4616, ("PreviousTime", "2026-12-22T12:00:00Z"), ("NewTime", "2026-12-21T12:00:00Z"), ("SubjectUserName", "bob")))!.Obs;
        Assert.Equal("time_changed", big.Action);
        Assert.Contains("1440 minutes back", big.CommandLine);
    }

    [Fact]
    public void Repeated_failures_from_one_address_become_a_guessing_event_once_and_a_later_success_becomes_the_worst_case()
    {
        using var t = new TempStore();
        var pl = new Pipeline(t.Store, new Dictionary<Area, ISensor>());
        for (var i = 1; i <= 6; i++)
            pl.Ingest(new EventItem(new Observation("Security", Category.Event, "failed_logon", $"event:security:{i}", T0.AddSeconds(i)) { CommandLine = "bob from 203.0.113.9 (type 3)" }, Area.None, null), T0.AddMinutes(1));
        Assert.Equal(1L, t.Store.Scalar("SELECT COUNT(*) FROM observations WHERE action='logon_guessing'"));   // at the fifth, not at every attempt
        Assert.Equal(0L, t.Store.Scalar("SELECT COUNT(*) FROM observations WHERE action='logon_after_failures'"));

        pl.Ingest(new EventItem(new Observation("Security", Category.Event, "network_logon_internet", "event:security:99", T0.AddMinutes(2)) { User = "bob", CommandLine = "bob from 203.0.113.9 (type 3)" }, Area.None, null), T0.AddMinutes(2));
        Assert.Equal(1L, t.Store.Scalar("SELECT COUNT(*) FROM observations WHERE action='logon_after_failures'"));
    }

    [Fact]
    public void Failures_from_different_addresses_and_from_this_pc_do_not_add_up()
    {
        using var t = new TempStore();
        var pl = new Pipeline(t.Store, new Dictionary<Area, ISensor>());
        for (var i = 1; i <= 8; i++)
            pl.Ingest(new EventItem(new Observation("Security", Category.Event, "failed_logon", $"event:security:{i}", T0.AddSeconds(i)) { CommandLine = $"bob from 203.0.113.{i} (type 3)" }, Area.None, null), T0);
        for (var i = 20; i <= 30; i++)
            pl.Ingest(new EventItem(new Observation("Security", Category.Event, "failed_logon", $"event:security:{i}", T0.AddSeconds(i)) { CommandLine = "bob at this PC (type 2)" }, Area.None, null), T0);
        Assert.Equal(0L, t.Store.Scalar("SELECT COUNT(*) FROM observations WHERE action='logon_guessing'"));
    }

    [Fact]
    public void Weak_events_are_only_listed_as_seen_and_strong_ones_are_alerts()
    {
        var m = Model.Default;
        double Risk(string label) => m.Score([label], []);
        foreach (var seen in new[] { "failed_logon", "network_logon_lan", "reconnect_logon", "explicit_credentials", "account_disabled", "group_member_added" })
            Assert.True(Risk(seen) < m.Cfg.MinIncidentRisk, seen);
        foreach (var alert in new[] { "remote_logon", "remote_logon_internet", "network_logon_internet", "logon_guessing", "logon_after_failures", "account_created", "admin_group_member_added", "account_lockout", "time_changed" })
            Assert.True(Risk(alert) >= m.Cfg.MinIncidentRisk, alert);
        foreach (var label in new[] { "remote_logon", "remote_logon_internet", "logon_guessing", "logon_after_failures", "account_created", "admin_group_member_added", "account_lockout", "time_changed" })
            Assert.False(string.IsNullOrEmpty(m.Cfg.EventTitles?.GetValueOrDefault(label)), $"{label} has no title");
    }
}