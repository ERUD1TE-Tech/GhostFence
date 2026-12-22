using GhostFence.Engine;
using Xunit;

namespace GhostFence.Tests;

public class WinLogTests
{
    private const string Xml = """
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Channel>Microsoft-Windows-CodeIntegrity/Operational</Channel>
        <EventID>3033</EventID><EventRecordID>77</EventRecordID><TimeCreated SystemTime="2026-12-22T10:00:00.000Z"/></System><EventData/></Event>
        """;

    [Fact]
    public void Catalogue_loads_and_covers_many_logs()
    {
        Assert.True(WinLog.Catalogue.Length > 100);
        Assert.True(WinLog.Catalogue.Select(e => e.Channel).Distinct().Count() >= 20);
        Assert.DoesNotContain(WinLog.Catalogue, e => e.Channel == "Security" && e.Id == 4663);   // too noisy to record
    }

    [Fact]
    public void A_catalogued_event_is_stored_as_a_minor_event_not_an_alert()
    {
        var def = WinLog.Catalogue.FirstOrDefault(e => e.Channel.StartsWith("Microsoft-Windows-CodeIntegrity"));
        if (def is null) return;
        var item = EventMap.Parse(Xml.Replace("3033", def.Id.ToString()));
        Assert.NotNull(item);
        Assert.Null(item!.Finding);
        Assert.Equal(Category.Event, item.Obs.Category);
        Assert.Contains("CodeIntegrity log", item.Obs.Action);
    }

    [Fact]
    public void A_flood_of_one_kind_is_capped_per_hour()
    {
        var t = new DateTime(2026, 12, 22, 10, 5, 0, DateTimeKind.Utc);
        var allowed = Enumerable.Range(0, 300).Count(_ => WinLog.Allow("flood test", t));
        Assert.Equal(200, allowed);
        Assert.True(WinLog.Allow("flood test", t.AddHours(1)));
    }
}
