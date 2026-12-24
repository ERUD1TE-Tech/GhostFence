using GhostFence.Client;

namespace GhostFence.Tests;

/// <summary>The owner's "Nothing to alert at the moment." is shown only when it is known to be true.</summary>
public class NowTextTests
{
    [Fact]
    public void The_owners_wording_shows_only_when_alerts_loaded_and_every_source_is_ok()
    {
        Assert.Equal("Monitoring Active.", NowText.Headline);
        Assert.Equal("Nothing to alert at the moment.", NowText.Idle(alertsLoaded: true, allSourcesOk: true));
    }

    [Theory]
    [InlineData(false, true)]    // first reading, or the alert list failed to load
    [InlineData(false, false)]
    [InlineData(true, false)]    // some source cannot be read
    public void Anything_less_never_says_nothing_to_alert(bool loaded, bool full)
    {
        var line = NowText.Idle(loaded, full);
        Assert.NotEqual(NowText.Clear, line);
        Assert.DoesNotContain("Nothing to alert", line);
    }

    [Fact]
    public void A_partial_source_says_so_plainly()
    {
        Assert.Equal("Some sources can't be read yet. No alerts so far.", NowText.Idle(true, false));
        Assert.Equal("Checking for alerts…", NowText.Idle(false, true));
    }
}
