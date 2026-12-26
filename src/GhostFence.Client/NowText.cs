namespace GhostFence.Client;

/// <summary>
/// What the Now screen says when there is nothing to alert. The owner's wording is shown only when GhostFence has loaded the alert list for the
/// current reading, every source reports "ok" and no events were missed in the last day; otherwise the headline stays and the second line says
/// what is missing. No alert is hidden by this.
/// </summary>
public static class NowText
{
    public const string Headline = "Monitoring Active.";
    public const string Clear = "Nothing to alert at the moment.";
    public const string Loading = "Checking for alerts…";
    public const string Partial = "Some sources can't be read yet. No alerts so far.";
    public const string Missed = "Some events may have been missed in the last day. No alerts so far.";

    public static string Idle(bool alertsLoaded, bool allSourcesOk, bool eventsMissed = false) =>
        !alertsLoaded ? Loading : !allSourcesOk ? Partial : eventsMissed ? Missed : Clear;
}
