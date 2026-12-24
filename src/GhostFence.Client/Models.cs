namespace GhostFence.Client;

// The wire contract (docs/DESIGN.md section 9k), as the UI sees it. Property names are snake_case on the wire. A UI never
// computes a score or a verdict: everything here is what the backend said, and anything it did not say is null.

public sealed record MonitorInfo(string State, string? UpdatedAt, long? AgeSeconds);
public sealed record CoverageInfo(string Sensor, string State, long? Items, long? Hidden, long? Uninspected, string? UpdatedAt, long? AgeSeconds);
public sealed record DiagInfo(long Errors, string? LastErrorAt);
public sealed record HealthInfo(string Name, string Status, string Detail, string UpdatedAt);

/// <summary>Events GhostFence knows it did not see in the last 24 hours (log cleared, queue overflow, a failed save). Absent from an older monitor.</summary>
public sealed record GapInfo(long Recent, string? LatestAt, string? LatestReason);

public sealed record StatusInfo(int Protocol, int Schema, long Revision, long AlertSeq, string Now, MonitorInfo Monitor,
    int OpenIncidents, int NotableFindings, int ReviewItems, List<CoverageInfo> Coverage, DiagInfo Diag, List<HealthInfo> Health, GapInfo? Gaps = null);

public sealed record AlertCard(string Id, string Severity, double Risk, double Confidence, string Evidence, string Why, string Title,
    string Status, string FirstSeen, string LastSeen, int Members, long? AlertSeq, string? AlertedAt, bool PartialCoverage);

public sealed record Page<T>(List<T> Items, int Total, bool Truncated);
public sealed record WaitResult(long Revision, bool Changed);
public sealed record LedgerRow(long Seq, string Ts, string Payload);
public sealed record LedgerPage(List<LedgerRow> Items, bool Truncated);
public sealed record SeenGroup(string Title, string Label, string What, string? Detail, string? Program, string? StartedBy, string? User, string? Meaning, int Count, string FirstTs, string LastTs, bool Usual, string? Extra = null);
public sealed record SeenPage(List<SeenGroup> Items, bool Truncated, long NextBefore);

/// <summary>Why a reading is not a plain known value. Codes, not prose: wording.md owns the sentences.</summary>
public static class Why
{
    public const string Down = "down", Denied = "denied", Version = "version", Protocol = "protocol", Lost = "lost", Timeout = "timeout",
        Stale = "stale", NoReport = "no_report", Untrusted = "untrusted_server";
}

public enum ReadingState
{
    /// <summary>Fresh data from the monitor.</summary>
    Known,
    /// <summary>Nothing has been received yet. Never shown as "fine".</summary>
    Unknown,
    /// <summary>The monitor could not be reached; <see cref="Reading{T}.Value"/> is the last known data, if any.</summary>
    Unavailable,
    /// <summary>Data exists but the monitor says it has not reported lately.</summary>
    Stale,
    /// <summary>This account may not talk to the monitor.</summary>
    Denied,
}

/// <summary>A value together with how far it can be trusted. The UI renders from this, never from a bare value.</summary>
public sealed record Reading<T>(ReadingState State, T? Value, string? Reason, DateTime? At)
{
    public static Reading<T> Known(T value, DateTime at) => new(ReadingState.Known, value, null, at);
    public static Reading<T> Unknown() => new(ReadingState.Unknown, default, null, null);
    public Reading<T> Lost(string reason) => State == ReadingState.Denied ? this : this with { State = ReadingState.Unavailable, Reason = reason };
    public Reading<T> AsDenied() => this with { State = ReadingState.Denied, Reason = Why.Denied };
}

// Decisions (docs/DESIGN.md 9m). Every string in a preview was sanitised by the service; a window lays it out and adds nothing.
public sealed record DecisionSubject(string What, string Where, string Publisher, string Signature, string FirstSeen, string Why, string? CommandLine);
public sealed record DecisionPreview(string Nonce, string ExpiresAt, string StateHash, string Op, int Items, string Title,
    List<DecisionSubject> Subject, int More, string Effect, string Undo);
public sealed record DecisionUndo(string Op, List<string> Targets);
public sealed record DecisionResult(string Outcome, long Seq, int Changed, DecisionUndo Undo);
public sealed record CancelResult(string Outcome);

// Settings (docs/rnd/SETTINGS_DESIGN.md). Keys are the stored ones: alert_level, feature.process_audit, feature.event_logs, feature.minor_events,
// feature.listening_ports, snooze_until, quiet_hours, digest; locked "core.*" rows are display only. State is "on"/"off". The UI sends choices and shows what the
// monitor says is in effect; it never counts or decides.
public sealed record FeatureInfo(string Key, string Label, string Description, string State, bool Locked, string? Reason);
public sealed record WouldInterrupt(int Quiet, int Balanced, int Thorough);
/// <summary>One ledgered change. To put it back send <c>What = Old</c> with Expected <c>What = New</c> ("" clears a snooze or quiet hours).</summary>
public sealed record SettingsChange(string At, string What, string Old, string New);
/// <param name="Problems">Stored values that were damaged and replaced by their default (null from an older monitor).</param>
public sealed record SettingsInfo(int Schema, string AlertLevel, IReadOnlyList<FeatureInfo> Features, string? SnoozeUntil, string? QuietHours, string Digest,
    [property: System.Text.Json.Serialization.JsonPropertyName("would_interrupt_7d")] WouldInterrupt WouldInterrupt7d, IReadOnlyList<SettingsChange> History,
    IReadOnlyList<string>? Problems = null);
/// <summary>Null = leave as is. Features maps a key to "on"/"off". SnoozeUntil/QuietHours "" clear. Expected maps a key to the old value the caller saw ("" = absent); a different current value refuses the change.</summary>
public sealed record SettingsPatch(string? AlertLevel = null, IReadOnlyDictionary<string, string>? Features = null, string? SnoozeUntil = null,
    string? QuietHours = null, string? Digest = null, IReadOnlyDictionary<string, string>? Expected = null);
