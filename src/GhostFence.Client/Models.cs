namespace GhostFence.Client;

// The wire contract, as the UI sees it. Property names are snake_case on the wire. A UI never
// computes a score or a verdict: everything here is what the backend said, and anything it did not say is null.

public sealed record MonitorInfo(string State, string? UpdatedAt, long? AgeSeconds);
public sealed record CoverageInfo(string Sensor, string State, long? Items, long? Hidden, long? Uninspected, string? UpdatedAt, long? AgeSeconds);
public sealed record DiagInfo(long Errors, string? LastErrorAt);
public sealed record HealthInfo(string Name, string Status, string Detail, string UpdatedAt);

public sealed record StatusInfo(int Protocol, int Schema, long Revision, long AlertSeq, string Now, MonitorInfo Monitor,
    int OpenIncidents, int NotableFindings, int ReviewItems, List<CoverageInfo> Coverage, DiagInfo Diag, List<HealthInfo> Health);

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

// Decisions. Every string in a preview was sanitised by the service; a window lays it out and adds nothing.
public sealed record DecisionSubject(string What, string Where, string Publisher, string Signature, string FirstSeen, string Why, string? CommandLine);
public sealed record DecisionPreview(string Nonce, string ExpiresAt, string StateHash, string Op, int Items, string Title,
    List<DecisionSubject> Subject, int More, string Effect, string Undo);
public sealed record DecisionUndo(string Op, List<string> Targets);
public sealed record DecisionResult(string Outcome, long Seq, int Changed, DecisionUndo Undo);
public sealed record CancelResult(string Outcome);
