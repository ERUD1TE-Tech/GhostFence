namespace GhostFence.Engine;

public static class SchemaInfo
{
    public const int Version = 1;
}

/// <summary>Process = one running instance (evidence only); Executable = a file seen running.</summary>
public enum Category { Process, Executable, Service, ScheduledTask, Autorun, Startup, Event }

/// <summary>
/// One normalized fact about the host. Immutable. Evidence (raw payload) is stored
/// separately and referenced by id; interpretation (risk/confidence) is derived later.
/// <c>EntityKey</c> is the stable identity of the thing observed.
/// </summary>
public sealed record Observation(
    string Source,
    Category Category,
    string Action,
    string EntityKey,
    DateTime TimestampUtc)
{
    public int SchemaVersion { get; init; } = SchemaInfo.Version;
    public string? ExecutablePath { get; init; }
    public string? CommandLine { get; init; }
    public string? User { get; init; }
    public string? ParentKey { get; init; }
    public string? Hash { get; init; }
    public string? Signer { get; init; }
    public string? SignatureStatus { get; init; }
    /// <summary>Raw source data (JSON/XML text) kept as evidence.</summary>
    public string? RawPayload { get; init; }

    /// <summary>Changes iff the thing's target, content or invocation changed (not who/when).</summary>
    public string Fingerprint => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
        System.Text.Encoding.UTF8.GetBytes($"{ExecutablePath?.ToLowerInvariant()}|{Hash}|{CommandLine}")));
}
