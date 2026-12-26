namespace GhostFence.Engine;

public static class SchemaInfo
{
    public const int Version = 1;
    /// <summary>Fingerprint formula in force (1 = path|hash|command line; 2 = typed canonical form). Stored beside every stored fingerprint.</summary>
    public const int FingerprintVersion = 2;
}

/// <summary>Process = one running instance (evidence only); Executable = a file seen running.</summary>
public enum Category { Process, Executable, Service, ScheduledTask, Autorun, Startup, Event, Listener }

/// <summary>
/// One normalized fact about the host. Immutable. Evidence (raw payload) is stored
/// separately and referenced by id; interpretation (risk/confidence) is derived later.
/// <c>EntityKey</c> is the stable identity of the thing observed (see docs/DESIGN.md §3).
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

    /// <summary>Typed configuration facts that belong in the fingerprint (service start mode, task triggers ...). Order does not matter.</summary>
    public IReadOnlyList<FpField>? Facts { get; init; }

    /// <summary>The current fingerprint (version <see cref="SchemaInfo.FingerprintVersion"/>). Changes iff the thing's target, content, invocation or configuration changed (not who/when).</summary>
    public string Fingerprint => FingerprintV2;

    /// <summary>FROZEN. The original formula (path|hash|command line). Never edit: stored baselines, findings and trust rows of version 1 are compared with it.</summary>
    public string FingerprintV1 => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
        System.Text.Encoding.UTF8.GetBytes($"{ExecutablePath?.ToLowerInvariant()}|{Hash}|{CommandLine}")));

    /// <summary>Typed, length-prefixed canonical form: path, hash, command line, signer and every <see cref="Facts"/> entry, each tagged absent / unreadable / empty / value.</summary>
    public string FingerprintV2
    {
        get
        {
            var sb = new System.Text.StringBuilder("GF-FP2\n");
            FpField.Of("path", ExecutablePath?.ToLowerInvariant()).Write(sb);
            FpField.Of("hash", Hash).Write(sb);
            FpField.Of("cmd", CommandLine).Write(sb);
            FpField.Of("signer", Signer).Write(sb);
            foreach (var f in (Facts ?? []).OrderBy(f => f.Name, StringComparer.Ordinal).ThenBy(f => f.Kind).ThenBy(f => f.Value, StringComparer.Ordinal))
                f.Write(sb);
            return Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(sb.ToString())));
        }
    }
}

public enum FpKind { Absent, Unreadable, Empty, Value }

/// <summary>One named fact. Absent (not there), unreadable (there, could not be read) and empty (there, blank) are three different things.</summary>
public readonly record struct FpField(string Name, FpKind Kind, string? Value)
{
    public static FpField Of(string name, string? value) =>
        value is null ? new(name, FpKind.Absent, null) : value.Length == 0 ? new(name, FpKind.Empty, null) : new(name, FpKind.Value, value);

    public static FpField Of(string name, int? value) => Of(name, value?.ToString(System.Globalization.CultureInfo.InvariantCulture));

    public static FpField Unreadable(string name) => new(name, FpKind.Unreadable, null);

    /// <summary>A set of items: null = absent, none = empty, otherwise sorted (ordinal) and length-prefixed so item boundaries cannot be forged.</summary>
    public static FpField Set(string name, IEnumerable<string>? items)
    {
        if (items is null) return new(name, FpKind.Absent, null);
        var sorted = items.OrderBy(i => i, StringComparer.Ordinal).ToList();
        return sorted.Count == 0 ? new(name, FpKind.Empty, null) : new(name, FpKind.Value, string.Concat(sorted.Select(i => $"{i.Length}:{i}")));
    }

    internal void Write(System.Text.StringBuilder sb)
    {
        sb.Append(Name.Length).Append(':').Append(Name).Append('|').Append((int)Kind).Append('|');
        if (Value is not null) sb.Append(Value.Length).Append(':').Append(Value);
        sb.Append(";\n");
    }
}
