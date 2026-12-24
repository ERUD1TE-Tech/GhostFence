using System.Security.Principal;
using System.Text.Json;

namespace GhostFence.Engine;

/// <summary>
/// `config.json` in the service's data folder, written by the installer (docs/DESIGN.md "Read pipe and client trust", F4c). Today it says one thing:
/// which accounts besides SYSTEM and Administrators may read status over the read pipe, so a standard user's tray can show it.
/// The folder is writable only by SYSTEM and Administrators (<see cref="DataDir.Secure"/> runs first), so reading it adds no new trust.
/// Missing, unreadable or empty means administrators only. It never widens the control pipe: decisions stay elevated-only.
/// </summary>
public sealed record HostConfig(IReadOnlyList<string> Readers)
{
    public const int MaxReaders = 16, MaxBytes = 64 * 1024;
    public static readonly HostConfig None = new([]);

    /// <summary>Everyone, Anonymous, Network, Guests: never a reader, whatever the file says.</summary>
    private static readonly string[] Never = ["S-1-1-0", "S-1-5-7", "S-1-5-2", "S-1-5-32-546"];

    public static HostConfig Load(string dir, Action<string, string, string>? report = null)
    {
        var path = Path.Combine(dir, "config.json");
        try
        {
            if (!File.Exists(path)) return None;
            if (new FileInfo(path).Length > MaxBytes) { report?.Invoke("config", "degraded", "config.json is too large and was ignored"); return None; }
            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            var readers = new List<string>();
            var skipped = 0;
            if (doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("readers", out var arr) && arr.ValueKind == JsonValueKind.Array)
                foreach (var e in arr.EnumerateArray())
                {
                    var sid = Sid(e);
                    if (sid is null || Never.Contains(sid) || readers.Contains(sid) || readers.Count >= MaxReaders) skipped++;
                    else readers.Add(sid);
                }
            report?.Invoke("config", skipped > 0 ? "degraded" : "ok", $"{readers.Count} reader account(s){(skipped > 0 ? $", {skipped} entry(ies) ignored (not a valid account SID, too broad, duplicate or over the limit of {MaxReaders})" : "")}");
            return new HostConfig(readers);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
        {
            report?.Invoke("config", "degraded", $"config.json could not be read ({e.GetType().Name}); administrators only");
            return None;
        }
    }

    private static string? Sid(JsonElement e)
    {
        if (e.ValueKind != JsonValueKind.String) return null;
        try { return new SecurityIdentifier(e.GetString()!).Value; }
        catch (ArgumentException) { return null; }
    }
}
