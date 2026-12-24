using System.Text.Json;

namespace GhostFence.Client;

/// <summary>
/// The UI's own black box, for the weekly review (docs/WEEKLY_REVIEW.md): one JSON line per event in
/// <c>%LOCALAPPDATA%\GhostFence\ui-diag-&lt;process&gt;.jsonl</c> (one file per UI process, so two processes never contend for one
/// file). Codes and counts only: never alert titles, paths or command lines. Capped (one rolled file), local, never sent
/// anywhere, and it can never throw into the UI. <c>ghostfence diag</c> reads these files and merges them into its report.
/// </summary>
public static class DiagLog
{
    public const int MaxBytes = 1_000_000, DetailChars = 200;
    private static readonly object Gate = new();

    public static string PathFor(string process) =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "GhostFence", $"ui-diag-{process}.jsonl");

    /// <summary>Appends one event; false (and nothing else) if the disk or the path refuses.</summary>
    public static bool Write(string path, string source, string code, string? detail = null, DateTime? now = null)
    {
        try
        {
            var line = JsonSerializer.Serialize(new { ts = (now ?? DateTime.UtcNow).ToString("o"), source, code, detail = detail is null ? null : Display.Compact(detail, DetailChars) }) + "\n";
            lock (Gate)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                if (File.Exists(path) && new FileInfo(path).Length > MaxBytes) File.Move(path, path + ".1", overwrite: true);
                File.AppendAllText(path, line);
            }
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { return false; }
    }
}
