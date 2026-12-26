using System.Globalization;
using System.Text.RegularExpressions;

namespace GhostFence.Client;

/// <summary>What the Details sheet says about an online file check (docs/rnd/HYBRID_ANALYSIS.md). Pure text and a fixed-host link; nothing from the reply is used as markup.</summary>
public static class HybridView
{
    private static readonly Regex Hex = new("^[0-9a-fA-F]{64}$", RegexOptions.CultureInvariant);

    public static bool IsSha256(string? s) => s is not null && Hex.IsMatch(s);

    /// <summary>The report page for a hash. Built here from the hash alone, host fixed; anything that is not 64 hex characters is refused.</summary>
    public static string ReportUrl(string sha256) => IsSha256(sha256) ? "https://hybrid-analysis.com/sample/" + sha256.ToLowerInvariant() : throw new ArgumentException("Not a SHA-256.", nameof(sha256));

    /// <summary>One calm sentence, or two, for any outcome. Nothing in it comes from the service's free text.</summary>
    /// <summary>"just now", "5 minutes ago", "3 hours ago", "2 days ago"; empty when the time cannot be read.</summary>
    public static string Ago(string? checkedAt, DateTime now) =>
        DateTime.TryParse(checkedAt, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var at) ? (now - at) switch
        {
            { TotalMinutes: < 1 } => "just now",
            { TotalMinutes: < 60 } d => $"{(int)d.TotalMinutes} minute{((int)d.TotalMinutes == 1 ? "" : "s")} ago",
            { TotalHours: < 48 } d => $"{(int)d.TotalHours} hour{((int)d.TotalHours == 1 ? "" : "s")} ago",
            var d => $"{(int)d.TotalDays} days ago",
        } : "";

    public static string Sentence(Reading<HybridResultInfo> r, DateTime? now = null)
    {
        if (r.State != ReadingState.Known || r.Value is not { } v)
            return r.Reason switch
            {
                "refused:not_elevated" => "Checking a file needs administrator rights.",
                "refused:off" => "Turn on Online file check in Settings first.",
                "refused:no_key" => "Add a Hybrid Analysis key in Settings first.",
                Why.Down => "GhostFence's monitor is not running, so nothing was checked.",
                _ => "The check could not be made just now. Nothing was sent.",
            };
        var ago = Ago(v.CheckedAt, now ?? DateTime.UtcNow) is { Length: > 0 } a ? $"Checked {a}. " : "";
        switch (v.Status)
        {
            case "found":
                var bits = new List<string> { v.Verdict switch { "clean" => "no known problems", "suspicious" => "marked suspicious", "malicious" => "marked malicious", _ => "reported" } };
                if (v.ThreatScore is { } s) bits.Add($"score {s} of 100");
                if (v.ScannerCount is { } n) bits.Add($"{n} scanner{(n == 1 ? "" : "s")}");
                var when = DateTime.TryParse(v.LastAnalysis, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var at) ? $" Last analysed {at.ToLocalTime():d MMM yyyy}." : "";
                return $"{ago}Hybrid Analysis: {string.Join(", ", bits)}.{when} This is extra information; it did not change GhostFence's own score.";
            case "no_report": return $"{ago}Hybrid Analysis has no report for this file. That is common for new or private files, and it does not mean the file is safe or unsafe.";
            case "offline": return "Could not reach Hybrid Analysis. Check your connection and try again.";
            case "key_rejected": return "Hybrid Analysis did not accept the saved key. You can replace it in Settings.";
            case "rate_limited":
                return DateTime.TryParse(v.ResumeAt, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var resume)
                    ? $"Hybrid Analysis says its check limit is used up for now. Checking can resume around {resume.ToLocalTime():HH:mm}." : "Hybrid Analysis says its check limit is used up for now. Try again later.";
            default: return "Hybrid Analysis gave an answer GhostFence could not read.";
        }
    }
}
