using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace GhostFence.Safety;

/// <summary>
/// Display safety (docs/FRONTEND_DESIGN.md section 7): the one place where an attacker-controlled string (a file name, a path,
/// a publisher, a command line) becomes text a person may read. Tray, window and report all go through here, so there is
/// one set of rules to test. It hides nothing that is not a control or a way to reorder or conceal text, and it never judges.
/// Known limit: look-alike letters from other scripts (a Cyrillic "a" in a Latin name) are ordinary text and pass through; the
/// signature state shown beside every name is what protects against them, and a mixed-script warning is a possible later addition.
/// </summary>
public static class Display
{
    /// <summary>Caps are raised to this so a middle-truncated name always has room for a head, an ellipsis and an extension.</summary>
    public const int MinCap = 12;
    // A secret-looking switch (-x, --x or /x) and its value, quoted or not. A quoted value with spaces is taken whole.
    private static readonly Regex Secret = new(@"([-/]{1,2}(?:password|passwd|pwd|pass|token|secret|api-?key|key|auth)(?:[=:]|\s+))(""[^""]*""|'[^']*'|\S+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex LongToken = new(@"[A-Za-z0-9+/_\-]{32,}={0,2}", RegexOptions.CultureInvariant);

    /// <summary>One line for a toast, card or table cell: unsafe characters removed, whitespace collapsed, middle-truncated keeping the extension.</summary>
    public static string Compact(string? s, int max = 80) => Truncate(Clean(s, escape: false), max);

    /// <summary>For a detail view: unsafe characters stay visible as <c>&lt;U+202E&gt;</c> so a disguised name can be seen for what it is.</summary>
    public static string Detail(string? s, int max = 2000) => Truncate(Clean(s, escape: true), max);

    private static string Clean(string? s, bool escape)
    {
        if (string.IsNullOrEmpty(s)) return "";
        var sb = new StringBuilder(s.Length);
        for (var i = 0; i < s.Length; i++)
        {
            Rune r;
            if (char.IsHighSurrogate(s[i]) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])) { r = new Rune(s[i], s[i + 1]); i++; }
            else if (char.IsSurrogate(s[i])) { if (escape) Esc(sb, s[i]); continue; }       // lone surrogate: never valid text
            else r = new Rune(s[i]);
            var cat = Rune.GetUnicodeCategory(r);
            if (r.Value == ' ') sb.Append(' ');
            else if (cat is UnicodeCategory.SpaceSeparator or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator || r.Value is '\t' or '\n' or '\r' or 0x85)
            { if (escape) Esc(sb, r.Value); else sb.Append(' '); }                          // odd spaces and line breaks
            else if (cat is UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned)
            { if (escape) Esc(sb, r.Value); }                                               // bidi overrides, zero-width, NUL, BOM
            else sb.Append(r.ToString());
        }
        return escape ? sb.ToString() : Regex.Replace(sb.ToString(), " {2,}", " ").Trim();
    }

    private static void Esc(StringBuilder sb, int cp) => sb.Append(cp > 0xFFFF ? $"<U+{cp:X6}>" : $"<U+{cp:X4}>");

    /// <summary>Middle ellipsis. Keeps the start (drive and first folders) and the end (file name and extension); the result is never longer than the cap.</summary>
    private static string Truncate(string s, int max)
    {
        max = Math.Max(max, MinCap);
        if (s.Length <= max) return s;
        var dot = s.LastIndexOf('.');
        var ext = dot > s.LastIndexOfAny(['\\', '/']) && s.Length - dot <= 8 ? s.Length - dot : 0;
        var tail = Math.Min(Math.Max(max / 2 - 1, ext + 3), max - 4);
        var head = max - 1 - tail;
        if (char.IsHighSurrogate(s[head - 1])) head--;
        var tailStart = s.Length - tail;
        if (char.IsLowSurrogate(s[tailStart])) tailStart++;
        return s[..head] + "…" + s[tailStart..];
    }

    /// <summary>Copy-report redaction: the user's name in profile paths, values after secret-looking switches, and long token-like strings.</summary>
    public static string Redact(string? s, string? userName)
    {
        if (string.IsNullOrEmpty(s)) return "";
        if (!string.IsNullOrEmpty(userName))
            s = Regex.Replace(s, @"([\\/]Users[\\/])" + Regex.Escape(userName) + @"(?=[\\/]|$)", "$1%USERNAME%", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        s = Secret.Replace(s, "$1[redacted]");
        return LongToken.Replace(s, "[redacted]");
    }
}
