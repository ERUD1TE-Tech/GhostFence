using System.Text.RegularExpressions;

namespace GhostFence.Safety;

/// <summary>
/// Scrubs secret values out of a command line for DISPLAY/EXPORT only. Never apply it to what is stored in a fingerprint or
/// an observation: that would change fingerprints. Pure: same input, same output. Best effort, not a guarantee.
/// </summary>
public static class Redact
{
    private const string Val = "\"[^\"]*\"|'[^']*'|[^\\s\"']+";
    private const string Names = "password|passwd|pwd|token|secret|api[-_]?key|key";
    private const RegexOptions O = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;

    // user:pass@host in a URL: keep the user, drop the password.
    private static readonly Regex Url = new(@"(\b[a-z][a-z0-9+.-]*://[^/\s:@]+:)[^/\s@]+(@)", O);
    // Authorization header or switch, with an optional scheme word; the whole credential goes.
    private static readonly Regex Auth = new(@"(?<![\w-])((?:(?:--?|/)authorization(?:\s*[=:]\s*|\s+))|(?:authorization\s*[=:]\s*))(?:(?:bearer|basic)\s+)?(?:" + Val + ")", O);
    private static readonly Regex Bearer = new(@"\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}", O);
    // -password x, --token=x, /pwd:x: a switch, then its value.
    private static readonly Regex Switch = new(@"(?<![\w-])((?:--?|/)(?:" + Names + @")(?:\s*[=:]\s*|\s+))(?:" + Val + ")", O);
    // password=x, MY_API_KEY=x: no switch needed, but an explicit = or :.
    private static readonly Regex Pair = new(@"(?<![\w-])((?:\w*[_.-])?(?:" + Names + @")\s*[=:]\s*)(?:" + Val + ")", O);

    public static string CommandLine(string? s)
    {
        if (string.IsNullOrEmpty(s)) return s ?? "";
        s = Url.Replace(s, "$1***$2");
        s = Auth.Replace(s, "$1***");
        s = Bearer.Replace(s, "$1 ***");
        s = Switch.Replace(s, "$1***");
        return Pair.Replace(s, "$1***");
    }
}
