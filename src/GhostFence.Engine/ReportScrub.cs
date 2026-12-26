using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace GhostFence.Engine;

/// <summary>
/// Display/export-only privacy pass for findings reports. Replaces account names, the machine name, IP addresses, account SIDs and the folder
/// name after "\Users\" with placeholders (USER-1, HOST-1, IP-1, SID-1): numbered by first appearance, so stable inside one report and not
/// derived from the value. Best effort: it only knows names found in the stored data plus this machine's own. Never applied to stored data or fingerprints.
/// </summary>
internal sealed class Scrub
{
    private static readonly Regex Profile = new(@"(?<=[\\/]Users[\\/])(?!(?:Public|Default|Default User|All Users)(?:[\\/]|$))[^\\/""'<>|:*?\r\n]+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex Sid = new(@"\bS-1-5-21(?:-\d+){3,4}\b", RegexOptions.CultureInvariant);
    private static readonly Regex Ip4 = new(@"(?<!\d)(?<!\d\.)(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d)(?!\.\d)", RegexOptions.CultureInvariant);
    private static readonly Regex Ip6 = new(@"(?<![\w:])(?:(?:[0-9a-f]{1,4}:){4,7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,6}:(?:[0-9a-f]{1,4}:?){0,6}|::(?:[0-9a-f]{1,4}:?){1,6})(?![\w:])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex Placeholder = new(@"^(?:USER|HOST|IP|SID)-(?:\d+|[0-9a-f]{8})$", RegexOptions.CultureInvariant);
    private static readonly HashSet<string> Generic = new(StringComparer.OrdinalIgnoreCase)
    { "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "NT AUTHORITY", "NT SERVICE", "Administrators", "Window Manager", "Font Driver Host", "-" };

    private readonly bool _off;
    private readonly Regex? _names;
    private readonly HashSet<string> _hosts;
    private readonly Dictionary<string, string> _map = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _n = [];
    private readonly byte[]? _key;

    /// <param name="key">Optional per-install secret. With it a placeholder is a keyed hash of the value (USER-3fa81c02), so it is the same in every file and on every day,
    /// and cannot be turned back into the value without the key. Without it placeholders are numbered by first appearance (one report).</param>
    public Scrub(bool fullDetail, IEnumerable<string> users, IEnumerable<string> hosts, byte[]? key = null)
    {
        _key = key;
        _off = fullDetail;
        _hosts = new(hosts.Where(h => h.Length > 0), StringComparer.OrdinalIgnoreCase);
        var names = users.Concat(_hosts).Where(n => n.Length >= 3).Distinct(StringComparer.OrdinalIgnoreCase).OrderByDescending(n => n.Length).ThenBy(n => n, StringComparer.Ordinal).ToList();
        if (names.Count > 0)
            _names = new(@"(?<![A-Za-z0-9])(?:" + string.Join('|', names.Select(Regex.Escape)) + @")(?![A-Za-z0-9])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }

    /// <summary>The names to hide for <paramref name="s"/>: this machine and account, plus every account recorded in the data (and <paramref name="extra"/> accounts).</summary>
    public static Scrub ForStore(Store s, bool fullDetail, byte[]? key = null, IEnumerable<string>? extra = null)
    {
        var users = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var host = Environment.MachineName;
        foreach (var p in PersonalParts(Environment.UserName)) users.Add(p);
        foreach (var r in s.Rows("SELECT user FROM (SELECT user FROM findings WHERE user IS NOT NULL UNION SELECT user FROM (SELECT user FROM observations WHERE user IS NOT NULL ORDER BY id DESC LIMIT 20000)) ORDER BY user LIMIT 2000"))
            foreach (var p in PersonalParts((string)r[0]!)) if (!p.Equals(host, StringComparison.OrdinalIgnoreCase)) users.Add(p);
        foreach (var a in extra ?? []) foreach (var p in PersonalParts(a)) if (!p.Equals(host, StringComparison.OrdinalIgnoreCase)) users.Add(p);
        return new Scrub(fullDetail, users, [host], key);
    }

    /// <summary>Splits a stored account ("DOMAIN\name", "name@domain", a SID) into the parts that are personal; well-known service accounts are not.</summary>
    public static IEnumerable<string> PersonalParts(string? account) =>
        (account ?? "").Split('\\', '@').Select(p => p.Trim()).Where(p => p.Length > 0 && !Generic.Contains(p) && !p.StartsWith("S-1-", StringComparison.Ordinal));

    private string Ph(string kind, string value)
    {
        if (Placeholder.IsMatch(value)) return value;
        var key = kind + "|" + value;
        if (_map.TryGetValue(key, out var p)) return p;
        if (_key is not null)
            return _map[key] = $"{kind}-{Convert.ToHexString(System.Security.Cryptography.HMACSHA256.HashData(_key, System.Text.Encoding.UTF8.GetBytes(kind + "|" + value.ToLowerInvariant())))[..8].ToLowerInvariant()}";
        _n[kind] = _n.GetValueOrDefault(kind) + 1;
        return _map[key] = $"{kind}-{_n[kind]}";
    }

    public string Apply(string s)
    {
        if (_off || s.Length == 0) return s;
        s = Profile.Replace(s, m => Ph("USER", m.Value));
        s = Sid.Replace(s, m => Ph("SID", m.Value));
        if (_names is not null) s = _names.Replace(s, m => Ph(_hosts.Contains(m.Value) ? "HOST" : "USER", m.Value));
        s = Ip4.Replace(s, m => Ph("IP", m.Value));
        return Ip6.Replace(s, m => Ph("IP", m.Value));
    }

    /// <summary>Every string written through these options passes through <see cref="Apply"/>, so no field can be forgotten.</summary>
    public JsonSerializerOptions JsonOptions() => new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new StringScrub(this) },
    };

    private sealed class StringScrub(Scrub sc) : JsonConverter<string>
    {
        public override string Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => r.GetString()!;
        public override void Write(Utf8JsonWriter w, string v, JsonSerializerOptions o) => w.WriteStringValue(sc.Apply(v));
    }
}
