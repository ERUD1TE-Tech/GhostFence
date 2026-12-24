using System.Text.Json;
using System.Text.RegularExpressions;

namespace GhostFence.Engine;

public sealed record Weighted(double Weight, string Text);
public sealed record Bands(int Medium, int High, int Critical);
public sealed record ConfidenceCfg(double QualityEvent, double QualityResolved, double QualityUnresolved,
    double CorroborationEach, double CorroborationCap, double PartialSensorPenalty, double EvidencePartial = 0.5, double EvidenceStrong = 0.8);
public sealed record ScoringConfig(Dictionary<string, Weighted> Risk, Dictionary<string, Weighted> Reducers, Bands Bands,
    int MinIncidentRisk, int AlertRisk, ConfidenceCfg Confidence, Dictionary<string, string> Titles,
    Dictionary<string, string> Actions, string[] SuspiciousCommands, string[] SharedHosts, string[] Lolbins,
    Dictionary<string, string>? EventTitles = null, Dictionary<string, string>? EventMeanings = null,
    CoverageGapCfg? CoverageGap = null, Vendor[]? Vendors = null, double? CriticalNeedsWeight = null);

/// <summary>Caps the score of an incident whose only drivers are <paramref name="Factors"/> while a signature could not be read.</summary>
public sealed record CoverageGapCfg(double Cap, string[] Factors);
/// <summary>A publisher and the folders its signed programs normally live in (regexes over the full path).</summary>
public sealed record Vendor(string Name, string Signer, string[] Paths);

/// <summary>One thing that can join an incident: an open finding or a stored event. Time is Unix seconds.</summary>
public sealed class Fact
{
    public string Key { get; init; } = "";
    public string Kind { get; init; } = "finding";
    public string Category { get; init; } = "";
    /// <summary>Finding class, or the event action.</summary>
    public string Label { get; init; } = "";
    public string[] Reasons { get; init; } = [];
    public string? ExePath { get; init; }
    public string? Hash { get; init; }
    public string? User { get; init; }
    public string? Signer { get; init; }
    public string? SigStatus { get; init; }
    public string? Cmd { get; init; }
    public double T { get; init; }
}

public sealed record Step(string Kind, string[]? Category = null, string[]? Label = null, string[]? ReasonsAny = null);
public sealed record Adds(string Id, double Weight, string Text);
public sealed record Fixture(string Name, bool Expect, Fact[] Items);
public sealed record Rule(string Id, string Title, Step[] Steps, int WithinSeconds, string Explanation, string[] Actions,
    Fixture[] Fixtures, int Version = 1, string[]? Join = null, bool Sequence = false, Adds? Adds = null, double ConfidenceBonus = 0);
internal sealed record RuleFile(Rule[] Rules);

internal static class Json
{
    internal static readonly JsonSerializerOptions Opts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
    };

    internal static string Embedded(string name)
    {
        using var st = typeof(Json).Assembly.GetManifestResourceStream(name) ?? throw new FileNotFoundException("missing embedded resource " + name);
        using var rd = new StreamReader(st);
        return rd.ReadToEnd();
    }
}

/// <summary>Rules are data. A rule that cannot prove itself with fixtures does not load.</summary>
internal static class RuleSet
{
    public static Rule[] Parse(string json, ScoringConfig cfg)
    {
        var rules = JsonSerializer.Deserialize<RuleFile>(json, Json.Opts)!.Rules;
        var ids = new HashSet<string>();
        var addIds = new HashSet<string>(cfg.Risk.Keys);
        foreach (var r in rules)
        {
            void Bad(string why) => throw new InvalidDataException($"rule '{r.Id}': {why}");
            if (!ids.Add(r.Id)) Bad("duplicate id");
            if (r.Steps.Length < 2) Bad("needs at least 2 steps");
            foreach (var k in r.Join ?? []) if (k is not ("exe_path" or "hash" or "user")) Bad($"unknown join key '{k}'");
            if (r.Adds is { } a && (a.Weight is <= 0 or >= 1 || !addIds.Add(a.Id))) Bad("adds needs a unique id and a weight between 0 and 1");
            if (!r.Fixtures.Any(f => f.Expect) || !r.Fixtures.Any(f => !f.Expect)) Bad("needs at least one positive and one negative fixture");
            foreach (var f in r.Fixtures)
                if ((Match(r, f.Items).Count > 0) != f.Expect) Bad($"fixture '{f.Name}' failed (expected {(f.Expect ? "a match" : "no match")})");
        }
        return rules;
    }

    /// <summary>Every assignment of distinct facts to the steps that fits the join, window and order.</summary>
    internal static List<Fact[]> Match(Rule r, IReadOnlyList<Fact> facts) => Match(r, facts, int.MaxValue, out _);

    /// <summary>Most candidate facts one rule may examine per refresh. Hitting it is reported, never silent.</summary>
    internal const int DefaultBudget = 2_000_000;

    /// <summary>
    /// Bounded search: facts are tried in a fixed order (time, then key), so the same evidence gives the same hits in any delivery order.
    /// <paramref name="truncated"/> is true when the budget ran out and later combinations were not explored.
    /// </summary>
    internal static List<Fact[]> Match(Rule r, IReadOnlyList<Fact> input, int budget, out bool truncated)
    {
        var facts = input.OrderBy(f => f.T).ThenBy(f => f.Kind, StringComparer.Ordinal).ThenBy(f => f.Key, StringComparer.Ordinal).ToList();
        var hits = new List<Fact[]>();
        var pick = new Fact[r.Steps.Length];
        var spent = 0;
        var cut = false;
        void Go(int i)
        {
            foreach (var f in facts)
            {
                if (cut) return;
                if (++spent > budget) { cut = true; return; }
                if (!Fits(r.Steps[i], f) || Array.IndexOf(pick, f, 0, i) >= 0) continue;
                pick[i] = f;
                if (!Consistent(r, pick, i + 1)) continue;
                if (i + 1 == pick.Length) hits.Add((Fact[])pick.Clone()); else Go(i + 1);
            }
        }
        Go(0);
        truncated = cut;
        return hits;
    }

    private static bool Fits(Step s, Fact f) =>
        s.Kind.Equals(f.Kind, StringComparison.OrdinalIgnoreCase) && In(s.Category, f.Category) && In(s.Label, f.Label)
        && (s.ReasonsAny is null || f.Reasons.Intersect(s.ReasonsAny, StringComparer.OrdinalIgnoreCase).Any());

    private static bool In(string[]? set, string v) => set is null || set.Contains(v, StringComparer.OrdinalIgnoreCase);

    private static string? JoinValue(Fact f, string key) => key switch { "exe_path" => f.ExePath, "hash" => f.Hash, _ => f.User };

    private static bool Consistent(Rule r, Fact[] pick, int n)
    {
        var part = pick.Take(n).ToArray();
        if (part.Max(x => x.T) - part.Min(x => x.T) > r.WithinSeconds) return false;
        if (r.Sequence) for (var k = 1; k < n; k++) if (pick[k - 1].T > pick[k].T) return false;
        foreach (var key in r.Join ?? [])
        {
            var v = JoinValue(part[0], key);
            if (v is null || part.Any(x => !string.Equals(JoinValue(x, key), v, StringComparison.OrdinalIgnoreCase))) return false;
        }
        return true;
    }
}

/// <summary>Weights + rules. Factors are the stored truth; the score is derived from them here, so history can be re-scored.</summary>
public sealed class Model
{
    private static readonly Regex Encoded = new(@"\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly string[] SystemUsers = ["SYSTEM", "NT AUTHORITY\\SYSTEM", "LocalSystem", "S-1-5-18"];
    private readonly Dictionary<string, Weighted> _w;

    public ScoringConfig Cfg { get; }
    public Rule[] Rules { get; }
    private readonly Regex[] _suspicious;

    public Model(ScoringConfig cfg, Rule[] rules)
    {
        Cfg = cfg;
        _suspicious = [.. cfg.SuspiciousCommands.Select(p => new Regex(p, RegexOptions.IgnoreCase | RegexOptions.Compiled))];
        Rules = rules;
        _w = new(cfg.Risk);
        foreach (var r in rules) if (r.Adds is { } a) _w[a.Id] = new(a.Weight, a.Text);
    }

    public static Model Default { get; } = Load();

    private static Model Load()
    {
        var cfg = JsonSerializer.Deserialize<ScoringConfig>(Json.Embedded("scoring.json"), Json.Opts)!;
        return new(cfg, RuleSet.Parse(Json.Embedded("rules.json"), cfg));
    }

    /// <summary>Why a process launch is worth keeping from the Sysmon firehose; null = drop it.</summary>
    public string? LaunchLabel(string? image, string? cmd, string? parent = null)
    {
        var p = Path.GetFileName(parent ?? "").ToLowerInvariant();
        var odd = cmd is not null && (Encoded.IsMatch(cmd) || _suspicious.Any(r => r.IsMatch(cmd)));
        if ((odd && RiskyParents.Contains(p)) || (OfficeParents.Contains(p) && ScriptTools.Contains(Path.GetFileName(image ?? "").ToLowerInvariant()))) return "launch_from_document_or_browser";   // an Office program starting a script or download tool is an alert whatever the command says
        if (odd && QuietParents.Contains(p)) return null;   // your own terminal or coding tool running its usual commands
        return cmd is not null && Encoded.IsMatch(cmd) ? "launch_encoded_command"
            : odd ? "launch_suspicious_command"
            : PathRules.IsUserWritable(image) ? "launch_from_user_writable_path" : null;
    }

    private static readonly HashSet<string> RiskyParents = ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "acrord32.exe",
        "chrome.exe", "msedge.exe", "firefox.exe", "wscript.exe", "cscript.exe", "mshta.exe"];
    private static readonly HashSet<string> OfficeParents = ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "mspub.exe", "visio.exe", "eqnedt32.exe"];
    private static readonly HashSet<string> ScriptTools = ["cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "certutil.exe", "bitsadmin.exe", "regsvr32.exe", "rundll32.exe", "msbuild.exe", "cmstp.exe"];
    private static readonly HashSet<string> QuietParents = ["windowsterminal.exe", "code.exe", "devenv.exe", "codex.exe", "claude.exe", "wt.exe"];

    public string Text(string id) => _w.TryGetValue(id, out var w) ? w.Text : Cfg.Reducers.TryGetValue(id, out var r) ? r.Text : id;

    /// <summary>Noisy-OR over distinct risk factors, then multiplicative reducers, scaled to 0-100.</summary>
    public double Score(IEnumerable<string> factors, IEnumerable<string> reducers)
    {
        var miss = factors.Distinct().Aggregate(1.0, (a, f) => a * (1 - (_w.TryGetValue(f, out var w) ? w.Weight : 0)));
        var keep = reducers.Distinct().Aggregate(1.0, (a, r) => a * (1 - (Cfg.Reducers.TryGetValue(r, out var w) ? w.Weight : 0)));
        var score = Math.Round(100 * (1 - miss) * keep, 1);
        // Critical must mean something: many weak signals add up to High at most. Needs at least one factor of real weight (scoring.json critical_needs_weight).
        if (Cfg.CriticalNeedsWeight is { } need && score >= Cfg.Bands.Critical && !factors.Any(f => _w.TryGetValue(f, out var w) && w.Weight >= need))
            return Cfg.Bands.Critical - 1;
        return score;
    }

    public string Band(double risk) =>
        risk >= Cfg.Bands.Critical ? "Critical" : risk >= Cfg.Bands.High ? "High" : risk >= Cfg.Bands.Medium ? "Medium" : "Low";

    /// <summary>"strong" / "partial" / "thin": the confidence heuristic in words. Design values, not tuned on real traffic.</summary>
    public string Evidence(double confidence) =>
        confidence >= Cfg.Confidence.EvidenceStrong ? "strong" : confidence >= Cfg.Confidence.EvidencePartial ? "partial" : "thin";

    public static int Rank(string? band) => band switch { "Low" => 1, "Medium" => 2, "High" => 3, "Critical" => 4, _ => 0 };

    public bool IsSharedHost(string? exe) => exe is not null && Cfg.SharedHosts.Contains(Path.GetFileName(exe), StringComparer.OrdinalIgnoreCase);

    public List<string> Factors(Fact f)
    {
        var ids = new List<string>();
        if (f.Kind == "event") { if (Cfg.Risk.ContainsKey(f.Label)) ids.Add(f.Label); return ids; }
        ids.AddRange(f.Reasons.Where(Cfg.Risk.ContainsKey));
        if (f.ExePath is not null && Cfg.Lolbins.Contains(Path.GetFileName(f.ExePath), StringComparer.OrdinalIgnoreCase)) ids.Add("lolbin_target");
        if (f.Cmd is not null && Encoded.IsMatch(f.Cmd)) ids.Add("encoded_command");
        if (f.User is not null && SystemUsers.Contains(f.User, StringComparer.OrdinalIgnoreCase)) ids.Add("runs_as_system");
        return ids.Distinct().ToList();
    }

    public List<string> Reducers(Fact f, Func<string?, bool> knownPublisher)
    {
        var ids = new List<string>();
        if (f.Kind == "event") return ids;
        if (f.SigStatus == nameof(SigStatus.Valid)) ids.Add("valid_signature");
        if (f.SigStatus == nameof(SigStatus.Packaged)) ids.Add("packaged_signature");
        if (f.Signer is not null && knownPublisher(f.Signer)) ids.Add("known_publisher");
        if (f.Reasons.Contains("update_like")) ids.Add("update_like");
        if (InVendorLocation(f)) ids.Add("vendor_location");
        return ids;
    }

    /// <summary>Verified signature, exact signer and a path under that vendor's expected folder. All three, or nothing.</summary>
    internal bool InVendorLocation(Fact f)
    {
        if (f.SigStatus != nameof(SigStatus.Valid) || f.Signer is null || f.ExePath is null || Cfg.Vendors is null) return false;
        string full;
        try { full = Path.GetFullPath(f.ExePath); } catch (Exception e) when (e is ArgumentException or NotSupportedException or PathTooLongException) { return false; }
        return Cfg.Vendors.Any(v => string.Equals(v.Signer, f.Signer, StringComparison.Ordinal)
            && v.Paths.Any(p => Regex.IsMatch(full, p, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)));
    }

    /// <summary>
    /// A signature that could not be read is a gap in checking. While any scored member is in that state and every driver of the score is
    /// one a normal, new, persistent program also has, the score cannot pass the cap. Returns the (possibly capped) risk; the incident is still kept.
    /// </summary>
    public double CapForCoverageGap(IEnumerable<Fact> scored, IEnumerable<string> factors, double risk) =>
        Cfg.CoverageGap is { } g && risk > g.Cap
        && scored.Any(f => f.Kind != "event" && f.SigStatus == nameof(SigStatus.Unresolved))
        && factors.All(x => g.Factors.Contains(x))
            ? g.Cap : risk;
}
