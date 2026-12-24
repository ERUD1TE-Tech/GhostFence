using GhostFence.Engine;
using Xunit.Abstractions;

namespace GhostFence.Tests;

/// <summary>High-signal, zero-noise: signature outcomes, vendor location, own files, the Critical gate, and a before/after replay over fixtures.</summary>
public class SignalTests(ITestOutputHelper output)
{
    private static readonly Model M = Model.Default;
    private const string OneDrive = @"C:\Users\bob\AppData\Local\Microsoft\OneDrive\OneDrive.exe";

    private static Observation Obs(Category c, string path, string? sig, string? signer = null) =>
        new("test", c, "seen", c + ":" + path.ToLowerInvariant(), DateTime.UtcNow) { ExecutablePath = path, SignatureStatus = sig, Signer = signer, Hash = "AA" };

    private static Fact F(Finding f, double t) => new()
    {
        Key = f.Key, Kind = "finding", Category = f.Category.ToString(), Label = f.Class.ToString(), Reasons = f.Reasons,
        ExePath = f.Current?.ExecutablePath, SigStatus = f.Current?.SignatureStatus, Signer = f.Current?.Signer, T = t,
    };

    private static List<Incident> Build(params Fact[] facts) => Correlator.Build(M, facts, _ => false, new HashSet<string>());

    // ---- 1. three signature outcomes -------------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData(0x800B0101u, true)]    // CERT_E_EXPIRED
    [InlineData(0x800B0102u, true)]    // CERT_E_VALIDITYPERIODNESTING
    [InlineData(0x80096005u, true)]    // TRUST_E_TIME_STAMP
    [InlineData(0x80096010u, false)]   // TRUST_E_BAD_DIGEST: the bytes changed
    [InlineData(0x800B0109u, false)]   // CERT_E_UNTRUSTEDROOT
    [InlineData(0x800B010Cu, false)]   // CERT_E_REVOKED
    public void Only_certificate_date_problems_are_Expired_never_a_digest_mismatch(uint code, bool expired) =>
        Assert.Equal(expired, Signature.IsCertTimeProblem(unchecked((int)code)));

    [Fact]
    public void An_expired_certificate_gets_its_own_low_reason_and_plain_wording_without_altered()
    {
        var expired = Baseline.Classify(Obs(Category.Executable, @"C:\Program Files\Git\usr\bin\sh.exe", "Expired"));
        Assert.Contains("signature_expired", expired.Reasons);
        Assert.DoesNotContain("invalid_signature", expired.Reasons);
        Assert.False(expired.Notable);
        Assert.DoesNotContain("altered", M.Text("signature_expired"), StringComparison.OrdinalIgnoreCase);
        Assert.Contains("validity period", M.Text("signature_expired"));
        Assert.True(M.Score(M.Factors(F(expired, 0)), []) < M.Cfg.Bands.Medium);
    }

    [Fact]
    public void A_verified_bad_signature_is_still_high_and_still_says_altered()
    {
        var bad = Baseline.Classify(Obs(Category.Executable, @"C:\Program Files\App\a.exe", "Invalid"));
        Assert.Contains("invalid_signature", bad.Reasons);
        Assert.DoesNotContain("signature_expired", bad.Reasons);
        Assert.Contains("altered", M.Text("invalid_signature"));
        Assert.True(M.Score(M.Factors(F(bad, 0)), []) >= 60);
    }

    [Fact]
    public void An_expired_certificate_after_a_valid_one_is_not_signature_lost()
    {
        // Same bytes, certificate aged out since the baseline: not a "lost" signature.
        var now = Baseline.Classify(Obs(Category.Autorun, @"C:\Program Files\Git\x.exe", "Expired"));
        Assert.DoesNotContain("signature_lost", now.Reasons);
    }

    [Fact]
    public void A_signature_that_could_not_be_read_is_a_gap_not_a_suspicion()
    {
        var gap = Baseline.Classify(Obs(Category.Executable, @"C:\Users\other\AppData\Local\Microsoft\OneDrive\OneDrive.exe", "Unresolved"));
        Assert.Contains("signature_unchecked", gap.Reasons);
        Assert.DoesNotContain("unsigned", gap.Reasons);
        Assert.DoesNotContain("invalid_signature", gap.Reasons);
        Assert.Contains("could not read", M.Text("signature_unchecked"));
        Assert.DoesNotContain("suspicious", M.Text("signature_unchecked"));
    }

    [Fact]
    public void Another_users_OneDrive_that_could_not_be_checked_stays_below_the_alert_line_but_is_recorded()
    {
        const string p = @"C:\Users\other\AppData\Local\Microsoft\OneDrive\OneDrive.exe";
        var facts = new[] { F(Baseline.Classify(Obs(Category.Executable, p, "Unresolved")), 0), F(Baseline.Classify(Obs(Category.Autorun, p, "Unresolved")), 60) };
        var inc = Assert.Single(Build(facts));   // recorded, not dropped
        Assert.True(inc.Risk <= M.Cfg.CoverageGap!.Cap && inc.Risk < M.Cfg.AlertRisk);
        Assert.Equal("Medium", inc.Severity);
        Assert.Contains("chain_program_then_persistence", inc.Factors);   // the evidence is still listed

        // Before the change (no gap cap): the same facts alert as High.
        var before = Correlator.Build(new Model(M.Cfg with { CoverageGap = null }, M.Rules), facts, _ => false, new HashSet<string>());
        Assert.Equal("High", Assert.Single(before).Severity);
    }

    [Fact]
    public void The_gap_cap_does_not_hide_real_evidence_in_the_same_incident()
    {
        const string p = @"C:\Users\other\AppData\Local\x\x.exe";
        var hit = Build(F(Baseline.Classify(Obs(Category.Executable, p, "Unresolved")), 0),
                        F(Baseline.Classify(Obs(Category.Autorun, p, "Unsigned")), 60));
        Assert.True(Assert.Single(hit).Risk > M.Cfg.CoverageGap!.Cap);
    }

    // ---- 2. known vendor in its expected place ----------------------------------------------------------------------------------------------

    private static Fact V(string path, string sig = "Valid", string? signer = "Microsoft Corporation") =>
        new() { Key = "k", Category = "Executable", Label = "NewSigned", Reasons = ["new_entity"], ExePath = path, SigStatus = sig, Signer = signer };

    [Fact]
    public void A_verified_vendor_signature_in_the_vendors_own_folder_earns_the_reducer()
    {
        Assert.Contains("vendor_location", M.Reducers(V(OneDrive), _ => false));
        Assert.Contains("vendor_location", M.Reducers(V(@"C:\Users\Anyone Else\AppData\Local\Microsoft\OneDrive\26.1\FileCoAuth.exe"), _ => false));
    }

    [Theory]
    [InlineData(@"C:\Users\bob\AppData\Local\Temp\OneDrive.exe")]
    [InlineData(@"C:\Users\bob\Downloads\OneDrive.exe")]
    [InlineData(@"C:\Users\bob\AppData\Local\Microsoft\OneDrive\..\..\Temp\OneDrive.exe")]
    [InlineData(@"C:\Users\bob\AppData\Local\Temp\Microsoft\OneDrive\OneDrive.exe")]
    public void The_same_name_anywhere_else_gets_nothing(string path) =>
        Assert.DoesNotContain("vendor_location", M.Reducers(V(path), _ => false));

    [Theory]
    [InlineData("Unsigned", "Microsoft Corporation")]
    [InlineData("Invalid", "Microsoft Corporation")]
    [InlineData("Unresolved", "Microsoft Corporation")]
    [InlineData("Expired", "Microsoft Corporation")]
    [InlineData("Valid", "Microsoft Corp")]
    [InlineData("Valid", null)]
    public void Without_a_verified_exact_signer_the_folder_alone_earns_nothing(string sig, string? signer) =>
        Assert.DoesNotContain("vendor_location", M.Reducers(V(OneDrive, sig, signer), _ => false));

    // ---- 3. GhostFence's own files: proof, not name -----------------------------------------------------------------------------------------

    [Fact]
    public void Files_listed_in_the_release_manifest_are_recognised_only_at_their_path_and_hash_and_a_tampered_file_is_not()
    {
        using var t = new TempStore();
        var d = Path.Combine(Path.GetTempPath(), "gf-man-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(Path.Combine(d, "lib"));
        try
        {
            File.WriteAllText(Path.Combine(d, "GhostFence.Host.exe"), "host");
            File.WriteAllText(Path.Combine(d, "lib", "GhostFence.Core.dll"), "core");   // not one of the four fixed names
            File.WriteAllText(Path.Combine(d, "lib", "Tampered.dll"), "evil");
            string Sha(string rel) => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(Path.Combine(d, rel)))).ToLowerInvariant();
            var files = new[] { ("GhostFence.Host.exe", Sha("GhostFence.Host.exe")), ("lib/GhostFence.Core.dll", Sha("lib/GhostFence.Core.dll")), ("lib/Tampered.dll", new string('0', 64)),
                                ("../escape.dll", new string('1', 64)) };
            File.WriteAllText(Path.Combine(d, "manifest.json"), System.Text.Json.JsonSerializer.Serialize(new { files = files.Select(f => new { path = f.Item1, sha256 = f.Item2, size = 1 }) }));

            Assert.Equal(2, SelfFiles.Set(t.Store, d, DateTime.UtcNow, _ => true));
            var rows = SelfFiles.Load(t.Store);
            var core = Path.Combine(d, "lib", "GhostFence.Core.dll");
            Assert.True(SelfFiles.Recognises(rows, Obs(Category.Executable, core, "Unsigned") with { Hash = Sha("lib/GhostFence.Core.dll") }, _ => true));
            Assert.False(SelfFiles.Recognises(rows, Obs(Category.Executable, Path.Combine(d, "lib", "Tampered.dll"), "Unsigned") with { Hash = Sha("lib/Tampered.dll") }, _ => true));   // differs from the manifest
            // same file name and same bytes in another folder (a copy in Temp, or a look-alike Program Files folder): not recognised
            Assert.False(SelfFiles.Recognises(rows, Obs(Category.Executable, @"C:\Users\bob\AppData\Local\Temp\GhostFence.Core.dll", "Unsigned") with { Hash = Sha("lib/GhostFence.Core.dll") }, _ => true));
            Assert.False(SelfFiles.Recognises(rows, Obs(Category.Executable, @"C:\Program Files\GhostFence-evil\lib\GhostFence.Core.dll", "Unsigned") with { Hash = Sha("lib/GhostFence.Core.dll") }, _ => true));
            Assert.False(SelfFiles.Recognises(rows, Obs(Category.Executable, core, "Unsigned") with { Hash = Sha("lib/GhostFence.Core.dll") }, _ => false));   // folder not admin-only
        }
        finally { Directory.Delete(d, true); }
    }

    [Fact]
    public void An_unwritable_manifest_folder_or_a_manifest_matching_nothing_refuses_and_records_nothing()
    {
        using var t = new TempStore();
        var d = Path.Combine(Path.GetTempPath(), "gf-man-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(d);
        try
        {
            File.WriteAllText(Path.Combine(d, "GhostFence.Host.exe"), "host");
            File.WriteAllText(Path.Combine(d, "manifest.json"), """{"files":[{"path":"GhostFence.Host.exe","sha256":"00","size":4}]}""");
            Assert.Throws<InvalidOperationException>(() => SelfFiles.Set(t.Store, d, DateTime.UtcNow, _ => true));    // nothing matches
            Assert.Throws<InvalidOperationException>(() => SelfFiles.Set(t.Store, d, DateTime.UtcNow, _ => false));   // not admin-only
            Assert.Empty(SelfFiles.Load(t.Store));
        }
        finally { Directory.Delete(d, true); }
    }

    // ---- 4. the Critical gate ---------------------------------------------------------------------------------------------------------------

    private static readonly string[] Toggles = ["new_entity", "persistence", "hijack_point", "lolbin_target", "runs_as_system", "encoded_command", "hash_changed",
        "command_changed", "path_changed", "signer_changed", "signature_lost", "no_executable", "chain_program_then_persistence"];
    private static readonly string?[] Sigs = [null, "unsigned", "invalid_signature", "signature_expired", "signature_unchecked"];
    private static readonly string?[] Places = [null, "user_writable_path", "network_path"];

    /// <summary>Every combination one file can really show (one signature outcome, one location kind, any mix of the rest), no reducers.</summary>
    private static IEnumerable<string[]> Combos()
    {
        foreach (var s in Sigs) foreach (var p in Places)
            for (var mask = 0; mask < 1 << Toggles.Length; mask++)
                yield return [.. Toggles.Where((_, i) => (mask >> i & 1) == 1), .. new[] { s, p }.OfType<string>()];
    }

    [Fact]
    public void New_and_unsigned_alone_never_reaches_High_or_Critical()
    {
        foreach (var (sig, place, extra) in new[] { ("unsigned", (string?)null, new string[0]), ("unsigned", "user_writable_path", new string[0]),
                     ("unsigned", "user_writable_path", new[] { "runs_as_system" }), ("signature_unchecked", "user_writable_path", new string[0]) })
        {
            var factors = new[] { "new_entity", sig }.Concat(place is null ? [] : [place]).Concat(extra).ToArray();
            var risk = M.Score(factors, []);
            Assert.True(risk < M.Cfg.Bands.High, $"{string.Join("+", factors)} scored {risk}");
        }
    }

    [Fact]
    public void Critical_needs_strong_evidence_never_just_weak_signals_and_the_reaching_combinations_are_listed()
    {
        var high = new List<string[]>(); var crit = new List<string[]>();
        foreach (var c in Combos())
        {
            var r = M.Score(c, []);
            if (r >= M.Cfg.Bands.Critical) crit.Add(c); else if (r >= M.Cfg.Bands.High) high.Add(c);
        }
        // Minimal sets only (no strict subset also reaches the band), to keep the list readable.
        static List<string[]> Minimal(List<string[]> all) => all.Where(a => !all.Any(b => b.Length < a.Length && b.All(a.Contains))).OrderBy(a => a.Length).ToList();
        output.WriteLine($"combinations reaching High: {high.Count}, Critical: {crit.Count} (of {Combos().Count()}, no reducers)");
        foreach (var m in Minimal(crit).Take(12)) output.WriteLine("CRITICAL minimal: " + string.Join(" + ", m));
        foreach (var m in Minimal(high).Take(30)) output.WriteLine("HIGH minimal:     " + string.Join(" + ", m));

        Assert.All(crit, c => Assert.Contains(c, x => (x == "chain_program_then_persistence" ? 0.40 : M.Cfg.Risk[x].Weight) >= M.Cfg.CriticalNeedsWeight));          // never only new/unsigned/writable/persistence/etc.
        Assert.All(crit, c => Assert.True(c.Length >= 3, string.Join("+", c)));
        // unsigned alone, with or without new and a writable folder, is not in either list
        Assert.DoesNotContain(high.Concat(crit), c => c.All(x => x is "new_entity" or "unsigned" or "user_writable_path"));
    }

    // ---- 5. before/after replay over fixtures -----------------------------------------------------------------------------------------------

    [Fact]
    public void Replay_fixtures_before_and_after_tiers()
    {
        var before = new Model(M.Cfg with { CoverageGap = null, Vendors = null }, M.Rules);
        var cases = new List<(string Name, Func<Model, string> Tier, string? Old)>();

        // (1) another profile's OneDrive, signature unreadable, running and set to start
        const string od = @"C:\Users\other\AppData\Local\Microsoft\OneDrive\OneDrive.exe";
        Fact[] FactsFor(string sig, string? signer) => [F(Baseline.Classify(Obs(Category.Executable, od, sig, signer)), 0), F(Baseline.Classify(Obs(Category.Autorun, od, sig, signer)), 60)];
        // (2) Git sh.exe whose certificate is outside its validity period, autorun
        const string sh = @"C:\Program Files\Git\usr\bin\sh.exe";
        // (3) readable, valid OneDrive in its folder; (4) the same name and signature in Temp
        // (5) a real bad signature
        string Tier(Model m, params Fact[] facts) { var i = Correlator.Build(m, facts, _ => false, new HashSet<string>()); return i.Count == 0 ? "none(<30, in Seen)" : $"{i[0].Severity} {i[0].Risk}"; }
        var rows = new (string Name, string Before, string After)[]
        {
            ("OneDrive other profile, signature not readable", Tier(before, FactsFor("Unresolved", null)), Tier(M, FactsFor("Unresolved", null))),
            ("Git sh.exe expired certificate (old: Invalid)",
                Tier(before, F(Baseline.Classify(Obs(Category.Autorun, sh, "Invalid")), 0)), Tier(M, F(Baseline.Classify(Obs(Category.Autorun, sh, "Expired")), 0))),
            ("OneDrive valid signature in its own folder", Tier(before, FactsFor("Valid", "Microsoft Corporation")), Tier(M, FactsFor("Valid", "Microsoft Corporation"))),
            ("OneDrive.exe valid MS signature but in Temp",
                Tier(before, F(Baseline.Classify(Obs(Category.Executable, @"C:\Users\bob\AppData\Local\Temp\OneDrive.exe", "Valid", "Microsoft Corporation")), 0)),
                Tier(M, F(Baseline.Classify(Obs(Category.Executable, @"C:\Users\bob\AppData\Local\Temp\OneDrive.exe", "Valid", "Microsoft Corporation")), 0))),
            ("autorun with a genuinely invalid signature",
                Tier(before, F(Baseline.Classify(Obs(Category.Autorun, @"C:\x\a.exe", "Invalid")), 0)), Tier(M, F(Baseline.Classify(Obs(Category.Autorun, @"C:\x\a.exe", "Invalid")), 0))),
        };
        output.WriteLine("| case | before | after |");
        foreach (var r in rows) output.WriteLine($"| {r.Name} | {r.Before} | {r.After} |");

        Assert.StartsWith("High", rows[0].Before); Assert.StartsWith("Medium", rows[0].After);
        Assert.StartsWith("High", rows[1].Before); Assert.DoesNotContain("High", rows[1].After);
        Assert.StartsWith("High", rows[4].After);   // verified-bad stays High
        Assert.DoesNotContain("High", rows[2].After);
    }
}
