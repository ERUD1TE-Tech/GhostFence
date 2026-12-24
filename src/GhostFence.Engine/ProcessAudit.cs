using System.Diagnostics;
using Microsoft.Win32;

namespace GhostFence.Engine;

/// <summary>
/// Windows' own record of every program start (event 4688) with its command line. Two settings: the "Process Creation" audit
/// subcategory and the registry value that adds the command line. Needs an administrator. Only what GhostFence itself changed is
/// ever reverted, found from its ledger lines, so a machine that already had auditing on is left alone.
/// </summary>
public static class ProcessAudit
{
    private const string SubcategoryGuid = "{0CCE922B-69AE-11D9-BED3-505054503030}";   // Process Creation; a GUID works in every Windows language
    private const string Key = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit";
    private const string Value = "ProcessCreationIncludeCmdLine_Enabled";
    private const string EnabledLine = "audit enable changed=";
    private const string IntentLine = "audit enable intent=";

    public readonly record struct State(bool Audit, bool CommandLine);

    public static State Read() => new(AuditOn(), CommandLineOn());

    /// <summary>The Windows settings ProcessAudit touches; a fake in tests.</summary>
    public interface IAuditHost
    {
        State Read();
        void SetAudit(bool on);
        void SetCommandLine(bool on);
    }

    private sealed class SystemAuditHost : IAuditHost
    {
        public State Read() => ProcessAudit.Read();
        public void SetAudit(bool on) => Auditpol($"/set /subcategory:\"{SubcategoryGuid}\" /success:{(on ? "enable" : "disable")}");
        public void SetCommandLine(bool on)
        {
            if (on) { using var k = Registry.LocalMachine.CreateSubKey(Key); k.SetValue(Value, 1, RegistryValueKind.DWord); }
            else { using var k = Registry.LocalMachine.OpenSubKey(Key, writable: true); k?.DeleteValue(Value, throwOnMissingValue: false); }
        }
    }

    /// <summary>Turns on what is off. Intent is ledgered before the change, the applied line after. Returns the settings it changed (empty = it was already on).</summary>
    public static List<string> Enable(Store s, DateTime nowUtc, IAuditHost? host = null)
    {
        host ??= new SystemAuditHost();
        Ledger.Append(s, "audit change begins", nowUtc);   // written first: Windows logs "audit policy changed" before we finish, and Ingest must recognise it as ours
        var now = host.Read();
        var changed = new List<string>();
        if (!now.Audit) changed.Add("audit");
        if (!now.CommandLine) changed.Add("cmdline");
        if (changed.Count > 0) Ledger.Append(s, IntentLine + string.Join(',', changed), nowUtc);
        if (changed.Contains("audit")) host.SetAudit(true);
        if (changed.Contains("cmdline")) host.SetCommandLine(true);
        Ledger.Append(s, EnabledLine + string.Join(',', changed), nowUtc);
        return changed;
    }

    /// <summary>Puts back only what GhostFence set and nobody has changed since. Returns what it reverted; the rest goes to <paramref name="skipped"/>.</summary>
    public static List<string> Disable(Store s, DateTime nowUtc, IAuditHost? host = null, List<string>? skipped = null)
    {
        host ??= new SystemAuditHost();
        skipped ??= [];
        Ledger.Append(s, "audit change begins", nowUtc);
        var reverted = new List<string>();
        var now = host.Read();
        foreach (var c in ChangedByUs(s))
        {
            if (c == "audit" && now.Audit) { host.SetAudit(false); reverted.Add(c); }
            else if (c == "cmdline" && now.CommandLine) { host.SetCommandLine(false); reverted.Add(c); }
            else skipped.Add(c);   // no longer what we set (an administrator changed it), or never applied
        }
        Ledger.Append(s, "audit disable reverted=" + string.Join(',', reverted) + (skipped.Count > 0 ? " skipped=" + string.Join(',', skipped) : ""), nowUtc);
        return reverted;
    }

    /// <summary>What GhostFence's enable lines (intent or applied, all of them) say it turned on, unless a later disable already dealt with it.</summary>
    internal static List<string> ChangedByUs(Store s) => WinLog.OwnedItems(s, "audit");

    /// <summary>
    /// True for an "audit policy changed" event about Process Creation that falls within two minutes of one of our own audit ledger lines.
    /// Any other subcategory, or a Process Creation change at another time, is still a tamper finding.
    /// </summary>
    internal static bool IsOurs(Store s, Observation o) =>
        o.RawPayload?.Contains(SubcategoryGuid, StringComparison.OrdinalIgnoreCase) == true
        && Ledger.Tail(s, null, 50).Any(r => r.Payload.StartsWith("audit ", StringComparison.Ordinal)
            && DateTime.TryParse(r.Ts, null, System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out var t)
            && Math.Abs((t - o.TimestampUtc).TotalSeconds) <= 120);

    /// <summary>Reads the Success flag from `auditpol /r` CSV (the last line's fifth column). English text; a localized Windows reads as off, never as a false "on".</summary>
    internal static bool ParseAuditpol(string csv)
    {
        var line = csv.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.Trim()).LastOrDefault(l => l.Length > 0);
        var cols = line?.Split(',');
        return cols is { Length: >= 5 } && cols[4].Contains("Success", StringComparison.OrdinalIgnoreCase);
    }

    private static bool AuditOn() => ParseAuditpol(Auditpol($"/get /subcategory:\"{SubcategoryGuid}\" /r"));

    private static bool CommandLineOn()
    {
        using var k = Registry.LocalMachine.OpenSubKey(Key);
        return k?.GetValue(Value) is int v && v == 1;
    }

    internal static string Auditpol(string args)
    {
        using var p = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "auditpol.exe"), args)
            { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true })
            ?? throw new InvalidOperationException("auditpol.exe did not start.");
        var output = p.StandardOutput.ReadToEnd();
        var error = p.StandardError.ReadToEnd();
        p.WaitForExit();
        if (p.ExitCode != 0) throw new InvalidOperationException($"auditpol failed ({p.ExitCode}): {(error + output).Trim()}. Run it as an administrator.");
        return output;
    }
}
