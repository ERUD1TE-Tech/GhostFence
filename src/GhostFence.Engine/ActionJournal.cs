using Microsoft.Win32;

namespace GhostFence.Engine;

/// <summary>A registry string value as stored: real name casing, kind, unexpanded data (null when the value is not a string kind).</summary>
public sealed record RegValue(string Name, RegistryValueKind Kind, string? Data);

/// <summary>Registry seam for responses. hive is "HKLM" or "HKCU" (the only hives a response may touch).</summary>
public interface IRegistry
{
    RegValue? Get(string hive, string sub, string name);
    void Delete(string hive, string sub, string name);
    void Set(string hive, string sub, string name, string data, RegistryValueKind kind);
}

public sealed class RegistryKeyStore(RegistryKey hklm, RegistryKey hkcu) : IRegistry
{
    private RegistryKey Root(string hive) => hive == "HKLM" ? hklm : hkcu;

    public RegValue? Get(string hive, string sub, string name)
    {
        using var k = Root(hive).OpenSubKey(sub);
        var actual = k?.GetValueNames().FirstOrDefault(n => n.Equals(name, StringComparison.OrdinalIgnoreCase));
        if (k is null || actual is null) return null;
        return new RegValue(actual, k.GetValueKind(actual), k.GetValue(actual, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string);
    }

    public void Delete(string hive, string sub, string name)
    {
        using var k = Root(hive).OpenSubKey(sub, writable: true);
        k?.DeleteValue(name, throwOnMissingValue: false);
    }

    public void Set(string hive, string sub, string name, string data, RegistryValueKind kind)
    {
        using var k = Root(hive).CreateSubKey(sub);
        k.SetValue(name, data, kind);
    }
}

/// <summary>Journal states kept in actions.status (text column, so no migration). Intent is written BEFORE the OS mutation.</summary>
public static class ActionJournal
{
    public const string Prepared = "prepared", Applying = "applying", Undoing = "undoing", Unknown = "unknown";

    /// <summary>Statuses that mean "a mutation may or may not have happened"; startup reconciliation resolves them.</summary>
    public static readonly string[] InFlight = [Prepared, Applying, Undoing];

    public enum State { Original, Applied, Other }
}
