using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace GhostFence.Engine;

/// <summary>A person's account on this computer. Loaded = their registry hive is mounted under HKEY_USERS, which means they are signed in.</summary>
public sealed record Profile(string Sid, string? Path, bool Loaded)
{
    public const string StartupRelative = @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup";
    public string? Startup => Path is null ? null : System.IO.Path.Combine(Path, StartupRelative);

    /// <summary>
    /// Expands the variables that mean "this person's folders" with THIS profile's, never the calling process's: a SYSTEM service's %APPDATA% is
    /// not theirs. With no known profile folder they become text that names no file, so the entry reads as unresolved instead of resolving wrongly.
    /// Other variables (%SystemRoot%, %ProgramFiles%) are the same for everyone and are left to the normal expansion.
    /// </summary>
    public string Expand(string text)
    {
        if (!text.Contains('%')) return text;
        var home = Path;
        var vars = home is null ? null : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["USERPROFILE"] = home,
            ["APPDATA"] = home + @"\AppData\Roaming",
            ["LOCALAPPDATA"] = home + @"\AppData\Local",
            ["TEMP"] = home + @"\AppData\Local\Temp",
            ["TMP"] = home + @"\AppData\Local\Temp",
            ["HOMEDRIVE"] = home.Length >= 2 && home[1] == ':' ? home[..2] : "",
            ["HOMEPATH"] = home.Length >= 2 && home[1] == ':' ? home[2..] : home,
        };
        return Environment.ExpandEnvironmentVariables(PerPerson.Replace(text, m =>
            vars is null ? @"<unknown-profile>" : vars.TryGetValue(m.Groups[1].Value, out var v) ? v : m.Value));
    }

    private static readonly Regex PerPerson = new(@"%(USERPROFILE|APPDATA|LOCALAPPDATA|TEMP|TMP|HOMEDRIVE|HOMEPATH)%", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
}

/// <summary>
/// Whose persistence points a service running as SYSTEM can see (F4d). It never loads a hive itself: a hive file is a binary a standard user
/// wrote that the kernel would parse as SYSTEM, so a person who is not signed in is reported as unseen, not opened. Their Startup folder is
/// an ordinary folder and stays visible.
/// </summary>
public sealed class UserProfiles(RegistryKey? users = null, RegistryKey? profileList = null)
{
    public const string ProfileListKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

    public RegistryKey Users => users ?? Registry.Users;

    // Local, domain and Entra ID accounts. The built-in S-1-5-18/19/20 profiles, service SIDs (S-1-5-80-*), ".DEFAULT" and the "_Classes" hives are not people.
    private static readonly Regex PersonSid = new(@"^S-1-(?:5-21|12-1)(?:-\d{1,10}){4}$", RegexOptions.CultureInvariant);

    public static bool IsPersonSid(string? s) => s is not null && PersonSid.IsMatch(s);

    /// <summary>Every person known to this computer, ordered by SID so two scans of the same state read the same.</summary>
    public List<Profile> List()
    {
        var loaded = Users.GetSubKeyNames().Where(IsPersonSid).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var paths = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        var own = profileList is null ? Registry.LocalMachine.OpenSubKey(ProfileListKey) : null;
        try
        {
            var pl = profileList ?? own;
            foreach (var sid in pl?.GetSubKeyNames() ?? [])
            {
                if (!IsPersonSid(sid)) continue;
                using var k = pl!.OpenSubKey(sid);
                paths[sid] = Folder(k?.GetValue("ProfileImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string);
            }
        }
        finally { own?.Dispose(); }
        return [.. loaded.Union(paths.Keys, StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase)
            .Select(sid => new Profile(sid, paths.GetValueOrDefault(sid), loaded.Contains(sid)))];
    }

    /// <summary>The profile folder if it is an absolute path on this computer; anything else (a share, a device, a relative path) is no folder at all.</summary>
    private static string? Folder(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var p = Environment.ExpandEnvironmentVariables(raw.Trim()).TrimEnd('\\');
        return p.Length >= 3 && char.IsAsciiLetter(p[0]) && p[1] == ':' && p[2] == '\\' && PathRules.IsInspectable(p) ? p : null;
    }
}
