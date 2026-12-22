namespace GhostFence.Engine;

/// <summary>Pure path/command-line helpers shared by sensors and the baseline classifier.</summary>
public static class PathRules
{
    /// <summary>Best-effort executable path from a service/run/task command line (file may not exist).</summary>
    /// <param name="expand">How to expand %VARIABLES%. The default is this process's environment, which is wrong for a value another person wrote (a SYSTEM service's %APPDATA% is not theirs).</param>
    public static string? ExtractExe(string? command, Func<string, string>? expand = null)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        var s = (expand ?? Environment.ExpandEnvironmentVariables)(command.Trim());
        if (s.StartsWith(@"\??\UNC\", StringComparison.OrdinalIgnoreCase)) s = @"\\" + s[8..];   // the NT spelling of \\server\share
        else if (s.StartsWith(@"\??\")) s = s[4..];
        if (s.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
            s = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), s[12..]);

        if (s[0] == '"')
        {
            var end = s.IndexOf('"', 1);
            return Resolve(end > 0 ? s[1..end] : s[1..]);
        }
        // A path on another computer is never probed: File.Exists would make this process (often SYSTEM) connect to a host whoever wrote the value
        // chose. Without probing, the first word is a best guess at the program; nothing opens it.
        if (IsRemote(s)) return s.IndexOf(' ') is var w and >= 0 ? s[..w] : s;
        // Unquoted: the executable may contain spaces; grow the prefix until a file exists.
        for (var i = s.IndexOf(' '); i >= 0; i = s.IndexOf(' ', i + 1))
            if (File.Exists(s[..i])) return s[..i];
        if (File.Exists(s)) return s;
        var sp = s.IndexOf(' ');
        return Resolve(sp < 0 ? s : s[..sp]);
    }

    private static string Resolve(string p)
    {
        if (Path.IsPathRooted(p)) return p;
        var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        foreach (var dir in new[] { Path.Combine(win, "System32"), win })
        {
            var c = Path.Combine(dir, p);
            if (File.Exists(c)) return c;
        }
        // Relative drivers like "system32\drivers\x.sys" are relative to %SystemRoot%.
        var rel = Path.Combine(win, p);
        if (File.Exists(rel)) return rel;
        foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries).Where(d => !IsRemote(d)))
        {
            try { var c = Path.Combine(dir, p); if (File.Exists(c)) return c; } catch (ArgumentException) { }
        }
        return rel;
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern uint GetDriveTypeW(string root);
    private const uint DriveRemote = 4;

    /// <summary>
    /// A path on another computer: UNC (WebDAV included, and the \\?\UNC and \??\UNC spellings) or a drive letter that is a network drive. Sensors never open
    /// such a path (threat 19, T48): a value any user can write must not make a SYSTEM service connect to a host that user chose. Remote whatever the
    /// server name (\\localhost\c$ too), because this check must not itself touch the network.
    /// </summary>
    public static bool IsRemote(string? path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        var p = path.Replace('/', '\\');
        if (p.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase) || p.StartsWith(@"\\.\UNC\", StringComparison.OrdinalIgnoreCase)
            || p.StartsWith(@"\??\UNC\", StringComparison.OrdinalIgnoreCase)) return true;
        if (p.StartsWith(@"\\?\") || p.StartsWith(@"\\.\") || p.StartsWith(@"\??\")) return IsRemote(p[4..]);   // a local device-namespace spelling: judge the rest
        if (p.StartsWith(@"\\")) return true;
        return p.Length >= 2 && p[1] == ':' && char.IsAsciiLetter(p[0]) && GetDriveTypeW(p[..2] + "\\") == DriveRemote;
    }

    /// <summary>
    /// A file a sensor may open: on a local drive. Never another computer (<see cref="IsRemote"/>) and never a device: a SYSTEM service that opens
    /// \\.\pipe\x connects to whoever serves that pipe, and \\.\C: is the whole volume. Windows turns C:\dir\CON into \\.\CON, so the
    /// normalised form is judged, not the text.
    /// </summary>
    public static bool IsInspectable(string? path)
    {
        if (string.IsNullOrEmpty(path) || IsRemote(path)) return false;
        string full;
        try { full = Path.GetFullPath(path); }
        catch (Exception e) when (e is ArgumentException or NotSupportedException or PathTooLongException or IOException) { return false; }
        if (full.StartsWith(@"\\?\", StringComparison.Ordinal) || full.StartsWith(@"\??\", StringComparison.Ordinal)) full = full[4..];
        return full.Length >= 3 && char.IsAsciiLetter(full[0]) && full[1] == ':' && full[2] == '\\' && !IsRemote(full);
    }

    private static readonly string[] WritableRoots =
    [
        Path.Combine(Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows))!, "Users"),
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Tasks"),
    ];

    /// <summary>Locations ordinary users can write: a risk factor, never a verdict on its own.</summary>
    public static bool IsUserWritable(string? path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        string full;
        try { full = Path.GetFullPath(path); } catch (ArgumentException) { return false; }
        return WritableRoots.Any(r => full.StartsWith(r.TrimEnd('\\') + '\\', StringComparison.OrdinalIgnoreCase));
    }
}
