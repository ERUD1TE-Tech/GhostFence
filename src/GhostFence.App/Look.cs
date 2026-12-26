using System.IO;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using GhostFence.Safety;
using Drawing = System.Drawing;

namespace GhostFence.App;

/// <summary>Presentation only: the window frame, file icons, and plain words for what the monitor wrote down. It judges nothing.</summary>
internal static partial class Look
{
    /// <summary>
    /// Makes the Windows title bar part of the window (Windows 11; older versions ignore it) and keeps it bare: no icon and no
    /// visible name, only the caption buttons. The title is still set, so the taskbar and screen readers can say which window it is.
    /// </summary>
    public static void Frame(Window w) => w.SourceInitialized += (_, _) =>
    {
        if (SystemParameters.HighContrast) return;
        var h = new WindowInteropHelper(w).Handle;
        int Bgr(string key) { var c = ((SolidColorBrush)Application.Current.Resources[key]).Color; return c.R | c.G << 8 | c.B << 16; }
        void Set(int attribute, int value) => DwmSetWindowAttribute(h, attribute, ref value, sizeof(int));
        Set(20, App.Dark ? 1 : 0);   // immersive dark mode
        Set(35, Bgr("Rail"));        // caption colour
        Set(36, Bgr("Rail"));        // caption text, the same colour as the caption: the name is there but not drawn
        // The title bar draws the window's small icon; a blank one leaves nothing to see, whatever the theme. The large icon (taskbar, Alt+Tab) is left alone.
        SendMessage(h, WmSetIcon, IconSmall, BlankIcon);
    };

    /// <summary>
    /// Keyboard hand-over for a dialog (call it while the opening control still has the focus): focus lands inside the window when it opens,
    /// and goes back to the control that opened it when it closes. Esc closing is each window's own handler.
    /// </summary>
    public static void KeepFocus(Window w)
    {
        var opener = System.Windows.Input.Keyboard.FocusedElement as FrameworkElement;
        w.ContentRendered += (_, _) =>
        {
            if (!w.IsKeyboardFocusWithin) w.MoveFocus(new System.Windows.Input.TraversalRequest(System.Windows.Input.FocusNavigationDirection.First));
        };
        w.Closed += (_, _) =>
        {
            if (opener is { IsLoaded: true, IsVisible: true, Focusable: true }) opener.Dispatcher.BeginInvoke(() => opener.Focus(), System.Windows.Threading.DispatcherPriority.Input);
        };
    }

    private const int WmSetIcon = 0x80, IconSmall = 0;
    // A new bitmap is fully transparent. The handle lives as long as the process, like the windows that use it.
    private static readonly IntPtr BlankIcon = new Drawing.Bitmap(16, 16).GetHicon();
    [DllImport("user32.dll")] private static extern IntPtr SendMessage(IntPtr window, int message, int wParam, IntPtr lParam);

    private static readonly Dictionary<string, ImageSource?> Icons = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The program's own icon, only for a file on this computer's own drives: opening a share would contact whoever serves it.</summary>
    public static ImageSource? IconOf(string path)
    {
        if (Icons.TryGetValue(path, out var known)) return known;
        ImageSource? image = null;
        if (IsLocalFile(path))
        {
            try
            {
                using var icon = Drawing.Icon.ExtractAssociatedIcon(path);
                if (icon is not null) { image = Imaging.CreateBitmapSourceFromHIcon(icon.Handle, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions()); image.Freeze(); }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or ExternalException) { }
        }
        return Icons[path] = image;
    }

    public static bool IsLocalFile(string path) => GhostFence.Client.LocalFile.IsOnLocalDrive(path);

    /// <summary>The file's name from a path or an entity key like <c>exe:c:\x\y.exe</c>.</summary>
    public static string Name(string pathOrKey)
    {
        var cut = pathOrKey.TrimEnd('\\').LastIndexOf('\\');
        return Display.Compact(cut < 0 ? pathOrKey : pathOrKey[(cut + 1)..], 60);
    }

    /// <summary>Keeps both ends of a long path, so the drive and the file name (with its extension) are always readable.</summary>
    public static string Middle(string s, int max) => s.Length <= max ? s : string.Concat(s.AsSpan(0, max / 3), "…", s.AsSpan(s.Length - (max - max / 3 - 1)));

    public static string Kind(string findingClass) => findingClass switch
    {
        "NewSigned" => "New · signed",
        "NewUnsigned" => "New · not signed",
        "NewUserWritable" => "New · in a folder any program can write to",
        "Unresolved" => "Signature unknown",
        "KnownButChanged" => "Changed",
        "Removed" => "Removed",
        "Tamper" => "Windows event",
        _ => Display.Compact(findingClass, 30),
    };

    // ---- Windows events (log cleared, audit policy changed). Not files, so they get their own words: what happened, what it means, what to do.

    public static bool IsEvent(string category) => category == "Event";

    private static string FirstCode(string reasons) => reasons.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault() ?? "";

    /// <summary>What happened, in one line (docs/ux/wording.md, "Windows events").</summary>
    public static string EventTitle(string reasons) => FirstCode(reasons) switch
    {
        "audit_policy_reduced" => "Windows was told to record less",
        "audit_policy_changed" => "The audit policy was changed",
        "audit_log_cleared" => "The Security log was erased",
        "system_log_cleared" => "The System log was erased",
        "launch_encoded_command" => "A program started with a hidden command",
        "launch_suspicious_command" => "A program started like a downloader",
        "launch_from_document_or_browser" => "A document or browser started a hidden command",
        "launch_from_user_writable_path" => "A program started from a writable folder",
        _ => "Windows recorded a security event",
    };

    /// <summary>What it means and what a person can do about it.</summary>
    public static string EventMeaning(string reasons) => FirstCode(reasons) switch
    {
        "audit_policy_reduced" => "Windows was told to record less about what happens on this computer. If you did not change your audit settings, something else did. To see what Windows records now, open a command prompt as administrator and run: auditpol /get /category:*",
        "audit_policy_changed" => "What Windows records changed, and GhostFence could not tell whether it records less now. If you did not change it, check it by running this in a command prompt as administrator: auditpol /get /category:*",
        "audit_log_cleared" => "The Windows Security log, the record of what happened on this computer, was erased. If you did not do this, someone may have been removing their trail.",
        "system_log_cleared" => "The Windows System log, the record of what happened on this computer, was erased. If you did not do this, someone may have been removing their trail.",
        "launch_from_document_or_browser" =>
            "An Office document, browser or script host started a program with a hidden or downloader-style command. That is how malicious documents and pages usually run code. If you did not just open something you trust, close it and run a scan.",
        "launch_encoded_command" or "launch_suspicious_command" or "launch_from_user_writable_path" =>
            "A program was started in a way that malware often does, and in everyday use it is common too. On its own this is only recorded. It becomes an alert if the same program also sets itself to run automatically.",
        _ => "Windows recorded an event that GhostFence watches for.",
    };

    /// <summary>"event:security:123" as the log's name, for example "Security".</summary>
    public static string EventLog(string key) => key.Split(':') is { Length: >= 3 } p ? char.ToUpperInvariant(p[1][0]) + p[1][1..] : "Windows";

    public static string CategoryName(string category) => category switch
    {
        "Service" => "Windows service",
        "ScheduledTask" => "Scheduled task",
        "Autorun" => "Starts with Windows (registry)",
        "Startup" => "Startup folder item",
        "Listener" => "Waiting for connections",
        _ => "Program",
    };

    /// <summary>One reason code the monitor wrote down, as a sentence. An unfamiliar code is shown as written rather than guessed at.</summary>
    public static string Reason(string code) => code switch
    {
        "new_entity" => "It was not there when GhostFence took its first snapshot.",
        "unsigned" => "The file is not signed.",
        "invalid_signature" => "The file's signature does not match the file or comes from an untrusted source.",
        "signature_expired" => "The file is signed, but the signing certificate is outside its validity period. That is common and does not mean the file was changed.",
        "signature_unchecked" => "Couldn't check the signature (GhostFence could not read the file). Nothing is known against it.",
        "user_writable_path" => "It sits in a folder any program can write to.",
        "network_path" => "It runs from a network location.",
        "audit_policy_reduced" => "Windows was told to record less.",
        "audit_policy_changed" => "What Windows records was changed.",
        "audit_log_cleared" => "The Security log was erased.",
        "system_log_cleared" => "The System log was erased.",
        "persistence" => "It is set to start on its own.",
        "listens_on_network" => "It accepts connections from other computers, not only from this one.",
        "no_executable" => "It points at no program GhostFence could find.",
        "hijack_point" => "It sits where Windows looks when it starts programs.",
        "path_changed" => "It now runs from a different place than before.",
        "hash_changed" => "The file's contents changed.",
        "command_changed" => "The command that starts it changed.",
        "signer_changed" => "Someone else signed it than before.",
        "signature_lost" => "It used to be signed and is not now.",
        _ => Display.Detail(code, 60),
    };

    public static bool OlderThan(string? iso, TimeSpan age) =>
        DateTime.TryParse(iso, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out var t) && DateTime.UtcNow - t.ToUniversalTime() > age;

    /// <summary>A stored UTC time as a full local date and time, for a detail view.</summary>
    public static string Moment(string? iso) =>
        DateTime.TryParse(iso, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out var t) ? t.ToLocalTime().ToString("f") : "Unknown";

    /// <summary>
    /// A sentence shortened at a word, with the ellipsis at the end. <see cref="Display.Compact"/> cuts the middle, which suits a path
    /// (both ends matter) and ruins a sentence ("prese…e file"). Unsafe characters are removed first, as everywhere.
    /// </summary>
    public static string Brief(string? text, int max)
    {
        var s = Display.Compact(text, 4000);
        if (s.Length <= max) return s;
        var cut = s.LastIndexOf(' ', max - 1);
        var end = cut > max / 2 ? cut : max - 1;
        if (char.IsHighSurrogate(s[end - 1])) end--;
        return s[..end].TrimEnd(' ', ',', ';', ':', '.') + "…";
    }

    /// <summary>A Windows log as a person calls it: "events:Microsoft-Windows-TaskScheduler/Operational" becomes "TaskScheduler".</summary>
    public static string Channel(string healthName)
    {
        var name = healthName.StartsWith("events:", StringComparison.Ordinal) ? healthName[7..] : healthName;
        if (name.StartsWith("Microsoft-Windows-", StringComparison.Ordinal)) name = name["Microsoft-Windows-".Length..];
        var slash = name.IndexOf('/');
        return Display.Compact((slash < 0 ? name : name[..slash]).Replace(" With Advanced Security", ""), 40);
    }

    /// <summary>Where a ledger line came from, in the words the rest of the window uses.</summary>
    public static string Source(string payload)
    {
        if (Found().Match(payload) is { Success: true } f)
        {
            var key = f.Groups[1].Value;
            return key.StartsWith("exe:") ? "Program" : key.StartsWith("listen:") ? "Listening port" : key.StartsWith("svc:") ? "Service" : key.StartsWith("task:") ? "Scheduled task"
                : key.StartsWith("run:") || key.StartsWith("hijack:") || key.StartsWith("startup:") ? "Startup" : "Windows";
        }
        if (IsDecision(payload)) return "You";
        return payload.StartsWith("incident ") ? "Alert" : payload.StartsWith("action ") ? "Response" : "GhostFence";
    }

    public static bool IsDecision(string payload) => payload.StartsWith("trust ") || payload.StartsWith("decision ")
        || payload.StartsWith("incident ") && (payload.EndsWith(" acknowledged") || payload.EndsWith(" reopened"));

    /// <summary>Routine bookkeeping (GhostFence recording its own files on every install or update, the audit trail of a decision): kept under Everything, never under Flagged.</summary>
    public static bool IsHousekeeping(string payload) => payload.StartsWith("self set ") || payload.StartsWith("decision ");

    /// <summary>A "new program" line the monitor did not flag. Changes and tampering always count; anything else counts only while the monitor still has it flagged.</summary>
    public static bool IsQuietFinding(string payload, HashSet<string> flagged) =>
        Found().Match(payload) is { Success: true } f && !(flagged.Contains(f.Groups[1].Value) || f.Groups[2].Value is "KnownButChanged" or "Tamper");

    /// <summary>One ledger line as a sentence. An unfamiliar line is shown as written rather than guessed at.</summary>
    public static string Sentence(string payload)
    {
        if (Baselined().Match(payload) is { Success: true } b) return $"First snapshot taken: {int.Parse(b.Groups[1].Value):N0} items on record.";
        if (Found().Match(payload) is { Success: true } f) return $"{Kind(f.Groups[2].Value)}: {Name(f.Groups[1].Value)}";
        if (Raised().Match(payload) is { Success: true } r) return $"Alert raised ({r.Groups[1].Value.ToLowerInvariant()}).";
        if (payload.StartsWith("incident ") && payload.EndsWith(" acknowledged")) return "You hid an alert until it gets worse.";
        if (payload.StartsWith("incident ") && payload.EndsWith(" reopened")) return "A hidden alert is showing again.";
        if (Trusted().Match(payload) is { Success: true } t) return $"You trusted {Name(t.Groups[1].Value)}.";
        if (payload.StartsWith("trust ") && payload.EndsWith(" revoked")) return "You removed trust from an item.";
        if (SelfSet().Match(payload) is { Success: true } sf) return $"GhostFence recorded its own {sf.Groups[1].Value} program files, so its updates are not mistaken for something new.";
        if (payload.StartsWith("decision refused")) return "A decision was refused.";
        if (Decided().Match(payload) is { Success: true } d)   // the audit line behind "You trusted ..."; keep the facts, drop the internals
        {
            var what = d.Groups[1].Value switch { "trust" => "trust", "untrust" => "removing trust", "ack" => "hiding an alert", _ => "a choice" };
            var n = int.TryParse(d.Groups[3].Value, out var c) ? c : 1;
            return d.Groups[2].Value == "done" ? $"Your decision was saved: {what}, {n} item{(n == 1 ? "" : "s")}." : $"Your decision ({what}) did not go through.";
        }
        return Display.Compact(payload, 140);
    }

    [GeneratedRegex(@"^baseline entities=(\d{1,9})")] private static partial Regex Baselined();
    [GeneratedRegex(@"^finding (.+?) ([A-Za-z]+) \[[^\]]*\]$")] private static partial Regex Found();
    [GeneratedRegex(@"^incident \S+ (Critical|High|Medium|Low) risk=")] private static partial Regex Raised();
    [GeneratedRegex(@"^decision \S+ (\w+) (\w+)(?:.*? items=(\d+))?")] private static partial Regex Decided();
    [GeneratedRegex(@"^self set files=(\d{1,4})")] private static partial Regex SelfSet();
    [GeneratedRegex(@"^trust \d+ granted (.+?) fingerprint=")] private static partial Regex Trusted();

    [DllImport("dwmapi.dll")] private static extern int DwmSetWindowAttribute(IntPtr window, int attribute, ref int value, int size);
}
