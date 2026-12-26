using System.Windows;
using System.Windows.Media;
using Microsoft.Win32;

namespace GhostFence.App;

public partial class App : Application
{
    private Mutex? _one;
    private EventWaitHandle? _show;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        // One app per person: a second launch (the desktop shortcut again) just brings the first one's window up.
        // "--restart" (an elevated relaunch) waits for the old window to exit instead of running beside it, so there is never a second tray icon.
        // A rehearsal window (GHOSTFENCE_PIPE set, see MainWindow) gets its own names, so it never signals or waits on the real window.
        var rehearsal = Environment.GetEnvironmentVariable("GHOSTFENCE_PIPE") is { Length: > 0 } p && p != "ghostfence" ? "." + p : "";
        _one = new Mutex(false, @"Local\GhostFence.App" + rehearsal);
        _show = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\GhostFence.App.Show" + rehearsal);
        bool first;
        try { first = _one.WaitOne(e.Args.Contains("--restart") ? 15_000 : 0); }
        catch (AbandonedMutexException) { first = true; }   // the previous window died without releasing it: we own it now
        if (!first) { _show.Set(); Shutdown(); return; }
        Theme();
        var window = new MainWindow();
        new Thread(() => { while (_show.WaitOne()) Dispatcher.BeginInvoke(window.Bring); }) { IsBackground = true }.Start();
        if (!e.Args.Contains("--background")) window.Bring();   // sign-in start: live in the tray, open only when asked
        window.Start();
    }

    /// <summary>Light and dark follow Windows; high contrast uses only system colours (docs/ux/tokens.md, from the owner's logo).</summary>
    private void Theme()
    {
        if (SystemParameters.HighContrast)
        {
            Resources["Bg"] = Resources["Rail"] = Resources["Surface"] = Resources["Raised"] = SystemColors.WindowBrush;
            Resources["Text"] = Resources["Text2"] = Resources["Alert"] = Resources["Pos"] = Resources["Edge"] = SystemColors.WindowTextBrush;
            Resources["Accent"] = SystemColors.HighlightBrush;
            Resources["AccentSoft"] = SystemColors.WindowBrush;
            return;
        }
        Dark = Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1) is 0;
        // A rehearsal window (its own pipe) may be shown in either theme without changing Windows' setting: GHOSTFENCE_THEME=dark|light.
        if (Environment.GetEnvironmentVariable("GHOSTFENCE_PIPE") is { Length: > 0 } rp && rp != "ghostfence" && Environment.GetEnvironmentVariable("GHOSTFENCE_THEME") is ("dark" or "light") and var forced) Dark = forced == "dark";
        static Color Hex(string v) => (Color)ColorConverter.ConvertFromString(v);
        void Set(string key, string light, string dark) => Resources[key] = new SolidColorBrush(Hex(Dark ? dark : light));
        // The "Project ARIES" template (docs/ux/tokens.md): cool near-black, one cyan accent, glass cards over a deep-blue background. It is a dark
        // theme; the light set below keeps the same hues so the window stays usable when Windows is light, but it was not designed or reviewed.
        Set("Bg", "#EEF2F6", "#0B0E12");
        Set("Rail", "#E2E8EF", "#0D1014");          // opaque on purpose: the title bar takes this colour
        Set("Surface", "#FFFFFF", "#0FFFFFFF");
        Set("Raised", "#F3F6FA", "#14FFFFFF");
        Set("Edge", "#CBD5E0", "#29FFFFFF");
        Set("Text", "#0F1720", "#E9ECF0");
        Set("Text2", "#44505E", "#B4BCC6");
        Set("Accent", "#0A6F94", "#2FD4FF");
        Set("AccentSoft", "#1F0A6F94", "#262FD4FF");  // the accent as a tint, for the chosen button and the current page
        Set("Alert", "#C0303F", "#E5646F");
        Set("Pos", "#1E7F52", "#4CC38A");
        if (!Dark) return;
        // Glass: a faint white wash that is a little stronger at the top, over the template's own background picture.
        Resources["Surface"] = new LinearGradientBrush(Hex("#13FFFFFF"), Hex("#08FFFFFF"), 90);
        var picture = new ImageBrush(new System.Windows.Media.Imaging.BitmapImage(new Uri("pack://application:,,,/wallpaper.jpg"))) { Stretch = Stretch.UniformToFill, AlignmentX = AlignmentX.Right, AlignmentY = AlignmentY.Top };
        picture.Freeze();
        Resources["Bg"] = picture;
    }

    internal static bool Dark { get; private set; }
}
