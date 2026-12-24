using System.Diagnostics;
using System.Runtime.InteropServices;
using Drawing = System.Drawing;
using Forms = System.Windows.Forms;

namespace GhostFence.App;

/// <summary>The tray icon (docs/ux/tokens.md): the ghost, plus a number when alerts need a look and a slash when not everything is visible. No green "all clear" mark.</summary>
internal sealed class Tray : IDisposable
{
    private readonly Forms.NotifyIcon _icon = new() { Visible = true, Text = "GhostFence" };
    private readonly Drawing.Icon _base;
    private (int Alerts, bool Limited) _shown = (-1, false);
    private Action? _onBalloon;

    public Tray(Action open, Action closeIcon, Action quit, Action<string> go)
    {
        using (var s = System.Windows.Application.GetResourceStream(new Uri("pack://application:,,,/ghostfence.ico")).Stream)
            _base = new Drawing.Icon(s, 32, 32);
        var menu = new Forms.ContextMenuStrip { Renderer = new Skin(), ShowImageMargin = false, Padding = new Forms.Padding(4), Font = new Drawing.Font("Segoe UI", 9.5f) };
        var status = new Forms.ToolStripMenuItem { Enabled = false };
        var start = Item("Start monitoring service", () => Service("Start-Service GhostFence"), "Asks Windows for permission, then starts the GhostFence service.");
        var stop = Item("Stop monitoring service", () =>
        {
            if (Forms.MessageBox.Show("Stop the GhostFence service? Nothing is watched until you start it again.", "GhostFence", Forms.MessageBoxButtons.OKCancel, Forms.MessageBoxIcon.Warning) == Forms.DialogResult.OK)
                Service("Stop-Service GhostFence");
        });
        stop.AccessibleDescription = "Asks Windows for permission and for confirmation, then stops the GhostFence service.";
        var restart = Item("Restart monitoring service", () => Service("Restart-Service GhostFence"), "Asks Windows for permission, then restarts the GhostFence service.");
        menu.Items.AddRange([status, new Forms.ToolStripSeparator(), Item("Open GhostFence", open, "Opens the GhostFence window."), Item("Review alerts", () => go("Review"), "Opens the Review page."),
            Item("Minor events", () => go("Seen"), "Opens the Minor events page."), Item("Activity", () => go("Record"), "Opens the Activity page."), new Forms.ToolStripSeparator(), start, stop, restart,
            new Forms.ToolStripSeparator(), Item("Close this icon (monitoring continues)", closeIcon, "Removes the tray icon. GhostFence keeps watching.")]);
        if (!Monitor.Service) menu.Items.Add(Item("Quit and stop watching", quit, "Closes GhostFence and stops watching."));
        menu.Opening += (_, _) =>
        {
            var running = Monitor.Running;
            status.Text = running ? "●  Monitoring active" : "○  Monitoring stopped";
            status.AccessibleName = running ? "Monitoring active" : "Monitoring stopped";   // the bullet is a picture, not a word
            start.Enabled = !running; stop.Enabled = running; restart.Enabled = running;
            Skin.Refresh();
        };
        _icon.ContextMenuStrip = menu;        _icon.MouseClick += (_, e) => { if (e.Button == Forms.MouseButtons.Left) open(); };
        _icon.BalloonTipClicked += (_, _) => _onBalloon?.Invoke();
        Set(0, false, "GhostFence");
    }

    private static Forms.ToolStripMenuItem Item(string text, Action click, string? says = null) =>
        new(text, null, (_, _) => click()) { Padding = new Forms.Padding(0, 4, 0, 4), AccessibleName = text, AccessibleDescription = says };

    /// <summary>The service is controlled by Administrators only, so each command asks Windows for one elevation prompt.</summary>
    private static void Service(string command)
    {
        try { Process.Start(new ProcessStartInfo("powershell.exe", $"-NoProfile -WindowStyle Hidden -Command \"{command}\"") { Verb = "runas", UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden }); }
        catch (System.ComponentModel.Win32Exception) { /* the prompt was declined: nothing changed */ }
    }

    /// <summary>Paints the menu in the window's own colours (read from the app theme each time it opens, so light and dark both match).</summary>
    private sealed class Skin : Forms.ToolStripProfessionalRenderer
    {
        private static Drawing.Color _bg = Drawing.Color.FromArgb(0x0D, 0x10, 0x14), _fg = Drawing.Color.FromArgb(0xE9, 0xEC, 0xF0), _dim = Drawing.Color.FromArgb(0x7A, 0x84, 0x90), _accent = Drawing.Color.FromArgb(0x2F, 0xD4, 0xFF);

        public Skin() : base(new Forms.ProfessionalColorTable { UseSystemColors = false }) { }

        public static void Refresh()
        {
            Drawing.Color C(string key, Drawing.Color fallback) => System.Windows.Application.Current.TryFindResource(key) is System.Windows.Media.SolidColorBrush b
                ? Drawing.Color.FromArgb(0xFF, b.Color.R, b.Color.G, b.Color.B) : fallback;
            (_bg, _fg, _accent) = (C("Rail", _bg), C("Text", _fg), C("Accent", _accent));
            _dim = Drawing.Color.FromArgb(0xFF, (_bg.R + _fg.R) / 2, (_bg.G + _fg.G) / 2, (_bg.B + _fg.B) / 2);
        }

        protected override void OnRenderToolStripBackground(Forms.ToolStripRenderEventArgs e) { using var b = new Drawing.SolidBrush(_bg); e.Graphics.FillRectangle(b, e.AffectedBounds); }
        protected override void OnRenderToolStripBorder(Forms.ToolStripRenderEventArgs e) { using var p = new Drawing.Pen(Drawing.Color.FromArgb(0x40, _fg)); e.Graphics.DrawRectangle(p, 0, 0, e.ToolStrip.Width - 1, e.ToolStrip.Height - 1); }
        protected override void OnRenderSeparator(Forms.ToolStripSeparatorRenderEventArgs e) { using var p = new Drawing.Pen(Drawing.Color.FromArgb(0x30, _fg)); var y = e.Item.Height / 2; e.Graphics.DrawLine(p, 8, y, e.Item.Width - 8, y); }
        protected override void OnRenderMenuItemBackground(Forms.ToolStripItemRenderEventArgs e)
        {
            if (!e.Item.Selected || !e.Item.Enabled) return;
            using var fill = new Drawing.SolidBrush(Drawing.Color.FromArgb(0x26, _accent));
            using var edge = new Drawing.Pen(_accent);
            var r = new Drawing.Rectangle(2, 1, e.Item.Width - 5, e.Item.Height - 3);
            e.Graphics.FillRectangle(fill, r); e.Graphics.DrawRectangle(edge, r);
        }
        protected override void OnRenderItemText(Forms.ToolStripItemTextRenderEventArgs e)
        {
            e.TextColor = !e.Item.Enabled ? (e.Item.Text?.StartsWith('●') == true ? _accent : _dim) : _fg;
            base.OnRenderItemText(e);
        }
    }

    public void Set(int alerts, bool limited, string tooltip)
    {
        _icon.Text = tooltip.Length > 127 ? tooltip[..127] : tooltip;
        if (_shown == (alerts, limited)) return;
        _shown = (alerts, limited);
        using var bmp = new Drawing.Bitmap(32, 32);
        using (var g = Drawing.Graphics.FromImage(bmp))
        {
            g.SmoothingMode = Drawing.Drawing2D.SmoothingMode.AntiAlias;
            g.DrawIcon(_base, new Drawing.Rectangle(0, 0, 32, 32));
            if (limited)
            {
                using var halo = new Drawing.Pen(Drawing.Color.White, 7);
                using var slash = new Drawing.Pen(Drawing.Color.FromArgb(0x8A, 0x56, 0x00), 3.5f);
                g.DrawLine(halo, 3, 29, 29, 3);
                g.DrawLine(slash, 3, 29, 29, 3);
            }
            if (alerts > 0)
            {
                using var fill = new Drawing.SolidBrush(Drawing.Color.FromArgb(0xB3, 0x26, 0x1E));
                using var font = new Drawing.Font("Segoe UI", 11, Drawing.FontStyle.Bold, Drawing.GraphicsUnit.Pixel);
                using var centre = new Drawing.StringFormat { Alignment = Drawing.StringAlignment.Center, LineAlignment = Drawing.StringAlignment.Center };
                g.FillEllipse(fill, 14, 14, 18, 18);
                g.DrawString(alerts > 9 ? "9+" : alerts.ToString(), font, Drawing.Brushes.White, new Drawing.RectangleF(14, 14, 18, 18), centre);
            }
        }
        var handle = bmp.GetHicon();
        var old = _icon.Icon;
        _icon.Icon = (Drawing.Icon)Drawing.Icon.FromHandle(handle).Clone();
        DestroyIcon(handle);
        old?.Dispose();
    }

    public void Notify(string title, string text, Action clicked)
    {
        _onBalloon = clicked;
        _icon.ShowBalloonTip(10_000, title, text, Forms.ToolTipIcon.None);
    }

    public void Dispose()
    {
        _icon.Visible = false;
        _icon.Dispose();
        _base.Dispose();
    }

    [DllImport("user32.dll")] private static extern bool DestroyIcon(IntPtr h);
}
