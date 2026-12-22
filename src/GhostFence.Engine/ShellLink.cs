using System.Text;

namespace GhostFence.Engine;

/// <summary>
/// Reads the target and arguments of a .lnk straight from its bytes (MS-SHLLINK). The other way, WScript.Shell COM, runs the shell's own link
/// loader, which may touch the network and parses a file a standard user wrote, inside a SYSTEM service (T49). This reads only what is stored,
/// opens nothing it names, and treats any malformed byte as "no answer".
/// <para>
/// A link can name its target three ways (an item list, LinkInfo, an environment-variable block) and the shell runs the item list first. A link
/// whose LinkInfo says notepad.exe while its item list says evil.exe is a known trick, so a target is returned only when every way the link has
/// agrees. Anything else is "unverified" (null): the caller must then treat the link file itself as the thing that runs.
/// </para>
/// </summary>
public static class ShellLink
{
    public const int MaxBytes = 256 * 1024;

    private static readonly byte[] Clsid = [0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46];
    private static readonly byte[] ThisPc = [0xE0, 0x4F, 0xD0, 0x20, 0xEA, 0x3A, 0x69, 0x10, 0xA2, 0xD8, 0x08, 0x00, 0x2B, 0x30, 0x30, 0x9D];

    /// <param name="expand">Expands %VARIABLES% in an environment-variable block (the link's owner's, see <see cref="Profile.Expand"/>).</param>
    /// <returns>False when the file is not a readable link. True with a null target when the target could not be established consistently.</returns>
    public static bool TryRead(string file, Func<string, string>? expand, out string? target, out string? args)
    {
        target = args = null;
        byte[] b;
        try
        {
            using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length > MaxBytes) return false;
            b = new byte[fs.Length];
            fs.ReadExactly(b);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
        return Parse(b, expand, out target, out args);
    }

    public static bool Parse(byte[] b, Func<string, string>? expand, out string? target, out string? args)
    {
        target = args = null;
        expand ??= Environment.ExpandEnvironmentVariables;
        if (b.Length < 0x4C || U32(b, 0) != 0x4C || !b.AsSpan(4, 16).SequenceEqual(Clsid)) return false;
        var flags = U32(b, 20);
        var unicode = (flags & 0x80) != 0;
        long at = 0x4C;
        string? fromItems = null, fromInfo = null;
        var hasItems = (flags & 0x1) != 0;
        if (hasItems)   // HasLinkTargetIDList: what the shell itself runs
        {
            if (at + 2 > b.Length) return false;
            var size = U16(b, (int)at);
            if (at + 2 + size > b.Length) return false;
            fromItems = ItemListPath(b, (int)at + 2, size);
            at += 2 + size;
        }
        if ((flags & 0x2) != 0)   // HasLinkInfo
        {
            if (at + 4 > b.Length) return false;
            long size = U32(b, (int)at);
            if (size < 0x1C || at + size > b.Length) return false;
            fromInfo = LinkInfoTarget(b, (int)at, (int)size);
            at += size;
        }
        foreach (var bit in new uint[] { 0x4, 0x8, 0x10, 0x20 })   // name, relative path, working directory, arguments: a count of characters, then the characters
        {
            if ((flags & bit) == 0) continue;
            if (at + 2 > b.Length) return false;
            long len = U16(b, (int)at) * (unicode ? 2L : 1L);
            if (at + 2 + len > b.Length) return false;
            if (bit == 0x20) args = (unicode ? Encoding.Unicode : Encoding.Latin1).GetString(b, (int)at + 2, (int)len);
            at += 2 + len;
        }
        var fromEnv = EnvironmentTarget(b, (int)at, expand);

        // The item list wins in the shell, so if there is one and it is not understood, nothing else can be trusted.
        if (hasItems && fromItems is null) return true;
        var named = new[] { fromItems, fromInfo, fromEnv }.Where(t => !string.IsNullOrWhiteSpace(t)).Select(t => t!).ToList();
        if (named.Count == 0 || named.Any(t => !string.Equals(t.TrimEnd('\\'), named[0].TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))) return true;
        target = named[0];
        return true;
    }

    // ---- the item list: This PC \ drive \ folder ... \ file, each item carrying its long name in an extension block ----

    private static string? ItemListPath(byte[] b, int start, int length)
    {
        var end = start + length;
        var at = start;
        var parts = new List<string>();
        for (var index = 0; at + 2 <= end; index++)
        {
            int size = U16(b, at);
            if (size == 0) break;   // terminator
            if (size < 4 || at + size > end) return null;
            var cls = b[at + 2];
            if (index == 0)
            {
                if ((cls & 0x7F) != 0x1F || size < 20 || !b.AsSpan(at + 4, 16).SequenceEqual(ThisPc)) return null;   // anything but a path under This PC (a share, a known folder, an app) is not understood
            }
            else if (index == 1)
            {
                if ((cls & 0x70) != 0x20 || Latin1Z(b, at + 3, at + size) is not { Length: 3 } drive || !char.IsAsciiLetter(drive[0]) || drive[1] != ':' || drive[2] != '\\') return null;
                parts.Add(drive[..2]);
            }
            else
            {
                if ((cls & 0x70) != 0x30 || LongName(b, at, size) is not { } name) return null;
                parts.Add(name);
            }
            at += size;
        }
        return parts.Count >= 2 ? string.Join('\\', parts) : null;
    }

    /// <summary>The Unicode long name from the item's 0xBEEF0004 extension block (versions 8 and 9, which is all current Windows writes).</summary>
    private static string? LongName(byte[] b, int at, int size)
    {
        if (size < 18) return null;
        var item = b.AsSpan(at, size);
        var sig = item[14..].IndexOf(new byte[] { 0x04, 0x00, 0xEF, 0xBE }) + 14;
        if (sig < 18) return null;
        var block = sig - 4;
        var nameAt = U16(b, at + block + 2) switch { 9 => 42, 8 => 38, _ => -1 };
        if (nameAt < 0) return null;
        for (var j = block + nameAt; j + 1 < size; j += 2)
        {
            if (item[j] != 0 || item[j + 1] != 0) continue;
            var name = Encoding.Unicode.GetString(item[(block + nameAt)..j]);
            return name.Length == 0 || name.IndexOfAny(['\\', '/', ':', '*', '?', '"', '<', '>', '|']) >= 0 || name.Any(char.IsControl) ? null : name;
        }
        return null;
    }

    // ---- LinkInfo ----

    private static string? LinkInfoTarget(byte[] b, int li, int size)
    {
        var headerSize = U32(b, li + 4);
        var info = U32(b, li + 8);
        var wide = headerSize >= 0x24 && size >= 0x24;
        string? Str(uint ansiOffset, uint wideOffset) =>
            wide && wideOffset != 0 ? Z(b, li, size, wideOffset, true) : ansiOffset == 0 ? null : Z(b, li, size, ansiOffset, false);

        var suffix = Str(U32(b, li + 24), wide ? U32(b, li + 32) : 0);
        if ((info & 0x1) != 0)   // a path on a drive of this computer
            return Str(U32(b, li + 16), wide ? U32(b, li + 28) : 0) is { } local ? local + suffix : null;
        if ((info & 0x2) != 0)   // a share: returned as text so the caller can see it is remote; nothing here connects to it
        {
            var cnrl = U32(b, li + 20);
            if (cnrl == 0 || cnrl + 0x14 > size) return null;
            var at = li + (int)cnrl;
            var netName = U32(b, at + 8);
            var netNameWide = netName > 0x14 && cnrl + 0x1C <= size ? U32(b, at + 20) : 0;
            var share = netNameWide != 0 ? Z(b, at, size - (int)cnrl, netNameWide, true) : Z(b, at, size - (int)cnrl, netName, false);
            return share is null ? null : string.IsNullOrEmpty(suffix) ? share : share.TrimEnd('\\') + "\\" + suffix;
        }
        return null;
    }

    // ---- extra data: the environment-variable block (0xA0000001) holds the target as text with %VARIABLES% ----

    private static string? EnvironmentTarget(byte[] b, int at, Func<string, string> expand)
    {
        while (at + 8 <= b.Length)
        {
            var size = U32(b, at);
            if (size < 4) return null;   // terminal block
            if (at + size > b.Length) return null;
            if (U32(b, at + 4) == 0xA0000001 && size == 0x314)
            {
                var text = Z(b, at, (int)size, 268, true);   // the Unicode copy; the 260-byte ANSI copy before it is the same path
                return string.IsNullOrWhiteSpace(text) ? null : expand(text);
            }
            at += (int)size;
        }
        return null;
    }

    // ---- bounded readers ----

    /// <summary>A zero-terminated string at <paramref name="offset"/> inside [<paramref name="start"/>, start+size); null when it runs off the end.</summary>
    private static string? Z(byte[] b, int start, int size, uint offset, bool wide)
    {
        if (offset >= size) return null;
        var from = start + (int)offset;
        var end = start + size;
        for (var i = from; wide ? i + 1 < end : i < end; i += wide ? 2 : 1)
            if (b[i] == 0 && (!wide || b[i + 1] == 0)) return (wide ? Encoding.Unicode : Encoding.Latin1).GetString(b, from, i - from);
        return null;
    }

    private static string? Latin1Z(byte[] b, int from, int end)
    {
        for (var i = from; i < end; i++)
            if (b[i] == 0) return Encoding.Latin1.GetString(b, from, i - from);
        return null;
    }

    private static uint U32(byte[] b, int at) => BitConverter.ToUInt32(b, at);
    private static ushort U16(byte[] b, int at) => BitConverter.ToUInt16(b, at);
}
