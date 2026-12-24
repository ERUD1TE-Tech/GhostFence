using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace GhostFence.Engine;

/// <summary>Packaged = inside a signed MSIX package under the TrustedInstaller-owned WindowsApps root.
/// Location-protected, but the package signature is NOT cryptographically verified here.</summary>
/// Expired = the signature is intact but the signing certificate is outside its validity period (or a time-stamp problem); not tampering.
/// Unresolved = could not be read at all (a coverage gap).
public enum SigStatus { Valid, Unsigned, Invalid, Unresolved, Packaged, Expired }

public readonly record struct SigResult(SigStatus Status, string? Signer, bool ViaCatalog);

/// <summary>
/// Authenticode check that understands catalog signing (docs/DESIGN.md §5): most Windows
/// binaries are signed via .cat files, not embedded signatures. Revocation is NOT checked
/// (offline-first, cache-only retrieval): chain-to-trusted-root and digest are verified.
/// </summary>
public static class Signature
{
    private const int NoSignature = unchecked((int)0x800B0100);
    private const int ProviderUnknown = unchecked((int)0x800B0001);
    private const int SubjectFormUnknown = unchecked((int)0x800B0003);
    private static Guid GenericVerify = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    public static SigResult Verify(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            var r = VerifyEmbedded(path);
            if (r == 0) return new(SigStatus.Valid, SignerOf(path), false);
            if (r is not (NoSignature or ProviderUnknown or SubjectFormUnknown))
                return new(IsCertTimeProblem(r) ? SigStatus.Expired : SigStatus.Invalid, null, false);   // signer stays null: fingerprints must not change

            var c = VerifyCatalog(path, fs, out var cat);
            if (c == 0) return new(SigStatus.Valid, SignerOf(cat!), true);
            if (c != NoSignature) return new(IsCertTimeProblem(c) ? SigStatus.Expired : SigStatus.Invalid, null, true);
            return IsPackaged(path, PackagesRoot) ? new(SigStatus.Packaged, null, false)
                                                  : new(SigStatus.Unsigned, null, false);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return new(SigStatus.Unresolved, null, false);
        }
    }

    /// <summary>CERT_E_EXPIRED, CERT_E_VALIDITYPERIODNESTING, TRUST_E_TIME_STAMP: the certificate's dates are the problem, not the file's bytes.
    /// Digest mismatches (TRUST_E_BAD_DIGEST), untrusted roots and explicit distrust stay Invalid.</summary>
    internal static bool IsCertTimeProblem(int code) =>
        code == unchecked((int)0x800B0101) || code == unchecked((int)0x800B0102) || code == unchecked((int)0x80096005);

    private static readonly string PackagesRoot =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps");

    /// <summary>
    /// True when the file sits in a package folder (direct child of <paramref name="root"/>) that has an
    /// AppxSignature.p7x. The root must be the real WindowsApps directory: a look-alike folder in a
    /// user-writable location must never qualify.
    /// </summary>
    internal static bool IsPackaged(string path, string root)
    {
        var rel = Path.GetRelativePath(root, path);
        if (rel.StartsWith("..") || Path.IsPathRooted(rel)) return false;
        var sep = rel.IndexOf(Path.DirectorySeparatorChar);
        return sep > 0 && File.Exists(Path.Combine(root, rel[..sep], "AppxSignature.p7x"));
    }

    private static int VerifyEmbedded(string path)
    {
        var p = Marshal.StringToHGlobalUni(path);
        try
        {
            return Wvt(1, new Native.WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<Native.WINTRUST_FILE_INFO>(),
                pcwszFilePath = p,
            });
        }
        finally { Marshal.FreeHGlobal(p); }
    }

    private static int VerifyCatalog(string path, FileStream fs, out string? catalogPath)
    {
        catalogPath = null;
        foreach (var alg in new string?[] { "SHA256", null })
        {
            if (!Native.CryptCATAdminAcquireContext2(out var admin, IntPtr.Zero, alg, IntPtr.Zero, 0)) continue;
            try
            {
                uint cb = 0;
                Native.CryptCATAdminCalcHashFromFileHandle2(admin, fs.SafeFileHandle, ref cb, null, 0);
                if (cb == 0) continue;
                var hash = new byte[cb];
                if (!Native.CryptCATAdminCalcHashFromFileHandle2(admin, fs.SafeFileHandle, ref cb, hash, 0)) continue;
                var cat = Native.CryptCATAdminEnumCatalogFromHash(admin, hash, cb, 0, IntPtr.Zero);
                if (cat == IntPtr.Zero) continue;
                try
                {
                    var info = new Native.CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<Native.CATALOG_INFO>() };
                    if (!Native.CryptCATCatalogInfoFromContext(cat, ref info, 0)) continue;
                    var r = VerifyMember(path, info.wszCatalogFile, hash, admin);
                    if (r == 0) catalogPath = info.wszCatalogFile;
                    return r;
                }
                finally { Native.CryptCATAdminReleaseCatalogContext(admin, cat, 0); }
            }
            finally { Native.CryptCATAdminReleaseContext(admin, 0); }
        }
        return NoSignature;
    }

    private static int VerifyMember(string path, string catalog, byte[] hash, IntPtr admin)
    {
        var pCat = Marshal.StringToHGlobalUni(catalog);
        var pTag = Marshal.StringToHGlobalUni(Convert.ToHexString(hash));
        var pFile = Marshal.StringToHGlobalUni(path);
        var pHash = Marshal.AllocHGlobal(hash.Length);
        Marshal.Copy(hash, 0, pHash, hash.Length);
        try
        {
            return Wvt(2, new Native.WINTRUST_CATALOG_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<Native.WINTRUST_CATALOG_INFO>(),
                pcwszCatalogFilePath = pCat, pcwszMemberTag = pTag, pcwszMemberFilePath = pFile,
                pbCalculatedFileHash = pHash, cbCalculatedFileHash = (uint)hash.Length, hCatAdmin = admin,
            });
        }
        finally
        {
            Marshal.FreeHGlobal(pCat); Marshal.FreeHGlobal(pTag);
            Marshal.FreeHGlobal(pFile); Marshal.FreeHGlobal(pHash);
        }
    }

    private static int Wvt<T>(uint choice, T info) where T : struct
    {
        var pInfo = Marshal.AllocHGlobal(Marshal.SizeOf<T>());
        var pData = Marshal.AllocHGlobal(Marshal.SizeOf<Native.WINTRUST_DATA>());
        try
        {
            Marshal.StructureToPtr(info, pInfo, false);
            Marshal.StructureToPtr(new Native.WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<Native.WINTRUST_DATA>(),
                dwUIChoice = 2,               // WTD_UI_NONE
                fdwRevocationChecks = 0,      // WTD_REVOKE_NONE
                dwUnionChoice = choice,       // 1 = file, 2 = catalog
                pUnion = pInfo,
                dwProvFlags = 0x10 | 0x1000,  // no revocation check, cache-only URL retrieval
            }, pData, false);
            return Native.WinVerifyTrust(new IntPtr(-1), ref GenericVerify, pData);
        }
        finally { Marshal.FreeHGlobal(pInfo); Marshal.FreeHGlobal(pData); }
    }

    private static string? SignerOf(string signedFile)
    {
        try
        {
#pragma warning disable SYSLIB0057 // CreateFromSignedFile has no non-obsolete replacement
            using var c = new X509Certificate2(X509Certificate.CreateFromSignedFile(signedFile));
#pragma warning restore SYSLIB0057
            // Publisher identity = organization (O); CN is often a product/team label (".NET").
            foreach (var rdn in c.SubjectName.EnumerateRelativeDistinguishedNames())
                if (rdn.GetSingleElementType().Value == "2.5.4.10") return rdn.GetSingleElementValue();
            return c.GetNameInfo(X509NameType.SimpleName, false);
        }
        catch (CryptographicException) { return null; }
    }
}
