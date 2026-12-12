namespace Crypton.AD.Core.Model;

[Flags]
public enum UacFlags
{
    None = 0,
    AccountDisable = 0x2,
    PasswdNotReqd = 0x20,
    EncryptedTextPwdAllowed = 0x80,
    NormalAccount = 0x200,
    WorkstationTrustAccount = 0x1000,
    ServerTrustAccount = 0x2000,
    DontExpirePassword = 0x10000,
    SmartcardRequired = 0x40000,
    TrustedForDelegation = 0x80000,
    NotDelegated = 0x100000,
    UseDesKeyOnly = 0x200000,
    DontReqPreauth = 0x400000,
    TrustedToAuthForDelegation = 0x1000000,
}

public static class Uac
{
    public static bool Has(int uac, UacFlags flag) => (uac & (int)flag) == (int)flag;
}

[Flags]
public enum EncTypes
{
    None = 0,
    DesCrc = 0x1,
    DesMd5 = 0x2,
    Rc4 = 0x4,
    Aes128 = 0x8,
    Aes256 = 0x10,
}

public static class EncryptionTypes
{
    public static bool HasAes(int? v) => v is int x && (x & ((int)EncTypes.Aes128 | (int)EncTypes.Aes256)) != 0;

    /// <summary>msDS-SupportedEncryptionTypes tanımsız/0 ise hizmet bileti etki alanı varsayılanıyla (çoğunlukla RC4) şifrelenebilir.</summary>
    public static bool IsUnset(int? v) => v is null or 0;

    public static bool IsRc4Only(int? v) => v is int x && (x & (int)EncTypes.Rc4) != 0 && !HasAes(v);

    public static string Describe(int? v)
    {
        if (IsUnset(v)) return "Tanımsız (varsayılan, RC4 olabilir)";
        var parts = new List<string>();
        var x = v!.Value;
        if ((x & 0x1) != 0) parts.Add("DES-CRC");
        if ((x & 0x2) != 0) parts.Add("DES-MD5");
        if ((x & 0x4) != 0) parts.Add("RC4");
        if ((x & 0x8) != 0) parts.Add("AES128");
        if ((x & 0x10) != 0) parts.Add("AES256");
        return parts.Count == 0 ? $"0x{x:X}" : string.Join(", ", parts);
    }
}

/// <summary>AD büyük tamsayı (FILETIME, 100 ns, 1601 UTC) dönüşümleri.</summary>
public static class FileTime
{
    public const long Never = long.MaxValue;

    public static DateTime? ToUtc(long? raw)
    {
        if (raw is not long v || v <= 0 || v == Never) return null;
        try { return DateTime.FromFileTimeUtc(v); }
        catch (ArgumentOutOfRangeException) { return null; }
    }

    public static long FromUtc(DateTime utc) => utc.ToUniversalTime().ToFileTimeUtc();

    public static bool TryParse(string? s, out long value)
    {
        value = 0;
        return !string.IsNullOrWhiteSpace(s) && long.TryParse(s.Trim(), System.Globalization.NumberStyles.Integer,
            System.Globalization.CultureInfo.InvariantCulture, out value);
    }

    /// <summary>AD GeneralizedTime ("20240131120000.0Z") ayrıştırır.</summary>
    public static DateTime? ParseGeneralizedTime(string? s)
    {
        if (string.IsNullOrWhiteSpace(s) || s.Length < 14) return null;
        return DateTime.TryParseExact(s[..14], "yyyyMMddHHmmss", System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out var d)
            ? d : null;
    }
}
