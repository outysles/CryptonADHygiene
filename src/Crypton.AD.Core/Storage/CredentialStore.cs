using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;

namespace Crypton.AD.Core.Storage;

/// <summary>Kayıtlı alternatif kimlik bilgisi. Çağıran Dispose etmelidir.</summary>
public sealed class SavedCredential : IDisposable
{
    public SavedCredential(string userName, SecureString password)
    {
        UserName = userName;
        Password = password;
    }

    public string UserName { get; }
    public SecureString Password { get; }
    public void Dispose() => Password.Dispose();
}

/// <summary>
/// Alternatif kimlik bilgisini Windows DPAPI (CurrentUser + ek entropi) ile şifreleyip veri klasöründe saklar.
/// Yalnızca aynı Windows kullanıcısı çözebilir. İçerik asla günlüğe yazılmaz veya dışa aktarılmaz.
/// </summary>
public sealed class CredentialStore
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("Crypton.AD.Hygiene/credential/v1");
    private readonly string _file;

    public CredentialStore(AppPaths paths) => _file = paths.CredentialFile;

    public bool Exists => File.Exists(_file);

    /// <summary>Kayıtlı kimlik bilgisini çözer; yoksa veya çözülemiyorsa null.</summary>
    public SavedCredential? Load()
    {
        byte[]? plain = null;
        try
        {
            if (!File.Exists(_file)) return null;
            plain = ProtectedData.Unprotect(File.ReadAllBytes(_file), Entropy, DataProtectionScope.CurrentUser);
            var userLen = BitConverter.ToInt32(plain, 0);
            if (userLen < 0 || 4 + userLen > plain.Length) return null;
            var user = Encoding.UTF8.GetString(plain, 4, userLen);
            var pwdChars = Encoding.UTF8.GetChars(plain, 4 + userLen, plain.Length - 4 - userLen);
            var pwd = new SecureString();
            foreach (var c in pwdChars) pwd.AppendChar(c);
            Array.Clear(pwdChars);
            pwd.MakeReadOnly();
            return new SavedCredential(user, pwd);
        }
        catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
        finally
        {
            if (plain != null) CryptographicOperations.ZeroMemory(plain);
        }
    }

    /// <summary>Yalnızca kullanıcı adını döndürür (parola hemen bellekten silinir).</summary>
    public string? LoadUserName()
    {
        using var c = Load();
        return c?.UserName;
    }

    /// <summary>Kaydeder. <paramref name="password"/> null ise mevcut kayıtlı parola korunur.</summary>
    public void Save(string userName, SecureString? password)
    {
        SavedCredential? existing = null;
        if (password == null)
        {
            existing = Load() ?? throw new InvalidOperationException("Kayıtlı parola yok; parola girilmelidir.");
            password = existing.Password;
        }
        var userBytes = Encoding.UTF8.GetBytes(userName);
        var pwdBytes = SecureToUtf8(password);
        var plain = new byte[4 + userBytes.Length + pwdBytes.Length];
        try
        {
            BitConverter.GetBytes(userBytes.Length).CopyTo(plain, 0);
            userBytes.CopyTo(plain, 4);
            pwdBytes.CopyTo(plain, 4 + userBytes.Length);
            var blob = ProtectedData.Protect(plain, Entropy, DataProtectionScope.CurrentUser);
            Directory.CreateDirectory(Path.GetDirectoryName(_file)!);
            var tmp = _file + ".tmp";
            File.WriteAllBytes(tmp, blob);
            File.Move(tmp, _file, true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            CryptographicOperations.ZeroMemory(pwdBytes);
            existing?.Dispose();
        }
    }

    public void Delete()
    {
        if (File.Exists(_file)) File.Delete(_file);
    }

    private static byte[] SecureToUtf8(SecureString s)
    {
        var ptr = Marshal.SecureStringToGlobalAllocUnicode(s);
        var chars = new char[s.Length];
        try
        {
            Marshal.Copy(ptr, chars, 0, chars.Length);
            return Encoding.UTF8.GetBytes(chars);
        }
        finally
        {
            Array.Clear(chars);
            Marshal.ZeroFreeGlobalAllocUnicode(ptr);
        }
    }
}
