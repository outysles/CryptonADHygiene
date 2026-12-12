using System.Net;
using System.Security;
using Crypton.AD.Core.Storage;
using Xunit;

namespace Crypton.AD.Tests;

public sealed class StorageTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "crypton-ad-test-" + Guid.NewGuid().ToString("N"));
    private AppPaths Paths => new(_dir);

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, true);
    }

    private static SecureString Secure(string s) => new NetworkCredential("", s).SecurePassword;
    private static string Plain(SecureString s) => new NetworkCredential("", s).Password;

    [Fact]
    public void Credential_roundtrip_is_encrypted_on_disk()
    {
        var store = new CredentialStore(Paths);
        Assert.False(store.Exists);
        Assert.Null(store.Load());

        store.Save("CORP\\kullanici", Secure("Gizli-Parola-ğüş-123"));
        Assert.True(store.Exists);
        var raw = File.ReadAllBytes(Paths.CredentialFile);
        Assert.DoesNotContain("kullanici", System.Text.Encoding.UTF8.GetString(raw));
        Assert.DoesNotContain("Gizli", System.Text.Encoding.UTF8.GetString(raw));

        using var c = new CredentialStore(Paths).Load();
        Assert.NotNull(c);
        Assert.Equal("CORP\\kullanici", c!.UserName);
        Assert.Equal("Gizli-Parola-ğüş-123", Plain(c.Password));
    }

    [Fact]
    public void Credential_save_without_password_keeps_existing()
    {
        var store = new CredentialStore(Paths);
        store.Save("a@ornek.local", Secure("p1"));
        store.Save("b@ornek.local", null);
        using var c = store.Load();
        Assert.Equal("b@ornek.local", c!.UserName);
        Assert.Equal("p1", Plain(c.Password));
        Assert.Equal("b@ornek.local", store.LoadUserName());
    }

    [Fact]
    public void Credential_save_without_password_requires_existing()
    {
        Assert.Throws<InvalidOperationException>(() => new CredentialStore(Paths).Save("x", null));
    }

    [Fact]
    public void Credential_delete_and_corrupt_file()
    {
        var store = new CredentialStore(Paths);
        store.Save("u", Secure("p"));
        store.Delete();
        Assert.False(store.Exists);
        Directory.CreateDirectory(_dir);
        File.WriteAllBytes(Paths.CredentialFile, [1, 2, 3, 4]);
        Assert.Null(store.Load());
    }

    [Fact]
    public void Settings_persist_connection_and_thresholds()
    {
        var s = new AppSettings
        {
            UseCurrentDomain = false, LastServer = "10.0.1.95", UseLdaps = true, UseAltCreds = true,
            StaleDays = 45, ExcludedAccounts = ["breakglass", " BreakGlass ", ""],
        };
        new SettingsStore(Paths).Save(s);
        var l = new SettingsStore(Paths).Load();
        Assert.False(l.UseCurrentDomain);
        Assert.Equal("10.0.1.95", l.LastServer);
        Assert.True(l.UseLdaps);
        Assert.True(l.UseAltCreds);
        Assert.Equal(45, l.StaleDays);
        Assert.Equal(["breakglass"], l.ExcludedAccounts);
        Assert.DoesNotContain("UserName", File.ReadAllText(Paths.SettingsFile));
    }

    [Fact]
    public void Settings_defaults_when_missing()
    {
        var l = new SettingsStore(Paths).Load();
        Assert.True(l.UseCurrentDomain);
        Assert.False(l.UseAltCreds);
        Assert.False(l.UseLdaps);
    }
}
