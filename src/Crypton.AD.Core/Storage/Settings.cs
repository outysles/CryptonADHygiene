using System.Text.Json;

namespace Crypton.AD.Core.Storage;

public sealed class AppPaths
{
    public string Root { get; }
    public AppPaths(string root) => Root = root;

    public string SettingsFile => Path.Combine(Root, "settings.json");
    public string SnapshotsDir => Path.Combine(Root, "snapshots");
    public string CredentialFile => Path.Combine(Root, "credential.bin");

    /// <summary>CRYPTON_AD_DATA_DIR ortam değişkeni varsa onu, yoksa %LOCALAPPDATA%\CryptonADHygiene kullanır.</summary>
    public static AppPaths Default()
    {
        var env = Environment.GetEnvironmentVariable("CRYPTON_AD_DATA_DIR");
        var root = !string.IsNullOrWhiteSpace(env)
            ? env
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CryptonADHygiene");
        return new AppPaths(root);
    }
}

/// <summary>Kullanıcı başına ayarlar. Kimlik bilgisi asla burada tutulmaz (bkz. CredentialStore).</summary>
public sealed class AppSettings
{
    public int StaleDays { get; set; } = 90;
    public int PasswordAgeDays { get; set; } = 365;
    public int KerberoastPasswordAgeDays { get; set; } = 365;
    public int KrbtgtWarnDays { get; set; } = 180;
    public List<string> ExcludedAccounts { get; set; } = [];
    public string? LastServer { get; set; }
    public bool UseCurrentDomain { get; set; } = true;
    public bool UseLdaps { get; set; }
    public bool UseAltCreds { get; set; }

    public bool IsExcluded(string sam) =>
        ExcludedAccounts.Any(x => string.Equals(x.Trim(), sam, StringComparison.OrdinalIgnoreCase));

    public void Normalize()
    {
        StaleDays = Math.Clamp(StaleDays, 1, 3650);
        PasswordAgeDays = Math.Clamp(PasswordAgeDays, 1, 3650);
        KerberoastPasswordAgeDays = Math.Clamp(KerberoastPasswordAgeDays, 1, 3650);
        KrbtgtWarnDays = Math.Clamp(KrbtgtWarnDays, 1, 3650);
        ExcludedAccounts = ExcludedAccounts.Select(x => x.Trim()).Where(x => x.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }
}

public sealed class SettingsStore
{
    private static readonly JsonSerializerOptions Opts = new() { WriteIndented = true };
    private readonly AppPaths _paths;
    public SettingsStore(AppPaths paths) => _paths = paths;

    public AppSettings Load()
    {
        try
        {
            if (File.Exists(_paths.SettingsFile))
            {
                var s = JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(_paths.SettingsFile)) ?? new AppSettings();
                s.Normalize();
                return s;
            }
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException) { }
        return new AppSettings();
    }

    public void Save(AppSettings s)
    {
        s.Normalize();
        Directory.CreateDirectory(_paths.Root);
        var tmp = _paths.SettingsFile + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(s, Opts));
        File.Move(tmp, _paths.SettingsFile, true);
    }
}
