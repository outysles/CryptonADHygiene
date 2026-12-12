using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Security;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using Crypton.AD.Core.Analysis;
using Crypton.AD.Core.Demo;
using Crypton.AD.Core.Export;
using Crypton.AD.Core.Ldap;
using Crypton.AD.Core.Model;
using Crypton.AD.Core.Storage;
using Crypton.App.Mvvm;
using Crypton.App.Services;

namespace Crypton.App.ViewModels;

public sealed record CategoryCard(Category Category, string Title, int Count, string Breakdown, Severity? Worst);

/// <summary>Dağılım çubuğu dilimi; çok küçük ama sıfır olmayan dilimler görünür kalsın diye genişlik alt sınırlıdır.</summary>
public sealed record SeveritySlice(SeverityShare Share)
{
    public System.Windows.GridLength Width => new(Share.Count == 0 ? 0 : Math.Max(Share.Percent, 0.8), System.Windows.GridUnitType.Star);
}

public sealed class MainViewModel : ObservableObject
{
    private readonly SettingsStore _settingsStore;
    private readonly SnapshotStore _snapshots;
    private AppSettings _settings;
    private DirectoryData? _data;
    private PrivilegedSnapshot? _prevSnapshot, _curSnapshot;
    private CancellationTokenSource? _cts;

    private bool _useCurrentDomain = true, _useLdaps, _useAltCreds, _isBusy;
    private readonly CredentialStore _credStore;
    private string? _savedUser;
    private int _settingsSection;
    private string _server = "", _status = "Bağlı değil. \"Bağlan ve tara\" ile oturum açmış kullanıcının etki alanını tarayın.";
    private string _memberSearch = "";
    private AnalysisReport? _report;
    private string _staleDays = "", _pwdDays = "", _kerbDays = "", _krbtgtDays = "", _excluded = "";

    public MainViewModel(AppPaths paths)
    {
        _settingsStore = new SettingsStore(paths);
        _snapshots = new SnapshotStore(paths.SnapshotsDir);
        DataDir = paths.Root;
        _settings = _settingsStore.Load();
        _credStore = new CredentialStore(paths);
        _savedUser = _credStore.LoadUserName();
        _server = _settings.LastServer ?? "";
        _useCurrentDomain = _settings.UseCurrentDomain;
        _useLdaps = _settings.UseLdaps;
        _useAltCreds = _settings.UseAltCreds && _savedUser != null;
        LoadSettingsFields();

        Stale = new(Category.EskiHesap, "");
        PwdAge = new(Category.ParolaYasi, "");
        Flags = new(Category.HesapBayragi, "");
        PrivFindings = new(Category.AyricalikliGrup, "");
        Kerberoast = new(Category.Kerberoasting, "");
        Tabs = [Stale, PwdAge, Flags, PrivFindings, Kerberoast];

        MembershipView = CollectionViewSource.GetDefaultView(Memberships);
        MembershipView.Filter = o => o is MembershipRow r && (string.IsNullOrWhiteSpace(_memberSearch)
            || r.Group.Contains(_memberSearch.Trim(), StringComparison.CurrentCultureIgnoreCase)
            || r.Member.Contains(_memberSearch.Trim(), StringComparison.CurrentCultureIgnoreCase));

        ScanCommand = new AsyncCommand(ScanAsync, () => !IsBusy);
        EditCredentialCommand = new RelayCommand(() => EditCredential());
        DemoCommand = new AsyncCommand(DemoAsync, () => !IsBusy);
        CancelCommand = new RelayCommand(() => _cts?.Cancel(), () => IsBusy);
        SaveSettingsCommand = new RelayCommand(SaveThresholds);
        SaveExclusionsCommand = new RelayCommand(SaveExclusions);
        NavigateCommand = new RelayCommand(p =>
        {
            var c = p switch { Category x => x, Finding f => f.Category, CategoryCard k => k.Category, _ => (Category?)null };
            if (c is Category cat) SelectedTabIndex = 1 + Tabs.ToList().FindIndex(t => t.Category == cat);
        });
        ExportHtmlCommand = new RelayCommand(() => Exporter.SaveText("HTML rapor", FileBase + ".html", "HTML (*.html)|*.html", () => ReportWriter.Html(_report!)), () => _report != null);
        ExportMarkdownCommand = new RelayCommand(() => Exporter.SaveText("Markdown rapor", FileBase + ".md", "Markdown (*.md)|*.md", () => ReportWriter.Markdown(_report!)), () => _report != null);
        ExportAllCsvCommand = new RelayCommand(() => Exporter.SaveText("Tüm bulgular (CSV)", FileBase + "-bulgular.csv", "CSV (*.csv)|*.csv", () => Csv.Findings(_report!.Findings)), () => _report != null);
        ExportMembersCommand = new RelayCommand(() => Exporter.SaveText("Üyelikler (CSV)", FileBase + "-uyelikler.csv", "CSV (*.csv)|*.csv", () => Csv.Memberships(MembershipView.Cast<MembershipRow>())), () => Memberships.Count > 0);
        ExportChangesCommand = new RelayCommand(() => Exporter.SaveText("Değişiklikler (CSV)", FileBase + "-degisiklikler.csv", "CSV (*.csv)|*.csv", () => Csv.Changes(Changes)), () => Changes.Count > 0);
    }

    public string DataDir { get; }
    public FindingsTabViewModel Stale { get; }
    public FindingsTabViewModel PwdAge { get; }
    public FindingsTabViewModel Flags { get; }
    public FindingsTabViewModel PrivFindings { get; }
    public FindingsTabViewModel Kerberoast { get; }
    public IReadOnlyList<FindingsTabViewModel> Tabs { get; }
    public ObservableCollection<CategoryCard> CategoryCards { get; } = [];
    public ObservableCollection<SeveritySlice> SeveritySlices { get; } = [];
    public ObservableCollection<Finding> TopFindings { get; } = [];
    public ICommand NavigateCommand { get; }
    public int SelectedTabIndex { get => _selectedTab; set => Set(ref _selectedTab, value); }
    private int _selectedTab;
    public ObservableCollection<MembershipRow> Memberships { get; } = [];
    public ICollectionView MembershipView { get; }
    public ObservableCollection<MembershipChange> Changes { get; } = [];

    public ICommand ScanCommand { get; }
    public ICommand DemoCommand { get; }
    public ICommand CancelCommand { get; }
    public ICommand EditCredentialCommand { get; }
    public ICommand SaveSettingsCommand { get; }
    public ICommand SaveExclusionsCommand { get; }
    public ICommand ExportHtmlCommand { get; }
    public ICommand ExportMarkdownCommand { get; }
    public ICommand ExportAllCsvCommand { get; }
    public ICommand ExportMembersCommand { get; }
    public ICommand ExportChangesCommand { get; }

    public bool UseCurrentDomain { get => _useCurrentDomain; set { if (Set(ref _useCurrentDomain, value)) SaveConnection(); } }
    public string Server { get => _server; set => Set(ref _server, value); }
    public bool UseLdaps { get => _useLdaps; set { if (Set(ref _useLdaps, value)) SaveConnection(); } }
    public bool UseAltCreds
    {
        get => _useAltCreds;
        set
        {
            if (value == _useAltCreds) return;
            if (value && !_credStore.Exists && !EditCredential())
            {
                Raise(nameof(UseAltCreds));
                return;
            }
            Set(ref _useAltCreds, value);
            SaveConnection();
        }
    }
    public string? SavedUserName { get => _savedUser; private set { if (Set(ref _savedUser, value)) Raise(nameof(CredentialButtonText)); } }
    public string CredentialButtonText => SavedUserName is { } u ? $"{u} · Düzenle" : "Ayarla";
    public FieldState ServerField { get; } = new();
    public bool IsBusy { get => _isBusy; private set => Set(ref _isBusy, value); }
    public string Status { get => _status; private set => Set(ref _status, value); }
    public bool HasReport => _report != null;
    public bool IsDemo => _report?.IsDemo == true;
    public string DomainText => _report == null ? "—" : _report.Domain.DnsName + (_report.Domain.Server is { } s ? $"  ·  {s}" : "");
    public string GeneratedText => _report == null ? "" : $"Tarama: {_report.GeneratedUtc.ToLocalTime():yyyy-MM-dd HH:mm}";
    public string KrbtgtText => _report?.Krbtgt is not { } k ? "krbtgt okunamadı"
        : k.AgeDays is int d ? $"krbtgt parolası {d} gün önce değişti ({k.PwdLastSetUtc:yyyy-MM-dd})" : "krbtgt parola tarihi bilinmiyor";
    public bool KrbtgtWarn => _report?.Krbtgt?.Warn == true;
    public KrbtgtStatus KrbtgtState => Dashboard.Krbtgt(_report?.Krbtgt, _settings.KrbtgtWarnDays);
    public string KrbtgtAgeText => _report?.Krbtgt?.AgeDays is int d ? Dashboard.AgeText(d) : "bilinmiyor";
    public string KrbtgtNote => _report?.Krbtgt is not { } k ? "krbtgt hesabı okunamadı"
        : (k.PwdLastSetUtc is DateTime t ? $"{t.ToLocalTime():yyyy-MM-dd} · " : "") + KrbtgtState switch
        {
            KrbtgtStatus.Ok => $"eşik {_settings.KrbtgtWarnDays} gün · uygun",
            KrbtgtStatus.Warn => $"eşik {_settings.KrbtgtWarnDays} gün aşıldı · döndürün",
            KrbtgtStatus.Critical => $"eşiğin 2 katı aşıldı ({_settings.KrbtgtWarnDays} gün) · acil döndürün",
            _ => "parola tarihi bilinmiyor",
        };
    public Severity? OverallRisk => _report == null ? null : Dashboard.WorstSeverity(_report.Findings);
    public string OverallRiskText => OverallRisk switch
    {
        null => "Bulgu yok",
        Severity.Düşük or Severity.Bilgi => "Düşük",
        Severity s => s.ToString(),
    };
    public int TotalFindings => _report?.Findings.Count ?? 0;
    public int AccountCount => _report?.AccountCount ?? 0;
    public int EnabledUserCount => _report?.EnabledUserCount ?? 0;
    public int EnabledComputerCount => _report?.EnabledComputerCount ?? 0;
    public int PrivilegedMemberCount => _report == null ? 0 : _report.Memberships.Where(m => m.Group != "Protected Users")
        .Select(m => m.DistinguishedName).Distinct(StringComparer.OrdinalIgnoreCase).Count();
    public string DomainName => _report?.Domain.DnsName ?? "—";
    public string ServerName => _report?.Domain.Server ?? "";
    public string MissingGroupsText => _report is { MissingGroups.Count: > 0 } r ? "Bulunamayan gruplar: " + string.Join(", ", r.MissingGroups) : "";
    public string SnapshotText => _report == null ? "" : IsDemo
        ? "Demo: değişiklikler uydurma bir önceki görüntüyle karşılaştırılıyor (diske kaydedilmez)."
        : _report.PreviousSnapshotUtc is DateTime p
            ? $"Önceki anlık görüntü: {p.ToLocalTime():yyyy-MM-dd HH:mm}. Değişiklik zamanı bu iki tarama arasındadır."
            : "İlk anlık görüntü kaydedildi; değişiklikler bir sonraki taramada gösterilecek.";
    public string MemberSearch { get => _memberSearch; set { if (Set(ref _memberSearch, value)) MembershipView.Refresh(); } }

    public string StaleDays { get => _staleDays; set => Set(ref _staleDays, value); }
    public string PwdDays { get => _pwdDays; set => Set(ref _pwdDays, value); }
    public string KerbDays { get => _kerbDays; set => Set(ref _kerbDays, value); }
    public string KrbtgtDays { get => _krbtgtDays; set => Set(ref _krbtgtDays, value); }
    public string ExcludedText { get => _excluded; set => Set(ref _excluded, value); }
    public string SettingsStatus { get; private set; } = "";
    public string ExclusionsStatus { get; private set; } = "";

    /// <summary>Ayarlar alt menüsü: 0 Eşikler, 1 Hariç tutulan hesaplar, 2 Veri ve gizlilik.</summary>
    public int SettingsSection
    {
        get => _settingsSection;
        set
        {
            if (!Set(ref _settingsSection, value)) return;
            Raise(nameof(IsThresholdsSection));
            Raise(nameof(IsExclusionsSection));
            Raise(nameof(IsPrivacySection));
        }
    }
    public bool IsThresholdsSection => SettingsSection == 0;
    public bool IsExclusionsSection => SettingsSection == 1;
    public bool IsPrivacySection => SettingsSection == 2;

    private string FileBase => "crypton-ad-" + (_report?.Domain.DnsName ?? "rapor") + "-" + DateTime.Now.ToString("yyyyMMdd-HHmm");

    private async Task ScanAsync()
    {
        ServerField.Clear();
        if (!UseCurrentDomain && string.IsNullOrWhiteSpace(Server)) { ServerField.Fail("DC veya etki alanı adı girin."); return; }

        SavedCredential? cred = null;
        if (UseAltCreds)
        {
            cred = _credStore.Load();
            if (cred == null)
            {
                Dialogs.Info("Kimlik bilgisi", "Kayıtlı kimlik bilgisi okunamadı. Lütfen yeniden girin.", error: true);
                if (!EditCredential() || (cred = _credStore.Load()) == null) return;
            }
        }
        SaveConnection();
        try
        {
            var src = new LdapDirectorySource(new LdapOptions
            {
                Server = UseCurrentDomain ? null : Server.Trim(),
                UseLdaps = UseLdaps,
                UserName = cred?.UserName,
                Password = cred?.Password,
            });
            await RunAsync(src, demo: false);
        }
        finally
        {
            cred?.Dispose();
        }
    }

    /// <summary>Kimlik bilgisi penceresini açar; kayıt yapıldıysa true.</summary>
    private bool EditCredential()
    {
        var action = Dialogs.EditCredential(SavedUserName, _credStore.Exists, out var user, out var pwd);
        try
        {
            switch (action)
            {
                case Dialogs.CredentialAction.Save:
                    _credStore.Save(user, pwd);
                    SavedUserName = user;
                    if (!_useAltCreds) { _useAltCreds = true; Raise(nameof(UseAltCreds)); SaveConnection(); }
                    return true;
                case Dialogs.CredentialAction.Delete:
                    _credStore.Delete();
                    SavedUserName = null;
                    if (_useAltCreds) { _useAltCreds = false; Raise(nameof(UseAltCreds)); SaveConnection(); }
                    return false;
                default:
                    return false;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException or InvalidOperationException)
        {
            Dialogs.Info("Kimlik bilgisi", "Kimlik bilgisi kaydedilemedi: " + ex.Message, error: true);
            return false;
        }
        finally
        {
            pwd?.Dispose();
        }
    }

    private void SaveConnection()
    {
        _settings.UseCurrentDomain = UseCurrentDomain;
        _settings.UseLdaps = UseLdaps;
        _settings.UseAltCreds = UseAltCreds;
        if (!string.IsNullOrWhiteSpace(Server)) _settings.LastServer = Server.Trim();
        TrySaveSettings();
    }

    private Task DemoAsync() => RunAsync(new DemoDirectorySource(DateTime.UtcNow), demo: true);

    private async Task RunAsync(IDirectorySource source, bool demo)
    {
        IsBusy = true;
        _cts = new CancellationTokenSource();
        var done = false;
        var progress = new Progress<string>(s => { if (!done) Status = s; });
        try
        {
            var data = await source.LoadAsync(progress, _cts.Token);
            done = true;
            var now = DateTime.UtcNow;
            var cur = PrivilegedSnapshot.From(data, now);
            PrivilegedSnapshot? prev;
            if (demo) prev = ((DemoDirectorySource)source).PreviousSnapshot();
            else
            {
                prev = _snapshots.LoadLatest(data.Domain.DnsName);
                try { _snapshots.Save(cur); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    Dialogs.Info("Uyarı", "Anlık görüntü kaydedilemedi: " + ex.Message);
                }
            }
            _data = data;
            _prevSnapshot = prev;
            _curSnapshot = cur;
            Reanalyze();
            Status = demo ? "DEMO VERİSİ yüklendi — gerçek bir etki alanı değildir." : $"Tarama tamamlandı: {data.Domain.DnsName}, {data.Accounts.Count} hesap.";
        }
        catch (Exception ex)
        {
            done = true;
            Status = "Bağlantı/tarama başarısız.";
            Dialogs.Info("Bağlanılamadı", AdErrors.ToTurkish(ex), error: true);
        }
        finally
        {
            _cts.Dispose();
            _cts = null;
            IsBusy = false;
            CommandManager.InvalidateRequerySuggested();
        }
    }

    private void Reanalyze()
    {
        if (_data == null) return;
        _report = Analyzer.Analyze(_data, _settings, _curSnapshot?.TakenUtc ?? DateTime.UtcNow, _prevSnapshot, _curSnapshot);
        foreach (var t in Tabs) t.Load(_report.In(t.Category));
        Memberships.Clear();
        foreach (var m in _report.Memberships) Memberships.Add(m);
        Changes.Clear();
        foreach (var c in _report.Changes) Changes.Add(c);
        BuildCards(_report);
        foreach (var p in new[] { nameof(HasReport), nameof(IsDemo), nameof(DomainText), nameof(GeneratedText), nameof(KrbtgtText),
                     nameof(KrbtgtWarn), nameof(MissingGroupsText), nameof(SnapshotText), nameof(KrbtgtState), nameof(KrbtgtAgeText),
                     nameof(KrbtgtNote), nameof(OverallRisk), nameof(OverallRiskText), nameof(TotalFindings), nameof(AccountCount),
                     nameof(EnabledUserCount), nameof(EnabledComputerCount), nameof(PrivilegedMemberCount), nameof(DomainName), nameof(ServerName) })
            Raise(p);
    }

    private void BuildCards(AnalysisReport r)
    {
        SeveritySlices.Clear();
        foreach (var s in Dashboard.SeverityShares(r.Findings)) SeveritySlices.Add(new(s));
        CategoryCards.Clear();
        foreach (var t in Tabs)
        {
            var f = r.In(t.Category).ToList();
            CategoryCards.Add(new(t.Category, t.Title, f.Count, Dashboard.Breakdown(f), Dashboard.WorstSeverity(f)));
        }
        TopFindings.Clear();
        foreach (var f in Dashboard.TopFindings(r.Findings, 8)) TopFindings.Add(f);
    }

    private void LoadSettingsFields()
    {
        LoadThresholdFields();
        LoadExclusionFields();
    }

    private void LoadThresholdFields()
    {
        StaleDays = _settings.StaleDays.ToString();
        PwdDays = _settings.PasswordAgeDays.ToString();
        KerbDays = _settings.KerberoastPasswordAgeDays.ToString();
        KrbtgtDays = _settings.KrbtgtWarnDays.ToString();
    }

    private void LoadExclusionFields() => ExcludedText = string.Join(Environment.NewLine, _settings.ExcludedAccounts);

    private string SavedText => "Kaydedildi" + (_data != null ? " ve rapor yeniden hesaplandı." : ".");

    private void SaveThresholds()
    {
        if (!TryDays(StaleDays, out var a) || !TryDays(PwdDays, out var b) || !TryDays(KerbDays, out var c) || !TryDays(KrbtgtDays, out var d))
        {
            SetSettingsStatus("Gün eşikleri 1 ile 3650 arasında tam sayı olmalıdır.");
            return;
        }
        _settings.StaleDays = a;
        _settings.PasswordAgeDays = b;
        _settings.KerberoastPasswordAgeDays = c;
        _settings.KrbtgtWarnDays = d;
        if (TrySaveSettings()) SetSettingsStatus(SavedText);
        LoadThresholdFields();
        Reanalyze();
    }

    private void SaveExclusions()
    {
        _settings.ExcludedAccounts = ExcludedText.Split(['\r', '\n', ',', ';'], StringSplitOptions.RemoveEmptyEntries).ToList();
        if (TrySaveSettings()) { ExclusionsStatus = SavedText; Raise(nameof(ExclusionsStatus)); }
        LoadExclusionFields();
        Reanalyze();
    }

    private bool TrySaveSettings()
    {
        try { _settingsStore.Save(_settings); return true; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            SetSettingsStatus("Ayarlar kaydedilemedi: " + ex.Message);
            return false;
        }
    }

    private void SetSettingsStatus(string s)
    {
        SettingsStatus = s;
        Raise(nameof(SettingsStatus));
    }

    private static bool TryDays(string s, out int v) => int.TryParse(s.Trim(), out v) && v is >= 1 and <= 3650;
}
