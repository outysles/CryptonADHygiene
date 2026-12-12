using Crypton.AD.Core.Analysis;
using Crypton.AD.Core.Model;

namespace Crypton.AD.Core.Demo;

/// <summary>Arayüzü gerçek AD olmadan incelemek için tamamen uydurma veri. Ekranda "DEMO VERİSİ" olarak işaretlenir.</summary>
public sealed class DemoDirectorySource : IDirectorySource
{
    public const string Domain = "demo.crypton.local";
    private const string Nc = "DC=demo,DC=crypton,DC=local";
    private readonly DateTime _now;

    public DemoDirectorySource(DateTime nowUtc) => _now = nowUtc;

    public Task<DirectoryData> LoadAsync(IProgress<string>? progress, CancellationToken ct)
    {
        progress?.Report("Demo verisi yükleniyor…");
        return Task.FromResult(Build());
    }

    private static string UserDn(string cn) => $"CN={cn},OU=Kullanicilar,{Nc}";
    private static string PcDn(string cn) => $"CN={cn},OU=Bilgisayarlar,{Nc}";

    private AdAccount U(string sam, int uac = 0x200, int? lastDays = 5, int? pwdDays = 30, int createdDays = 800,
        string[]? spn = null, int? enc = null, int? adminCount = null, bool pwdEqualsCreated = false, long? pwdRaw = null) => new()
    {
        SamAccountName = sam,
        DisplayName = "Demo " + sam,
        DistinguishedName = UserDn(sam),
        Kind = AccountKind.User,
        UserAccountControl = uac,
        LastLogonTimestampRaw = lastDays is int l ? FileTime.FromUtc(_now.AddDays(-l)) : null,
        PwdLastSetRaw = pwdRaw ?? (pwdEqualsCreated ? FileTime.FromUtc(_now.AddDays(-createdDays).AddMinutes(1))
            : pwdDays is int p ? FileTime.FromUtc(_now.AddDays(-p)) : null),
        WhenCreatedUtc = _now.AddDays(-createdDays),
        ServicePrincipalNames = spn ?? [],
        SupportedEncryptionTypes = enc,
        AdminCount = adminCount,
        PrimaryGroupId = 513,
    };

    private AdAccount Pc(string name, int uac = 0x1000, int? lastDays = 3, int createdDays = 600) => new()
    {
        SamAccountName = name + "$",
        DistinguishedName = PcDn(name),
        Kind = AccountKind.Computer,
        UserAccountControl = uac,
        LastLogonTimestampRaw = lastDays is int l ? FileTime.FromUtc(_now.AddDays(-l)) : null,
        PwdLastSetRaw = FileTime.FromUtc(_now.AddDays(-20)),
        WhenCreatedUtc = _now.AddDays(-createdDays),
        PrimaryGroupId = (uac & 0x2000) != 0 ? 516 : 515,
        OperatingSystem = (uac & 0x2000) != 0 ? "Windows Server 2022" : "Windows 11",
    };

    public DirectoryData Build()
    {
        var accounts = new List<AdAccount>
        {
            U("krbtgt", uac: 0x202, lastDays: null, pwdDays: 1450, createdDays: 1460),
            U("yonetici.demo", adminCount: 1, pwdDays: 400),
            U("acil.erisim", uac: 0x10200, adminCount: 1, lastDays: 300, pwdDays: 700),
            U("ayse.ornek"),
            U("mehmet.ornek", lastDays: 140),
            U("eski.calisan", lastDays: 400, pwdDays: 500),
            U("hic.girmedi", lastDays: null, createdDays: 200, pwdEqualsCreated: true),
            U("parola.degismez", uac: 0x10200, pwdDays: 900),
            U("parola.gereksiz", uac: 0x220),
            U("tersine.sifre", uac: 0x280),
            U("asrep.hedef", uac: 0x400200),
            U("des.hesap", uac: 0x200200),
            U("yeni.baslayan", pwdRaw: 0, createdDays: 2, lastDays: null),
            U("svc.sql", uac: 0x10200, spn: ["MSSQLSvc/sql01.demo.crypton.local:1433"], enc: null, pwdDays: 1200, adminCount: 1),
            U("svc.web", spn: ["HTTP/web01.demo.crypton.local"], enc: 0x18, pwdDays: 60),
            U("svc.yedek", spn: ["backup/bk01.demo.crypton.local"], enc: 0x4, pwdDays: 500),
            U("svc.deleg", uac: 0x80200, spn: ["HTTP/app01.demo.crypton.local"], enc: 0x1C, pwdDays: 90),
            U("kapali.yonetici", uac: 0x202, adminCount: 1, lastDays: 500),
            U("eski.operator", adminCount: 1),
            Pc("DC01", uac: 0x82000),
            Pc("PC-001"),
            Pc("PC-OLD-17", lastDays: 220),
            Pc("PC-HIC", lastDays: null, createdDays: 150),
            Pc("APP01", uac: 0x81000),
        };
        GroupMember M(string sam) => accounts.First(a => a.SamAccountName == sam) is var a
            ? new GroupMember(a.DistinguishedName, a.SamAccountName, a.Kind, a.Enabled) : throw new InvalidOperationException();
        var groups = new List<PrivilegedGroup>();
        foreach (var def in PrivilegedGroups.All)
        {
            var members = def.Key switch
            {
                "DomainAdmins" => new[] { M("yonetici.demo"), M("acil.erisim"), M("svc.sql"), M("kapali.yonetici") },
                "EnterpriseAdmins" => [M("yonetici.demo")],
                "Administrators" => [M("yonetici.demo"), M("acil.erisim"), M("svc.sql"), M("kapali.yonetici")],
                "BackupOperators" => [M("svc.yedek")],
                "DnsAdmins" => [M("mehmet.ornek")],
                PrivilegedGroups.ProtectedUsersKey => [M("yonetici.demo")],
                _ => [],
            };
            groups.Add(new PrivilegedGroup(def.Key, def.Name, def.Key == "KeyAdmins" ? null : $"CN={def.Name},CN=Users,{Nc}", members));
        }
        return new DirectoryData(new DomainInfo(Domain, Nc, "dc01." + Domain), accounts, groups, IsDemo: true);
    }

    /// <summary>Değişiklik izlemeyi göstermek için uydurma bir "önceki" anlık görüntü.</summary>
    public PrivilegedSnapshot PreviousSnapshot()
    {
        var s = PrivilegedSnapshot.From(Build(), _now.AddDays(-7));
        s.Groups["Domain Admins"].RemoveAll(m => m.Sam == "svc.sql");
        s.Groups["Domain Admins"].Add(new SnapshotMember { Dn = UserDn("eski.operator"), Sam = "eski.operator" });
        s.Groups["DnsAdmins"].Clear();
        return s;
    }
}
