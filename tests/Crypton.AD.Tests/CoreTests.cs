using Crypton.AD.Core.Analysis;
using Crypton.AD.Core.Demo;
using Crypton.AD.Core.Export;
using Crypton.AD.Core.Ldap;
using Crypton.AD.Core.Model;
using Crypton.AD.Core.Storage;

namespace Crypton.AD.Tests;

internal static class Fake
{
    public static readonly DateTime Now = new(2026, 6, 1, 12, 0, 0, DateTimeKind.Utc);
    public const string Nc = "DC=test,DC=example";

    public static AdAccount User(string sam, int uac = 0x200, int? lastDays = 1, int? pwdDays = 10, int createdDays = 1000,
        string[]? spn = null, int? enc = null, int? adminCount = null, long? pwdRaw = null, AccountKind kind = AccountKind.User,
        int? primaryGroup = null, DateTime? pwdAt = null) => new()
    {
        SamAccountName = sam,
        DistinguishedName = $"CN={sam},{Nc}",
        Kind = kind,
        UserAccountControl = uac,
        LastLogonTimestampRaw = lastDays is int l ? FileTime.FromUtc(Now.AddDays(-l)) : null,
        PwdLastSetRaw = pwdRaw ?? (pwdAt is DateTime at ? FileTime.FromUtc(at) : pwdDays is int p ? FileTime.FromUtc(Now.AddDays(-p)) : null),
        WhenCreatedUtc = Now.AddDays(-createdDays),
        ServicePrincipalNames = spn ?? [],
        SupportedEncryptionTypes = enc,
        AdminCount = adminCount,
        PrimaryGroupId = primaryGroup,
    };

    public static GroupMember M(AdAccount a) => new(a.DistinguishedName, a.SamAccountName, a.Kind, a.Enabled);

    public static DirectoryData Data(IEnumerable<AdAccount> accounts, params PrivilegedGroup[] groups) =>
        new(new DomainInfo("test.example", Nc, null), accounts.ToList(), groups);

    public static PrivilegedGroup Group(string key, string name, params AdAccount[] members) =>
        new(key, name, $"CN={name},{Nc}", members.Select(M).ToList());
}

public class UacAndFileTimeTests
{
    [Theory]
    [InlineData(0x10200, UacFlags.DontExpirePassword, true)]
    [InlineData(0x200, UacFlags.DontExpirePassword, false)]
    [InlineData(0x202, UacFlags.AccountDisable, true)]
    [InlineData(0x400000, UacFlags.DontReqPreauth, true)]
    [InlineData(0x80000, UacFlags.TrustedForDelegation, true)]
    [InlineData(0x220, UacFlags.PasswdNotReqd, true)]
    [InlineData(0x280, UacFlags.EncryptedTextPwdAllowed, true)]
    [InlineData(0x200200, UacFlags.UseDesKeyOnly, true)]
    public void Uac_flag_detection(int uac, UacFlags flag, bool expected) => Assert.Equal(expected, Uac.Has(uac, flag));

    [Fact]
    public void FileTime_round_trip()
    {
        var d = new DateTime(2024, 1, 31, 8, 30, 0, DateTimeKind.Utc);
        Assert.Equal(d, FileTime.ToUtc(FileTime.FromUtc(d)));
        Assert.Equal(133511634000000000L, FileTime.FromUtc(d));
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-5L)]
    [InlineData(long.MaxValue)]
    public void FileTime_special_values_are_null(long raw) => Assert.Null(FileTime.ToUtc(raw));

    [Fact]
    public void FileTime_null_is_null() => Assert.Null(FileTime.ToUtc(null));

    [Fact]
    public void FileTime_parse_large_integer_string()
    {
        Assert.True(FileTime.TryParse(" 133511130000000000 ", out var v));
        Assert.Equal(133511130000000000L, v);
        Assert.False(FileTime.TryParse("abc", out _));
        Assert.False(FileTime.TryParse(null, out _));
    }

    [Fact]
    public void GeneralizedTime_parse()
    {
        Assert.Equal(new DateTime(2023, 5, 6, 7, 8, 9, DateTimeKind.Utc), FileTime.ParseGeneralizedTime("20230506070809.0Z"));
        Assert.Null(FileTime.ParseGeneralizedTime("garbage"));
        Assert.Null(FileTime.ParseGeneralizedTime(null));
    }

    [Theory]
    [InlineData(null, true, false, false)]
    [InlineData(0, true, false, false)]
    [InlineData(0x4, false, true, false)]
    [InlineData(0x1C, false, false, true)]
    [InlineData(0x18, false, false, true)]
    public void Encryption_types(int? v, bool unset, bool rc4Only, bool aes)
    {
        Assert.Equal(unset, EncryptionTypes.IsUnset(v));
        Assert.Equal(rc4Only, EncryptionTypes.IsRc4Only(v));
        Assert.Equal(aes, EncryptionTypes.HasAes(v));
    }

    [Fact]
    public void Encryption_describe() => Assert.Equal("RC4, AES128, AES256", EncryptionTypes.Describe(0x1C));

    [Fact]
    public void DomainController_detection()
    {
        Assert.True(Fake.User("dc$", uac: 0x82000, kind: AccountKind.Computer).IsDomainController);
        Assert.True(Fake.User("rodc$", uac: 0x1000, kind: AccountKind.Computer, primaryGroup: 521).IsDomainController);
        Assert.False(Fake.User("pc$", uac: 0x1000, kind: AccountKind.Computer, primaryGroup: 515).IsDomainController);
    }
}

public class RuleTests
{
    private readonly AppSettings _s = new();

    [Fact]
    public void Stale_by_last_logon()
    {
        var f = Analyzer.StaleRule(Fake.User("ali.test", lastDays: 120), _s, Fake.Now).Single();
        Assert.Equal(120, f.AgeDays);
        Assert.Equal(Severity.Orta, f.Severity);
        Assert.Empty(Analyzer.StaleRule(Fake.User("veli.test", lastDays: 30), _s, Fake.Now));
    }

    [Fact]
    public void Stale_threshold_is_exclusive()
    {
        Assert.Empty(Analyzer.StaleRule(Fake.User("x.test", lastDays: 90), _s, Fake.Now));
        Assert.Single(Analyzer.StaleRule(Fake.User("y.test", lastDays: 91), _s, Fake.Now));
    }

    [Fact]
    public void Never_logged_on_uses_when_created()
    {
        Assert.Contains("Hiç", Analyzer.StaleRule(Fake.User("a.test", lastDays: null, createdDays: 200), _s, Fake.Now).Single().Issue);
        Assert.Empty(Analyzer.StaleRule(Fake.User("b.test", lastDays: null, createdDays: 10), _s, Fake.Now));
    }

    [Fact]
    public void Stale_ignores_disabled_and_computers_are_low()
    {
        Assert.Empty(Analyzer.StaleRule(Fake.User("off.test", uac: 0x202, lastDays: 500), _s, Fake.Now));
        var pc = Analyzer.StaleRule(Fake.User("pc1$", uac: 0x1000, lastDays: 500, kind: AccountKind.Computer), _s, Fake.Now).Single();
        Assert.Equal(Severity.Düşük, pc.Severity);
    }

    [Fact]
    public void Privileged_bumps_severity()
    {
        var f = Analyzer.StaleRule(Fake.User("adm.test", lastDays: 500), _s, Fake.Now, priv: true).Single();
        Assert.Equal(Severity.Yüksek, f.Severity);
        Assert.True(f.Privileged);
    }

    [Fact]
    public void Custom_threshold_is_respected()
    {
        var s = new AppSettings { StaleDays = 30 };
        Assert.Single(Analyzer.StaleRule(Fake.User("c.test", lastDays: 31), s, Fake.Now));
    }

    [Fact]
    public void Password_old()
    {
        var f = Analyzer.PasswordAgeRule(Fake.User("p.test", pwdDays: 400), _s, Fake.Now).Single();
        Assert.Equal(Severity.Orta, f.Severity);
        Assert.Equal(400, f.AgeDays);
        Assert.Empty(Analyzer.PasswordAgeRule(Fake.User("q.test", pwdDays: 100), _s, Fake.Now));
    }

    [Fact]
    public void Password_must_change_when_zero()
    {
        var f = Analyzer.PasswordAgeRule(Fake.User("n.test", pwdRaw: 0), _s, Fake.Now).Single();
        Assert.Contains("pwdLastSet=0", f.Issue);
    }

    [Fact]
    public void Password_never_changed_when_equal_to_created()
    {
        var created = Fake.Now.AddDays(-800);
        var f = Analyzer.PasswordAgeRule(Fake.User("nc.test", createdDays: 800, pwdAt: created.AddMinutes(2)), _s, Fake.Now).Single();
        Assert.Contains("hiç değiştirilmemiş", f.Issue);
        Assert.Equal(Severity.Yüksek, f.Severity);
    }

    [Fact]
    public void Password_rule_skips_computers() =>
        Assert.Empty(Analyzer.PasswordAgeRule(Fake.User("pc$", pwdDays: 900, kind: AccountKind.Computer), _s, Fake.Now));

    [Fact]
    public void Flag_rules_each_flag()
    {
        var issues = Analyzer.FlagRules(Fake.User("all.test", uac: 0x10200 | 0x20 | 0x80 | 0x400000 | 0x80000 | 0x200000)).Select(f => f.Issue).ToList();
        Assert.Equal(6, issues.Count);
        Assert.Contains(issues, i => i.Contains("AS-REP"));
        Assert.Contains(issues, i => i.Contains("Kısıtlamasız"));
    }

    [Fact]
    public void Unconstrained_delegation_not_flagged_on_dc() =>
        Assert.Empty(Analyzer.FlagRules(Fake.User("dc1$", uac: 0x82000, kind: AccountKind.Computer)));

    [Fact]
    public void Flags_ignore_disabled() => Assert.Empty(Analyzer.FlagRules(Fake.User("d.test", uac: 0x10202)));

    [Fact]
    public void Kerberoast_aes_recent_is_medium()
    {
        var f = Analyzer.KerberoastRule(Fake.User("svc.a", spn: ["HTTP/a"], enc: 0x18, pwdDays: 30), _s, Fake.Now).Single();
        Assert.Equal(Severity.Orta, f.Severity);
    }

    [Fact]
    public void Kerberoast_rc4_or_unset_is_high_old_is_critical()
    {
        Assert.Equal(Severity.Yüksek, Analyzer.KerberoastRule(Fake.User("svc.b", spn: ["x/b"], enc: 0x4, pwdDays: 30), _s, Fake.Now).Single().Severity);
        Assert.Equal(Severity.Yüksek, Analyzer.KerberoastRule(Fake.User("svc.c", spn: ["x/c"], enc: null, pwdDays: 30), _s, Fake.Now).Single().Severity);
        Assert.Equal(Severity.Kritik, Analyzer.KerberoastRule(Fake.User("svc.d", spn: ["x/d"], enc: null, pwdDays: 900), _s, Fake.Now).Single().Severity);
    }

    [Fact]
    public void Kerberoast_privileged_is_critical() =>
        Assert.Equal(Severity.Kritik, Analyzer.KerberoastRule(Fake.User("svc.e", spn: ["x/e"], enc: 0x4, pwdDays: 30), _s, Fake.Now, priv: true).Single().Severity);

    [Fact]
    public void Kerberoast_excludes_computers_krbtgt_disabled_and_no_spn()
    {
        Assert.Empty(Analyzer.KerberoastRule(Fake.User("pc$", spn: ["HOST/pc"], kind: AccountKind.Computer), _s, Fake.Now));
        Assert.Empty(Analyzer.KerberoastRule(Fake.User("krbtgt", spn: ["kadmin/changepw"]), _s, Fake.Now));
        Assert.Empty(Analyzer.KerberoastRule(Fake.User("svc.off", uac: 0x202, spn: ["x/y"]), _s, Fake.Now));
        Assert.Empty(Analyzer.KerberoastRule(Fake.User("plain.user"), _s, Fake.Now));
    }

    [Fact]
    public void Krbtgt_age()
    {
        var k = Analyzer.KrbtgtRule([Fake.User("krbtgt", uac: 0x202, pwdDays: 400)], _s, Fake.Now)!;
        Assert.Equal(400, k.AgeDays);
        Assert.True(k.Warn);
        Assert.False(Analyzer.KrbtgtRule([Fake.User("krbtgt", pwdDays: 10)], _s, Fake.Now)!.Warn);
        Assert.Null(Analyzer.KrbtgtRule([Fake.User("someone")], _s, Fake.Now));
    }
}

public class AnalyzeTests
{
    [Fact]
    public void Excluded_accounts_produce_no_findings()
    {
        var s = new AppSettings { ExcludedAccounts = ["BREAK.GLASS"] };
        var r = Analyzer.Analyze(Fake.Data([Fake.User("break.glass", uac: 0x10200, lastDays: 500, pwdDays: 900)]), s, Fake.Now);
        Assert.Empty(r.Findings);
    }

    [Fact]
    public void Privileged_membership_orphans_disabled_and_protected_users()
    {
        var admin = Fake.User("adm.one", adminCount: 1);
        var prot = Fake.User("adm.prot", adminCount: 1);
        var off = Fake.User("adm.off", uac: 0x202, adminCount: 1);
        var orphan = Fake.User("old.admin", adminCount: 1);
        var data = Fake.Data([admin, prot, off, orphan],
            Fake.Group("DomainAdmins", "Domain Admins", admin, prot, off),
            Fake.Group(PrivilegedGroups.ProtectedUsersKey, "Protected Users", prot),
            new PrivilegedGroup("KeyAdmins", "Key Admins", null, []));
        var r = Analyzer.Analyze(data, new AppSettings(), Fake.Now);
        var priv = r.In(Category.AyricalikliGrup).ToList();
        Assert.Contains(priv, f => f.Account == "old.admin" && f.Issue.Contains("adminCount"));
        Assert.Contains(priv, f => f.Account == "adm.off" && f.Issue.Contains("Devre dışı"));
        Assert.Contains(priv, f => f.Account == "adm.one" && f.Issue.Contains("Protected Users"));
        Assert.DoesNotContain(priv, f => f.Account == "adm.prot");
        Assert.Equal(["Key Admins"], r.MissingGroups);
        Assert.Contains(r.Memberships, m => m.Member == "adm.prot" && m.InProtectedUsers);
    }

    [Fact]
    public void Findings_sorted_by_severity_desc()
    {
        var r = Analyzer.Analyze(Fake.Data([Fake.User("a.low", lastDays: 200, kind: AccountKind.Computer), Fake.User("b.high", uac: 0x220)]), new AppSettings(), Fake.Now);
        Assert.True(r.Findings.Zip(r.Findings.Skip(1)).All(p => p.First.Severity >= p.Second.Severity));
    }

    [Fact]
    public void Demo_data_covers_every_category()
    {
        var src = new DemoDirectorySource(Fake.Now);
        var data = src.Build();
        var r = Analyzer.Analyze(data, new AppSettings(), Fake.Now, src.PreviousSnapshot(), PrivilegedSnapshot.From(data, Fake.Now));
        foreach (var c in Enum.GetValues<Category>()) Assert.NotEmpty(r.In(c));
        Assert.True(r.IsDemo);
        Assert.NotEmpty(r.Changes);
        Assert.True(r.Krbtgt!.Warn);
    }
}

public class SnapshotTests
{
    private static PrivilegedSnapshot Snap(DateTime t, params (string g, string sam)[] members)
    {
        var s = new PrivilegedSnapshot { Domain = "test.example", TakenUtc = t };
        foreach (var (g, sam) in members)
        {
            if (!s.Groups.TryGetValue(g, out var l)) s.Groups[g] = l = [];
            if (sam != "") l.Add(new SnapshotMember { Dn = $"CN={sam},{Fake.Nc}", Sam = sam });
        }
        return s;
    }

    [Fact]
    public void Diff_added_and_removed_with_timestamps()
    {
        var t1 = Fake.Now.AddDays(-1);
        var prev = Snap(t1, ("Domain Admins", "a.one"), ("Domain Admins", "b.two"), ("DnsAdmins", ""));
        var cur = Snap(Fake.Now, ("Domain Admins", "a.one"), ("Domain Admins", "c.three"), ("DnsAdmins", "d.four"));
        var d = SnapshotDiff.Compare(prev, cur);
        Assert.Contains(d, x => x.Member == "c.three" && x.Change == ChangeType.Eklendi && x.PreviousSnapshotUtc == t1 && x.CurrentSnapshotUtc == Fake.Now);
        Assert.Contains(d, x => x.Member == "b.two" && x.Change == ChangeType.Çıkarıldı);
        Assert.Contains(d, x => x.Member == "d.four" && x.Group == "DnsAdmins");
        Assert.Equal(3, d.Count);
    }

    [Fact]
    public void Diff_dn_case_insensitive_and_new_groups_ignored()
    {
        var prev = Snap(Fake.Now.AddDays(-1), ("Domain Admins", "a.one"));
        var cur = Snap(Fake.Now, ("Key Admins", "x.new"));
        cur.Groups["Domain Admins"] = [new SnapshotMember { Dn = $"cn=A.ONE,{Fake.Nc}".ToUpperInvariant(), Sam = "a.one" }];
        Assert.Empty(SnapshotDiff.Compare(prev, cur));
    }

    [Fact]
    public void Analyze_reports_added_member_as_high()
    {
        var a = Fake.User("new.admin");
        var data = Fake.Data([a], Fake.Group("DomainAdmins", "Domain Admins", a));
        var prev = Snap(Fake.Now.AddDays(-2), ("Domain Admins", ""));
        var r = Analyzer.Analyze(data, new AppSettings(), Fake.Now, prev, PrivilegedSnapshot.From(data, Fake.Now));
        Assert.Contains(r.Findings, f => f.Account == "new.admin" && f.Severity == Severity.Yüksek && f.Issue.Contains("eklendi"));
    }

    [Fact]
    public void Store_save_load_latest_and_prune()
    {
        var dir = Path.Combine(Path.GetTempPath(), "crypton-ad-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new SnapshotStore(dir) { Keep = 2 };
            store.Save(Snap(Fake.Now.AddDays(-3), ("Domain Admins", "a.one")));
            store.Save(Snap(Fake.Now.AddDays(-2), ("Domain Admins", "b.two")));
            store.Save(Snap(Fake.Now.AddDays(-1), ("Domain Admins", "c.three")));
            Assert.Equal(2, store.List("TEST.example").Count);
            var latest = store.LoadLatest("test.example")!;
            Assert.Equal("c.three", latest.Groups["Domain Admins"].Single().Sam);
            Assert.Null(store.LoadLatest("other.example"));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Store_domain_dir_is_sanitized() =>
        Assert.Equal("a.b_c", Path.GetFileName(new SnapshotStore("x").DomainDir(@"A.B\C")));
}

public class ExportTests
{
    [Theory]
    [InlineData("=1+2", "'=1+2")]
    [InlineData("+cmd", "'+cmd")]
    [InlineData("-2", "'-2")]
    [InlineData("@SUM(A1)", "'@SUM(A1)")]
    [InlineData("normal", "normal")]
    [InlineData("", "")]
    [InlineData("a;b", "\"a;b\"")]
    [InlineData("say \"hi\"", "\"say \"\"hi\"\"\"")]
    public void Csv_cell_escaping(string input, string expected) => Assert.Equal(expected, Csv.Cell(input));

    [Fact]
    public void Csv_formula_and_quote_combined() => Assert.Equal("\"'=HYPERLINK(\"\"x\"\";1)\"", Csv.Cell("=HYPERLINK(\"x\";1)"));

    [Fact]
    public void Csv_findings_has_header_and_rows()
    {
        var csv = Csv.Findings([new Finding { Account = "=evil", Issue = "Sorun", Category = Category.EskiHesap }]);
        var lines = csv.Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(2, lines.Length);
        Assert.StartsWith("Kategori;", lines[0]);
        Assert.Contains(";'=evil;", lines[1]);
    }

    [Fact]
    public void Html_report_encodes_and_warns()
    {
        var data = Fake.Data([Fake.User("<script>x", uac: 0x220)]);
        var html = ReportWriter.Html(Analyzer.Analyze(data, new AppSettings(), Fake.Now));
        Assert.DoesNotContain("<script>x", html);
        Assert.Contains("&lt;script&gt;x", html);
        Assert.Contains("GİZLİ", html);
    }

    [Fact]
    public void Markdown_report_escapes_pipes_and_has_sections()
    {
        var md = ReportWriter.Markdown(Analyzer.Analyze(Fake.Data([Fake.User("a|b", uac: 0x220)]), new AppSettings(), Fake.Now));
        Assert.Contains("a\\|b", md);
        Assert.Contains("## Kerberoasting", md);
        Assert.Contains("GİZLİ", md);
    }
}

public class MiscTests
{
    [Fact]
    public void Ldap_filter_escape() => Assert.Equal(@"CN=a\28b\29\2a\5c,DC=x", LdapDirectorySource.Escape(@"CN=a(b)*\,DC=x"));

    [Fact]
    public void Dn_to_dns() => Assert.Equal("corp.example.com", LdapDirectorySource.DnToDns("DC=corp, DC=example,DC=com"));

    [Fact]
    public void Split_user()
    {
        Assert.Equal(("CORP", "ali"), LdapDirectorySource.SplitUser(@"CORP\ali"));
        Assert.Equal(("", "ali@corp.example"), LdapDirectorySource.SplitUser("ali@corp.example"));
    }

    [Fact]
    public void Server_down_message_is_turkish() =>
        Assert.Contains("ulaşılamadı", AdErrors.ToTurkish(new System.DirectoryServices.Protocols.LdapException(81)));

    [Fact]
    public void Settings_round_trip_and_normalize()
    {
        var dir = Path.Combine(Path.GetTempPath(), "crypton-ad-set-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new SettingsStore(new AppPaths(dir));
            Assert.Equal(90, store.Load().StaleDays);
            store.Save(new AppSettings { StaleDays = 0, PasswordAgeDays = 180, ExcludedAccounts = [" bg1 ", "BG1", ""] });
            var s = store.Load();
            Assert.Equal(1, s.StaleDays);
            Assert.Equal(180, s.PasswordAgeDays);
            Assert.Equal(["bg1"], s.ExcludedAccounts);
            Assert.DoesNotContain("assword\"", File.ReadAllText(Path.Combine(dir, "settings.json")).Replace("PasswordAgeDays", ""));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Data_dir_env_override()
    {
        var old = Environment.GetEnvironmentVariable("CRYPTON_AD_DATA_DIR");
        try
        {
            Environment.SetEnvironmentVariable("CRYPTON_AD_DATA_DIR", @"C:\temp\x");
            Assert.Equal(@"C:\temp\x", AppPaths.Default().Root);
            Environment.SetEnvironmentVariable("CRYPTON_AD_DATA_DIR", null);
            Assert.EndsWith("CryptonADHygiene", AppPaths.Default().Root);
        }
        finally { Environment.SetEnvironmentVariable("CRYPTON_AD_DATA_DIR", old); }
    }
}
