using Crypton.AD.Core.Model;
using Crypton.AD.Core.Storage;

namespace Crypton.AD.Core.Analysis;

/// <summary>Saf analiz kuralları: dizin verisi + ayarlar + "şimdi" → bulgular. Yan etkisi yoktur.</summary>
public static class Analyzer
{
    /// <summary>pwdLastSet ile whenCreated arasındaki bu kadar fark "hiç değiştirilmemiş" sayılır.</summary>
    public static readonly TimeSpan NeverChangedTolerance = TimeSpan.FromMinutes(10);

    public static AnalysisReport Analyze(DirectoryData data, AppSettings settings, DateTime nowUtc,
        PrivilegedSnapshot? previous = null, PrivilegedSnapshot? current = null)
    {
        var report = new AnalysisReport
        {
            Domain = data.Domain,
            GeneratedUtc = nowUtc,
            IsDemo = data.IsDemo,
            AccountCount = data.Accounts.Count,
            EnabledUserCount = data.Accounts.Count(a => a.Enabled && a.Kind == AccountKind.User),
            EnabledComputerCount = data.Accounts.Count(a => a.Enabled && a.Kind == AccountKind.Computer),
        };

        var privileged = PrivilegedDns(data.Groups);
        foreach (var a in data.Accounts)
        {
            if (settings.IsExcluded(a.SamAccountName)) continue;
            var isPriv = privileged.Contains(a.DistinguishedName);
            report.Findings.AddRange(StaleRule(a, settings, nowUtc, isPriv));
            report.Findings.AddRange(PasswordAgeRule(a, settings, nowUtc, isPriv));
            report.Findings.AddRange(FlagRules(a, isPriv));
            report.Findings.AddRange(KerberoastRule(a, settings, nowUtc, isPriv));
        }
        PrivilegedRules(data, settings, privileged, report);
        report.Krbtgt = KrbtgtRule(data.Accounts, settings, nowUtc);

        if (previous != null && current != null)
        {
            report.PreviousSnapshotUtc = previous.TakenUtc;
            report.Changes.AddRange(SnapshotDiff.Compare(previous, current));
            foreach (var c in report.Changes.Where(c => !settings.IsExcluded(c.Member)))
                report.Findings.Add(new Finding
                {
                    Category = Category.AyricalikliGrup,
                    Severity = c.Change == ChangeType.Eklendi ? Severity.Yüksek : Severity.Bilgi,
                    Account = c.Member,
                    Issue = c.Change == ChangeType.Eklendi ? $"{c.Group} grubuna eklendi" : $"{c.Group} grubundan çıkarıldı",
                    Detail = "Anlık görüntü aralığı: " + c.Window,
                    DistinguishedName = c.DistinguishedName,
                    Privileged = c.Change == ChangeType.Eklendi,
                });
        }

        report.Findings.Sort((x, y) => y.Severity != x.Severity ? y.Severity.CompareTo(x.Severity)
            : string.Compare(x.Account, y.Account, StringComparison.OrdinalIgnoreCase));
        return report;
    }

    public static HashSet<string> PrivilegedDns(IEnumerable<PrivilegedGroup> groups) =>
        groups.Where(g => g.Key != PrivilegedGroups.ProtectedUsersKey)
            .SelectMany(g => g.Members).Select(m => m.DistinguishedName)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

    private static int Days(DateTime nowUtc, DateTime then) => (int)Math.Floor((nowUtc - then).TotalDays);

    private static Finding Make(AdAccount a, Category c, Severity s, string issue, string detail, int? age, bool priv) => new()
    {
        Category = c,
        Severity = priv && s < Severity.Kritik ? s + 1 : s,
        Account = a.SamAccountName,
        DisplayName = a.DisplayName,
        Kind = a.Kind,
        Issue = issue,
        Detail = priv ? (detail.Length > 0 ? detail + " · " : "") + "Ayrıcalıklı hesap" : detail,
        AgeDays = age,
        DistinguishedName = a.DistinguishedName,
        Privileged = priv,
    };

    public static IEnumerable<Finding> StaleRule(AdAccount a, AppSettings s, DateTime nowUtc, bool priv = false)
    {
        if (!a.Enabled || IsKrbtgt(a)) yield break;
        var baseSev = a.Kind == AccountKind.User ? Severity.Orta : Severity.Düşük;
        if (a.LastLogonUtc is DateTime last)
        {
            var d = Days(nowUtc, last);
            if (d > s.StaleDays)
                yield return Make(a, Category.EskiHesap, baseSev, $"{d} gündür oturum açılmamış",
                    $"lastLogonTimestamp: {last:yyyy-MM-dd} (±14 gün çoğaltma gecikmesi)", d, priv);
        }
        else if (a.WhenCreatedUtc is DateTime created)
        {
            var d = Days(nowUtc, created);
            if (d > s.StaleDays)
                yield return Make(a, Category.EskiHesap, baseSev, "Hiç oturum açılmamış",
                    $"Oluşturulma: {created:yyyy-MM-dd} ({d} gün önce)", d, priv);
        }
    }

    public static IEnumerable<Finding> PasswordAgeRule(AdAccount a, AppSettings s, DateTime nowUtc, bool priv = false)
    {
        if (!a.Enabled || a.Kind != AccountKind.User || IsKrbtgt(a)) yield break;
        if (a.PwdLastSetRaw == 0)
        {
            yield return Make(a, Category.ParolaYasi, Severity.Düşük, "Bir sonraki oturumda parola değiştirmeli (pwdLastSet=0)", "", null, priv);
            yield break;
        }
        if (a.PwdLastSetUtc is not DateTime set) yield break;
        var d = Days(nowUtc, set);
        if (d <= s.PasswordAgeDays) yield break;
        var never = a.WhenCreatedUtc is DateTime c && (set - c).Duration() <= NeverChangedTolerance;
        yield return never
            ? Make(a, Category.ParolaYasi, Severity.Yüksek, "Parola oluşturulduğundan beri hiç değiştirilmemiş",
                $"pwdLastSet ≈ whenCreated ({set:yyyy-MM-dd}), {d} gün", d, priv)
            : Make(a, Category.ParolaYasi, Severity.Orta, $"Parola {d} gündür değişmemiş",
                $"pwdLastSet: {set:yyyy-MM-dd}", d, priv);
    }

    public static IEnumerable<Finding> FlagRules(AdAccount a, bool priv = false)
    {
        if (!a.Enabled) yield break;
        var u = a.UserAccountControl;
        if (Uac.Has(u, UacFlags.DontExpirePassword))
            yield return Make(a, Category.HesapBayragi, Severity.Orta, "Parolanın süresi hiç dolmuyor", "DONT_EXPIRE_PASSWORD (0x10000)", null, priv);
        if (Uac.Has(u, UacFlags.PasswdNotReqd))
            yield return Make(a, Category.HesapBayragi, Severity.Yüksek, "Parola gerekmiyor", "PASSWD_NOTREQD (0x20)", null, priv);
        if (Uac.Has(u, UacFlags.EncryptedTextPwdAllowed))
            yield return Make(a, Category.HesapBayragi, Severity.Yüksek, "Parola tersine çevrilebilir şifrelemeyle saklanıyor", "ENCRYPTED_TEXT_PWD_ALLOWED (0x80)", null, priv);
        if (Uac.Has(u, UacFlags.DontReqPreauth))
            yield return Make(a, Category.HesapBayragi, Severity.Yüksek, "Kerberos ön kimlik doğrulaması kapalı (AS-REP roasting)", "DONT_REQ_PREAUTH (0x400000)", null, priv);
        if (Uac.Has(u, UacFlags.TrustedForDelegation) && !a.IsDomainController)
            yield return Make(a, Category.HesapBayragi, Severity.Yüksek, "Kısıtlamasız yetki devri (DC olmayan hesap)", "TRUSTED_FOR_DELEGATION (0x80000)", null, priv);
        if (Uac.Has(u, UacFlags.UseDesKeyOnly))
            yield return Make(a, Category.HesapBayragi, Severity.Orta, "Yalnızca DES anahtarı kullanılıyor", "USE_DES_KEY_ONLY (0x200000)", null, priv);
    }

    public static IEnumerable<Finding> KerberoastRule(AdAccount a, AppSettings s, DateTime nowUtc, bool priv = false)
    {
        if (!a.Enabled || a.Kind != AccountKind.User || IsKrbtgt(a) || a.ServicePrincipalNames.Count == 0) yield break;
        var sev = Severity.Orta;
        var notes = new List<string> { "Şifreleme: " + EncryptionTypes.Describe(a.SupportedEncryptionTypes) };
        if (EncryptionTypes.IsRc4Only(a.SupportedEncryptionTypes) || EncryptionTypes.IsUnset(a.SupportedEncryptionTypes))
        {
            sev = Severity.Yüksek;
            notes.Add("AES zorunlu değil");
        }
        int? age = a.PwdLastSetUtc is DateTime set ? Days(nowUtc, set) : null;
        if (age > s.KerberoastPasswordAgeDays)
        {
            sev = sev == Severity.Yüksek ? Severity.Kritik : Severity.Yüksek;
            notes.Add($"parola {age} gün");
        }
        notes.Add("SPN: " + string.Join("; ", a.ServicePrincipalNames.Take(3)) + (a.ServicePrincipalNames.Count > 3 ? " …" : ""));
        yield return Make(a, Category.Kerberoasting, sev, "SPN tanımlı kullanıcı hesabı (Kerberoasting hedefi)",
            string.Join(" · ", notes), age, priv);
    }

    public static KrbtgtInfo? KrbtgtRule(IEnumerable<AdAccount> accounts, AppSettings s, DateTime nowUtc)
    {
        var k = accounts.FirstOrDefault(IsKrbtgt);
        if (k == null) return null;
        int? age = k.PwdLastSetUtc is DateTime d ? Days(nowUtc, d) : null;
        return new KrbtgtInfo(k.PwdLastSetUtc, age, age is null || age > s.KrbtgtWarnDays);
    }

    private static void PrivilegedRules(DirectoryData data, AppSettings s, HashSet<string> privileged, AnalysisReport report)
    {
        var protectedUsers = data.Groups.FirstOrDefault(g => g.Key == PrivilegedGroups.ProtectedUsersKey)?.Members
            .Select(m => m.DistinguishedName).ToHashSet(StringComparer.OrdinalIgnoreCase) ?? [];

        foreach (var g in data.Groups)
        {
            if (!g.Found) { report.MissingGroups.Add(g.Name); continue; }
            foreach (var m in g.Members.OrderBy(m => m.SamAccountName, StringComparer.OrdinalIgnoreCase))
                report.Memberships.Add(new MembershipRow(g.Name, m.SamAccountName,
                    m.Kind == AccountKind.Computer ? "Bilgisayar" : "Kullanıcı", m.Enabled,
                    protectedUsers.Contains(m.DistinguishedName), m.DistinguishedName));
        }

        var byDn = data.Accounts.ToDictionary(a => a.DistinguishedName, StringComparer.OrdinalIgnoreCase);
        foreach (var dn in privileged)
        {
            if (!byDn.TryGetValue(dn, out var a) || s.IsExcluded(a.SamAccountName)) continue;
            var groups = string.Join(", ", data.Groups.Where(g => g.Key != PrivilegedGroups.ProtectedUsersKey &&
                g.Members.Any(m => string.Equals(m.DistinguishedName, dn, StringComparison.OrdinalIgnoreCase))).Select(g => g.Name));
            if (!a.Enabled)
                report.Findings.Add(Make(a, Category.AyricalikliGrup, Severity.Düşük, "Devre dışı hesap ayrıcalıklı grupta", groups, null, false) with { Privileged = true });
            else if (a.Kind == AccountKind.User && !protectedUsers.Contains(dn) && !a.IsDomainController)
                report.Findings.Add(Make(a, Category.AyricalikliGrup, Severity.Bilgi, "Ayrıcalıklı kullanıcı Protected Users grubunda değil",
                    groups + " · Protected Users'a eklemeden önce uyumluluğu değerlendirin", null, false) with { Privileged = true });
        }

        foreach (var a in data.Accounts.Where(a => a.AdminCount == 1 && !privileged.Contains(a.DistinguishedName) && !IsKrbtgt(a)))
        {
            if (s.IsExcluded(a.SamAccountName)) continue;
            report.Findings.Add(Make(a, Category.AyricalikliGrup, Severity.Düşük, "adminCount=1 artığı (artık ayrıcalıklı grupta değil)",
                "AdminSDHolder ACL'leri ve kalıtım kapalı kalmış olabilir", null, false));
        }
    }

    public static bool IsKrbtgt(AdAccount a) => string.Equals(a.SamAccountName, "krbtgt", StringComparison.OrdinalIgnoreCase);
}
