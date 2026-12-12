using Crypton.AD.Core.Model;

namespace Crypton.AD.Core.Analysis;

public enum Severity { Bilgi = 0, Düşük = 1, Orta = 2, Yüksek = 3, Kritik = 4 }

public enum Category { EskiHesap, ParolaYasi, HesapBayragi, AyricalikliGrup, Kerberoasting }

public static class CategoryNames
{
    public static string Name(Category c) => c switch
    {
        Category.EskiHesap => "Eski hesaplar",
        Category.ParolaYasi => "Parola yaşı",
        Category.HesapBayragi => "Hesap bayrakları",
        Category.AyricalikliGrup => "Ayrıcalıklı gruplar",
        Category.Kerberoasting => "Kerberoasting",
        _ => c.ToString(),
    };
}

public sealed record Finding
{
    public Category Category { get; init; }
    public Severity Severity { get; init; }
    public required string Account { get; init; }
    public string? DisplayName { get; init; }
    public AccountKind Kind { get; init; }
    public required string Issue { get; init; }
    public string Detail { get; init; } = "";
    public int? AgeDays { get; init; }
    public string DistinguishedName { get; init; } = "";
    public bool Privileged { get; init; }

    public string KindText => Kind == AccountKind.Computer ? "Bilgisayar" : "Kullanıcı";
    public string CategoryText => CategoryNames.Name(Category);
}

public enum ChangeType { Eklendi, Çıkarıldı }

public sealed record MembershipChange(string Group, string Member, string DistinguishedName, ChangeType Change,
    DateTime PreviousSnapshotUtc, DateTime CurrentSnapshotUtc)
{
    public string Window => $"{PreviousSnapshotUtc.ToLocalTime():yyyy-MM-dd HH:mm} → {CurrentSnapshotUtc.ToLocalTime():yyyy-MM-dd HH:mm}";
}

public sealed record MembershipRow(string Group, string Member, string DisplayKind, bool Enabled, bool InProtectedUsers, string DistinguishedName);

public sealed record KrbtgtInfo(DateTime? PwdLastSetUtc, int? AgeDays, bool Warn);

public sealed class AnalysisReport
{
    public required DomainInfo Domain { get; init; }
    public DateTime GeneratedUtc { get; init; }
    public bool IsDemo { get; init; }
    public int AccountCount { get; init; }
    public int EnabledUserCount { get; init; }
    public int EnabledComputerCount { get; init; }
    public List<Finding> Findings { get; } = [];
    public List<MembershipRow> Memberships { get; } = [];
    public List<MembershipChange> Changes { get; } = [];
    public List<string> MissingGroups { get; } = [];
    public KrbtgtInfo? Krbtgt { get; set; }
    public DateTime? PreviousSnapshotUtc { get; set; }

    public IEnumerable<Finding> In(Category c) => Findings.Where(f => f.Category == c);
    public int Count(Severity s) => Findings.Count(f => f.Severity == s);
}
