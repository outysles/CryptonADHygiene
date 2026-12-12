namespace Crypton.AD.Core.Analysis;

/// <summary>Özet panosundaki önem dağılımı dilimi; Düşük ve Bilgi tek dilimde toplanır.</summary>
public sealed record SeverityShare(Severity Severity, string Label, int Count, double Percent)
{
    public string PercentText => "%" + Percent.ToString("0.#", System.Globalization.CultureInfo.GetCultureInfo("tr-TR"));
}

public enum KrbtgtStatus { Unknown, Ok, Warn, Critical }

public static class Dashboard
{
    public static IReadOnlyList<SeverityShare> SeverityShares(IReadOnlyCollection<Finding> findings)
    {
        var total = findings.Count;
        SeverityShare Share(Severity s, string label, int n) => new(s, label, n, total == 0 ? 0 : Math.Round(100.0 * n / total, 1));
        return
        [
            Share(Severity.Kritik, "Kritik", findings.Count(f => f.Severity == Severity.Kritik)),
            Share(Severity.Yüksek, "Yüksek", findings.Count(f => f.Severity == Severity.Yüksek)),
            Share(Severity.Orta, "Orta", findings.Count(f => f.Severity == Severity.Orta)),
            Share(Severity.Düşük, "Düşük / Bilgi", findings.Count(f => f.Severity <= Severity.Düşük)),
        ];
    }

    public static Severity? WorstSeverity(IEnumerable<Finding> findings) =>
        findings.Select(f => (Severity?)f.Severity).Max();

    /// <summary>Önem, ayrıcalık ve yaşa göre en önemli bulgular.</summary>
    public static IReadOnlyList<Finding> TopFindings(IEnumerable<Finding> findings, int count) =>
        findings.OrderByDescending(f => f.Severity)
            .ThenByDescending(f => f.Privileged)
            .ThenByDescending(f => f.AgeDays ?? -1)
            .ThenBy(f => f.Account, StringComparer.OrdinalIgnoreCase)
            .Take(count)
            .ToList();

    /// <summary>"3 kritik · 607 yüksek" biçiminde kısa döküm; yüksek/kritik yoksa orta ve altını gösterir.</summary>
    public static string Breakdown(IReadOnlyCollection<Finding> findings)
    {
        if (findings.Count == 0) return "bulgu yok";
        var parts = new List<string>();
        void Add(int n, string label) { if (n > 0) parts.Add($"{n} {label}"); }
        Add(findings.Count(f => f.Severity == Severity.Kritik), "kritik");
        Add(findings.Count(f => f.Severity == Severity.Yüksek), "yüksek");
        if (parts.Count < 2) Add(findings.Count(f => f.Severity == Severity.Orta), "orta");
        if (parts.Count == 0) Add(findings.Count(f => f.Severity <= Severity.Düşük), "düşük/bilgi");
        return string.Join(" · ", parts);
    }

    /// <summary>Eşiğe kadar Ok, eşiğin iki katına kadar Warn, ötesi Critical.</summary>
    public static KrbtgtStatus Krbtgt(KrbtgtInfo? info, int warnDays) => info?.AgeDays switch
    {
        null => KrbtgtStatus.Unknown,
        int d when d <= warnDays => KrbtgtStatus.Ok,
        int d when d <= 2 * warnDays => KrbtgtStatus.Warn,
        _ => KrbtgtStatus.Critical,
    };

    public static string AgeText(int days) => days switch
    {
        <= 0 => "bugün",
        < 60 => $"{days} gün önce",
        < 730 => $"{days / 30} ay önce",
        _ => $"{days / 365} yıl önce",
    };
}
