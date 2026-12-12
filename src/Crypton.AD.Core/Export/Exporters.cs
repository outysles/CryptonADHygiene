using System.Globalization;
using System.Net;
using System.Text;
using Crypton.AD.Core.Analysis;

namespace Crypton.AD.Core.Export;

public static class Csv
{
    /// <summary>Hücreyi CSV için kaçışlar; =, +, -, @ (ve sekme/CR) ile başlayan değerlere ' ekleyerek formül enjeksiyonunu önler.</summary>
    public static string Cell(string? value)
    {
        var v = value ?? "";
        if (v.Length > 0 && v[0] is '=' or '+' or '-' or '@' or '\t' or '\r') v = "'" + v;
        return v.IndexOfAny([';', ',', '"', '\n', '\r']) >= 0 ? "\"" + v.Replace("\"", "\"\"") + "\"" : v;
    }

    public static string Write(IEnumerable<string> header, IEnumerable<IEnumerable<string?>> rows, char sep = ';')
    {
        var sb = new StringBuilder();
        sb.AppendLine(string.Join(sep, header.Select(Cell)));
        foreach (var r in rows) sb.AppendLine(string.Join(sep, r.Select(Cell)));
        return sb.ToString();
    }

    public static string Findings(IEnumerable<Finding> findings) => Write(
        ["Kategori", "Önem", "Hesap", "Görünen ad", "Tür", "Sorun", "Ayrıntı", "Yaş (gün)", "Ayrıcalıklı", "DN"],
        findings.Select(f => new[]
        {
            f.CategoryText, f.Severity.ToString(), f.Account, f.DisplayName, f.KindText, f.Issue, f.Detail,
            f.AgeDays?.ToString(CultureInfo.InvariantCulture), f.Privileged ? "Evet" : "Hayır", f.DistinguishedName,
        }));

    public static string Memberships(IEnumerable<MembershipRow> rows) => Write(
        ["Grup", "Üye", "Tür", "Etkin", "Protected Users", "DN"],
        rows.Select(r => new[] { r.Group, r.Member, r.DisplayKind, r.Enabled ? "Evet" : "Hayır", r.InProtectedUsers ? "Evet" : "Hayır", r.DistinguishedName }));

    public static string Changes(IEnumerable<MembershipChange> rows) => Write(
        ["Grup", "Üye", "Değişiklik", "Önceki görüntü (UTC)", "Şimdiki görüntü (UTC)", "DN"],
        rows.Select(r => new[] { r.Group, r.Member, r.Change.ToString(), r.PreviousSnapshotUtc.ToString("u"), r.CurrentSnapshotUtc.ToString("u"), r.DistinguishedName }));
}

public static class ReportWriter
{
    public const string SensitivityNote = "GİZLİ: Bu rapor hesap adları ve güvenlik zafiyetleri içerir. Yalnızca yetkili kişilerle paylaşın.";

    private static string Md(string? s) => (s ?? "").Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");

    public static string Markdown(AnalysisReport r)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"# Crypton AD Hygiene raporu — {Md(r.Domain.DnsName)}");
        sb.AppendLine();
        sb.AppendLine($"> {SensitivityNote}");
        if (r.IsDemo) sb.AppendLine("> **DEMO VERİSİ — gerçek bir etki alanı değildir.**");
        sb.AppendLine();
        sb.AppendLine($"- Oluşturulma: {r.GeneratedUtc:yyyy-MM-dd HH:mm} UTC");
        sb.AppendLine($"- Hesap sayısı: {r.AccountCount} (etkin kullanıcı {r.EnabledUserCount}, etkin bilgisayar {r.EnabledComputerCount})");
        if (r.Krbtgt != null) sb.AppendLine($"- krbtgt parola yaşı: {(r.Krbtgt.AgeDays?.ToString() ?? "bilinmiyor")} gün{(r.Krbtgt.Warn ? " ⚠" : "")}");
        sb.AppendLine();
        sb.AppendLine("## Özet");
        sb.AppendLine();
        sb.AppendLine("| Kategori | Kritik | Yüksek | Orta | Düşük | Bilgi |");
        sb.AppendLine("|---|---|---|---|---|---|");
        foreach (var c in Enum.GetValues<Category>())
        {
            var f = r.In(c).ToList();
            sb.AppendLine($"| {CategoryNames.Name(c)} | {f.Count(x => x.Severity == Severity.Kritik)} | {f.Count(x => x.Severity == Severity.Yüksek)} | {f.Count(x => x.Severity == Severity.Orta)} | {f.Count(x => x.Severity == Severity.Düşük)} | {f.Count(x => x.Severity == Severity.Bilgi)} |");
        }
        foreach (var c in Enum.GetValues<Category>())
        {
            var f = r.In(c).ToList();
            sb.AppendLine();
            sb.AppendLine($"## {CategoryNames.Name(c)} ({f.Count})");
            sb.AppendLine();
            if (f.Count == 0) { sb.AppendLine("Bulgu yok."); continue; }
            sb.AppendLine("| Önem | Hesap | Tür | Sorun | Ayrıntı |");
            sb.AppendLine("|---|---|---|---|---|");
            foreach (var x in f) sb.AppendLine($"| {x.Severity} | {Md(x.Account)} | {x.KindText} | {Md(x.Issue)} | {Md(x.Detail)} |");
        }
        sb.AppendLine();
        sb.AppendLine("## Ayrıcalıklı grup üyelikleri");
        sb.AppendLine();
        sb.AppendLine("| Grup | Üye | Tür | Etkin | Protected Users |");
        sb.AppendLine("|---|---|---|---|---|");
        foreach (var m in r.Memberships) sb.AppendLine($"| {Md(m.Group)} | {Md(m.Member)} | {m.DisplayKind} | {(m.Enabled ? "Evet" : "Hayır")} | {(m.InProtectedUsers ? "Evet" : "Hayır")} |");
        return sb.ToString();
    }

    private static string H(string? s) => WebUtility.HtmlEncode(s ?? "");

    public static string Html(AnalysisReport r)
    {
        var sb = new StringBuilder();
        sb.Append("<!DOCTYPE html><html lang=\"tr\"><head><meta charset=\"utf-8\">");
        sb.Append("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">");
        sb.Append($"<title>Crypton AD Hygiene — {H(r.Domain.DnsName)}</title><style>");
        sb.Append("body{background:#121315;color:#E6E8EC;font-family:Segoe UI,sans-serif;margin:24px}h1,h2{font-weight:600}h1 span{color:#A6FF00}");
        sb.Append("table{border-collapse:collapse;width:100%;margin:8px 0 20px}th,td{border:1px solid #30333A;padding:5px 8px;text-align:left;font-size:13px}");
        sb.Append("th{background:#222428}.warn{color:#FFB547}.sev-Kritik{color:#FF6B5E;font-weight:700}.sev-Yüksek{color:#FF9F5E}.sev-Orta{color:#FFD45E}");
        sb.Append("</style></head><body>");
        sb.Append($"<h1><span>Crypton</span> AD Hygiene — {H(r.Domain.DnsName)}</h1>");
        sb.Append($"<p class=\"warn\">{H(SensitivityNote)}</p>");
        if (r.IsDemo) sb.Append("<p class=\"warn\"><b>DEMO VERİSİ — gerçek bir etki alanı değildir.</b></p>");
        sb.Append($"<p>Oluşturulma: {r.GeneratedUtc:yyyy-MM-dd HH:mm} UTC · Hesap: {r.AccountCount} · Etkin kullanıcı: {r.EnabledUserCount} · Etkin bilgisayar: {r.EnabledComputerCount}");
        if (r.Krbtgt != null) sb.Append($" · krbtgt parola yaşı: {H(r.Krbtgt.AgeDays?.ToString() ?? "bilinmiyor")} gün");
        sb.Append("</p>");
        foreach (var c in Enum.GetValues<Category>())
        {
            var f = r.In(c).ToList();
            sb.Append($"<h2>{H(CategoryNames.Name(c))} ({f.Count})</h2>");
            if (f.Count == 0) { sb.Append("<p>Bulgu yok.</p>"); continue; }
            sb.Append("<table><tr><th>Önem</th><th>Hesap</th><th>Tür</th><th>Sorun</th><th>Ayrıntı</th></tr>");
            foreach (var x in f)
                sb.Append($"<tr><td class=\"sev-{x.Severity}\">{x.Severity}</td><td>{H(x.Account)}</td><td>{x.KindText}</td><td>{H(x.Issue)}</td><td>{H(x.Detail)}</td></tr>");
            sb.Append("</table>");
        }
        sb.Append("<h2>Ayrıcalıklı grup üyelikleri</h2><table><tr><th>Grup</th><th>Üye</th><th>Tür</th><th>Etkin</th><th>Protected Users</th></tr>");
        foreach (var m in r.Memberships)
            sb.Append($"<tr><td>{H(m.Group)}</td><td>{H(m.Member)}</td><td>{m.DisplayKind}</td><td>{(m.Enabled ? "Evet" : "Hayır")}</td><td>{(m.InProtectedUsers ? "Evet" : "Hayır")}</td></tr>");
        sb.Append("</table></body></html>");
        return sb.ToString();
    }
}
