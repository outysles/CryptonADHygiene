using System.Text.Json;
using Crypton.AD.Core.Model;

namespace Crypton.AD.Core.Analysis;

public sealed class SnapshotMember
{
    public string Dn { get; set; } = "";
    public string Sam { get; set; } = "";
}

/// <summary>Ayrıcalıklı grup üyeliklerinin belirli bir andaki kaydı (etki alanı başına).</summary>
public sealed class PrivilegedSnapshot
{
    public int Version { get; set; } = 1;
    public string Domain { get; set; } = "";
    public DateTime TakenUtc { get; set; }
    public Dictionary<string, List<SnapshotMember>> Groups { get; set; } = new();

    public static PrivilegedSnapshot From(DirectoryData data, DateTime nowUtc) => new()
    {
        Domain = data.Domain.DnsName,
        TakenUtc = nowUtc,
        Groups = data.Groups.Where(g => g.Found).ToDictionary(g => g.Name,
            g => g.Members.Select(m => new SnapshotMember { Dn = m.DistinguishedName, Sam = m.SamAccountName })
                .OrderBy(m => m.Dn, StringComparer.OrdinalIgnoreCase).ToList()),
    };
}

public static class SnapshotDiff
{
    /// <summary>İki anlık görüntü arasındaki eklenen/çıkarılan üyeler. Yalnızca iki görüntüde de bulunan gruplar karşılaştırılır.</summary>
    public static List<MembershipChange> Compare(PrivilegedSnapshot previous, PrivilegedSnapshot current)
    {
        var result = new List<MembershipChange>();
        foreach (var (group, members) in current.Groups.OrderBy(k => k.Key, StringComparer.Ordinal))
        {
            if (!previous.Groups.TryGetValue(group, out var before)) continue;
            var prevSet = before.ToDictionary(m => m.Dn, StringComparer.OrdinalIgnoreCase);
            var curSet = members.ToDictionary(m => m.Dn, StringComparer.OrdinalIgnoreCase);
            foreach (var m in members.Where(m => !prevSet.ContainsKey(m.Dn)))
                result.Add(new MembershipChange(group, m.Sam, m.Dn, ChangeType.Eklendi, previous.TakenUtc, current.TakenUtc));
            foreach (var m in before.Where(m => !curSet.ContainsKey(m.Dn)))
                result.Add(new MembershipChange(group, m.Sam, m.Dn, ChangeType.Çıkarıldı, previous.TakenUtc, current.TakenUtc));
        }
        return result;
    }
}

/// <summary>Anlık görüntüleri yerel veri klasöründe etki alanı başına JSON olarak saklar.</summary>
public sealed class SnapshotStore
{
    private static readonly JsonSerializerOptions Opts = new() { WriteIndented = true };
    private readonly string _root;
    public int Keep { get; init; } = 100;

    public SnapshotStore(string root) => _root = root;

    public string DomainDir(string domain)
    {
        var safe = new string(domain.ToLowerInvariant().Select(c => char.IsLetterOrDigit(c) || c is '.' or '-' ? c : '_').ToArray());
        return Path.Combine(_root, string.IsNullOrEmpty(safe) ? "_" : safe);
    }

    public IReadOnlyList<string> List(string domain)
    {
        var dir = DomainDir(domain);
        return Directory.Exists(dir) ? Directory.GetFiles(dir, "*.json").OrderBy(f => f, StringComparer.Ordinal).ToList() : [];
    }

    public PrivilegedSnapshot? LoadLatest(string domain)
    {
        foreach (var f in List(domain).Reverse())
        {
            try
            {
                var s = JsonSerializer.Deserialize<PrivilegedSnapshot>(File.ReadAllText(f));
                if (s != null) return s;
            }
            catch (Exception ex) when (ex is JsonException or IOException) { }
        }
        return null;
    }

    public string Save(PrivilegedSnapshot s)
    {
        var dir = DomainDir(s.Domain);
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, s.TakenUtc.ToString("yyyyMMdd-HHmmss-fff") + ".json");
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(s, Opts));
        File.Move(tmp, path, true);
        var all = List(s.Domain);
        foreach (var old in all.Take(Math.Max(0, all.Count - Keep))) File.Delete(old);
        return path;
    }
}
