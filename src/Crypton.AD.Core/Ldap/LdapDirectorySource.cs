using System.DirectoryServices.Protocols;
using System.Net;
using System.Security;
using System.Security.Principal;
using System.Text;
using Crypton.AD.Core.Analysis;
using Crypton.AD.Core.Model;

namespace Crypton.AD.Core.Ldap;

public sealed class LdapOptions
{
    /// <summary>DC adı veya etki alanı DNS adı. Boşsa oturum açmış kullanıcının etki alanı kullanılır.</summary>
    public string? Server { get; init; }
    public bool UseLdaps { get; init; }
    /// <summary>Boşsa oturum açmış kullanıcının kimliği (tümleşik kimlik doğrulama) kullanılır.</summary>
    public string? UserName { get; init; }
    /// <summary>Yalnızca bellekte tutulur, hiçbir yere yazılmaz. Sahibi çağırandır.</summary>
    public SecureString? Password { get; init; }
    public TimeSpan Timeout { get; init; } = TimeSpan.FromMinutes(2);
    public int PageSize { get; init; } = 500;
}

/// <summary>
/// System.DirectoryServices.Protocols ile salt okunur LDAP kaynağı. Yalnızca arama (SearchRequest) gönderir;
/// hiçbir değiştirme/ekleme/silme isteği yoktur. Negotiate (Kerberos/NTLM) + imzalama/şifreleme kullanır.
/// </summary>
public sealed class LdapDirectorySource : IDirectorySource
{
    private static readonly string[] AccountAttrs =
    [
        "sAMAccountName", "distinguishedName", "displayName", "objectClass", "userAccountControl", "lastLogonTimestamp",
        "pwdLastSet", "whenCreated", "servicePrincipalName", "msDS-SupportedEncryptionTypes", "adminCount",
        "primaryGroupID", "operatingSystem",
    ];
    private static readonly string[] MemberAttrs = ["sAMAccountName", "distinguishedName", "objectClass", "userAccountControl"];

    private readonly LdapOptions _o;
    public LdapDirectorySource(LdapOptions options) => _o = options;

    public Task<DirectoryData> LoadAsync(IProgress<string>? progress, CancellationToken ct) => Task.Run(() => Load(progress, ct), ct);

    private LdapConnection Connect()
    {
        var server = string.IsNullOrWhiteSpace(_o.Server) ? null : _o.Server.Trim();
        var id = new LdapDirectoryIdentifier(server, _o.UseLdaps ? 636 : 389, false, false);
        NetworkCredential? cred = null;
        if (!string.IsNullOrWhiteSpace(_o.UserName))
        {
            var (domain, user) = SplitUser(_o.UserName.Trim());
            cred = new NetworkCredential(user, _o.Password ?? new SecureString(), domain);
        }
        var c = cred == null ? new LdapConnection(id) : new LdapConnection(id, cred);
        c.AuthType = AuthType.Negotiate;
        c.Timeout = _o.Timeout;
        c.SessionOptions.ProtocolVersion = 3;
        c.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
        if (_o.UseLdaps)
            c.SessionOptions.SecureSocketLayer = true;
        else
        {
            c.SessionOptions.Signing = true;
            c.SessionOptions.Sealing = true;
        }
        c.Bind();
        return c;
    }

    internal static (string domain, string user) SplitUser(string s)
    {
        var i = s.IndexOf('\\');
        return i > 0 ? (s[..i], s[(i + 1)..]) : ("", s);
    }

    private DirectoryData Load(IProgress<string>? progress, CancellationToken ct)
    {
        progress?.Report("Etki alanı denetleyicisine bağlanılıyor…");
        using var c = Connect();
        var root = SearchOne(c, "", "(objectClass=*)", SearchScope.Base, "defaultNamingContext", "rootDomainNamingContext", "dnsHostName")
                   ?? throw new InvalidOperationException("RootDSE okunamadı.");
        var nc = Str(root, "defaultNamingContext") ?? throw new InvalidOperationException("defaultNamingContext bulunamadı.");
        var rootNc = Str(root, "rootDomainNamingContext") ?? nc;
        var domain = new DomainInfo(DnToDns(nc), nc, Str(root, "dnsHostName"));

        progress?.Report("Hesaplar okunuyor (sayfalı arama)…");
        var accounts = new List<AdAccount>();
        foreach (var e in Paged(c, nc, "(|(&(objectCategory=person)(objectClass=user))(objectClass=computer))", AccountAttrs))
        {
            ct.ThrowIfCancellationRequested();
            accounts.Add(ToAccount(e));
            if (accounts.Count % 2000 == 0) progress?.Report($"Hesaplar okunuyor… {accounts.Count}");
        }

        progress?.Report("Ayrıcalıklı gruplar çözümleniyor…");
        var domainSid = Sid(c, nc);
        var rootSid = rootNc.Equals(nc, StringComparison.OrdinalIgnoreCase) ? domainSid : Sid(c, rootNc);
        var groups = new List<PrivilegedGroup>();
        foreach (var def in PrivilegedGroups.All)
        {
            ct.ThrowIfCancellationRequested();
            var (baseDn, filter) = def.Scope switch
            {
                GroupScope.Domain => (nc, $"(objectSid={domainSid}-{def.Rid})"),
                GroupScope.ForestRoot => (rootNc, $"(objectSid={rootSid}-{def.Rid})"),
                GroupScope.Builtin => (nc, $"(objectSid=S-1-5-32-{def.Rid})"),
                _ => (nc, $"(&(objectClass=group)(cn={Escape(def.CnName!)}))"),
            };
            SearchResultEntry? g = null;
            try { g = SearchOne(c, baseDn, filter, SearchScope.Subtree, "distinguishedName"); }
            catch (DirectoryOperationException) { /* başka etki alanındaki kök NC'ye erişilemeyebilir */ }
            if (g == null) { groups.Add(new PrivilegedGroup(def.Key, def.Name, null, [])); continue; }
            var gdn = g.DistinguishedName;
            var members = new Dictionary<string, GroupMember>(StringComparer.OrdinalIgnoreCase);
            foreach (var m in Paged(c, nc, $"(&(|(objectClass=user)(objectClass=computer))(memberOf:1.2.840.113556.1.4.1941:={Escape(gdn)}))", MemberAttrs))
                members[m.DistinguishedName] = ToMember(m);
            if (def.Scope == GroupScope.Domain && baseDn == nc)
                foreach (var m in Paged(c, nc, $"(primaryGroupID={def.Rid})", MemberAttrs))
                    members[m.DistinguishedName] = ToMember(m);
            groups.Add(new PrivilegedGroup(def.Key, def.Name, gdn, members.Values.ToList()));
        }
        progress?.Report($"Okuma tamamlandı: {accounts.Count} hesap.");
        return new DirectoryData(domain, accounts, groups);
    }

    private string Sid(LdapConnection c, string dn)
    {
        var e = SearchOne(c, dn, "(objectClass=*)", SearchScope.Base, "objectSid") ?? throw new InvalidOperationException("Etki alanı SID'i okunamadı.");
        var bytes = Bytes(e, "objectSid") ?? throw new InvalidOperationException("Etki alanı SID'i okunamadı.");
        return new SecurityIdentifier(bytes, 0).Value;
    }

    private SearchResultEntry? SearchOne(LdapConnection c, string baseDn, string filter, SearchScope scope, params string[] attrs)
    {
        var resp = (SearchResponse)c.SendRequest(new SearchRequest(baseDn, filter, scope, attrs), _o.Timeout);
        return resp.Entries.Count > 0 ? resp.Entries[0] : null;
    }

    private IEnumerable<SearchResultEntry> Paged(LdapConnection c, string baseDn, string filter, string[] attrs)
    {
        var req = new SearchRequest(baseDn, filter, SearchScope.Subtree, attrs);
        var page = new PageResultRequestControl(_o.PageSize);
        req.Controls.Add(page);
        while (true)
        {
            var resp = (SearchResponse)c.SendRequest(req, _o.Timeout);
            foreach (SearchResultEntry e in resp.Entries) yield return e;
            var cookie = resp.Controls.OfType<PageResultResponseControl>().FirstOrDefault()?.Cookie;
            if (cookie == null || cookie.Length == 0) yield break;
            page.Cookie = cookie;
        }
    }

    private static DirectoryAttribute? Attr(SearchResultEntry e, string name)
    {
        foreach (string n in e.Attributes.AttributeNames)
            if (string.Equals(n, name, StringComparison.OrdinalIgnoreCase)) return e.Attributes[n];
        return null;
    }

    private static string[] Strs(SearchResultEntry e, string name) =>
        Attr(e, name)?.GetValues(typeof(string)).Cast<string>().ToArray() ?? [];

    private static string? Str(SearchResultEntry e, string name) => Strs(e, name).FirstOrDefault();

    private static byte[]? Bytes(SearchResultEntry e, string name) =>
        Attr(e, name)?.GetValues(typeof(byte[])).Cast<byte[]>().FirstOrDefault();

    private static int? Int(SearchResultEntry e, string name) => int.TryParse(Str(e, name), out var v) ? v : null;
    private static long? Long(SearchResultEntry e, string name) => FileTime.TryParse(Str(e, name), out var v) ? v : null;

    private static bool IsComputer(SearchResultEntry e) =>
        Strs(e, "objectClass").Any(x => x.Equals("computer", StringComparison.OrdinalIgnoreCase));

    private static AdAccount ToAccount(SearchResultEntry e) => new()
    {
        SamAccountName = Str(e, "sAMAccountName") ?? e.DistinguishedName,
        DistinguishedName = e.DistinguishedName,
        DisplayName = Str(e, "displayName"),
        Kind = IsComputer(e) ? AccountKind.Computer : AccountKind.User,
        UserAccountControl = Int(e, "userAccountControl") ?? 0,
        LastLogonTimestampRaw = Long(e, "lastLogonTimestamp"),
        PwdLastSetRaw = Long(e, "pwdLastSet"),
        WhenCreatedUtc = FileTime.ParseGeneralizedTime(Str(e, "whenCreated")),
        ServicePrincipalNames = Strs(e, "servicePrincipalName"),
        SupportedEncryptionTypes = Int(e, "msDS-SupportedEncryptionTypes"),
        AdminCount = Int(e, "adminCount"),
        PrimaryGroupId = Int(e, "primaryGroupID"),
        OperatingSystem = Str(e, "operatingSystem"),
    };

    private static GroupMember ToMember(SearchResultEntry e) => new(
        e.DistinguishedName, Str(e, "sAMAccountName") ?? e.DistinguishedName,
        IsComputer(e) ? AccountKind.Computer : AccountKind.User,
        !Uac.Has(Int(e, "userAccountControl") ?? 0, UacFlags.AccountDisable));

    /// <summary>RFC 4515 filtre değeri kaçışı.</summary>
    public static string Escape(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (var ch in value)
            sb.Append(ch switch { '\\' => @"\5c", '*' => @"\2a", '(' => @"\28", ')' => @"\29", '\0' => @"\00", _ => ch.ToString() });
        return sb.ToString();
    }

    public static string DnToDns(string dn) => string.Join('.', dn.Split(',')
        .Select(p => p.Trim()).Where(p => p.StartsWith("DC=", StringComparison.OrdinalIgnoreCase)).Select(p => p[3..]));
}

public static class AdErrors
{
    /// <summary>Bağlantı/okuma hatalarını kullanıcıya gösterilecek Türkçe iletiye çevirir (kimlik bilgisi içermez).</summary>
    public static string ToTurkish(Exception ex)
    {
        if (ex is AggregateException { InnerException: { } inner }) ex = inner;
        return ex switch
        {
            LdapException { ErrorCode: 81 } =>
                "Etki alanı denetleyicisine ulaşılamadı. Bu bilgisayar bir etki alanına katılmamış olabilir veya DC adı/ağ bağlantısı hatalı. " +
                "\"Belirli DC/etki alanı\" seçeneğiyle bir sunucu adı girin ya da Demo verisi ile uygulamayı inceleyin.",
            LdapException { ErrorCode: 49 } => "Kimlik bilgileri reddedildi (kullanıcı adı veya parola hatalı).",
            LdapException { ErrorCode: 85 } => "LDAP isteği zaman aşımına uğradı.",
            LdapException { ErrorCode: 8 } => "Sunucu daha güçlü kimlik doğrulama (imzalama) istiyor. LDAPS seçeneğini deneyin.",
            LdapException l => $"LDAP hatası ({l.ErrorCode}): {l.Message}",
            DirectoryOperationException d => "Dizin işlemi başarısız: " + d.Message,
            OperationCanceledException => "Tarama iptal edildi.",
            UnauthorizedAccessException => "Erişim reddedildi.",
            _ => ex.Message,
        };
    }
}
