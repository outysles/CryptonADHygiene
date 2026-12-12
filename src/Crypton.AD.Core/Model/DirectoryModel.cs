namespace Crypton.AD.Core.Model;

public enum AccountKind { User, Computer }

/// <summary>Dizinden okunan bir kullanıcı/bilgisayar hesabının ham öznitelikleri (yalnızca okuma).</summary>
public sealed record AdAccount
{
    public required string SamAccountName { get; init; }
    public required string DistinguishedName { get; init; }
    public string? DisplayName { get; init; }
    public AccountKind Kind { get; init; }
    public int UserAccountControl { get; init; }
    /// <summary>lastLogonTimestamp (FILETIME). Çoğaltma gecikmesi nedeniyle ~14 güne kadar geride olabilir.</summary>
    public long? LastLogonTimestampRaw { get; init; }
    /// <summary>pwdLastSet (FILETIME). 0 = bir sonraki oturumda değiştirilmeli.</summary>
    public long? PwdLastSetRaw { get; init; }
    public DateTime? WhenCreatedUtc { get; init; }
    public IReadOnlyList<string> ServicePrincipalNames { get; init; } = [];
    public int? SupportedEncryptionTypes { get; init; }
    public int? AdminCount { get; init; }
    public int? PrimaryGroupId { get; init; }
    public string? OperatingSystem { get; init; }

    public DateTime? LastLogonUtc => FileTime.ToUtc(LastLogonTimestampRaw);
    public DateTime? PwdLastSetUtc => FileTime.ToUtc(PwdLastSetRaw);
    public bool Enabled => !Uac.Has(UserAccountControl, UacFlags.AccountDisable);
    public bool IsDomainController =>
        Uac.Has(UserAccountControl, UacFlags.ServerTrustAccount) || PrimaryGroupId is 516 or 521;
}

public sealed record GroupMember(string DistinguishedName, string SamAccountName, AccountKind Kind, bool Enabled);

/// <summary>Ayrıcalıklı grup ve özyinelemeli (iç içe dahil) üyeleri.</summary>
public sealed record PrivilegedGroup(string Key, string Name, string? DistinguishedName, IReadOnlyList<GroupMember> Members)
{
    public bool Found => DistinguishedName != null;
}

public sealed record DomainInfo(string DnsName, string NamingContext, string? Server);

public sealed record DirectoryData(
    DomainInfo Domain,
    IReadOnlyList<AdAccount> Accounts,
    IReadOnlyList<PrivilegedGroup> Groups,
    bool IsDemo = false);

/// <summary>Analiz kurallarının veri kaynağı. LDAP uygulaması ve testlerdeki sahte veri bunu uygular.</summary>
public interface IDirectorySource
{
    Task<DirectoryData> LoadAsync(IProgress<string>? progress, CancellationToken ct);
}
