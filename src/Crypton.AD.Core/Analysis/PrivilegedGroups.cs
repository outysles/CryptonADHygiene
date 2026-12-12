namespace Crypton.AD.Core.Analysis;

public enum GroupScope { Domain, ForestRoot, Builtin, ByName }

/// <summary>İzlenen ayrıcalıklı gruplar. Adlar yerelleştirilebildiği için RID / iyi bilinen SID ile bulunur.</summary>
public sealed record PrivilegedGroupDef(string Key, string Name, GroupScope Scope, int Rid, string? CnName = null);

public static class PrivilegedGroups
{
    public const string ProtectedUsersKey = "ProtectedUsers";

    public static readonly IReadOnlyList<PrivilegedGroupDef> All =
    [
        new("DomainAdmins", "Domain Admins", GroupScope.Domain, 512),
        new("EnterpriseAdmins", "Enterprise Admins", GroupScope.ForestRoot, 519),
        new("SchemaAdmins", "Schema Admins", GroupScope.ForestRoot, 518),
        new("Administrators", "Administrators", GroupScope.Builtin, 544),
        new("AccountOperators", "Account Operators", GroupScope.Builtin, 548),
        new("ServerOperators", "Server Operators", GroupScope.Builtin, 549),
        new("PrintOperators", "Print Operators", GroupScope.Builtin, 550),
        new("BackupOperators", "Backup Operators", GroupScope.Builtin, 551),
        new("DnsAdmins", "DnsAdmins", GroupScope.ByName, 0, "DnsAdmins"),
        new("GroupPolicyCreatorOwners", "Group Policy Creator Owners", GroupScope.Domain, 520),
        new("KeyAdmins", "Key Admins", GroupScope.Domain, 526),
        new("EnterpriseKeyAdmins", "Enterprise Key Admins", GroupScope.ForestRoot, 527),
        new(ProtectedUsersKey, "Protected Users", GroupScope.Domain, 525),
    ];
}
