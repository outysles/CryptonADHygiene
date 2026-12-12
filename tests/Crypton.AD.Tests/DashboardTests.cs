using Crypton.AD.Core.Analysis;

namespace Crypton.AD.Tests;

public class DashboardTests
{
    private static Finding F(Severity s, string acc = "a", bool priv = false, int? age = null, Category c = Category.EskiHesap) =>
        new() { Severity = s, Account = acc, Issue = "x", Privileged = priv, AgeDays = age, Category = c };

    [Fact]
    public void SeverityShares_GroupLowAndInfo_AndComputePercent()
    {
        var f = new[] { F(Severity.Kritik), F(Severity.Yüksek), F(Severity.Yüksek), F(Severity.Orta), F(Severity.Düşük), F(Severity.Bilgi), F(Severity.Bilgi), F(Severity.Orta) };
        var s = Dashboard.SeverityShares(f);
        Assert.Equal([1, 2, 2, 3], s.Select(x => x.Count));
        Assert.Equal(12.5, s[0].Percent);
        Assert.Equal(37.5, s[3].Percent);
        Assert.Equal("%12,5", s[0].PercentText);
        Assert.All(Dashboard.SeverityShares([]), x => Assert.Equal(0, x.Percent));
    }

    [Fact]
    public void WorstSeverity_NullWhenEmpty()
    {
        Assert.Null(Dashboard.WorstSeverity([]));
        Assert.Equal(Severity.Yüksek, Dashboard.WorstSeverity([F(Severity.Orta), F(Severity.Yüksek), F(Severity.Bilgi)]));
    }

    [Fact]
    public void TopFindings_OrderBySeverityThenPrivilegedThenAge()
    {
        var top = Dashboard.TopFindings([
            F(Severity.Yüksek, "old", age: 900), F(Severity.Kritik, "k"), F(Severity.Yüksek, "priv", priv: true, age: 5),
            F(Severity.Orta, "o"), F(Severity.Yüksek, "new", age: 10)], 4);
        Assert.Equal(["k", "priv", "old", "new"], top.Select(x => x.Account));
    }

    [Fact]
    public void Breakdown_ShowsHighestSeverities()
    {
        Assert.Equal("3 kritik · 2 yüksek", Dashboard.Breakdown([F(Severity.Kritik), F(Severity.Kritik), F(Severity.Kritik), F(Severity.Yüksek), F(Severity.Yüksek), F(Severity.Orta)]));
        Assert.Equal("1 yüksek · 1 orta", Dashboard.Breakdown([F(Severity.Yüksek), F(Severity.Orta)]));
        Assert.Equal("2 düşük/bilgi", Dashboard.Breakdown([F(Severity.Düşük), F(Severity.Bilgi)]));
        Assert.Equal("bulgu yok", Dashboard.Breakdown([]));
    }

    [Theory]
    [InlineData(1, KrbtgtStatus.Ok)]
    [InlineData(180, KrbtgtStatus.Ok)]
    [InlineData(181, KrbtgtStatus.Warn)]
    [InlineData(361, KrbtgtStatus.Critical)]
    public void KrbtgtStatus_ByThreshold(int age, KrbtgtStatus expected) =>
        Assert.Equal(expected, Dashboard.Krbtgt(new KrbtgtInfo(DateTime.UtcNow, age, false), 180));

    [Fact]
    public void KrbtgtStatus_UnknownWithoutAge()
    {
        Assert.Equal(KrbtgtStatus.Unknown, Dashboard.Krbtgt(null, 180));
        Assert.Equal(KrbtgtStatus.Unknown, Dashboard.Krbtgt(new KrbtgtInfo(null, null, true), 180));
    }
}
