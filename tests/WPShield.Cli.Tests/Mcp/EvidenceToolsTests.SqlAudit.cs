using System.Text.Json.Nodes;
using WPShield.Evidence;

namespace WPShield.Cli.Tests.Mcp;

/// <summary>
/// The analyst hears that SQL Server writes nothing (ADR 0013, amendment 2) beside the coverage it would otherwise trust,
/// in every answer that counts failed logons. Counts only: the instance's name never leaves, whatever the settings say.
/// </summary>
public sealed partial class EvidenceToolsTests
{
    private static JsonNode? Auditing(JsonNode answer) => answer["coverage"]!["sources"]!.AsArray()
        .Single(source => (string)source!["source"]! == EvidenceWriter.SqlServerSource)!["login_auditing"];

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ASilentSqlServerIsSaidInEveryAnswerThatCountsLogonsAndNeverNamed(bool everythingAllowed)
    {
        Seed(detailedRecords: everythingAllowed, extra: store =>
        {
            if (everythingAllowed) new EvidenceSettings(store).Set("mcp.host_details", "true", "admin-synthetic", "allow host details", Now);
            new EvidenceWriter(store).BeginCoverage(EvidenceWriter.SqlServerSource, Now.AddDays(-2), Now);
            new HostFactsWriter(store).Write(SqlLoginAudit.Read([new("MSSQLSERVER", 2, true), new("SECRETSALES", 0, true)], null, Now.AddMinutes(-5)));
        });
        var tools = Tools();

        foreach (var answer in new[] { tools.AttacksSummary("24h"), tools.TopSources("24h"), tools.SourceHistory("203.0.113.7", "24h"),
                     tools.AttackTimeline("24h"), tools.Coverage("24h"), tools.AddressReport("203.0.113.7", "24h") })
        {
            var node = Ok(answer);
            var auditing = Auditing(node)!;
            Assert.Equal("failures-not-written", (string)auditing["state"]!);
            Assert.Equal((2, 1), ((int)auditing["instances_running"]!, (int)auditing["instances_not_writing_failures"]!));
            Assert.Contains("does not mean nobody tried", (string)auditing["note"]!, StringComparison.Ordinal);
            Assert.DoesNotContain("SECRETSALES", node.ToJsonString(), StringComparison.Ordinal);
            // Beside the coverage, never inside it: the log itself was read whole.
            var sources = node["coverage"]!["sources"]!.AsArray();
            Assert.Equal("complete", (string)sources.Single(s => (string)s!["source"]! == EvidenceWriter.SqlServerSource)!["state"]!);
            Assert.All(sources.Where(s => (string)s!["source"]! != EvidenceWriter.SqlServerSource), s => Assert.Null(s!["login_auditing"]));
        }
    }

    /// <summary>The rule is about the host, not about six tools: no tool names an instance, whatever the operator allowed.</summary>
    [Fact]
    public void NoToolEverNamesASqlServerInstance()
    {
        Seed(detailedRecords: true, extra: store =>
        {
            new EvidenceSettings(store).Set("mcp.host_details", "true", "admin-synthetic", "allow host details", Now);
            new HostFactsWriter(store).Write(SqlLoginAudit.Read([new("SECRETSALES", 0, true)], null, Now.AddMinutes(-5)));
        });
        var tools = Tools();

        foreach (var (name, call) in AllTools)
            Assert.False(Ok(call(tools)).ToJsonString().Contains("SECRETSALES", StringComparison.Ordinal), name);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ASettingNobodyReadIsUnknownWithNoCountToMistakeForZero(bool refused)
    {
        Seed(extra: store =>
        {
            if (refused) new HostFactsWriter(store).Write(SqlLoginAudit.Read([], "access-denied", Now.AddMinutes(-5)));
        });

        var auditing = Auditing(Ok(Tools().AttacksSummary("24h")))!;

        Assert.Equal("unknown", (string)auditing["state"]!);
        Assert.Null(auditing["instances_running"]);
        Assert.Null(auditing["instances_not_writing_failures"]);
        Assert.Equal(refused, auditing["read_at"] is not null);
        Assert.Contains("does not prove that nobody tried", (string)auditing["note"]!, StringComparison.Ordinal);
    }
}
