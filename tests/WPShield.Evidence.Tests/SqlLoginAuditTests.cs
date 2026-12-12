using WPShield.Evidence;
using Xunit;

namespace WPShield.Evidence.Tests;

/// <summary>
/// <c>sql_login_audit</c> (ADR 0013, amendment 2). The value is a set of flags, and reading it the wrong way round would
/// say "all is well" exactly when SQL Server writes nothing: 1 is successful logins, 2 is failed ones. Anything else is
/// unknown, never on and never off, and only a complete and current reading vouches for an empty list.
/// </summary>
public sealed class SqlLoginAuditTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 12, 12, 0, 0, TimeSpan.Zero);

    private static SqlInstanceReading Instance(object? level, bool? running = true, string name = "MSSQLSERVER", string? problem = null) =>
        new(name, level, running, problem);

    private static SqlAuditState State(params SqlInstanceReading[] instances) => SqlAuditState.From(SqlLoginAudit.Read(instances, null, Now), Now);

    [Theory]
    [InlineData(0, SqlLoginAudit.Nothing, false)]
    [InlineData(1, SqlLoginAudit.Successful, false)]
    [InlineData(2, SqlLoginAudit.Failed, true)]
    [InlineData(3, SqlLoginAudit.Both, true)]
    [InlineData(4, SqlLoginAudit.Unknown, null)]
    [InlineData(-1, SqlLoginAudit.Unknown, null)]
    [InlineData("2", SqlLoginAudit.Unknown, null)]
    [InlineData(null, SqlLoginAudit.Unknown, null)]
    public void TheLevelSaysWhetherFailedLoginsAreWritten(object? level, string setting, bool? writes)
    {
        var instance = Assert.Single(SqlLoginAudit.Read([Instance(level)], null, Now).Value<HostSqlAudit>()!.Instances);

        Assert.Equal(setting, instance.Auditing);
        Assert.Equal(writes, instance.WritesFailures);
    }

    [Theory]
    [InlineData(2, SqlAuditState.Written)]
    [InlineData(3, SqlAuditState.Written)]
    [InlineData(0, SqlAuditState.NotWritten)]
    [InlineData(1, SqlAuditState.NotWritten)]
    [InlineData(null, SqlAuditState.NotKnown)]
    public void OneInstanceGivesTheStateOfItsSetting(object? level, string state)
    {
        var audit = State(Instance(level));

        Assert.Equal(state, audit.State);
        Assert.Equal(state == SqlAuditState.Written, audit.Vouches);
    }

    /// <summary>One silent instance is enough, and the others do not hide it - nor does one nobody could read.</summary>
    [Fact]
    public void ASilentInstanceIsSaidWhateverTheOthersDo()
    {
        var audit = State(Instance(2), Instance(0, name: "REPORTS"), Instance(null, name: "LEGACY", problem: "access-denied"));

        Assert.Equal(SqlAuditState.NotWritten, audit.State);
        Assert.Equal("REPORTS", Assert.Single(audit.Silent).Name);
        Assert.Equal((3, 1, 1), (audit.Running, audit.NotWriting, audit.Unknown));
    }

    /// <summary>Nobody can log in to a stopped instance, so its setting hides nothing. One whose state is unknown is judged.</summary>
    [Fact]
    public void AStoppedInstanceIsNotJudgedAndAnUnreadServiceIs()
    {
        Assert.Equal(SqlAuditState.Written, State(Instance(2), Instance(0, running: false, name: "OLD")).State);
        Assert.Equal(SqlAuditState.NoInstance, State(Instance(0, running: false)).State);
        Assert.Equal(SqlAuditState.NotWritten, State(Instance(0, running: null)).State);

        // What an uninstall leaves behind, a name with no service and no setting, must not keep the host at "unknown" for good.
        var leftover = SqlLoginAudit.Read([Instance(2), Instance(null, running: false, name: "OLD")], null, Now);
        Assert.Equal(HostFactStatus.Ok, leftover.Status);
        Assert.Equal(SqlLoginAudit.Unknown, leftover.Value<HostSqlAudit>()!.Instances[1].Auditing);
        Assert.Equal(SqlAuditState.Written, SqlAuditState.From(leftover, Now).State);
        Assert.Equal(SqlAuditState.NoInstance, State(Instance(null, running: false)).State);
    }

    [Fact]
    public void NoInstanceIsAnAnswerAndAListNobodyCouldReadIsNot()
    {
        var none = SqlLoginAudit.Read([], null, Now);
        Assert.Equal(HostFactStatus.Ok, none.Status);
        Assert.Equal(SqlAuditState.NoInstance, SqlAuditState.From(none, Now).State);

        var denied = SqlLoginAudit.Read([], "access-denied", Now);
        Assert.Equal((HostFactStatus.NeedsElevation, "access-denied"), (denied.Status, denied.Reason));
        Assert.Null(denied.Payload);
        Assert.Equal(SqlAuditState.NotKnown, SqlAuditState.From(denied, Now).State);
        // Never counted is not zero, so no reader can print "0 instances" for a list nobody read.
        Assert.Equal((null, null, null), (SqlAuditState.From(denied, Now).Running, SqlAuditState.From(denied, Now).NotWriting, SqlAuditState.From(denied, Now).Unknown));

        Assert.Equal(HostFactStatus.Unreadable, SqlLoginAudit.Read([], "registry-unreadable", Now).Status);
        // Half the list, and what was read is fine: what was not read may be silent.
        var half = SqlLoginAudit.Read([Instance(2)], "access-denied", Now);
        Assert.Equal(HostFactStatus.Partial, half.Status);
        Assert.Equal(SqlAuditState.NotKnown, SqlAuditState.From(half, Now).State);
    }

    /// <summary>The good news needs a current reading. The warning does not: it carries its time.</summary>
    [Fact]
    public void AnOldReadingNeverVouchesAndStillWarns()
    {
        var later = Now + 3 * HostFacts.SqlAuditCadence + TimeSpan.FromMinutes(1);

        var good = SqlAuditState.From(SqlLoginAudit.Read([Instance(2)], null, Now), later);
        Assert.Equal((SqlAuditState.NotKnown, true, Now), (good.State, good.Stale, good.ReadAt));
        Assert.Equal(SqlAuditState.NotKnown, SqlAuditState.From(SqlLoginAudit.Read([], null, Now), later).State);

        var silent = SqlAuditState.From(SqlLoginAudit.Read([Instance(0)], null, Now), later);
        Assert.Equal((SqlAuditState.NotWritten, true), (silent.State, silent.Stale));
        Assert.Equal("2026-12-12 12:00 UTC", silent.ReadAtText);

        Assert.Equal((SqlAuditState.NotKnown, false), (SqlAuditState.Unread.State, SqlAuditState.Unread.Vouches));
    }

    [Fact]
    public void ReasonsAreCodesAndTheListIsBounded()
    {
        Assert.Equal("audit-level-missing", SqlLoginAudit.Read([Instance(null)], null, Now).Reason);
        Assert.Equal("audit-level-unexpected", SqlLoginAudit.Read([Instance(9)], null, Now).Reason);

        var many = SqlLoginAudit.Read([.. Enumerable.Range(0, HostFacts.MaxSqlInstances + 5).Select(i => Instance(2, name: $"I{i}"))], null, Now);
        Assert.Equal((HostFactStatus.Partial, "instance-bound"), (many.Status, many.Reason));
        Assert.Equal(HostFacts.MaxSqlInstances, many.Value<HostSqlAudit>()!.Instances.Count);
        Assert.Equal(SqlAuditState.NotKnown, SqlAuditState.From(many, Now).State);
    }

    [Fact]
    public void TheFactIsStoredAndReadBackLikeEveryOther()
    {
        var directory = Path.Combine(Path.GetTempPath(), "wpshield-sql-audit-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            using var store = EvidenceStore.OpenForWriting(Path.Combine(directory, EvidenceStore.FileName));
            Assert.Equal(SqlAuditState.NotKnown, SqlAuditState.ReadFrom(store, Now).State);

            // An instance name is bounded and cleaned like every name read from the host.
            new HostFactsWriter(store).Write(SqlLoginAudit.Read([Instance(1, name: "SALES\u001b[31m")], null, Now));

            var audit = SqlAuditState.ReadFrom(store, Now.AddMinutes(5));
            Assert.Equal(SqlAuditState.NotWritten, audit.State);
            Assert.DoesNotContain('\u001b', Assert.Single(audit.Silent).Name);
            Assert.Contains(HostFacts.SqlAudit, HostFacts.All);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    /// <summary>The remedy says the part an operator must know first: SQL Server restarts, and every application with it.</summary>
    [Fact]
    public void TheRemedySaysItNeedsARestart()
    {
        Assert.Contains("only when it restarts, which disconnects every application", SqlLoginAudit.Remedy, StringComparison.Ordinal);
    }
}
