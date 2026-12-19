using System.Security;
using Microsoft.Win32;
using WPShield.Cli.Host;
using WPShield.Evidence;

namespace WPShield.Cli.Tests.Host;

/// <summary>
/// How the login auditing of each SQL Server instance is found (ADR 0013, amendment 2), with a synthetic registry: no test
/// needs SQL Server, and none reads or writes the registry of the computer it runs on.
/// </summary>
public sealed class SqlAuditReaderTests
{
    private static readonly DateTimeOffset Now = EvidenceTestStore.Now;

    private static HostFactReading Read(Func<RegistryView, IReadOnlyList<(string, string?)>> instances, Func<RegistryView, string, object?> level,
        Func<string, bool?>? running = null) => SqlAuditReader.Read(instances, level, running ?? (_ => true), Now, default);

    private static IReadOnlyList<HostSqlInstance> Instances(HostFactReading reading) => reading.Value<HostSqlAudit>()!.Instances;

    [Fact]
    public void EveryInstanceOfBothViewsIsReadOnceWithItsOwnService()
    {
        var asked = new List<string>();
        var reading = Read(
            view => view == RegistryView.Registry64 ? [("MSSQLSERVER", "MSSQL16.MSSQLSERVER"), ("SALES", "MSSQL16.SALES")] : [("sales", "MSSQL16.SALES"), ("OLD", "MSSQL11.OLD")],
            (view, id) => (view, id) switch
            {
                (RegistryView.Registry64, "MSSQL16.MSSQLSERVER") => 2,
                (RegistryView.Registry64, "MSSQL16.SALES") => 0,
                (RegistryView.Registry32, "MSSQL11.OLD") => 3,
                _ => throw new InvalidOperationException("asked for a key no instance named")
            },
            service =>
            {
                asked.Add(service);
                return service != "MSSQL$OLD";
            });

        Assert.Equal(HostFactStatus.Ok, reading.Status);
        Assert.Equal([new("MSSQLSERVER", SqlLoginAudit.Failed, true), new("SALES", SqlLoginAudit.Nothing, true), new("OLD", SqlLoginAudit.Both, false)], Instances(reading));
        Assert.Equal(["MSSQLSERVER", "MSSQL$SALES", "MSSQL$OLD"], asked);
    }

    [Fact]
    public void AServerWithoutSqlServerHasNoInstance()
    {
        var reading = Read(_ => [], (_, _) => null);

        Assert.Equal(HostFactStatus.Ok, reading.Status);
        Assert.Empty(Instances(reading));
    }

    /// <summary>A refused key is unknown for that instance, and the others are still read.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ARefusedSettingIsUnknownAndNeverOn(bool security)
    {
        var reading = Read(view => view == RegistryView.Registry64 ? [("A", "MSSQL16.A"), ("B", "MSSQL16.B")] : [],
            (_, id) => id == "MSSQL16.B" ? 2 : security ? throw new SecurityException() : throw new UnauthorizedAccessException());

        Assert.Equal((HostFactStatus.Partial, "access-denied"), (reading.Status, reading.Reason));
        Assert.Equal([SqlLoginAudit.Unknown, SqlLoginAudit.Failed], Instances(reading).Select(instance => instance.Auditing));
    }

    [Fact]
    public void AListNobodyCouldReadIsNotAnEmptyOne()
    {
        var denied = Read(_ => throw new SecurityException(), (_, _) => null);
        Assert.Equal(HostFactStatus.NeedsElevation, denied.Status);
        Assert.Null(denied.Payload);

        // One view refused: what was found is kept, and the reading says it is not whole.
        var half = Read(view => view == RegistryView.Registry64 ? [("A", "MSSQL16.A")] : throw new IOException(), (_, _) => 2);
        Assert.Equal((HostFactStatus.Partial, "registry-unreadable"), (half.Status, half.Reason));
    }

    /// <summary>The id names one key under SQL Server's own. One that is missing, or would walk elsewhere, is not followed.</summary>
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(@"..\..\Other")]
    public void AnIdThatIsNotOneKeyIsNotFollowed(string? id)
    {
        var reading = Read(view => view == RegistryView.Registry64 ? [("A", id)] : [],
            (_, _) => throw new InvalidOperationException("the registry must not be asked"));

        Assert.Equal((HostFactStatus.Partial, "instance-key-missing"), (reading.Status, reading.Reason));
        Assert.Equal(SqlLoginAudit.Unknown, Assert.Single(Instances(reading)).Auditing);
    }

    /// <summary>An uninstall can leave the instance's name behind. With no service nobody can log in to it, so it warns of nothing.</summary>
    [Fact]
    public void AnInstanceWithoutAServiceDoesNotRun() =>
        Assert.False(SqlAuditReader.Running("MSSQL$WPSHIELD_SYNTHETIC_NO_SUCH_INSTANCE"));

    /// <summary>The reader opens no key for writing and never connects to SQL Server.</summary>
    [Fact]
    public void TheReaderOnlyReads()
    {
        var source = File.ReadAllText(Path.Combine(Root(), "src", "WPShield.Host", "Host", "SqlAuditReader.cs"));

        foreach (var banned in new[] { "SetValue", "CreateSubKey", "DeleteValue", "DeleteSubKey", "writable", "ReadWriteSubTree", "SqlConnection", ".Start(", ".Stop(", "Parameters" })
            Assert.DoesNotContain(banned, source, StringComparison.Ordinal);
    }

    private static string Root()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "WPShield.slnx"))) directory = directory.Parent;
        return directory?.FullName ?? throw new InvalidOperationException("The repository root was not found.");
    }
}
