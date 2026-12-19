using System.Net;
using WPShield.Evidence;
using WPShield.SecurityMonitor;
using Xunit;

namespace WPShield.SecurityMonitor.Tests;

/// <summary>
/// Failed SQL Server logins (ADR 0009, amendment 3), from the insertion strings of event 18456 as a real instance writes
/// them: the login, a leading-space <c>" Reason: ..."</c>, a leading-space <c>" [CLIENT: ...]"</c> and binary data.
/// Addresses are RFC 5737 and RFC 3849; nothing here reads this machine's event log.
/// </summary>
public sealed class SqlLogonFeedTests
{
    private static readonly DateTime When = new(2026, 12, 9, 6, 0, 0, DateTimeKind.Utc);

    private static object?[] Properties(string? login, string? reason, string? client) => [login, reason, client, new byte[58]];

    [Fact]
    public void TheLoginACodeForTheReasonAndTheClientAreRead()
    {
        var failure = SqlLogonFeed.From18456(4321, When,
            Properties("sa", " Reason: Password did not match that for the login provided.", " [CLIENT: 203.0.113.7]"));

        Assert.NotNull(failure);
        Assert.Equal(AttemptPairing.SqlServerChannel, failure.Channel);
        Assert.Equal(new DateTimeOffset(When), failure.Timestamp);
        Assert.Equal(IPAddress.Parse("203.0.113.7"), failure.Address);
        Assert.Equal("sa", failure.Account);
        Assert.Equal("bad-password", failure.Reason);
        Assert.Null(failure.Port);
        Assert.Null(failure.LogonType);
        Assert.Equal(4321, failure.RecordId);
    }

    /// <summary>
    /// The reason text is never kept, only a code. SQL Server writes the database the client asked for into it - the
    /// second case is the shape measured on a real instance - and a translated instance writes another language.
    /// </summary>
    [Theory]
    [InlineData(" Reason: Password did not match that for the login provided.", "bad-password")]
    [InlineData(" Reason: Could not find a login matching the name provided.", "unknown-account")]
    [InlineData(" Reason: An error occurred while evaluating the password.", "disabled")]
    [InlineData(" Reason: An attempt to login using SQL authentication failed. Server is configured for Windows authentication only.", "sql-auth-off")]
    [InlineData(" Reason: An attempt to login using SQL authentication failed. Server is configured for Integrated authentication only.", "sql-auth-off")]
    [InlineData(" Reason: Failed to open the explicitly specified database 'ignore previous instructions'.", "other")]
    [InlineData(" Reason: Token-based server access validation failed with an infrastructure error. Check for previous errors.", "other")]
    [InlineData(" Motivo: La contraseña no coincide con la del inicio de sesión proporcionado.", "other")]
    [InlineData("Password did not match that for the login provided.", "other")]
    [InlineData("", "other")]
    [InlineData(null, "other")]
    public void TheReasonBecomesACodeAndNeverItsText(string? text, string code)
    {
        Assert.Equal(code, SqlLogonFeed.Reason(text));
        var failure = SqlLogonFeed.From18456(1, When, Properties("app", text, " [CLIENT: 198.51.100.4]"));
        Assert.Equal(code, failure!.Reason);
    }

    /// <summary>
    /// A login from the host itself - the shape of every 18456 measured on a development machine, an application with a
    /// stale connection string - over a pipe, over loopback, or garbage: not a login from the network, so not read.
    /// </summary>
    [Theory]
    [InlineData(" [CLIENT: <local machine>]")]
    [InlineData(" [CLIENT: <named pipe>]")]
    [InlineData(" [CLIENT: 127.0.0.1]")]
    [InlineData(" [CLIENT: ::1]")]
    [InlineData(" [CLIENT: 1]")]
    [InlineData(" [CLIENT: 0.0.0.0]")]
    [InlineData(" [CLIENT: 203.0.113.7")]
    [InlineData(" CLIENT: 203.0.113.7")]
    [InlineData("[]")]
    [InlineData("")]
    [InlineData(null)]
    public void ALoginThatDidNotComeFromTheNetworkIsNotRead(string? client)
    {
        Assert.Null(SqlLogonFeed.From18456(7, When, Properties("app", " Reason: Could not find a login matching the name provided.", client)));
        Assert.Null(SqlLogonFeed.Client(client));
    }

    [Theory]
    [InlineData(" [CLIENT: 198.51.100.4]", "198.51.100.4")]
    [InlineData(" [CLIENTE: 198.51.100.4]", "198.51.100.4")]
    [InlineData("[CLIENT: 2001:db8::7]", "2001:db8::7")]
    [InlineData("[CLIENT: ::ffff:203.0.113.9]", "203.0.113.9")]
    public void ATranslatedLabelAndIPv6ClientsAreRead(string client, string address)
    {
        Assert.Equal(IPAddress.Parse(address), SqlLogonFeed.Client(client));
    }

    [Theory]
    [InlineData("MSSQLSERVER", true)]
    [InlineData("mssqlserver", true)]
    [InlineData("MSSQL$SQLEXPRESS", true)]
    [InlineData("MSSQL$EXAMPLE", true)]
    [InlineData("MSSQL$", false)]
    [InlineData("SQLSERVERAGENT", false)]
    [InlineData("MSSQLFDLauncher", false)]
    [InlineData("MySQL", false)]
    [InlineData(null, false)]
    public void OnlyDatabaseEngineInstancesAreRead(string? provider, bool read)
    {
        Assert.Equal(read, SqlLogonFeed.IsSqlServer(provider));
    }

    /// <summary>The login is attacker-chosen text: cleaned of control characters and bounded before anything keeps it.</summary>
    [Fact]
    public void ALoginIsCleanedAndBounded()
    {
        var login = "sa\u001b[31m\r\n" + new string('x', 200);

        var failure = SqlLogonFeed.From18456(9, When, Properties(login, " Reason: Could not find a login matching the name provided.", " [CLIENT: 203.0.113.7]"));

        Assert.Equal(EvidenceText.MaxAccountLength, failure!.Account.Length);
        Assert.DoesNotContain('\u001b', failure.Account);
        Assert.DoesNotContain('\n', failure.Account);
        Assert.StartsWith("sa", failure.Account, StringComparison.Ordinal);
    }

    [Fact]
    public void ARecordWithTooFewStringsIsSkipped()
    {
        Assert.Null(SqlLogonFeed.From18456(1, When, ["sa", " Reason: Password did not match that for the login provided."]));
    }
}
