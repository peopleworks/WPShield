using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Extensions.Logging.Abstractions;
using WPShield.Evidence;
using WPShield.WebEvidence;
using Xunit;

namespace WPShield.Cli.Tests;

/// <summary>
/// The test needs Windows to refuse this process a folder. A token with SeBackupPrivilege enabled opens every folder past a
/// Deny entry, as the sensor's listing does, so there the refusal never comes: the run says so instead of failing.
/// </summary>
internal sealed class FolderRefusalFactAttribute : FactAttribute
{
    public FolderRefusalFactAttribute()
    {
        if (!ADenyRefusesThisProcess())
            Skip = "This process lists a folder past a Deny entry (an enabled SeBackupPrivilege does), so Windows cannot refuse it one here.";
    }

    private static bool ADenyRefusesThisProcess()
    {
        var folder = new DirectoryInfo(Path.Combine(Path.GetTempPath(), "wpshield-unread-site-tests", "probe-" + Guid.NewGuid().ToString("N")));
        folder.Create();
        using var identity = WindowsIdentity.GetCurrent();
        var rule = new FileSystemAccessRule(identity.User!, FileSystemRights.ListDirectory, AccessControlType.Deny);
        try
        {
            var security = folder.GetAccessControl();
            security.AddAccessRule(rule);
            folder.SetAccessControl(security);
            try
            {
                // Listed regardless: whatever it holds, the Deny entry did not stop this process.
                _ = folder.EnumerateFiles("*.log").Any();
                return false;
            }
            catch (UnauthorizedAccessException)
            {
                return true;
            }
        }
        finally
        {
            try
            {
                var security = folder.GetAccessControl();
                security.RemoveAccessRule(rule);
                folder.SetAccessControl(security);
                folder.Delete();
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}

/// <summary>
/// The whole way from a refused folder to the answer, with real permissions: the sensor learns of a site added later, Windows
/// refuses its folder, and the count of unread sites goes up by itself; the grant clears it.
/// </summary>
public sealed class UnreadSiteCycleTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 12, 19, 12, 0, 0, TimeSpan.Zero);
    private readonly string directory = Path.Combine(Path.GetTempPath(), "wpshield-unread-site-tests", Guid.NewGuid().ToString("N"));

    public UnreadSiteCycleTests() => Directory.CreateDirectory(directory);

    public void Dispose()
    {
        try { Refuse(7, refuse: false); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        try { Directory.Delete(directory, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private string Folder(long id) => Path.Combine(directory, "W3SVC" + id);

    private IisLogSite Site(long id)
    {
        Directory.CreateDirectory(Folder(id));
        File.WriteAllText(Path.Combine(Folder(id), "u_ex261219.log"),
            "#Software: Microsoft Internet Information Services 10.0\r\n#Version: 1.0\r\n#Date: 2026-12-19 11:59:00\r\n" +
            "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status\r\n");
        return new(id, $"site-{id}.example", directory, true, "W3C", true);
    }

    private void Refuse(long id, bool refuse)
    {
        var folder = new DirectoryInfo(Folder(id));
        if (!folder.Exists) return;
        var security = folder.GetAccessControl();
        var rule = new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.ListDirectory, AccessControlType.Deny);
        if (refuse) security.AddAccessRule(rule); else security.RemoveAccessRule(rule);
        folder.SetAccessControl(security);
    }

    [FolderRefusalFact]
    public void ASiteAddedLaterIsUnreadWithinACycleAndReadSoonAfterItsGrant()
    {
        using var store = EvidenceStore.OpenForWriting(Path.Combine(directory, EvidenceStore.FileName));
        var configuration = new IisLogConfiguration([Site(4)], null, null);
        var session = new WebLogSensor(() => configuration, () => Array.Empty<IPAddress>(), NullLogger.Instance).Start(store, Now);
        Assert.Equal((1, 0), Answer(Now));

        configuration = new([Site(4), Site(7)], null, null);
        Refuse(7, refuse: true);
        var cycle = Now + WebLogSensor.RefreshInterval;
        session.Tick(cycle);
        Assert.Equal((1, 1), Answer(cycle));

        Refuse(7, refuse: false);
        session.Tick(cycle + WebLogSensor.ReadInterval);
        Assert.Equal((2, 0), Answer(cycle + WebLogSensor.ReadInterval));

        (int Read, int NeedYou) Answer(DateTimeOffset at)
        {
            var watch = WebSiteWatch.From(store, at);
            Assert.True(watch.Known);
            return (watch.Read, watch.NeedYou.Count);
        }
    }
}
