using Microsoft.Extensions.Logging;
using WPShield.Cli.Host;
using WPShield.Cli.Web;
using WPShield.SecurityMonitor;

namespace WPShield.Host;

/// <summary>The Windows readers shared by continuous service collection and foreground validation.</summary>
public static class WindowsEvidenceCollector
{
    public static EvidenceCollector Create(string storePath, ILogger logger) =>
        new(storePath, logger, IisLogSiteReader.Read, new WindowsHostFactSource());
}
