using System.Security.Principal;

namespace WPShield.Cli.Preflight;

internal static class WellKnownSids
{
    /// <summary>
    /// Granted by SID rather than matched by name. <c>BUILTIN\Administrators</c> is
    /// <c>BUILTIN\Administradores</c> on a Spanish Windows, and a check that compares names silently
    /// finds nothing there.
    /// </summary>
    public static readonly string[] BroadGroups =
    [
        "S-1-5-32-545", // BUILTIN\Users
        "S-1-1-0",      // Everyone
        "S-1-5-11",     // NT AUTHORITY\Authenticated Users
        "S-1-5-32-568"  // BUILTIN\IIS_IUSRS
    ];

    public static string Describe(string sid)
    {
        try
        {
            return new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value;
        }
        catch (Exception exception) when (exception is IdentityNotMappedException or SystemException)
        {
            return "unresolved";
        }
    }
}
