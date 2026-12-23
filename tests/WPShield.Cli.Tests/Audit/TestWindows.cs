using WPShield.Cli.Audit;

namespace WPShield.Cli.Tests.Audit;

/// <summary>Synthetic Windows settings for the audit's tests (ADR 0013, amendment 5). Nothing here reads a real registry.</summary>
internal static class TestWindows
{
    /// <summary>Windows Server 2022.</summary>
    public const int Build = 20348;

    /// <summary>A protocol turned off on the server side.</summary>
    public static SchannelProtocol Off => new(RegistryNumber.Of(0), RegistryNumber.Of(1));

    /// <summary>A protocol nobody configured, so the default of the build decides.</summary>
    public static SchannelProtocol Default => new(RegistryNumber.NotSet, RegistryNumber.NotSet);

    /// <summary>Every setting the audit reads in its strong state, and the SMB 1 server not installed.</summary>
    public static WindowsSecurity Hardened => new(
        Build,
        WDigestUseLogonCredential: RegistryNumber.Of(0),
        NoLmHash: RegistryNumber.Of(1),
        LmCompatibilityLevel: RegistryNumber.Of(5),
        RunAsPpl: RegistryNumber.Of(1),
        Smb1Driver: RegistryNumber.NotSet,
        Smb1Server: RegistryNumber.NotSet,
        Ssl30: Off,
        Tls10: Off,
        Tls11: Off);

    /// <summary>Windows Server 2022 as installed: nothing is set, so every default applies.</summary>
    public static WindowsSecurity AsInstalled => new(
        Build,
        RegistryNumber.NotSet,
        RegistryNumber.NotSet,
        RegistryNumber.NotSet,
        RegistryNumber.NotSet,
        RegistryNumber.NotSet,
        RegistryNumber.NotSet,
        Default,
        Default,
        Default);
}
