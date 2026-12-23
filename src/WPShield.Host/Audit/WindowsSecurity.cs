using System.Security;
using Microsoft.Win32;

namespace WPShield.Cli.Audit;

/// <summary>One registry number as the audit read it.</summary>
/// <param name="Readable">Whether it could be read. A value that could not be read is unknown, never "not set".</param>
/// <param name="Value">The number, or <see langword="null"/> when the value is not set and Windows uses its default.</param>
/// <param name="Problem">Why it could not be read, when it could not.</param>
internal readonly record struct RegistryNumber(bool Readable, int? Value, string? Problem = null)
{
    public static RegistryNumber NotSet => new(true, null);

    public static RegistryNumber Of(int value) => new(true, value);

    public static RegistryNumber Unreadable(string problem) => new(false, null, problem);

    /// <summary>
    /// What a value read from the registry means: a DWORD is a number and no value is "not set". Anything else is unknown,
    /// because Windows does not read these settings from a string or a QWORD, and guessing what it makes of one is not reading.
    /// </summary>
    public static RegistryNumber From(object? value) => value switch
    {
        null => NotSet,
        int number => Of(number),
        _ => Unreadable("it is not a DWORD, so what Windows makes of it was not guessed")
    };

    /// <summary>How the value reads in a report line.</summary>
    public string Describe(string name) => Readable
        ? Value is { } number ? $"{name} = {number}" : $"{name} is not set"
        : $"{name} could not be read: {Problem}";
}

/// <summary>The server side of one SSL or TLS version, as Schannel's registry keys configure it.</summary>
internal readonly record struct SchannelProtocol(RegistryNumber Enabled, RegistryNumber DisabledByDefault);

/// <summary>
/// The Windows settings outside IIS that decide what one compromised site hands over (ADR 0013, amendment 5): how passwords
/// are kept in memory and sent on the wire, which old protocols the server still accepts, and whether the process that holds
/// the passwords is protected. Read from the registry, which says what Windows applies when it starts; nothing here writes.
/// </summary>
/// <param name="Build">The Windows build number. It decides the default of every value that is not set.</param>
/// <param name="Smb1Driver">The <c>Start</c> value of <c>srv</c>, the SMB 1 server's driver. Not set when it is not installed.</param>
/// <param name="Smb1Server">The <c>SMB1</c> value of the server service's parameters.</param>
internal sealed record WindowsSecurity(
    int Build,
    RegistryNumber WDigestUseLogonCredential,
    RegistryNumber NoLmHash,
    RegistryNumber LmCompatibilityLevel,
    RegistryNumber RunAsPpl,
    RegistryNumber Smb1Driver,
    RegistryNumber Smb1Server,
    SchannelProtocol Ssl30,
    SchannelProtocol Tls10,
    SchannelProtocol Tls11);

/// <summary>
/// What each setting means, with Windows' defaults for the values that are not set. <see langword="true"/> is the weak state,
/// <see langword="false"/> the strong one and <see langword="null"/> unknown: a value that could not be read, or a default
/// the audit does not know, is never reported as fine.
/// </summary>
internal static class WindowsSecurityRules
{
    /// <summary>Windows 8.1 and Windows Server 2012 R2: from this build WDigest keeps no clear-text password unless told to.</summary>
    internal const int WDigestOffByDefault = 9600;

    /// <summary>
    /// Windows 11 22H2. Microsoft enforces <c>RunAsPPL = 2</c>, LSA protection without the firmware variable, only from this
    /// build; Windows Server 2025 shares a later one.
    /// </summary>
    internal const int PplWithoutFirmware = 22621;

    /// <summary>
    /// Windows Server 2016 and Windows 10 1607, the oldest build in Microsoft's table of Schannel defaults (March 2025).
    /// </summary>
    internal const int OldestKnownSchannelBuild = 14393;

    /// <summary>
    /// Windows Server 2025 and Windows 11 24H2, the newest builds in that table. Up to them every Windows Server accepts
    /// TLS 1.0 and 1.1 by default and refuses SSL 3.0. Microsoft has said later releases turn the two TLS versions off, so
    /// outside the table a value that is not set is unknown rather than guessed.
    /// </summary>
    internal const int NewestKnownSchannelBuild = 26100;

    private const int ServiceDisabled = 4;

    /// <summary>Whether WDigest keeps the clear-text password of everyone who signs in, in memory.</summary>
    public static bool? ClearTextPasswords(WindowsSecurity windows) => windows.WDigestUseLogonCredential switch
    {
        { Readable: false } => null,
        { Value: { } value } => value != 0,
        _ => windows.Build < WDigestOffByDefault
    };

    /// <summary>Whether Windows stores the LM hash of a new password. Not set means 1, which stores none.</summary>
    public static bool? StoresLmHashes(WindowsSecurity windows) => windows.NoLmHash switch
    {
        { Readable: false } => null,
        { Value: { } value } => value == 0,
        _ => false
    };

    /// <summary>Whether Windows sends LM or NTLMv1 responses when it signs in elsewhere. Not set means 3, NTLMv2 only.</summary>
    public static bool? SendsLmOrNtlmV1(WindowsSecurity windows) => windows.LmCompatibilityLevel switch
    {
        { Readable: false } => null,
        { Value: { } value } => value < 3,
        _ => false
    };

    /// <summary>
    /// Whether LSA protection is set to start with Windows: <c>RunAsPPL = 1</c> on any build, <c>2</c> where Microsoft
    /// enforces it. Not set means off on a server; only Windows 11 clients turn it on by themselves.
    /// </summary>
    public static bool? LsaProtected(WindowsSecurity windows) => windows.RunAsPpl switch
    {
        { Readable: false } => null,
        { Value: 1 } => true,
        { Value: 2 } => windows.Build >= PplWithoutFirmware,
        _ => false
    };

    /// <summary>Whether the SMB 1 server is installed and on.</summary>
    public static bool? Smb1ServerOn(WindowsSecurity windows) => windows.Smb1Driver switch
    {
        { Readable: false } => null,
        { Value: null } => false,
        { Value: ServiceDisabled } => false,
        _ => windows.Smb1Server switch
        {
            { Readable: false } => null,
            { Value: 0 } => false,
            _ => true
        }
    };

    /// <summary>Whether Windows accepts one SSL or TLS version on the server side.</summary>
    /// <remarks>
    /// <c>Enabled = 0</c> turns a version off whatever an application asks for. <c>DisabledByDefault</c> other than 0 leaves it
    /// only to an application that asks for it by name, which IIS does not. A value that is not set takes the default of this
    /// build: a version on by default has both defaults on, so it stays on; one off by default may be off through the value
    /// that is missing, so that answer is unknown.
    /// </remarks>
    public static bool? Accepts(SchannelProtocol protocol, bool? byDefault)
    {
        if (!protocol.Enabled.Readable || !protocol.DisabledByDefault.Readable) return null;
        if (protocol.Enabled.Value == 0) return false;
        if (protocol.DisabledByDefault.Value is { } disabledByDefault && disabledByDefault != 0) return false;
        if (protocol.Enabled.Value is not null && protocol.DisabledByDefault.Value is not null) return true;
        if (protocol.Enabled.Value is null && protocol.DisabledByDefault.Value is null) return byDefault;
        return byDefault == true ? true : null;
    }

    public static bool? AcceptsSsl30(WindowsSecurity windows) => Accepts(windows.Ssl30, KnowsSchannelDefaults(windows.Build) ? false : null);

    public static bool? AcceptsTls10(WindowsSecurity windows) => Accepts(windows.Tls10, KnowsSchannelDefaults(windows.Build) ? true : null);

    public static bool? AcceptsTls11(WindowsSecurity windows) => Accepts(windows.Tls11, KnowsSchannelDefaults(windows.Build) ? true : null);

    /// <summary>Whether Microsoft's table of Schannel defaults covers a build.</summary>
    public static bool KnowsSchannelDefaults(int build) => build is >= OldestKnownSchannelBuild and <= NewestKnownSchannelBuild;
}

// =================================================================================================
//  The real reader. Everything below reads.
// =================================================================================================

internal static class WindowsSecurityReader
{
    private const string Lsa = @"SYSTEM\CurrentControlSet\Control\Lsa";
    private const string WDigest = @"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest";
    private const string Protocols = @"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols";
    private const string Smb1Driver = @"SYSTEM\CurrentControlSet\Services\srv";
    private const string Server = @"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";

    /// <summary>
    /// Every value from the 64-bit view, opened for reading only. A key that does not exist is a value not set, except the
    /// SMB 1 driver's: there a missing key is a driver not installed, and a key without its <c>Start</c> value is unknown.
    /// </summary>
    public static WindowsSecurity Read()
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);

        RegistryNumber Number(string path, string name) => ReadNumber(machine, path, name, missingValue: RegistryNumber.NotSet);
        SchannelProtocol Protocol(string version) =>
            new(Number($@"{Protocols}\{version}\Server", "Enabled"), Number($@"{Protocols}\{version}\Server", "DisabledByDefault"));

        return new WindowsSecurity(
            Environment.OSVersion.Version.Build,
            Number(WDigest, "UseLogonCredential"),
            Number(Lsa, "NoLMHash"),
            Number(Lsa, "LmCompatibilityLevel"),
            Number(Lsa, "RunAsPPL"),
            ReadNumber(machine, Smb1Driver, "Start", missingValue: RegistryNumber.Unreadable("the driver is registered without a Start value")),
            Number(Server, "SMB1"),
            Protocol("SSL 3.0"),
            Protocol("TLS 1.0"),
            Protocol("TLS 1.1"));
    }

    /// <param name="missingValue">What a key that exists without the value means.</param>
    private static RegistryNumber ReadNumber(RegistryKey machine, string path, string name, RegistryNumber missingValue)
    {
        try
        {
            using var key = machine.OpenSubKey(path, writable: false);
            if (key is null) return RegistryNumber.NotSet;
            var value = key.GetValue(name);
            return value is null ? missingValue : RegistryNumber.From(value);
        }
        catch (Exception exception) when (exception is SecurityException or UnauthorizedAccessException or IOException)
        {
            return RegistryNumber.Unreadable(exception.Message);
        }
    }
}
