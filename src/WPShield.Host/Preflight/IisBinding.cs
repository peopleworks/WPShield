using System.Globalization;

namespace WPShield.Cli.Preflight;

/// <param name="BindingInformation">The raw <c>address:port:hostname</c> triple, as IIS stores it.</param>
internal sealed record IisBinding(string Protocol, string BindingInformation)
{
    public string Address => Parts.Length > 0 ? Parts[0] : string.Empty;

    public int Port =>
        Parts.Length > 1 && int.TryParse(Parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var port)
            ? port
            : 0;

    /// <summary>The host header. Joined back with ':' because an IPv6 literal contains them.</summary>
    public string HostHeader => Parts.Length > 2 ? string.Join(':', Parts[2..]) : string.Empty;

    public bool IsLoopback => Address is "127.0.0.1" or "::1";

    private string[] Parts => field ??= BindingInformation.Split(':');
}
