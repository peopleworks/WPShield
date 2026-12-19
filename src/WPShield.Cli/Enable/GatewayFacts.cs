using System.Text.Json;

namespace WPShield.Cli.Enable;

/// <summary>
/// What the installed gateway has been told to resolve, read from its own configuration.
/// </summary>
/// <remarks>
/// <para>
/// <b>This exists because of a hole in <c>enable</c> that could have taken a live site down while
/// reporting success.</b> The gateway answers <c>421 Misdirected Request</c> for a <c>Host</c> it has
/// no site for. Put IIS in front of a gateway that does not know the site and every visitor gets a
/// 421 — and <see cref="SiteProbe"/> read a 421 as "the site answered", so the verb would have
/// reverted nothing and printed <i>enabled and verified</i>.
/// </para>
/// <para>
/// Read from the files, so that a refusal can name the setting. It says what the gateway was told and not what it is
/// running: <see cref="ISiteProbe.CheckGateway"/> asks the running one, before any visitor is sent there.
/// </para>
/// <para>
/// Hosts are collected from the shipped <c>appsettings.json</c> and the operator's
/// <c>appsettings.Local.json</c> together. That is a deliberate over-approximation: the overlay
/// merges into the array by position, so reasoning about which shipped entry survives is exactly the
/// kind of subtlety this check should not depend on. A real public host only ever appears because an
/// operator put it there, so the union cannot produce the false <i>pass</i> that would matter.
/// </para>
/// </remarks>
internal interface IGatewayFacts
{
    /// <summary>Every <c>Host</c> value the gateway's configuration names, across both files.</summary>
    IReadOnlyList<string> KnownHosts { get; }

    /// <summary>
    /// Where the configuration was read from, for the refusal message to name. Null when no
    /// installation could be found.
    /// </summary>
    string? ConfigurationDirectory { get; }

    /// <summary>Whether <paramref name="host"/> is one the gateway would resolve.</summary>
    bool Knows(string host);

    /// <summary>The private 127.0.0.1 port the gateway forwards <paramref name="host"/> to, or null when it names none.</summary>
    int? DestinationPort(string host);

    /// <summary>
    /// Whether the gateway believes what IIS tells it about a visitor (<c>Gateway:TrustedProxies</c> holds 127.0.0.1). Without
    /// it every visitor is 127.0.0.1 and every page is plain HTTP: one shared rate limit, and a redirect loop.
    /// </summary>
    bool TrustsLocalProxy { get; }

    /// <summary>Whether it only collects evidence (<c>Evidence:CollectorOnly</c>), which ignores every site it was given.</summary>
    bool CollectorOnly { get; }
}

internal sealed class GatewayFacts : IGatewayFacts
{
    internal const string LocalProxy = "127.0.0.1";

    private readonly Dictionary<string, int?> _hosts = new(StringComparer.OrdinalIgnoreCase);

    private GatewayFacts(string? directory) => ConfigurationDirectory = directory;

    public IReadOnlyList<string> KnownHosts => [.. _hosts.Keys.Order(StringComparer.OrdinalIgnoreCase)];

    public string? ConfigurationDirectory { get; }

    public bool TrustsLocalProxy { get; private set; }

    public bool CollectorOnly { get; private set; }

    public bool Knows(string host) =>
        !string.IsNullOrWhiteSpace(host) && _hosts.ContainsKey(host.Trim());

    public int? DestinationPort(string host) =>
        string.IsNullOrWhiteSpace(host) ? null : _hosts.GetValueOrDefault(host.Trim());

    /// <summary>Reads the installed gateway's configuration, or an empty set when there is none.</summary>
    public static GatewayFacts Read() => ReadFrom(InstallationReport.Gather().InstallDirectory);

    internal static GatewayFacts ReadFrom(string? directory)
    {
        var facts = new GatewayFacts(directory);
        if (directory is not null)
        {
            // In the order the gateway reads them, so that the operator's file has the last word.
            facts.Add(Path.Combine(directory, "appsettings.json"));
            facts.Add(Path.Combine(directory, Install.Installer.OverlayFileName));
        }

        return facts;
    }

    /// <summary>Exposed for tests, which state the configuration rather than writing files.</summary>
    internal static GatewayFacts ForHosts(
        IEnumerable<string> hosts,
        string? directory = @"C:\Tools\WPShield",
        int destinationPort = 8081,
        bool trustsLocalProxy = true,
        bool collectorOnly = false)
    {
        var facts = new GatewayFacts(directory) { TrustsLocalProxy = trustsLocalProxy, CollectorOnly = collectorOnly };
        foreach (var host in hosts)
        {
            facts._hosts[host] = destinationPort;
        }

        return facts;
    }

    /// <summary>
    /// Adds what one settings file says. Anything unreadable or misshapen contributes nothing rather than throwing: a
    /// configuration this cannot parse must make the guard refuse, never make the command crash.
    /// </summary>
    private void Add(string path)
    {
        if (!File.Exists(path))
        {
            return;
        }

        try
        {
            using var document = JsonDocument.Parse(
                File.ReadAllText(path),
                new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });

            var root = document.RootElement;

            if (Child(Child(root, "Gateway"), "TrustedProxies") is { ValueKind: JsonValueKind.Array } trusted)
            {
                TrustsLocalProxy |= Strings(trusted).Contains(LocalProxy, StringComparer.Ordinal);
            }

            if (Child(Child(root, "Evidence"), "CollectorOnly") is { ValueKind: JsonValueKind.True or JsonValueKind.False } only)
            {
                CollectorOnly = only.GetBoolean();
            }

            if (Child(root, "Sites") is not { ValueKind: JsonValueKind.Array } sites)
            {
                return;
            }

            foreach (var site in sites.EnumerateArray())
            {
                if (Child(site, "Hosts") is not { ValueKind: JsonValueKind.Array } hosts)
                {
                    continue;
                }

                var port = Child(site, "Destination") is { ValueKind: JsonValueKind.String } destination &&
                           Uri.TryCreate(destination.GetString(), UriKind.Absolute, out var uri) && uri.Host == LocalProxy
                    ? uri.Port
                    : (int?)null;

                foreach (var host in Strings(hosts))
                {
                    _hosts[host] = port;
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
            // Contributes nothing. An unreadable configuration leaves the host unknown, and unknown is
            // the answer that refuses.
        }
    }

    private static JsonElement? Child(JsonElement? parent, string name) =>
        parent is { ValueKind: JsonValueKind.Object } element && element.TryGetProperty(name, out var child) ? child : null;

    private static IEnumerable<string> Strings(JsonElement array) =>
        array.EnumerateArray()
            .Where(item => item.ValueKind == JsonValueKind.String)
            .Select(item => item.GetString()!.Trim())
            .Where(value => value.Length > 0);
}
