using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json.Serialization;

namespace WPShield.Cli;

internal static class LocalListenerInventory
{
    internal const int MaxEndpoints = 4096;

    internal sealed record Endpoint(string Address, int Port, string Family, string Binding)
    {
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public ListenerOwner? Owner { get; init; }
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public IReadOnlyList<string>? PortHints { get; init; }
    }
    internal sealed record Table(string Protocol, DateTimeOffset ObservedAtUtc, string Status, string? Reason,
        IReadOnlyList<Endpoint> Endpoints)
    {
        [JsonIgnore]
        internal bool OwnerReadFailed { get; init; }
    }

    internal static IPEndPoint[] ReadTcp() => IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners();
    internal static IPEndPoint[] ReadUdp() => IPGlobalProperties.GetIPGlobalProperties().GetActiveUdpListeners();

    internal static IReadOnlyList<Table> ReadTables(Func<IPEndPoint[]> readTcp, Func<IPEndPoint[]> readUdp,
        string? protocol, IReadOnlySet<int> ports, IPAddress? address,
        Func<string, AddressFamily, IReadOnlySet<IPEndPoint>, ListenerOwners.Sample>? lookup, bool includeHints)
    {
        var tables = new List<Table>(2);
        if (protocol is null or "TCP") tables.Add(Read("TCP", readTcp, ports, address, lookup, includeHints));
        if (protocol is null or "UDP") tables.Add(Read("UDP", readUdp, ports, address, lookup, includeHints));
        return tables;
    }

    private static Table Read(string protocol, Func<IPEndPoint[]> read, IReadOnlySet<int> ports, IPAddress? address,
        Func<string, AddressFamily, IReadOnlySet<IPEndPoint>, ListenerOwners.Sample>? lookup, bool includeHints)
    {
        var observed = DateTimeOffset.UtcNow;
        IPEndPoint[] sockets;
        try
        {
            sockets = read();
        }
        catch (Exception ex) when (ex is NetworkInformationException or UnauthorizedAccessException
            or System.Security.SecurityException or PlatformNotSupportedException)
        {
            var denied = ex is UnauthorizedAccessException or System.Security.SecurityException or NetworkInformationException { ErrorCode: 5 };
            return new(protocol, observed, "unavailable", denied ? "access-denied" : "query-failed", []);
        }

        var endpoints = sockets.Where(e => (ports.Count == 0 || ports.Contains(e.Port)) &&
            (address is null || address.Equals(e.Address)))
            .Distinct().Take(MaxEndpoints + 1).ToArray();
        var retained = endpoints.Take(MaxEndpoints);
        var samples = lookup is null ? null : retained.GroupBy(e => e.AddressFamily)
            .ToDictionary(g => g.Key, g => lookup(protocol, g.Key, g.ToHashSet()));
        var rows = retained.OrderBy(e => e.Port).ThenBy(e => e.AddressFamily)
            .ThenBy(e => NumericAddress(e.Address))
            .ThenBy(e => e.AddressFamily == AddressFamily.InterNetworkV6 ? e.Address.ScopeId : 0)
            .Select(e => new Endpoint(e.Address.ToString(), e.Port,
                e.AddressFamily == AddressFamily.InterNetwork ? "IPv4" : "IPv6", Binding(e.Address))
            {
                Owner = samples?[e.AddressFamily].For(e),
                PortHints = includeHints ? PortHintCatalog.Lookup(protocol, e.Port) : null
            }).ToArray();
        var limited = endpoints.Length > MaxEndpoints;
        return new(protocol, observed, limited ? "limited" : "read", limited ? "row-limit" : null, rows)
        { OwnerReadFailed = samples?.Values.Any(s => s.Error is not null) == true };
    }

    private static UInt128 NumericAddress(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[16];
        address.TryWriteBytes(bytes, out var length);
        return length == 4 ? BinaryPrimitives.ReadUInt32BigEndian(bytes) : BinaryPrimitives.ReadUInt128BigEndian(bytes);
    }

    private static string Binding(IPAddress address)
    {
        if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any)) return "wildcard";
        return IPAddress.IsLoopback(address) ? "loopback" : "specific";
    }
}
