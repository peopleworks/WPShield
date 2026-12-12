using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using WPShield.Evidence.Proposals;

namespace WPShield.Evidence;

/// <summary>
/// The addresses one entry of a firewall rule covers, as numbers. A view asks about hundreds of addresses, and an operator
/// under attack has thousands of rules, so a comparison must cost nothing.
/// </summary>
internal readonly record struct BlockRange(bool V6, UInt128 First, UInt128 Last)
{
    /// <summary>Whether it is one address.</summary>
    internal bool Single => First == Last;

    /// <summary>Whether it covers every address of <paramref name="other"/>.</summary>
    internal bool Contains(BlockRange other) => V6 == other.V6 && First <= other.First && other.Last <= Last;

    /// <summary>Whether it covers some address of <paramref name="other"/>.</summary>
    internal bool Overlaps(BlockRange other) => V6 == other.V6 && First <= other.Last && other.First <= Last;

    internal static BlockRange Of(IPNetwork network) => Of(network.BaseAddress, OperatorBlocks.Last(network));

    /// <summary>The entries WPShield can check. One it cannot check gives no range, so it never counts as covering anything.</summary>
    internal static BlockRange[] Of(IEnumerable<string> entries) =>
        [.. OperatorBlocks.Ranges(entries).Select(range => Of(range.First, range.Last))];

    private static BlockRange Of(IPAddress first, IPAddress last) =>
        new(first.AddressFamily == AddressFamily.InterNetworkV6, Number(first), Number(last));

    private static UInt128 Number(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[16];
        bytes.Clear();
        address.TryWriteBytes(address.AddressFamily == AddressFamily.InterNetworkV6 ? bytes : bytes[12..], out _);
        return BinaryPrimitives.ReadUInt128BigEndian(bytes);
    }
}
