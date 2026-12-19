using System.Net;
using System.Runtime.InteropServices;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;
using WPShield.Evidence.Proposals;

namespace WPShield.Desktop.Tests;

/// <summary>
/// A Windows Firewall in memory. No test on a developer's computer or a server ever changes the real one: these tests run
/// against this, and the one that writes for real asks for <see cref="WindowsFirewallWriteFactAttribute"/>.
/// </summary>
internal sealed class FakeFirewall : IFirewallRules
{
    internal const int Public = 4;
    internal List<FirewallRule> Rules { get; } = [];
    internal List<string> Writes { get; } = [];
    internal string? Problem { get; set; }
    internal int Disabled { get; set; }

    /// <summary>Runs before each read with the number of reads so far, to change the world between two of them.</summary>
    internal Action<int>? OnRead { get; set; }

    /// <summary>What Windows keeps of a rule asked for, when it is not the rule itself.</summary>
    internal Func<FirewallRule, FirewallRule?> Keep { get; set; } = rule => rule;

    internal bool AddDenied { get; set; }

    /// <summary>What Windows keeps of each web rule added, in order; the last one answers for the rest.</summary>
    internal List<Func<FirewallRule, FirewallRule?>> KeepWeb { get; } = [];

    internal bool WebRefused { get; set; }
    private int webAdds;
    internal bool RemoveDenied { get; set; }

    private int reads;

    public (FirewallPolicy? Policy, string? Problem) Read()
    {
        OnRead?.Invoke(++reads);
        return Problem is null ? (new FirewallPolicy(Public, Disabled, 0, [.. Rules]), null) : (null, Problem);
    }

    public void Add(BlockRule rule)
    {
        Writes.Add("add " + rule.Name);
        if (AddDenied) throw new UnauthorizedAccessException();
        // Windows writes an address back with its mask.
        var remote = rule.RemoteAddress.Contains('/', StringComparison.Ordinal) ? rule.RemoteAddress : rule.RemoteAddress + "/255.255.255.255";
        if (Keep(Blocking(rule.Name, remote) with { Description = rule.Description }) is { } kept) Rules.Add(kept);
    }

    public Action PrepareWeb(WebRule rule)
    {
        Writes.Add($"prepare web {(rule.Enabled ? "on" : "off")} {string.Join(",", rule.Addresses)}");
        if (WebRefused) throw new InvalidOperationException();
        // Windows writes an IPv4 address back with its mask, and an IPv6 one as a range of itself.
        var remote = string.Join(",", WebBlockRule.Writable(rule.Addresses)
            .Select(address => address.Contains(':', StringComparison.Ordinal) ? address + "-" + address : address + "/255.255.255.255"));
        return () =>
        {
            Writes.Add("add web");
            if (AddDenied) throw new UnauthorizedAccessException();
            var written = new FirewallRule(rule.Enabled, true, false, 6, "80,443", remote, int.MaxValue, null, WebBlockRule.Name,
                Group: ProposalCommands.Group, Description: rule.Description);
            var keep = KeepWeb.Count == 0 ? static kept => kept : KeepWeb[Math.Min(webAdds, KeepWeb.Count - 1)];
            webAdds++;
            if (keep(written) is { } kept) Rules.Add(kept);
        };
    }

    public void Remove(string name)
    {
        Writes.Add("remove " + name);
        if (RemoveDenied) throw new COMException("denied", unchecked((int)0x80070005));
        var index = Rules.FindIndex(rule => string.Equals(rule.Name, name, StringComparison.OrdinalIgnoreCase));
        if (index >= 0) Rules.RemoveAt(index);
    }

    internal static FirewallRule Blocking(string name, string remote) =>
        new(true, true, false, 256, "*", remote, int.MaxValue, null, name, Group: ProposalCommands.Group);

    internal static readonly DateTimeOffset Now = new(2026, 12, 12, 14, 0, 0, TimeSpan.Zero);

    internal static readonly IPAddress Host = IPAddress.Parse("192.0.2.10");

    /// <summary>A blocker over this firewall, with nobody connected unless told otherwise.</summary>
    internal FirewallBlocker Blocker(Func<RemoteDesktopSnapshot>? connections = null, RemoteDesktopLogons? logons = null,
        Func<BlockSettings>? settings = null, bool elevated = true, string? turn = null)
    {
        var recorded = logons ?? RemoteDesktopLogons.Of([], []);
        return new(this, () => new AddressProtection(() => [Host], connections ?? (() => RemoteDesktopSnapshot.Of([])), () => recorded), () => recorded,
            settings ?? (() => new(DefenseOptions.Default, [], 90)), () => elevated, Clock, turn)
        { TurnWait = TimeSpan.FromMilliseconds(50) };
    }

    /// <summary>The clock the window must share, so a reading taken "now" is current whatever day the tests run.</summary>
    internal static readonly TimeProvider Clock = new FixedClock();

    private sealed class FixedClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Now;
    }
}
