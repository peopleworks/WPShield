using WPShield.Evidence;
using WPShield.Evidence.Decisions;

namespace WPShield.Desktop.Demo;

/// <summary>The demo's firewall: the synthetic rules, read only. The tool never writes to the firewall of the computer it runs on.</summary>
internal sealed class DemoFirewall : IFirewallRules
{
    public (FirewallPolicy? Policy, string? Problem) Read() => (new FirewallPolicy(1, 0, 0, DemoData.FirewallRules), null);

    public void Add(BlockRule rule) => throw new NotSupportedException();

    public Action PrepareWeb(WebRule rule) => throw new NotSupportedException();

    public void Remove(string name) => throw new NotSupportedException();

    internal static FirewallBlocker Blocker(TimeProvider clock) => new(new DemoFirewall(), DemoData.Protection,
        () => RemoteDesktopLogons.Of([], []), () => new BlockSettings(DefenseOptions.Default, [], 90), () => true, clock);
}
