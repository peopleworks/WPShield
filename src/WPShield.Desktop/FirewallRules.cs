using System.Globalization;
using System.Reflection;
using System.Runtime.ExceptionServices;
using WPShield.Cli.Host;
using WPShield.Evidence;
using WPShield.Evidence.Proposals;

namespace WPShield.Desktop;

/// <summary>One block rule to create: always inbound, always block, every protocol, port and profile, in group <c>WPShield</c>.</summary>
/// <param name="RemoteAddress">One address or network in canonical form. Never empty: an empty one would block every address.</param>
internal sealed record BlockRule(string Name, string RemoteAddress, string Description);

/// <summary>The Windows Firewall rules as the block action uses them: read all, add one block, remove one by name.</summary>
internal interface IFirewallRules
{
    /// <summary>The policy with every rule, inbound and outbound, or why it could not be read.</summary>
    (FirewallPolicy? Policy, string? Problem) Read();

    void Add(BlockRule rule);

    /// <summary>Removes the rule with this name. Windows matches by name alone, so the caller first makes sure there is exactly one.</summary>
    void Remove(string name);
}

/// <summary>
/// The only code in WPShield that changes the Windows Firewall (ADR 0015). It adds one inbound block rule and removes one
/// rule by name; it never edits a rule, never allows, and never touches a profile or a default action.
/// </summary>
/// <remarks>
/// <para>
/// It is internal to the desktop, which nothing references: the service, the CLI, the MCP server and the analyst cannot
/// reach it, and a test checks that no other source names it. <see cref="FirewallBlocker"/> is its only caller, after an
/// operator confirmed the target in <see cref="BlockWindow"/>.
/// </para>
/// <para>
/// <b>The address is set and read back before the rule is added.</b> A block rule with no remote address blocks every
/// address, Remote Desktop included, from the instant it is added; so the rule object must say it holds exactly the
/// target while it is still only an object.
/// </para>
/// </remarks>
internal sealed class WindowsFirewallRules : IFirewallRules
{
    private const int Inbound = 1;
    private const int Block = 0;
    private const int AnyProtocol = 256;
    private const int AllProfiles = int.MaxValue;

    public (FirewallPolicy? Policy, string? Problem) Read() => HostPortsReader.ReadPolicy(CancellationToken.None, outbound: true);

    public void Add(BlockRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var created = Create(rule);
        Call(Rules(), "Add", created);
    }

    public void Remove(string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        Call(Rules(), "Remove", name);
    }

    /// <summary>The rule as an object outside the policy: Windows has checked every value, and nothing is in force yet.</summary>
    internal static object Create(BlockRule rule)
    {
        if (!Evidence.Decisions.AddressRanges.TryParseCanonical(rule.RemoteAddress, out var target))
            throw new ArgumentException("A block rule is only ever made for one canonical address or network.", nameof(rule));
        var created = ComLateBound.Create("HNetCfg.FwRule") ?? throw new InvalidOperationException("The Windows Firewall is not available.");
        Set(created, "Name", rule.Name);
        Set(created, "Description", rule.Description);
        Set(created, "Grouping", ProposalCommands.Group);
        Set(created, "Direction", Inbound);
        Set(created, "Action", Block);
        Set(created, "Protocol", AnyProtocol);
        Set(created, "Profiles", AllProfiles);
        Set(created, "RemoteAddresses", AddressText(target));
        Set(created, "Enabled", true);
        var written = ComLateBound.GetString(created, "RemoteAddresses");
        if (!OperatorBlocks.IsExactly(written, target))
            throw new InvalidOperationException("Windows did not keep exactly the address asked for, so the rule was not added.");
        return created;
    }

    private static string AddressText(System.Net.IPNetwork target) => Evidence.Decisions.AddressRanges.Text(target);

    private static object Rules()
    {
        var policy = ComLateBound.Create("HNetCfg.FwPolicy2") ?? throw new InvalidOperationException("The Windows Firewall is not available.");
        return ComLateBound.GetObject(policy, "Rules");
    }

    private static void Set(object target, string property, object value) => Invoke(target, property, BindingFlags.SetProperty, value);

    private static void Call(object target, string method, object argument) => Invoke(target, method, BindingFlags.InvokeMethod, argument);

    private static void Invoke(object target, string member, BindingFlags kind, object argument)
    {
        try
        {
            target.GetType().InvokeMember(member, kind, null, target, [argument], CultureInfo.InvariantCulture);
        }
        catch (TargetInvocationException exception) when (exception.InnerException is { } inner)
        {
            ExceptionDispatchInfo.Capture(inner).Throw();
            throw;
        }
    }
}
