using System.Globalization;
using System.Net;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using WPShield.Cli.Host;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;
using WPShield.Evidence.Proposals;
using WPShield.SecurityMonitor;

namespace WPShield.Cli;

/// <summary>
/// <c>wpshield proposals</c> (ADR 0014): what WPShield proposes the operator block, from the engine's decisions over
/// days. Reads only. It prints commands for a person to run; it never runs one, and nothing in this file can.
/// </summary>
internal static class ProposalsCommand
{
    public const string Help = """
        wpshield proposals - what WPShield proposes you block (ADR 0014), from the evidence store. Reads only:
        WPShield prints the commands, and you run them yourself. It never changes the firewall.

        Usage: wpshield proposals [--commands powershell|netsh] [--ports <list>] [--export cidr|csv]
                                  [--store PATH] [--json]

          --commands <s>  The block command for each proposal, with its undo, for PowerShell or netsh.
          --ports <list>  With --commands: limit each rule to these local TCP ports, for example 3389.
                          Without it, a rule blocks all inbound traffic from the target.
          --export <f>    Only the proposed targets, for a provider's network firewall: one CIDR per line
                          (cidr), or with their counts (csv).
          --store <path>  The evidence store.
                          Default: %ProgramData%\WPShield\evidence\wpshield-evidence.db
          --json          One JSON document on stdout. Errors go to stderr.

        States:
          proposed    the engine decided against it and it attacked on proposals.return_days distinct days,
                      active or not; or it was observed for proposals.observe_days and is still active.
                      Run its command if you agree
          candidate   the engine would block it; observed until it has persisted long enough
          quiet       no decision within proposals.still_active_hours
          blocked     one of your rules (group WPShield, or a name starting with WPShield) covers it
          refused     never proposed: it could lock you out (your allow-list, this host, a private range,
                      a Remote Desktop session), or a fact needed to check could not be read

        Proposals are built over the decision engine's would-block decisions. They are never decisions,
        never reach the engine, and nothing is blocked unless you run a command.

        Exit codes:
          0   answered
          1   an argument was wrong, or the store could not be opened (not elevated, access denied)
          2   the store cannot be read by this build
          3   there is no evidence store
        """;

    private static readonly string[] Known = ["--commands", "--ports", "--export", "--store", "--json"];

    public static int Run(CliOptions arguments, TextWriter output, TextWriter error) =>
        Run(arguments, output, error, EvidenceStore.DefaultPath, EvidenceAccess.IsElevated, () => DateTimeOffset.UtcNow,
            HostProbes.Protection, ReadFirewall);

    internal static int Run(CliOptions arguments, TextWriter output, TextWriter error, string defaultStore, Func<bool> elevated,
        Func<DateTimeOffset> now, Func<AddressProtection> protection, Func<(IReadOnlyList<FirewallRule>? Rules, string? Problem)> firewall)
    {
        ArgumentNullException.ThrowIfNull(arguments);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);

        arguments.RejectUnknown(Known);
        arguments.RejectRepeated();
        if (arguments.Get("--json") is not null) throw new CliArgumentException("--json takes no value.");
        var shell = arguments.Has("--commands") ? Shell(arguments.Get("--commands")) : (CommandShell?)null;
        var export = arguments.Has("--export") ? Export(arguments.Get("--export")) : null;
        if (shell is not null && export is not null) throw new CliArgumentException("--commands and --export are separate outputs; use one.");
        if ((shell is not null || export is not null) && arguments.Has("--json"))
            throw new CliArgumentException("--json cannot be combined with --commands or --export.");
        if (arguments.Has("--ports") && shell is null) throw new CliArgumentException("--ports goes with --commands.");
        var ports = arguments.Has("--ports") ? Ports(arguments.Get("--ports")) : [];
        var path = AttacksCommand.StorePath(arguments, defaultStore);

        EvidenceStore store;
        try
        {
            store = EvidenceAccess.OpenReadOnly(path, elevated());
        }
        catch (EvidenceAccessException ex)
        {
            error.WriteLine("ERROR: " + ex.Message);
            return ex.ExitCode;
        }

        using (store)
        {
            try
            {
                var settings = new EvidenceSettings(store);
                var options = ProposalSettings.Read(settings);
                var ruleNames = OperatorRuleSettings.Read(settings);
                var pass = protection().Begin(DefenseOptions.Read(settings));
                var (rules, firewallProblem) = firewall();
                var at = now();
                var set = new ProposalQueries(store).Build(at, options,
                    network => pass.Check(network) is { Verdict: not ProtectionVerdict.Decide } refused ? refused.Reason ?? "protected" : null,
                    network => rules is null ? null : OperatorBlocks.Covering(rules, network, ruleNames));

                if (export is not null) return Export(output, error, set, export);
                if (shell is { } chosen) return Commands(output, set, at, chosen, ports, firewallProblem);
                if (arguments.Has("--json"))
                {
                    output.WriteLine(JsonSerializer.Serialize(new Document(path, set, firewallProblem)));
                    return 0;
                }
                return Text(output, path, set, firewallProblem);
            }
            catch (Exception ex) when (ex is SqliteException or InvalidOperationException or InvalidCastException or FormatException)
            {
                error.WriteLine("ERROR: the evidence store could not be read: " + NetworkMonitorCommand.ConsoleLabel(ex.Message));
                return 2;
            }
        }
    }

    private sealed record Document(string Store, ProposalSet Proposals, string? FirewallProblem);

    private static (IReadOnlyList<FirewallRule>? Rules, string? Problem) ReadFirewall()
    {
        var (policy, problem) = HostPortsReader.ReadPolicy(CancellationToken.None);
        return (policy?.Rules, problem);
    }

    private static int Text(TextWriter output, string path, ProposalSet set, string? firewallProblem)
    {
        var o = set.Options;
        output.WriteLine("WPShield proposals (ADR 0014) - from the evidence store. Nothing on this server is changed, and WPShield");
        output.WriteLine("never runs a command: it proposes, you block.");
        output.WriteLine($"Evidence store   {NetworkMonitorCommand.ConsoleLabel(path)} (read-only)    now {Minute(set.Now)} UTC");
        output.WriteLine(Invariant($"Lookback {o.LookbackDays} d · observe {o.ObserveDays} d · still active {o.StillActiveHours} h · network roll-up {o.NetworkRollup} · returner {o.ReturnDays} days with attempts · review {o.ReviewDays} d"));
        output.WriteLine();
        output.WriteLine("  " + string.Join(" · ", ProposalStates.Order.Select(state => $"{state} {set.InState(state).Count()}")) +
            $"      failed logons in the lookback: {Number(set.Attempts)} (whole hours)");
        if (firewallProblem is not null)
            output.WriteLine($"  The firewall rules could not be read ({NetworkMonitorCommand.ConsoleLabel(firewallProblem)}): 'blocked' cannot be shown.");
        var gaps = set.Coverage.Count(c => c.Status != "collected");
        if (gaps > 0) output.WriteLine($"  The collector did not record all of the lookback ({gaps} gap(s)): 'quiet' may mean unrecorded.");
        if (set.Truncated) output.WriteLine("  A bound stopped a scan: the list may be missing targets.");

        Section(output, set, ProposalStates.Proposed, "PROPOSED (came back on several days, or persisted and still active)", t => Members(t));
        Section(output, set, ProposalStates.Candidate, "CANDIDATES (observing)",
            t => Invariant($"proposed from {Minute(t.FirstDecision.AddDays(o.ObserveDays))} UTC if still active, or as soon as it attacks on {o.ReturnDays} days"));
        Section(output, set, ProposalStates.Quiet, "QUIET (no decision lately)", _ => null);
        Section(output, set, ProposalStates.Blocked, "BLOCKED BY YOUR RULES", t => t.Reason);
        Section(output, set, ProposalStates.Refused, "REFUSED (never proposed)", t => t.Reason);

        output.WriteLine();
        output.WriteLine(set.InState(ProposalStates.Proposed).Any()
            ? "Next: wpshield proposals --commands powershell    prints each block and its undo, to run yourself."
            : "Nothing is proposed.");
        return 0;
    }

    private static void Section(TextWriter output, ProposalSet set, string state, string title, Func<ProposalTarget, string?> note)
    {
        var targets = set.InState(state).ToArray();
        if (targets.Length == 0) return;
        output.WriteLine();
        output.WriteLine(title);
        output.WriteLine("  TARGET                         ATTEMPTS   SHARE  ATTACK DAYS  DECISION DAYS  FIRST DECISION (UTC)  LAST DECISION (UTC)   RULES");
        foreach (var target in targets.Take(200))
        {
            output.WriteLine(Invariant($"  {target.Target,-30} {Number(target.Attempts),9} {Percent(target.Share),7} {target.AttackDays,12} {target.DecisionDays,14}  ") +
                $"{Minute(target.FirstDecision),-20}  {Minute(target.LastDecision),-20}  {string.Join(", ", target.Rules)}");
            if (note(target) is { Length: > 0 } text) output.WriteLine("     " + NetworkMonitorCommand.ConsoleLabel(text));
        }
        if (targets.Length > 200) output.WriteLine(Invariant($"  and {targets.Length - 200} more (--json lists them all)"));
    }

    private static string? Members(ProposalTarget target) =>
        target.Members.Count == 0 ? target.Reason
            : $"{target.Reason}: {string.Join(", ", target.Members.Take(20))}{(target.Members.Count > 20 ? ", ..." : "")}";

    private static int Commands(TextWriter output, ProposalSet set, DateTimeOffset now, CommandShell shell, IReadOnlyList<int> ports,
        string? firewallProblem)
    {
        var proposed = set.InState(ProposalStates.Proposed).Take(set.Options.MaxCommands).ToArray();
        var comment = shell == CommandShell.PowerShell ? "#" : "REM";
        output.WriteLine($"{comment} WPShield proposals (ADR 0014). Run these yourself, in an elevated {(shell == CommandShell.PowerShell ? "PowerShell" : "command prompt")}.");
        output.WriteLine($"{comment} WPShield never runs them. Each rule joins the group or name prefix WPShield, carries a review date,");
        output.WriteLine($"{comment} and has its undo below it. Read each target before you run its command.");
        if (firewallProblem is not null)
            output.WriteLine($"{comment} The firewall rules could not be read: a target may already be blocked by a rule of yours.");
        if (proposed.Length == 0)
        {
            output.WriteLine($"{comment} Nothing is proposed.");
            return 0;
        }
        foreach (var target in proposed)
        {
            var command = ProposalCommands.For(target, now, set.Options.ReviewDays, shell, ports);
            output.WriteLine();
            output.WriteLine(Invariant($"{comment} {command.Target}: {Number(target.Attempts)} attempts ({Percent(target.Share)}), ") +
                $"{target.FirstDecision.UtcDateTime:yyyy-MM-dd}..{target.LastDecision.UtcDateTime:yyyy-MM-dd}");
            output.WriteLine(command.Command);
            output.WriteLine($"{comment} Undo:");
            output.WriteLine($"{comment}   {command.Undo}");
        }
        var more = set.InState(ProposalStates.Proposed).Count() - proposed.Length;
        if (more > 0)
            output.WriteLine(Invariant($"{Environment.NewLine}{comment} {more} more proposed beyond proposals.max_commands ({set.Options.MaxCommands})."));
        return 0;
    }

    private static int Export(TextWriter output, TextWriter error, ProposalSet set, string format)
    {
        var proposed = set.InState(ProposalStates.Proposed).Take(set.Options.MaxCommands).ToArray();
        error.WriteLine(Invariant($"WPShield proposals: {proposed.Length} proposed target(s), ranked by share of attempts. ") +
            "Nothing was changed; this list is for you to review and paste.");
        if (format == "csv") output.WriteLine("cidr,attempts,share,first_decision_utc,last_decision_utc,rules");
        foreach (var target in proposed)
            output.WriteLine(format == "csv"
                ? Invariant($"{ProposalCommands.Cidr(target)},{target.Attempts},{target.Share:0.####},") +
                  $"{target.FirstDecision.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ},{target.LastDecision.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}," +
                  string.Join(" ", target.Rules)
                : ProposalCommands.Cidr(target));
        return 0;
    }

    private static CommandShell Shell(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        "powershell" => CommandShell.PowerShell,
        "netsh" => CommandShell.Netsh,
        _ => throw new CliArgumentException("--commands takes powershell or netsh.")
    };

    private static string Export(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        "cidr" => "cidr",
        "csv" => "csv",
        _ => throw new CliArgumentException("--export takes cidr or csv.")
    };

    private static int[] Ports(string? value)
    {
        var parts = (value ?? "").Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length is 0 or > ProposalCommands.MaxPorts)
            throw new CliArgumentException($"--ports takes 1 to {ProposalCommands.MaxPorts} TCP ports, for example 3389 or 3389,445.");
        var ports = new int[parts.Length];
        for (var i = 0; i < parts.Length; i++)
            if (!int.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out ports[i]) || ports[i] is < 1 or > 65535)
                throw new CliArgumentException("--ports takes TCP ports from 1 to 65535, separated by commas.");
        return ports;
    }

    private static string Percent(double share) => (share * 100).ToString("0.0", CultureInfo.InvariantCulture) + "%";

    private static string Minute(DateTimeOffset time) => AttacksCommand.Minute(time);

    private static string Number(long value) => AttacksCommand.Number(value);

    private static string Invariant(FormattableString text) => text.ToString(CultureInfo.InvariantCulture);
}
