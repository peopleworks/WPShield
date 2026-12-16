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
        WPShield prints the commands, and you run them yourself. This command never changes the firewall.

        Usage: wpshield proposals [--commands powershell|netsh] [--ports <list>] [--export cidr|csv]
                                  [--store PATH] [--json]
               wpshield proposals --web [--commands powershell] [--store PATH] [--json]

          --commands <s>  The block command for each proposal, with its undo, for PowerShell or netsh.
          --ports <list>  With --commands: limit each rule to these local TCP ports, for example 3389.
                          Without it, a rule blocks all inbound traffic from the target.
          --export <f>    Only the proposed targets, for a provider's network firewall: one CIDR per line
                          (cidr), or with their counts (csv).
          --store <path>  The evidence store.
                          Default: %ProgramData%\WPShield\evidence\wpshield-evidence.db
          --json          One JSON document on stdout. Errors go to stderr.
          --web           The web block list instead: addresses that sent requests no visitor sends, for one
                          rule of yours, "WPShield web", limited to TCP 80 and 443. With --commands powershell
                          it prints the line that fills that rule, and the lines that turn it on and off.

        States:
          proposed    the engine decided against it and it attacked on proposals.return_days distinct days,
                      active or not; or it was observed for proposals.observe_days and is still active.
                      Run its command if you agree
          candidate   the engine would block it; observed until it has persisted long enough
          quiet       no decision within proposals.still_active_hours
          blocked     one of your rules (group WPShield, or a name starting with WPShield) covers it
          refused     never proposed: it could lock you out (your allow-list, this host, a private range,
                      a Remote Desktop session), or a fact needed to check could not be read

        Web states (--web):
          listed      a rule that refuses a request on its own (score 100) matched at least
                      proposals.web_min_requests distinct requests of its, by site and path, within
                      proposals.web_days: it goes into the rule the next time the list is applied
          watching    such requests, but fewer distinct ones
          refused     never listed: your allow-list, this host, a private range, an address holding a
                      Remote Desktop session, or everything when the session table cannot be read

        A blocked address sends no more requests, so it leaves the list proposals.web_days after it was
        blocked, at the next apply; if it comes back, two distinct requests list it again.

        Proposals are built over the decision engine's would-block decisions. They are never decisions,
        never reach the engine, and this command blocks nobody. The desktop can apply the web list by
        itself once you turn that on there (ADR 0016).

        Exit codes:
          0   answered
          1   an argument was wrong, or the store could not be opened (not elevated, access denied)
          2   the store cannot be read by this build
          3   there is no evidence store
        """;

    private static readonly string[] Known = ["--commands", "--ports", "--export", "--store", "--json", "--web"];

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
        if (arguments.Get("--web") is not null) throw new CliArgumentException("--web takes no value.");
        var web = arguments.Has("--web");
        if (web && (arguments.Has("--ports") || arguments.Has("--export")))
            throw new CliArgumentException("--web is one rule limited to TCP 80 and 443: it takes neither --ports nor --export.");
        var shell = arguments.Has("--commands") ? Shell(arguments.Get("--commands")) : (CommandShell?)null;
        if (web && shell == CommandShell.Netsh)
            throw new CliArgumentException("--web prints PowerShell only: netsh cannot refill a rule without deleting it, which would lose its switch.");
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
                string? Refuse(IPNetwork network) =>
                    pass.Check(network) is { Verdict: not ProtectionVerdict.Decide } refused ? refused.Reason ?? "protected" : null;
                if (web) return Web(output, arguments, path, ReadWeb(store, at, protection(), (rules, firewallProblem)), shell);
                // The web rule covers TCP 80 and 443 only: it is never the block of an address that tries logons.
                var covering = rules is null ? null : OperatorBlocks.Covering(rules.Where(rule => !WebBlockRule.Is(rule)), ruleNames);
                var set = new ProposalQueries(store).Build(at, options, Refuse,
                    network => covering?.Invoke(network));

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

    private sealed record WebDocument(string Store, string Rule, IReadOnlyList<int> Ports, WebBlockRuleState? RuleState, WebBlockSet List,
        string? FirewallProblem, bool Automatic);

    /// <summary>The web block list, the web rule as the firewall holds it, and why the rules could not be read, if they could not.</summary>
    /// <param name="Automatic">
    /// Whether the operator turned the automatic refresh on (<c>proposals.web_auto</c>). Not whether it works: only the open
    /// desktop knows that.
    /// </param>
    internal sealed record WebBlockView(WebBlockSet List, WebBlockRuleState? Rule, string? FirewallProblem, bool Automatic = false)
    {
        /// <summary>
        /// A fact the checks need - this host's addresses, the open Remote Desktop sessions - could not be read, so every address
        /// was refused. The list is empty then because nobody could look, not because nobody attacks.
        /// </summary>
        internal bool Unchecked { get; init; }
    }

    /// <summary>
    /// The web block list (ADR 0014, amendment 8) as <c>wpshield proposals --web</c> and the desktop's Web view read it: from
    /// the store, refused with the same protection as every proposal, and marked with what the operator's web rule holds.
    /// </summary>
    internal static WebBlockView ReadWeb(EvidenceStore store, DateTimeOffset now, AddressProtection protection,
        (IReadOnlyList<FirewallRule>? Rules, string? Problem) firewall)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(protection);
        var settings = new EvidenceSettings(store);
        var pass = protection.Begin(DefenseOptions.Read(settings));
        var rules = firewall.Rules;
        var blind = false;
        string? Refuse(IPNetwork network)
        {
            var verdict = pass.Check(network);
            blind |= verdict.Verdict == ProtectionVerdict.Refused;
            return verdict.Verdict == ProtectionVerdict.Decide ? null : verdict.Reason ?? "protected";
        }
        var set = new WebBlockQueries(store).Build(now, ProposalSettings.ReadWeb(settings), Refuse, address => WebBlockRule.Holds(rules, address));
        return new(set, WebBlockRule.Read(rules), rules is null ? firewall.Problem ?? "firewall-unreadable" : null,
            ProposalSettings.ReadWebAuto(settings))
        { Unchecked = blind };
    }

    /// <summary>The live firewall read <c>wpshield proposals</c> uses: every rule, or the reason none could be read.</summary>
    internal static (IReadOnlyList<FirewallRule>? Rules, string? Problem) ReadFirewallRules() => ReadFirewall();

    private static int Web(TextWriter output, CliOptions arguments, string path, WebBlockView view, CommandShell? shell)
    {
        if (shell is not null)
        {
            WriteWebScript(output, view, saved: false);
            return 0;
        }
        if (arguments.Has("--json"))
        {
            output.WriteLine(JsonSerializer.Serialize(new WebDocument(path, WebBlockRule.Name, WebBlockRule.Ports, view.Rule, view.List,
                view.FirewallProblem, view.Automatic)));
            return 0;
        }
        return WebText(output, path, view);
    }

    private static string RuleLine(WebBlockRuleState? rule, string? firewallProblem) => rule switch
    {
        null => $"could not be read ({NetworkMonitorCommand.ConsoleLabel(firewallProblem ?? "unknown")}): whether it is on is not known",
        { Exists: false } => "not created yet: applying the list creates it, switched on",
        { EveryAddress: true } =>
            "ON and blocking EVERY address - every site on this host is unreachable on TCP 80 and 443. Switch it off now, " +
            $"then apply the list: Disable-NetFirewallRule -DisplayName '{WebBlockRule.Name}'",
        _ => Invariant($"{(rule.Enabled ? "ON" : "OFF")}, {rule.Addresses} address(es)") +
             (rule.Rules > 1 ? Invariant($", {rule.Rules} rules carry the name and every one is changed together") : "") +
             (rule.Shaped ? "" : "; it is no longer a TCP 80 and 443 block - applying the list restores that")
    };

    private static int WebText(TextWriter output, string path, WebBlockView view)
    {
        var (set, rule, firewallProblem) = (view.List, view.Rule, view.FirewallProblem);
        var o = set.Options;
        output.WriteLine("WPShield web block list (ADR 0014, amendment 8) - from the evidence store. This command changes nothing on");
        output.WriteLine("this server: it lists, and the list reaches the firewall when it is applied.");
        output.WriteLine($"Evidence store   {NetworkMonitorCommand.ConsoleLabel(path)} (read-only)    now {Minute(set.Now)} UTC");
        output.WriteLine(Invariant($"Last {o.Days} d · at least {o.MinRequests} distinct requests (site and path) that a rule refuses on its own (score 100)"));
        output.WriteLine($"Your rule        '{WebBlockRule.Name}', TCP {string.Join(", ", WebBlockRule.Ports)} only: {RuleLine(rule, firewallProblem)}");
        output.WriteLine("Automatic        " + (view.Automatic
            ? Invariant($"on: the desktop applies the list every {WebBlockRule.RefreshEvery.TotalMinutes} minutes while it is open as administrator, and a scheduled task does while it is closed, if you created one (the command center shows the open program's last check; Task Scheduler the task's)")
            : "off: you apply the list. The desktop can do it for you: Attacks, Web block list, Apply now"));
        output.WriteLine();
        var listed = set.InState(WebBlockStates.Listed).ToArray();
        var fresh = listed.Count(entry => !entry.InRule);
        output.WriteLine(Invariant($"  listed {listed.Length} (new {fresh}, already in your rule {listed.Length - fresh}) · ") +
            Invariant($"watching {set.InState(WebBlockStates.Watching).Count()} · refused {set.InState(WebBlockStates.Refused).Count()}"));
        var gaps = set.Coverage.Count(c => c.Status != "collected");
        if (gaps > 0)
            output.WriteLine($"  The web sensor did not record all of the window ({gaps} gap(s)): an address that attacked only then is missing.");
        if (set.Truncated) output.WriteLine("  A bound stopped the scan: the list may be missing addresses.");
        if (set.ProxiedSites > 0)
            output.WriteLine($"  {set.ProxiedSites:N0} {(set.ProxiedSites == 1 ? "site behind a proxy (http.proxied_sites) never counts" : "sites behind a proxy (http.proxied_sites) never count")}, earlier requests included.");
        if (listed.Length > WebBlockRule.MaxAddresses)
            output.WriteLine(Invariant($"  The rule holds at most {WebBlockRule.MaxAddresses}: the {listed.Length - WebBlockRule.MaxAddresses} with the fewest requests wait."));

        WebSection(output, set, WebBlockStates.Listed, "LISTED (goes into your rule)");
        WebSection(output, set, WebBlockStates.Watching, "WATCHING (fewer distinct requests so far)");
        WebSection(output, set, WebBlockStates.Refused, "REFUSED (never listed)");

        output.WriteLine();
        output.WriteLine(listed.Length > 0
            ? "Next: wpshield proposals --web --commands powershell    prints the line that fills the rule, and its switch."
            : "Nothing is listed.");
        return 0;
    }

    private static void WebSection(TextWriter output, WebBlockSet set, string state, string title)
    {
        var entries = set.InState(state).ToArray();
        if (entries.Length == 0) return;
        output.WriteLine();
        output.WriteLine(title);
        output.WriteLine("  ADDRESS                          DISTINCT  REQUESTS  SITES  FIRST (UTC)           LAST (UTC)            RULES");
        foreach (var entry in entries.Take(200))
        {
            output.WriteLine(Invariant($"  {entry.Address,-30}{(entry.InRule ? " *" : "  ")} {entry.Distinct,8} {Number(entry.Requests),9} {entry.Sites,6}  ") +
                $"{Minute(entry.First),-20}  {Minute(entry.Last),-20}  {string.Join(", ", entry.Rules)}");
            if (entry.Reason is { Length: > 0 } reason) output.WriteLine("     " + NetworkMonitorCommand.ConsoleLabel(reason));
        }
        if (entries.Length > 200) output.WriteLine(Invariant($"  and {entries.Length - 200} more (--json lists them all)"));
        if (entries.Any(entry => entry.InRule)) output.WriteLine("  * already in your rule");
    }

    /// <summary>
    /// The web rule's commands as a PowerShell script, in ASCII so Windows PowerShell 5.1 reads it whatever the file's
    /// encoding: what <c>--web --commands powershell</c> prints, and what the desktop saves when the operator asks it to
    /// (<paramref name="saved"/>). Every line but the apply line is a comment, so running the script applies the list and
    /// nothing else; the switch and the removal are there to copy.
    /// </summary>
    internal static void WriteWebScript(TextWriter output, WebBlockView view, bool saved)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(view);
        var (set, rule, firewallProblem) = (view.List, view.Rule, view.FirewallProblem);
        var commands = set.Commands();
        output.WriteLine("# WPShield web block list (ADR 0014, amendment 8). Run these yourself, in an elevated PowerShell.");
        output.WriteLine($"# WPShield never runs them. One rule, '{WebBlockRule.Name}', blocks TCP {string.Join(" and ", WebBlockRule.Ports)} only:");
        output.WriteLine("# it can never cut Remote Desktop, SMB or SQL Server.");
        output.WriteLine($"# Your rule now: {RuleLine(rule, firewallProblem)}.");
        output.WriteLine();
        if (commands is null)
        {
            // Never an empty list: a block rule with no remote address blocks every address.
            output.WriteLine("# Nothing is listed, so there is nothing to apply: your rule, if you have one, keeps what it holds.");
        }
        else
        {
            output.WriteLine(Invariant($"# Apply the list: {commands.Addresses} address(es). It creates the rule, switched on, the first time;"));
            output.WriteLine("# after that it refills it and keeps it on or off as you left it. A blocked address sends no more");
            output.WriteLine(Invariant($"# requests, so it leaves the rule {set.Options.Days} days after it was blocked, at the next apply."));
            if (saved)
            {
                output.WriteLine(Invariant($"# Saved by the WPShield desktop at {Minute(set.Now)} UTC. Run this file in an elevated PowerShell,"));
                output.WriteLine("# from its folder: .\\web-block.ps1");
            }
            else
            {
                output.WriteLine("# The line is long. Rather than paste it, save this output and run the file in an elevated PowerShell:");
                output.WriteLine("#   wpshield proposals --web --commands powershell > web-block.ps1");
                output.WriteLine("#   .\\web-block.ps1");
            }
            output.WriteLine(commands.Apply);
            output.WriteLine();
        }
        output.WriteLine("# Switch it off (keeps the list):");
        output.WriteLine("#   " + WebBlockRule.SwitchOff);
        output.WriteLine("# Switch it on:");
        output.WriteLine("#   " + WebBlockRule.SwitchOn);
        output.WriteLine("# Remove it:");
        output.WriteLine("#   " + WebBlockRule.RemoveCommand);
    }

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
