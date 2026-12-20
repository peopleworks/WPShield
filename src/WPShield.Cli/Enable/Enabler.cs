using WPShield.Cli.Preflight;

namespace WPShield.Cli.Enable;

internal sealed record EnableOptions
{
    public required string SiteName { get; init; }
    public int GatewayPort { get; init; } = 10000;
    public int DestinationPort { get; init; }
    public bool DryRun { get; init; }
    public string? BackupDirectory { get; init; }

    /// <summary>How long IIS is given to start using what was just written, before an answer counts as a failure.</summary>
    public TimeSpan Settle { get; init; } = TimeSpan.FromSeconds(10);
}

/// <summary>
/// Puts WPShield into the traffic path for <b>one</b> site, and takes it back out the moment the
/// site stops working.
/// </summary>
/// <remarks>
/// <para>
/// This is the verb [ADR 0005] permits, and every refusal in it is part of the permission. It applies
/// only per-site, individually reversible IIS changes; it refuses the server-wide
/// <c>preserveHostHeader</c> outright; and it refuses to run at all until <c>wp-config.php</c> is
/// already translating the header — <b>which is what makes it unable to create the redirect loop it
/// exists to prevent.</b>
/// </para>
/// <para>
/// The rollback is <c>wpshield disable</c>, and it is documented before this is, because an operator
/// looks for it when things are already going wrong.
/// </para>
/// </remarks>
internal sealed class Enabler(
    IIisSiteWriter writer,
    ISiteProbe probe,
    IIisFacts iis,
    IHostFacts host,
    IGatewayFacts gateway,
    EnableOptions options,
    TextWriter output)
{
    private readonly IIisSiteWriter _writer = writer ?? throw new ArgumentNullException(nameof(writer));
    private readonly ISiteProbe _probe = probe ?? throw new ArgumentNullException(nameof(probe));
    private readonly IIisFacts _iis = iis ?? throw new ArgumentNullException(nameof(iis));
    private readonly IHostFacts _host = host ?? throw new ArgumentNullException(nameof(host));
    private readonly IGatewayFacts _gateway = gateway ?? throw new ArgumentNullException(nameof(gateway));
    private readonly EnableOptions _options = options ?? throw new ArgumentNullException(nameof(options));
    private readonly TextWriter _output = output ?? throw new ArgumentNullException(nameof(output));

    public const int ExitEnabled = 0;
    public const int ExitRefused = 1;
    public const int ExitRevertedAfterFailure = 4;

    public int Run()
    {
        var site = Resolve();
        var plan = Plan(site);

        Say($"Site        : {site.Name}");
        Say($"Public host : {plan.PublicHost}");
        Say($"Gateway     : http://127.0.0.1:{_options.GatewayPort}");
        Say($"Destination : http://127.0.0.1:{plan.DestinationPort}");
        Say(string.Empty);

        Refuse(site, plan);

        if (_options.DryRun)
        {
            Announce(plan);
            Say(string.Empty);
            Say("--dry-run: nothing above was actually done.");
            Say($"The rollback, once this is applied: wpshield disable --site \"{site.Name}\"");
            return ExitEnabled;
        }

        return Apply(site, plan);
    }

    // =============================================================================================
    //  Everything that can refuse, before anything is touched.
    // =============================================================================================

    private IisSite Resolve()
    {
        if (!_iis.Readable)
        {
            throw new CliArgumentException(
                $"IIS could not be read: {_iis.UnreadableReason}. Run elevated. Nothing was changed.");
        }

        // Exactly one site, named. There is no --all, and there will not be: the reason these steps
        // were manual is that they need a person looking at the site while they happen.
        var site = _iis.Sites.FirstOrDefault(candidate =>
            string.Equals(candidate.Name, _options.SiteName, StringComparison.OrdinalIgnoreCase));

        return site ?? throw new CliArgumentException(
            $"No IIS site named '{_options.SiteName}'. Run 'wpshield preflight' to list them. Nothing was changed.");
    }

    private void Refuse(IisSite site, EnablePlan plan)
    {
        if (!_options.DryRun && !_host.IsElevated)
        {
            throw new CliArgumentException("This must run from an elevated prompt. Nothing was changed.");
        }

        // wp-config.php is the customer's application source and this verb does not write it. It
        // reads it, and refuses without it - which enforces the ordering across the boundary and
        // means enabling the rule cannot produce the redirect loop.
        RequireWordPressIsToldTheSchemeChanged(site);

        // The gateway must know every name the site answers to: it refuses the one it does not with 421 Misdirected Request,
        // and forgetting the www form would take that half of the site down the moment the rule goes live.
        var unknown = plan.PublicHosts.Where(host => !_gateway.Knows(host)).ToArray();
        var where = _gateway.ConfigurationDirectory is { } directory
            ? $" Its configuration is in {directory}."
            : " No installed gateway was found on this machine.";

        if (unknown.Length > 0)
        {
            var known = _gateway.KnownHosts.Count == 0
                ? "It has no sites configured at all."
                : $"It knows: {string.Join(", ", _gateway.KnownHosts)}.";

            throw new CliArgumentException(
                $"The gateway does not resolve '{string.Join("', '", unknown)}'. {known}{where} Enabling the rule now would " +
                "forward those requests to a gateway that answers 421 Misdirected Request, and they " +
                "would fail immediately. Add every host with 'wpshield site add' or 'wpshield setup', and run this again. " +
                "Nothing was changed.");
        }

        if (_gateway.CollectorOnly)
        {
            throw new CliArgumentException(
                $"The gateway only collects evidence (Evidence:CollectorOnly), so it ignores its sites and would answer 421 to every visitor.{where} " +
                "'wpshield setup' turns that off. Nothing was changed.");
        }

        if (!_gateway.TrustsLocalProxy)
        {
            throw new CliArgumentException(
                $"The gateway does not trust what IIS on this server tells it about a visitor: Gateway:TrustedProxies has no {GatewayFacts.LocalProxy}.{where} " +
                "Every visitor would look like this server, sharing one sign-in limit, and WordPress would redirect to https " +
                "for ever. 'wpshield setup' adds it when the setting is not there. Nothing was changed.");
        }

        if (_gateway.DestinationPort(plan.PublicHost) is var configured && configured != plan.DestinationPort)
        {
            throw new CliArgumentException(
                $"The gateway forwards '{plan.PublicHost}' to {(configured is { } port ? $"127.0.0.1:{port}" : "an address that is not 127.0.0.1")}, and this would use " +
                $"127.0.0.1:{plan.DestinationPort}. They must be the same, because the rule lets through only what arrives there.{where} Nothing was changed.");
        }

        if (plan.NeedsLoopbackBinding && _host.ListeningPorts.Contains(plan.DestinationPort))
        {
            throw new CliArgumentException(
                $"Port {plan.DestinationPort} is already in use on this server, so it cannot be this site's private port. Choose one that nothing " +
                "uses. Nothing was changed.");
        }

        // Enabling the rule while nothing answers on the loopback port takes the site down
        // instantly: IIS would forward every request to a closed port.
        if (!_host.ListeningPorts.Contains(_options.GatewayPort))
        {
            throw new CliArgumentException(
                $"Nothing is listening on 127.0.0.1:{_options.GatewayPort}. Enabling the rule now would forward " +
                "every request to a closed port and take the site down immediately. Start the service, confirm it " +
                "answers, and run this again. Nothing was changed.");
        }

        // Server-wide, no per-site override, and it changes what every ARR proxy on this machine
        // sends downstream. This verb reports it and will not touch it.
        if (_iis.ArrPreserveHostHeader is not true)
        {
            throw new CliArgumentException(
                "ARR is not preserving the client Host header, and this verb will not change that: the setting is " +
                "server-wide with no per-site override, and it alters what every ARR proxy on this machine sends " +
                "downstream. WPShield resolves the site from that header and answers 421 without it, so the whole " +
                "site would fail the moment the rule went live. Turn on 'Preserve client Host header' in Server " +
                "Proxy Settings yourself, re-test the applications PRE-017 names, then run this again. Nothing was changed.");
        }

        if (_iis.ArrRewritesRedirects is true)
        {
            throw new CliArgumentException(
                "ARR rewrites the address of every redirect to the one the visitor used, so a site that sends them from http to https, " +
                "or from www to the plain name, sends them round for ever. This verb will not change that setting, which is server-wide. Turn off " +
                "'Reverse rewrite host in response headers' in Server Proxy Settings yourself, re-test the applications PRE-017 names, " +
                "then run this again. Nothing was changed.");
        }

        if (_iis.ArrProxyEnabled is not true)
        {
            throw new CliArgumentException(
                "ARR's server-level proxy is disabled. With it off, the rewrite rule does not proxy - it returns 404 " +
                "for every request, with nothing in the log explaining why. Enable it yourself; it is a server-wide " +
                "setting. Nothing was changed.");
        }

        // The rehearsal asks for the front page, and these are about a folder or about many visitors: it would pass.
        if (AddressRestrictions.ClosedToWPShield(site) is { Count: > 0 } closed)
        {
            throw new CliArgumentException(
                $"An IP restriction would lock out the addresses it allows: {string.Join(", ", closed)}. {AddressRestrictions.ClosedDetail} " +
                $"{AddressRestrictions.ClosedRemedy(closed)}{Environment.NewLine}Then run this again. Nothing was changed.");
        }

        if (AddressRestrictions.SharedLimits(site) is { Count: > 0 } limited)
        {
            throw new CliArgumentException(
                $"IIS limits how much one address may ask for: {string.Join(", ", limited)}. {AddressRestrictions.LimitDetail} " +
                $"{AddressRestrictions.LimitRemedy} Nothing was changed.");
        }

        if (plan.HasUnnamedBinding)
        {
            Say("note: the site also answers to any name, through a binding without one. WPShield answers 421 to a name it does not know.");
        }

        if (site.RewriteRules.Where(rule => rule.ReadsTheAddress).Select(rule => rule.Name).ToArray() is { Length: > 0 } byAddress)
        {
            Say($"note: {string.Join(", ", byAddress)} decide by the visitor's address and will see 127.0.0.1 for everybody. See PRE-025.");
        }

        if (plan.RuleOrderedBefore.Count > 0)
        {
            Say($"note: the rule will be placed ABOVE {string.Join(", ", plan.RuleOrderedBefore)}.");
        }
    }

    /// <summary>
    /// Refuses unless WordPress has already been told the original request was HTTPS.
    /// </summary>
    /// <remarks>
    /// The rule and its wording live in <see cref="WordPressSchemeTranslation"/>, shared with
    /// <c>setup</c>, so the two verbs can never disagree about whether a site is ready.
    /// </remarks>
    private void RequireWordPressIsToldTheSchemeChanged(IisSite site)
    {
        if (WordPressSchemeTranslation.Check(_host, site.PhysicalPath) != SchemeTranslation.Missing)
        {
            return;
        }

        throw new CliArgumentException(
            WordPressSchemeTranslation.Explain(WordPressSchemeTranslation.PathFor(site.PhysicalPath)) +
            Environment.NewLine + "Nothing was changed.");
    }

    // =============================================================================================
    //  The plan.
    // =============================================================================================

    private EnablePlan Plan(IisSite site)
    {
        // https first: it is the address visitors use, and the one a missing translation breaks.
        var named = site.Bindings
            .Where(binding => !binding.IsLoopback && !string.IsNullOrWhiteSpace(binding.HostHeader) &&
                              binding.Protocol.StartsWith("http", StringComparison.OrdinalIgnoreCase))
            .OrderBy(binding => IsHttps(binding) ? 0 : 1)
            .ToArray();

        if (named.Length == 0)
        {
            throw new CliArgumentException(
                $"Site '{site.Name}' has no binding with a host header, so there is no name to verify it by after " +
                "the change. Nothing was changed.");
        }

        var publicHost = named[0].HostHeader;
        var destination = _options.DestinationPort > 0
            ? _options.DestinationPort
            : _gateway.DestinationPort(publicHost) ?? site.Bindings.FirstOrDefault(binding => binding.IsLoopback)?.Port ?? 0;

        if (destination == 0)
        {
            throw new CliArgumentException(
                $"Site '{site.Name}' has no private loopback binding and none was given. Pass --destination-port " +
                "with the port WPShield should forward back to, and make sure it matches this site's Destination " +
                "in appsettings.Local.json. Nothing was changed.");
        }

        return new EnablePlan
        {
            SiteName = site.Name,
            PublicHost = publicHost,
            PublicHosts = [.. named.Select(binding => binding.HostHeader).Distinct(StringComparer.OrdinalIgnoreCase)],
            Scheme = IsHttps(named[0]) ? "https" : "http",
            Urls = [.. named.Select(Address).Distinct(StringComparer.OrdinalIgnoreCase)],
            HasUnnamedBinding = site.Bindings.Any(binding =>
                !binding.IsLoopback && string.IsNullOrWhiteSpace(binding.HostHeader) &&
                binding.Protocol.StartsWith("http", StringComparison.OrdinalIgnoreCase)),
            DestinationPort = destination,
            NeedsLoopbackBinding = !site.Bindings.Any(binding =>
                binding.Address == GatewayFacts.LocalProxy && binding.Port == destination &&
                binding.Protocol.Equals("http", StringComparison.OrdinalIgnoreCase)),
            RuleExists = site.RewriteRules.Any(IsOurs),
            RuleOrderedBefore = [.. site.RewriteRules.Where(rule => !IsOurs(rule)).Select(rule => rule.Name)]
        };

        static string Address(IisBinding binding) =>
            new UriBuilder(IsHttps(binding) ? "https" : "http", binding.HostHeader, binding.Port).Uri.ToString();
        static bool IsHttps(IisBinding binding) => binding.Protocol.Equals("https", StringComparison.OrdinalIgnoreCase);
        static bool IsOurs(IisRewriteRule rule) => rule.Name.Equals(IisSiteWriter.RuleName, StringComparison.OrdinalIgnoreCase);
    }

    private void Announce(EnablePlan plan)
    {
        if (plan.NeedsLoopbackBinding)
        {
            Say($"would add the private loopback binding 127.0.0.1:{plan.DestinationPort}");
        }

        Say($"would ask the gateway for {plan.Url} on its private port, and stop if it cannot serve it");
        Say($"would allow the server variable {IisSiteWriter.ServerVariable}");
        Say($"would add the WPShield rewrite rule, FIRST in the list, forwarding to 127.0.0.1:{_options.GatewayPort}");
        Say($"would then request {string.Join(" and ", plan.Urls)} and revert everything if it does not answer through WPShield");
    }

    // =============================================================================================
    //  Apply, verify, and revert if the site stopped working.
    // =============================================================================================

    private int Apply(IisSite site, EnablePlan plan)
    {
        var backup = Path.Combine(
            _options.BackupDirectory ?? Path.GetTempPath(),
            $"web.config.{site.Name}.{DateTimeOffset.UtcNow:yyyyMMddHHmmss}.bak");

        // Before the first change, so that a site that was failing already is not blamed on it, nor reverted for it.
        var before = _probe.Check(plan.Url);
        if (!before.Healthy && plan.RuleExists)
        {
            // The rule itself may be what fails, for visitors and for the rehearsal alike. Off it goes: that is the rollback, so
            // the site is back while its new rule is tried, and it is also how a failure leaves it.
            Say($"{plan.Url} is not answering correctly with the WPShield rule it has now: {before.Detail}");
            _writer.BackupWebConfig(site.PhysicalPath, backup);
            _writer.SetRuleEnabled(site.Name, enabled: false);
            Say("switched that rule off, to write it again");

            before = Settle(() => _probe.Check(plan.Url));
            if (!before.Healthy)
            {
                throw new CliArgumentException(
                    $"{plan.Url} does not answer correctly without WPShield either: {before.Detail}. The rule stays switched off, so " +
                    $"visitors go straight to the site. web.config as it was before: {backup}");
            }
        }
        else if (!before.Healthy)
        {
            throw new CliArgumentException(
                $"{plan.Url} is not answering correctly now, before any change: {before.Detail}. There would be no way to tell whether " +
                "this worked. Nothing was changed.");
        }

        // The other addresses must not get worse: a name or an http binding that fails already is nothing this could answer for.
        List<string> addresses = [plan.Url];
        foreach (var url in plan.Urls.Skip(1))
        {
            var other = _probe.Check(url);
            if (other.Healthy)
            {
                addresses.Add(url);
            }
            else
            {
                Say($"note: {url} is not answering correctly now, so it will not be verified: {other.Detail}");
            }
        }

        if (!File.Exists(backup))
        {
            _writer.BackupWebConfig(site.PhysicalPath, backup);
        }

        Say($"web.config backed up to {backup}");

        var applied = new Stack<SiteChange>();
        SiteHealth health;

        try
        {
            if (plan.NeedsLoopbackBinding)
            {
                Run(applied, new SiteChange(
                    $"add the private loopback binding 127.0.0.1:{plan.DestinationPort}",
                    () => _writer.AddLoopbackBinding(site.Name, plan.DestinationPort),
                    () => _writer.RemoveLoopbackBinding(site.Name, plan.DestinationPort)));
            }

            // The rehearsal: the whole path except the public door. The running gateway is asked for this site the way IIS will
            // ask, while every visitor still goes straight to it.
            health = Settle(() => _probe.CheckGateway(_options.GatewayPort, plan.PublicHost, plan.Scheme));
            if (!health.Healthy)
            {
                Revert(applied, $"the rehearsal failed: {health.Detail}");
                Say("No visitor was sent through WPShield.");
                return ExitRevertedAfterFailure;
            }

            Say($"rehearsed on the private port: {health.Detail}");

            // Before the rule, always. A rule that sets a variable which is not on this list returns
            // HTTP 500 for the whole site.
            var added = false;
            Run(applied, new SiteChange(
                $"allow the server variable {IisSiteWriter.ServerVariable}",
                () => added = _writer.AllowServerVariable(site.Name),
                () =>
                {
                    if (added)
                    {
                        _writer.DisallowServerVariable(site.Name);
                    }
                }));

            Run(applied, new SiteChange(
                "add the WPShield rewrite rule, first in the list",
                () => _writer.AddRuleFirst(site.Name, _options.GatewayPort, plan.DestinationPort),
                () =>
                {
                    if (plan.RuleExists)
                    {
                        _writer.SetRuleEnabled(site.Name, enabled: false);
                    }
                    else
                    {
                        _writer.RemoveRule(site.Name);
                    }
                }));
        }
        catch (Exception exception) when (exception is not CliArgumentException)
        {
            Revert(applied, $"a step failed: {exception.Message}");
            throw new CliArgumentException(
                $"Applying the change failed and everything applied has been reverted: {exception.Message}");
        }

        Say(string.Empty);
        foreach (var url in addresses)
        {
            Say($"Verifying {url} ...");
            health = Settle(() => _probe.CheckInPath(url));

            if (!health.Healthy)
            {
                health = health with { Detail = $"{url}: {health.Detail}" };
                break;
            }

            Say($"  {health.Detail}");
        }

        if (health.Healthy)
        {
            Say(string.Empty);
            Say("Enabled. WPShield is now in the path for this site.");
            Say($"The rollback is: wpshield disable --site \"{site.Name}\"");
            Say("Stopping the service does NOT bypass WPShield - it takes the site down, because IIS keeps");
            Say("forwarding to a port with nothing behind it.");
            Say(string.Empty);
            Say("Watch the log in Monitor mode before changing anything to Block. An empty log with real");
            Say("traffic is a finding, not a quiet night.");
            Say("In every mode, Monitor too, a request larger than Gateway:MaximumRequestBytes gets a 413: try your largest upload.");
            return ExitEnabled;
        }

        Revert(applied, health.Detail);

        Say(string.Empty);
        Say("The site did not answer correctly, so every change above was reverted before this returned.");
        Say($"web.config as it was before: {backup}");
        return ExitRevertedAfterFailure;
    }

    private void Run(Stack<SiteChange> applied, SiteChange change)
    {
        Say(change.Description);

        // On the list before it runs: a step that wrote and then failed its own check has to be undone too.
        applied.Push(change);
        change.Apply();
    }

    /// <summary>
    /// Asks again while IIS may still be answering with the configuration of a moment ago, and for no longer: every second
    /// here is a second a broken site waits for its revert.
    /// </summary>
    private SiteHealth Settle(Func<SiteHealth> question)
    {
        var watch = System.Diagnostics.Stopwatch.StartNew();

        while (true)
        {
            var health = question();
            if (health.Healthy || watch.Elapsed >= _options.Settle)
            {
                return health;
            }

            Thread.Sleep(TimeSpan.FromSeconds(1));
        }
    }

    /// <summary>
    /// Undoes what was applied, newest first, and keeps going when one reversal fails.
    /// </summary>
    /// <remarks>
    /// A reversal that throws must not stop the ones behind it. Leaving a site half-reverted because
    /// the first undo failed is worse than leaving it half-applied, and the operator needs to be told
    /// exactly which one did not come back.
    /// </remarks>
    private void Revert(Stack<SiteChange> applied, string reason)
    {
        Say(string.Empty);
        Say($"REVERTING: {reason}");

        while (applied.Count > 0)
        {
            var change = applied.Pop();
            try
            {
                change.Revert();
                Say($"  reverted: {change.Description}");
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                Say($"  COULD NOT REVERT: {change.Description} - {exception.Message}");
                Say("  Undo this one by hand before anything else.");
            }
        }
    }

    private void Say(string line) => _output.WriteLine(string.IsNullOrEmpty(line) ? string.Empty : $"  {line}");
}
