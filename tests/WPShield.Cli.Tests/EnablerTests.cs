using WPShield.Cli.Enable;
using WPShield.Cli.Preflight;

namespace WPShield.Cli.Tests;

/// <summary>
/// The one verb permitted to change IIS, and every refusal that is the reason it is permitted.
/// </summary>
/// <remarks>
/// ADR 0005 allows this only for a single named site, only for individually reversible changes, and
/// only when it verifies the result and reverts on failure. Those are not aspirations in a document;
/// each one is a test below.
/// </remarks>
public sealed class EnablerTests : IDisposable
{
    private const string SiteName = "example-site";
    private const string PublicHost = "example.test";

    private readonly string _root = Path.Combine(
        AppContext.BaseDirectory, "enable-tests", Guid.NewGuid().ToString("N"));

    // =============================================================================================
    //  The refusals.
    // =============================================================================================

    /// <summary>
    /// The hole this class did not cover, and the outage it allowed.
    /// </summary>
    /// <remarks>
    /// The gateway answers 421 for a Host it has no site for. Enabling the rule against a gateway
    /// that does not know the site pointed every visitor at that 421 — and the probe read a 421 as
    /// "the site answered", so the verb applied the change, verified nothing, reverted nothing and
    /// printed success. Two tests now close it: this one refuses before anything is written, and
    /// <see cref="A_421_is_a_failure_because_it_is_the_gateway_refusing_to_own_the_host"/> makes the
    /// probe catch it if it ever gets that far.
    /// </remarks>
    [Fact]
    public void It_refuses_when_the_gateway_does_not_know_the_sites_host()
    {
        WriteWpConfig("<?php if ( isset( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) ) { $_SERVER['HTTPS'] = 'on'; }");

        var failure = Assert.Throws<CliArgumentException>(() =>
            Run(gateway: GatewayFacts.ForHosts(["wordpress-one.example", "wordpress-two.example"])));

        Assert.Contains("does not resolve", failure.Message);
        Assert.Contains(PublicHost, failure.Message);
        Assert.Contains("421", failure.Message);
        Assert.Contains("Nothing was changed.", failure.Message);

        // The refusal must happen before the first write, not after a revert.
        Assert.Empty(LastWriter.Calls);
    }

    [Fact]
    public void It_says_so_plainly_when_the_gateway_has_no_sites_at_all()
    {
        WriteWpConfig("<?php if ( isset( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) ) { $_SERVER['HTTPS'] = 'on'; }");

        var failure = Assert.Throws<CliArgumentException>(() =>
            Run(gateway: GatewayFacts.ForHosts([])));

        Assert.Contains("no sites configured at all", failure.Message);
        Assert.Empty(LastWriter.Calls);
    }

    [Fact]
    public void The_hosts_check_is_case_insensitive()
    {
        WriteWpConfig("<?php if ( isset( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) ) { $_SERVER['HTTPS'] = 'on'; }");

        // A host is a host regardless of case; refusing on casing would be a false alarm that teaches
        // an operator to distrust the guard.
        var result = Run(gateway: GatewayFacts.ForHosts([PublicHost.ToUpperInvariant()]));

        Assert.Equal(Enabler.ExitEnabled, result.Exit);
    }

    /// <summary>
    /// The refusal that makes this verb unable to create the redirect loop it exists to prevent.
    /// <c>wp-config.php</c> is the site's own source and the verb never writes it.
    /// </summary>
    [Fact]
    public void WithoutTheSchemeTranslationInWpConfig_ItRefusesAndPrintsTheCode()
    {
        WriteWpConfig("<?php define('DB_NAME', 'x'); require_once ABSPATH . 'wp-settings.php';");

        var exception = Assert.Throws<CliArgumentException>(() => Run());

        Assert.Contains("ERR_TOO_MANY_REDIRECTS", exception.Message, StringComparison.Ordinal);
        Assert.Contains("$_SERVER['HTTPS'] = 'on'", exception.Message, StringComparison.Ordinal);
        Assert.Contains("Nothing was changed", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void WithTheTranslationPresent_ItProceeds()
    {
        WriteWpConfig("<?php if ( isset( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) ) { $_SERVER['HTTPS'] = 'on'; }");

        Assert.Contains("AddRuleFirst", Run().Writer.Calls);
    }

    /// <summary>
    /// A site that is not WordPress has nothing to translate, and the rule works regardless.
    /// </summary>
    [Fact]
    public void ASiteWithNoWpConfig_IsNotAskedForATranslation()
    {
        Assert.Contains("AddRuleFirst", Run().Writer.Calls);
    }

    /// <summary>
    /// Server-wide, no per-site override, and it changes what every ARR proxy on the machine sends
    /// downstream. A tool must not make that change for an operator who asked about one site.
    /// </summary>
    [Fact]
    public void WithPreserveHostHeaderOff_ItRefusesRatherThanTurningItOn()
    {
        var exception = Assert.Throws<CliArgumentException>(
            () => Run(iis: Iis(preserveHostHeader: false)));

        Assert.Contains("server-wide", exception.Message, StringComparison.Ordinal);
        Assert.Contains("yourself", exception.Message, StringComparison.Ordinal);
        Assert.Contains("421", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void WithTheArrProxyDisabled_ItRefuses()
    {
        var exception = Assert.Throws<CliArgumentException>(
            () => Run(iis: Iis(arrProxyEnabled: false)));

        Assert.Contains("404 for every request", exception.Message, StringComparison.Ordinal);
    }

    /// <summary>
    /// Enabling the rule while nothing answers on the loopback port takes the site down instantly:
    /// IIS would forward every request to a closed port.
    /// </summary>
    [Fact]
    public void WithNothingListeningOnTheGatewayPort_ItRefuses()
    {
        var exception = Assert.Throws<CliArgumentException>(
            () => Run(host: Host(listening: [80, 443])));

        Assert.Contains("closed port", exception.Message, StringComparison.Ordinal);
        Assert.Contains("Nothing was changed", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void AnUnknownSite_IsRefused()
    {
        var exception = Assert.Throws<CliArgumentException>(
            () => Run(adjust: o => o with { SiteName = "not-a-site" }));

        Assert.Contains("No IIS site named", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ARealRunWithoutElevation_IsRefusedBeforeAnythingIsTouched()
    {
        Assert.Throws<CliArgumentException>(() => Run(host: Host(elevated: false)));
        Assert.Empty(LastWriter.Calls);
    }

    [Fact]
    public void ASiteWithNoHostHeaderBinding_IsRefusedBecauseThereIsNoNameToVerifyBy()
    {
        var site = new IisSite(SiteName, "Started", _root, [new IisBinding("http", "127.0.0.1:8081:")], []);

        var exception = Assert.Throws<CliArgumentException>(() => Run(iis: Iis(sites: [site])));

        Assert.Contains("no binding with a host header", exception.Message, StringComparison.Ordinal);
    }

    // =============================================================================================
    //  The dry run.
    // =============================================================================================

    [Fact]
    public void ADryRunChangesNothingAndDoesNotRequireElevation()
    {
        var result = Run(host: Host(elevated: false), adjust: o => o with { DryRun = true });

        Assert.Equal(Enabler.ExitEnabled, result.Exit);
        Assert.Empty(result.Writer.Calls);
    }

    [Fact]
    public void ADryRunNamesTheRollback()
    {
        Assert.Contains("wpshield disable", Run(adjust: o => o with { DryRun = true }).Output, StringComparison.Ordinal);
    }

    // =============================================================================================
    //  The order, and the revert. This is the deliverable.
    // =============================================================================================

    /// <summary>
    /// A rule that sets a variable which is not on the allowed list returns HTTP 500 for the whole
    /// site, so the variable is allowed first. Always.
    /// </summary>
    [Fact]
    public void TheServerVariableIsAllowedBeforeTheRuleIsAdded()
    {
        var calls = Run().Writer.Calls;

        Assert.True(
            calls.IndexOf("AllowServerVariable") < calls.IndexOf("AddRuleFirst"),
            string.Join(", ", calls));
    }

    [Fact]
    public void WebConfigIsBackedUpBeforeAnythingIsChanged()
    {
        Assert.Equal("BackupWebConfig", Run().Writer.Calls[0]);
    }

    /// <summary>
    /// The whole case for this verb. A person types the rule, saves, and has to notice, diagnose and
    /// undo it themselves; this reverts before the command returns.
    /// </summary>
    [Fact]
    public void WhenTheSiteStopsAnswering_EverythingIsRevertedBeforeTheCommandReturns()
    {
        var result = Run(probe: new FakeProbe(new SiteHealth(false, "the site redirected 5 times without settling")));

        Assert.Equal(Enabler.ExitRevertedAfterFailure, result.Exit);
        Assert.Contains("RemoveRule", result.Writer.Calls);
        Assert.Contains("DisallowServerVariable", result.Writer.Calls);
        Assert.Contains("REVERTING", result.Output, StringComparison.Ordinal);
    }

    /// <summary>Newest first, so a partly applied change comes apart in the order it went together.</summary>
    [Fact]
    public void TheRevertRunsInReverse()
    {
        var calls = Run(probe: new FakeProbe(new SiteHealth(false, "HTTP 500"))).Writer.Calls;

        Assert.True(calls.IndexOf("RemoveRule") < calls.IndexOf("DisallowServerVariable"));
    }

    /// <summary>
    /// A reversal that throws must not stop the ones behind it. Leaving a site half-reverted because
    /// the first undo failed is worse than leaving it half-applied.
    /// </summary>
    [Fact]
    public void AFailingRevertDoesNotStopTheRest()
    {
        var writer = new FakeWriter { ThrowOnRemoveRule = true };

        var result = Run(probe: new FakeProbe(new SiteHealth(false, "HTTP 500")), writer: writer);

        Assert.Contains("COULD NOT REVERT", result.Output, StringComparison.Ordinal);
        Assert.Contains("DisallowServerVariable", writer.Calls);
    }

    [Fact]
    public void WhenTheSiteAnswers_NothingIsReverted()
    {
        var result = Run();

        Assert.Equal(Enabler.ExitEnabled, result.Exit);
        Assert.DoesNotContain("RemoveRule", result.Writer.Calls);
        Assert.Contains("wpshield disable", result.Output, StringComparison.Ordinal);
    }

    [Fact]
    public void AMissingLoopbackBindingIsAddedAndRevertedWithTheRest()
    {
        var site = new IisSite(SiteName, "Started", _root, [new IisBinding("https", "*:443:example.test")], []);

        var calls = Run(
            iis: Iis(sites: [site]),
            probe: new FakeProbe(new SiteHealth(false, "HTTP 500")),
            adjust: o => o with { DestinationPort = 8081 }).Writer.Calls;

        Assert.Contains("AddLoopbackBinding", calls);
        Assert.Contains("RemoveLoopbackBinding", calls);
    }

    // =============================================================================================
    //  What the pilot would have tripped on.
    // =============================================================================================

    private static readonly SiteHealth Well = new(true, "HTTP 200");

    /// <summary>The www form is half of the site's visitors, and the gateway answers 421 to a name it was not given.</summary>
    [Fact]
    public void Every_public_name_of_the_site_must_be_known()
    {
        var failure = Assert.Throws<CliArgumentException>(() => Run(iis: Iis(sites: [Site(
            new IisBinding("https", $"*:443:{PublicHost}"), new IisBinding("https", "*:443:www.example.test"), new IisBinding("http", "127.0.0.1:8081:"))])));

        Assert.Contains("'www.example.test'", failure.Message, StringComparison.Ordinal);
        Assert.Empty(LastWriter.Calls);
    }

    [Fact]
    public void A_gateway_that_does_not_trust_iis_is_refused()
    {
        var failure = Assert.Throws<CliArgumentException>(() =>
            Run(gateway: GatewayFacts.ForHosts([PublicHost], trustsLocalProxy: false)));

        Assert.Contains("Gateway:TrustedProxies", failure.Message, StringComparison.Ordinal);
        Assert.Empty(LastWriter.Calls);
    }

    [Fact]
    public void A_gateway_that_only_collects_is_refused()
    {
        var failure = Assert.Throws<CliArgumentException>(() =>
            Run(gateway: GatewayFacts.ForHosts([PublicHost], collectorOnly: true)));

        Assert.Contains("Evidence:CollectorOnly", failure.Message, StringComparison.Ordinal);
        Assert.Empty(LastWriter.Calls);
    }

    /// <summary>The rule lets through what arrives on one port, so the gateway has to send it to that one.</summary>
    [Fact]
    public void The_private_port_must_be_the_one_the_gateway_forwards_to()
    {
        var failure = Assert.Throws<CliArgumentException>(() => Run(adjust: o => o with { DestinationPort = 8099 }));

        Assert.Contains("127.0.0.1:8081", failure.Message, StringComparison.Ordinal);
        Assert.Contains("127.0.0.1:8099", failure.Message, StringComparison.Ordinal);
        Assert.Empty(LastWriter.Calls);
    }

    [Fact]
    public void A_private_port_somebody_else_uses_is_refused()
    {
        var failure = Assert.Throws<CliArgumentException>(() => Run(
            iis: Iis(sites: [Site(new IisBinding("https", $"*:443:{PublicHost}"))]),
            host: Host(listening: [80, 443, 8081, 10000])));

        Assert.Contains("already in use", failure.Message, StringComparison.Ordinal);
        Assert.Empty(LastWriter.Calls);
    }

    /// <summary>A site that was failing already would be reverted for something this did not do.</summary>
    [Fact]
    public void A_site_that_is_already_failing_is_left_alone()
    {
        var failure = Assert.Throws<CliArgumentException>(() =>
            Run(probe: new FakeProbe(Well) { Before = new(false, "HTTP 503") }));

        Assert.Contains("HTTP 503", failure.Message, StringComparison.Ordinal);
        Assert.Contains("Nothing was changed", failure.Message, StringComparison.Ordinal);
        Assert.Empty(LastWriter.Calls);
    }

    /// <summary>The whole point of the rehearsal: what would break the site is found with every visitor still going straight to it.</summary>
    [Fact]
    public void A_failed_rehearsal_never_reaches_the_rule()
    {
        var result = Run(
            iis: Iis(sites: [Site(new IisBinding("https", $"*:443:{PublicHost}"))]),
            probe: new FakeProbe(Well) { Gateway = new(false, "it redirects to itself") });

        Assert.Equal(Enabler.ExitRevertedAfterFailure, result.Exit);
        Assert.Equal(["BackupWebConfig", "AddLoopbackBinding", "RemoveLoopbackBinding"], result.Writer.Calls);
        Assert.Contains("it redirects to itself", result.Output, StringComparison.Ordinal);
        Assert.Contains("No visitor was sent through WPShield", result.Output, StringComparison.Ordinal);
    }

    [Fact]
    public void It_asks_before_then_the_gateway_then_the_public_address()
    {
        var probe = new FakeProbe(Well);
        Run(probe: probe);

        Assert.Equal(
            [$"before https://{PublicHost}/", $"gateway 10000 https {PublicHost}", $"in path https://{PublicHost}/"],
            probe.Asked);
    }

    [Fact]
    public void A_site_without_https_is_asked_over_http_and_https_goes_first_when_there_is_one()
    {
        var plain = new FakeProbe(Well);
        Run(iis: Iis(sites: [Site(new IisBinding("http", $"*:80:{PublicHost}"), new IisBinding("http", "127.0.0.1:8081:"))]), probe: plain);
        Assert.Contains($"in path http://{PublicHost}/", plain.Asked);

        var both = new FakeProbe(Well);
        Run(iis: Iis(sites: [Site(new IisBinding("http", $"*:80:{PublicHost}"), new IisBinding("https", $"*:443:{PublicHost}"),
            new IisBinding("http", "127.0.0.1:8081:"))]), probe: both);
        Assert.Contains($"in path https://{PublicHost}/", both.Asked);
    }

    [Fact]
    public void The_rule_gets_the_private_port_its_guard_needs() => Assert.Equal(8081, Run().Writer.DestinationPort);

    /// <summary>An administrator allowed it for something else. Taking it away would break that with a 500.</summary>
    [Fact]
    public void A_variable_that_was_already_allowed_survives_the_revert()
    {
        var result = Run(probe: new FakeProbe(new SiteHealth(false, "HTTP 500")), writer: new FakeWriter { VariableWasThere = true });

        Assert.DoesNotContain("DisallowServerVariable", result.Writer.Calls);
        Assert.Contains("RemoveRule", result.Writer.Calls);
    }

    /// <summary>After <c>disable</c> the rule is there, switched off, and that is how a failed attempt has to leave it.</summary>
    [Fact]
    public void A_rule_that_was_already_there_is_switched_off_again_by_the_revert()
    {
        var site = Site(new IisBinding("https", $"*:443:{PublicHost}"), new IisBinding("http", "127.0.0.1:8081:")) with
        {
            RewriteRules = [new IisRewriteRule("WPShield", ".*", "Rewrite", "http://127.0.0.1:10000/{R:0}", true)]
        };

        var calls = Run(iis: Iis(sites: [site]), probe: new FakeProbe(new SiteHealth(false, "HTTP 500"))).Writer.Calls;

        Assert.Contains("SetRuleEnabled:False", calls);
        Assert.DoesNotContain("RemoveRule", calls);
    }

    /// <summary>
    /// The http address and the www name are visited too, and ARR can send one of them round in circles while the https home
    /// page answers: that is a site half down.
    /// </summary>
    [Fact]
    public void Every_public_address_is_verified_and_one_that_breaks_reverts_everything()
    {
        IisSite site = Site(new IisBinding("http", $"*:80:{PublicHost}"), new IisBinding("https", $"*:443:{PublicHost}"), new IisBinding("http", "127.0.0.1:8081:"));
        var http = $"http://{PublicHost}/";

        var result = Run(iis: Iis(sites: [site]), probe: new FakeProbe(Well) { Odd = http });
        Assert.Equal(Enabler.ExitRevertedAfterFailure, result.Exit);
        Assert.Contains("RemoveRule", result.Writer.Calls);
        Assert.Contains(http, result.Output, StringComparison.Ordinal);

        // One that was failing before is named, and is not a reason to leave the rest unprotected.
        var before = Run(iis: Iis(sites: [site]), probe: new FakeProbe(Well) { Odd = http, OddFromTheStart = true });
        Assert.Equal(Enabler.ExitEnabled, before.Exit);
        Assert.Contains($"{http} is not answering correctly now", before.Output, StringComparison.Ordinal);
    }

    [Fact]
    public void With_ARR_rewriting_redirects_it_refuses()
    {
        IisSite site = Site(new IisBinding("https", $"*:443:{PublicHost}"), new IisBinding("http", "127.0.0.1:8081:"));
        FakeIis iis = new() { Readable = true, ArrProxyEnabled = true, ArrPreserveHostHeader = true, ArrRewritesRedirects = true, Sites = [site] };

        var failure = Assert.Throws<CliArgumentException>(() => Run(iis: iis));

        Assert.Contains("Reverse rewrite host in response headers", failure.Message, StringComparison.Ordinal);
        Assert.Empty(LastWriter.Calls);
    }

    /// <summary>The rehearsal asks for the front page, so it would pass, and the panel would be closed to its owner.</summary>
    [Theory]
    [InlineData(false, "Allow 127.0.0.1 there too")]
    [InlineData(true, "Turn the limit off for this site")]
    public void With_an_address_rule_that_WPShield_would_turn_on_everybody_it_refuses(bool limits, string remedy)
    {
        IisAddressRule rule = limits
            ? new(SiteName, true, [], true)
            : new(SiteName + "/wp-admin", false, [new IisAddressEntry("198.51.100.7", "255.255.255.255", true)], false);
        IisSite site = Site(new IisBinding("https", $"*:443:{PublicHost}"), new IisBinding("http", "127.0.0.1:8081:")) with { AddressRules = [rule] };

        var failure = Assert.Throws<CliArgumentException>(() => Run(iis: Iis(sites: [site])));

        Assert.Contains(rule.Location, failure.Message, StringComparison.Ordinal);
        Assert.Contains(remedy, failure.Message, StringComparison.Ordinal);
        Assert.Empty(LastWriter.Calls);
    }

    /// <summary>
    /// A rule that breaks the site breaks the rehearsal too, so it is switched off first: the site is back at once, and the new
    /// rule is tried as on any other site.
    /// </summary>
    [Fact]
    public void A_site_that_fails_with_the_rule_it_has_gets_it_back_off_and_then_replaced()
    {
        var writer = new FakeWriter();
        var result = Run(
            iis: Iis(sites: [WithARule()]),
            writer: writer,
            probe: new FakeProbe(Well) { BeforeNow = () => writer.Calls.Contains("SetRuleEnabled:False") ? Well : new SiteHealth(false, "HTTP 508") });

        Assert.Equal(Enabler.ExitEnabled, result.Exit);
        Assert.True(writer.Calls.IndexOf("BackupWebConfig") < writer.Calls.IndexOf("SetRuleEnabled:False"));
        Assert.True(writer.Calls.IndexOf("SetRuleEnabled:False") < writer.Calls.IndexOf("AddRuleFirst"));
    }

    [Fact]
    public void A_site_that_fails_without_the_rule_too_is_left_with_it_off()
    {
        var failure = Assert.Throws<CliArgumentException>(() =>
            Run(iis: Iis(sites: [WithARule()]), probe: new FakeProbe(Well) { Before = new(false, "HTTP 500") }));

        Assert.Contains("stays switched off", failure.Message, StringComparison.Ordinal);
        Assert.Contains("SetRuleEnabled:False", LastWriter.Calls);
        Assert.DoesNotContain("AddRuleFirst", LastWriter.Calls);
    }

    private IisSite WithARule() => Site(new IisBinding("https", $"*:443:{PublicHost}"), new IisBinding("http", "127.0.0.1:8081:")) with
    {
        RewriteRules = [new IisRewriteRule("WPShield", ".*", "Rewrite", "http://127.0.0.1:10000/{R:0}", true)]
    };

    private IisSite Site(params IisBinding[] bindings) => new(SiteName, "Started", _root, bindings, []);

    // =============================================================================================
    //  Helpers.
    // =============================================================================================

    private sealed record RunResult(int Exit, FakeWriter Writer, string Output);

    private RunResult Run(
        IIisFacts? iis = null,
        IHostFacts? host = null,
        ISiteProbe? probe = null,
        Func<EnableOptions, EnableOptions>? adjust = null,
        FakeWriter? writer = null,
        IGatewayFacts? gateway = null)
    {
        var recorder = writer ?? new FakeWriter();
        var text = new StringWriter();

        try
        {
            var exit = new Enabler(
                recorder,
                probe ?? new FakeProbe(new SiteHealth(true, "HTTP 200 after 1 request(s)")),
                iis ?? Iis(),
                host ?? Host(),
                // By default the gateway knows the site, so the existing tests keep testing what they
                // were written to test rather than all tripping the new guard.
                gateway ?? GatewayFacts.ForHosts([PublicHost]),
                Options(adjust),
                text).Run();

            return new RunResult(exit, recorder, text.ToString());
        }
        catch (CliArgumentException)
        {
            LastOutput = text.ToString();
            LastWriter = recorder;
            throw;
        }
    }

    private string LastOutput { get; set; } = string.Empty;
    private FakeWriter LastWriter { get; set; } = new();

    private EnableOptions Options(Func<EnableOptions, EnableOptions>? adjust)
    {
        var options = new EnableOptions
        {
            SiteName = SiteName,
            GatewayPort = 10000,
            BackupDirectory = _root,
            Settle = TimeSpan.Zero
        };

        return adjust is null ? options : adjust(options);
    }

    private FakeIis Iis(bool? arrProxyEnabled = true, bool? preserveHostHeader = true, IReadOnlyList<IisSite>? sites = null)
    {
        Directory.CreateDirectory(_root);

        return new FakeIis
        {
            Readable = true,
            ArrProxyEnabled = arrProxyEnabled,
            ArrPreserveHostHeader = preserveHostHeader,
            Sites = sites ??
            [
                new IisSite(SiteName, "Started", _root,
                    [new IisBinding("https", $"*:443:{PublicHost}"), new IisBinding("http", "127.0.0.1:8081:")],
                    [])
            ]
        };
    }

    private static FakeHost Host(bool elevated = true, IReadOnlyList<int>? listening = null) =>
        new() { IsElevated = elevated, Ports = listening ?? [80, 443, 10000] };

    private void WriteWpConfig(string content)
    {
        Directory.CreateDirectory(_root);
        File.WriteAllText(Path.Combine(_root, "wp-config.php"), content);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_root))
            {
                Directory.Delete(_root, recursive: true);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }

    private sealed class FakeWriter : IIisSiteWriter
    {
        public List<string> Calls { get; } = [];
        public bool ThrowOnRemoveRule { get; init; }

        public void BackupWebConfig(string sitePhysicalPath, string backupPath) => Calls.Add("BackupWebConfig");
        public void AddLoopbackBinding(string siteName, int port) => Calls.Add("AddLoopbackBinding");
        public void RemoveLoopbackBinding(string siteName, int port) => Calls.Add("RemoveLoopbackBinding");
        public bool VariableWasThere { get; init; }

        public bool AllowServerVariable(string siteName)
        {
            Calls.Add("AllowServerVariable");
            return !VariableWasThere;
        }

        public void DisallowServerVariable(string siteName) => Calls.Add("DisallowServerVariable");
        public void AddRuleFirst(string siteName, int gatewayPort, int destinationPort)
        {
            Calls.Add("AddRuleFirst");
            DestinationPort = destinationPort;
        }

        public int DestinationPort { get; private set; }

        public void RemoveRule(string siteName)
        {
            Calls.Add("RemoveRule");
            if (ThrowOnRemoveRule)
            {
                throw new InvalidOperationException("the configuration is locked");
            }
        }

        public bool SetRuleEnabled(string siteName, bool enabled)
        {
            Calls.Add($"SetRuleEnabled:{enabled}");
            return true;
        }
    }

    /// <param name="health">What the site answers once the rule is in place.</param>
    private sealed class FakeProbe(SiteHealth health) : ISiteProbe
    {
        private static readonly SiteHealth Well = new(true, "HTTP 200");

        public SiteHealth Before { get; init; } = Well;
        public Func<SiteHealth>? BeforeNow { get; init; }

        /// <summary>An address that does not answer as the others do, before or after.</summary>
        public string? Odd { get; init; }
        public bool OddFromTheStart { get; init; }
        public SiteHealth Gateway { get; init; } = Well;
        public List<string> Asked { get; } = [];

        public SiteHealth Check(string url)
        {
            Asked.Add($"before {url}");
            return url == Odd && OddFromTheStart ? new SiteHealth(false, "HTTP 500") : BeforeNow?.Invoke() ?? Before;
        }

        public SiteHealth CheckGateway(int gatewayPort, string publicHost, string scheme)
        {
            Asked.Add($"gateway {gatewayPort} {scheme} {publicHost}");
            return Gateway;
        }

        public SiteHealth CheckInPath(string url)
        {
            Asked.Add($"in path {url}");
            return url == Odd ? new SiteHealth(false, "it redirected 5 times") : health;
        }
    }

    private sealed class FakeHost : IHostFacts
    {
        public bool IsElevated { get; init; } = true;
        public IReadOnlyList<int> Ports { get; init; } = [];

        public string OperatingSystem => "Windows Server 2022";
        public string RuntimeDescription => ".NET 10.0.0";
        public IReadOnlyList<string> AspNetCoreRuntimes => ["10.0.0"];
        public bool UrlRewriteInstalled => true;
        public bool ApplicationRequestRoutingInstalled => true;
        public string? WebServerServiceState => "Running";
        public InstalledService? WPShieldService => null;
        public IReadOnlyList<int> ListeningPorts => Ports;
        public IReadOnlyList<string> PortOwners(int port) => [];
        public DirectoryFacts DescribeDirectory(string path) => new(false, []);
        public bool FileExists(string path) => File.Exists(path);
        public IReadOnlyList<string> ChildDirectories(string path) => [];
        public GroupMembership EventLogReadersMembership() => new(true);
    }

    private sealed class FakeIis : IIisFacts
    {
        public bool Readable { get; init; }
        public string? UnreadableReason { get; init; }
        public bool? ArrProxyEnabled { get; init; }
        public bool? ArrPreserveHostHeader { get; init; }
        public bool? ArrRewritesRedirects { get; init; }
        public IReadOnlyList<IisSite> Sites { get; init; } = [];
    }
}
