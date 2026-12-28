using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;

namespace WPShield.Cli.Mcp;

/// <summary>
/// The web evidence of ADR 0011 (<c>web_summary</c>, <c>web_top_sources</c>, <c>web_findings</c>) and the
/// one answer that joins every source for one address (<c>address_report</c>).
/// </summary>
/// <remarks>
/// <para>
/// <b>Read through <see cref="WebEvidenceQueries"/> only,</b> the API <c>wpshield web</c> and the desktop
/// read, so the three answer the same question the same way: coverage first, "no data" never shown as
/// zero, requests counted over whole hours.
/// </para>
/// <para>
/// <b>Site names, paths and user agents leave the host only with <c>mcp.detailed_records</c>,</b> the
/// gate that already withholds account names. Without it an answer carries site IDs, counts and rule and
/// observation IDs, and says what was withheld and which setting controls it. With it, every such string
/// is wrapped as untrusted: a path and a user agent were chosen by whoever sent the request, and a site
/// name and a remedy are text written into the store.
/// </para>
/// </remarks>
internal sealed partial class EvidenceTools
{
    private static readonly string[] WebRangeNames = ["1h", "6h", "24h", "7d", "30d"];

    private const string WebEvidenceOnly =
        "Web evidence never reaches the decision engine (ADR 0011). The one thing built from it that can block is the operator's web block list, web_block_list.";

    private const string WebHours =
        "Requests are counted per site and whole hour, so request totals cover counted_hours, which can start before the range and end after it. Findings are stored per request and counted exactly.";

    private const string WebObservations =
        "observations counts WEB-OBS-001: a .php file that answered 2xx and is not a WordPress entry point, which is how a webshell answers. wp_login_posts is WEB-OBS-002 and xmlrpc_posts WEB-OBS-003. Observations are evidence only and carry no score.";

    private const string SiteDetailWithheld =
        "Site names, request paths, failing routes, user agents and remedies are withheld: the operator has not enabled mcp.detailed_records. Site IDs, counts and rule and observation IDs are complete.";

    /// <summary>The most sites one answer ranks: the first <see cref="DefaultLimit"/>, and any other with an observation.</summary>
    private const int MaxSitesListed = 30;
    private const int RulesPerSite = 6;
    private const int RoutesPerAnswer = 10;
    private const int CodesPerAnswer = 15;

    private const string AttackedSitesNote =
        "attacked_sites counts signals: findings plus POSTs to wp-login.php and xmlrpc.php, protected addresses included and also counted apart. observations are not signals; a site that has only observations is listed after the attacked ones, because a stray .php file answered there. A site whose coverage is partial has a minimum, and a site whose log was not read is missing here, not quiet: coverage.sites says which. behind_proxy means every address in its log is the proxy's, so the attackers of that site are not known. Volume is not danger: in rules, score is the rule's own and answered_2xx is how many of its requests the site answered.";

    private const string AnsweredFilesNote =
        "php_files_that_answered lists each stray .php file that answered 2xx (WEB-OBS-001), the latest first, one entry per site and path. It is how a webshell answers and also how some plugins do, so it says which file to look at, never that the site is compromised.";

    private const string FailingRoutesNote =
        "answered splits the requests by status. not_broken_down were counted by an earlier version without status codes: they are in no other number there, and are unknown, never zero. error_codes is every 4xx and 5xx as IIS logs it, status.substatus; meaning is Microsoft's, and null means none is known. failing_routes are the routes answered 5xx and 4xx most: at_least is a minimum, because each hour keeps only its busiest, and other_server_errors and other_client_errors are the rest. In a route {n} stands for a number and {id} for any other identifier. An error that HTTP.sys answers itself, such as some 503s, is not in the IIS log, so no failing route never proves that a site did not fail.";

    private const string UnstoredNote =
        "counted_only: findings and observations that were counted with no row of their own, because one address flooded a site within an hour or the rows were pruned. Counts per rule are then minimums, and the IIS log of that hour is where the paths are.";

    private const string NoSiteKnown =
        "The IIS log sensor has not run against this store: it knows no site. That is no data, not zero requests.";

    private const string KeptAddresses =
        "An address is kept per hour only when a rule or an observation flagged it, or it sent more than 50 client errors to one site; an ordinary visitor leaves counts and, for a request that failed, its route without the address, so an address missing here may still have sent requests.";

    private const string PreviousPeriodNote =
        "previous_period: the same counts over the window of the same length that ends where counted_hours starts, with its own coverage. It shows what changed, not why. Compare a count only where both periods were recorded whole, and a site only where its coverage is complete in both: a site whose log was not read then was not quiet then. counted_hours ends with the hour still running, so this range can hold up to an hour more than previous_period. previous_period.attacked_sites has every site attacked_sites lists, attacked then or not, and the sites most attacked then. Before counts_pruned_before the hourly counts were deleted (retention.aggregate_days): no data, not zero.";

    public ToolAnswer WebSummary(string? range = null, int? site = null) => Guard("web_summary", () =>
    {
        var period = ParseWebRange(range, Now);
        CheckSite(site);
        return Answer("web_summary", period, (store, body, notes) =>
        {
            var web = new WebEvidenceQueries(store);
            var sites = web.Sites();
            var siteId = KnownSite(sites, site);
            body["coverage"] = WebCoverage(web, WebSiteWatch.From(store, Now), sites, period, siteId);
            var summary = web.Summary(period.From, period.To, siteId);
            var rules = web.RuleCounts(period.From, period.To, siteId);
            body["detail"] = DetailStatement(summary.FindingsFrom is null);
            body["result"] = new JsonObject
            {
                ["site_id"] = siteId,
                ["counted_hours"] = new JsonObject { ["from"] = Iso(summary.HoursFrom), ["to"] = Iso(summary.HoursTo) },
                ["requests"] = summary.Requests,
                ["client_errors"] = summary.ClientErrors,
                ["server_errors"] = summary.ServerErrors,
                ["bytes_received"] = summary.BytesReceived,
                ["findings"] = summary.Findings,
                ["observations"] = summary.Observations,
                ["wp_login_posts"] = summary.LoginPosts,
                ["xmlrpc_posts"] = summary.XmlrpcPosts,
                ["addresses_kept"] = summary.Sources,
                ["addresses_never_counted_against"] = summary.ProtectedSources,
                ["findings_pruned_before"] = summary.FindingsFrom is { } pruned ? Iso(pruned) : null,
                ["rules_and_observations"] = RulesNode(rules),
                ["truncated"] = rules.Count > MaxLimit,
                ["web_block_list"] = WebBlockSummary(ReadWebBlock(store, Blocks(store)))
            };
            WebNotes(notes, sites);
            JsonObject? attacked = null;
            if (siteId is null)
            {
                body["result"]!["attacked_sites"] = attacked = AttackedSites(web, period);
                notes.Add(AttackedSitesNote);
            }
            var files = web.AnsweredFiles(period.From, period.To, siteId, DefaultLimit + 1);
            if (files.Count > 0)
            {
                body["result"]!["php_files_that_answered"] = new JsonObject
                {
                    ["files"] = new JsonArray(files.Take(DefaultLimit).Select(f => (JsonNode)AnsweredFileNode(f, sites)).ToArray()),
                    ["truncated"] = files.Count > DefaultLimit,
                    ["paths_withheld"] = !access.DetailedRecords
                };
                notes.Add(AnsweredFilesNote);
            }
            var unstored = web.Unstored(period.From, period.To, siteId);
            if (unstored is not { Findings: 0, Observations: 0 })
            {
                body["result"]!["counted_only"] = new JsonObject { ["findings"] = unstored.Findings, ["observations"] = unstored.Observations };
                notes.Add(UnstoredNote);
            }
            AddFailing(body["result"]!, web, period, siteId);
            notes.Add(FailingRoutesNote);
            body["result"]!["previous_period"] = PreviousPeriod(store, web, period, summary.HoursFrom, siteId, attacked);
            notes.Add(PreviousPeriodNote);
            notes.Add(WebObservations);
            notes.Add(WebBlockNote);
            if (summary.FindingsFrom is not null)
                notes.Add("Findings before findings_pruned_before were pruned from the store; the hourly counts remain.");
        });
    });

    public ToolAnswer WebTopSources(string? range = null, int? site = null, int limit = DefaultLimit) =>
        Guard("web_top_sources", () =>
        {
            var period = ParseWebRange(range, Now);
            CheckSite(site);
            CheckLimit(limit);
            return Answer("web_top_sources", period, (store, body, notes) =>
            {
                var web = new WebEvidenceQueries(store);
                var sites = web.Sites();
                var siteId = KnownSite(sites, site);
                body["coverage"] = WebCoverage(web, WebSiteWatch.From(store, Now), sites, period, siteId);
                var summary = web.Summary(period.From, period.To, siteId);
                var sources = web.TopSources(period.From, period.To, siteId, limit + 1);
                var labels = Labels(store);
                var blocks = Blocks(store);
                AddFirewallReading(body, notes, blocks);
                var webBlock = ReadWebBlock(store, blocks);
                body["result"] = new JsonObject
                {
                    ["site_id"] = siteId,
                    ["counted_hours"] = new JsonObject { ["from"] = Iso(summary.HoursFrom), ["to"] = Iso(summary.HoursTo) },
                    ["total_addresses_kept"] = summary.Sources,
                    ["addresses_never_counted_against"] = summary.ProtectedSources,
                    ["sources"] = new JsonArray(sources.Take(limit).Select(s => (JsonNode)new JsonObject
                    {
                        ["address"] = Address(s.Address),
                        ["label"] = labels.Find(s.Address),
                        ["requests"] = s.Requests,
                        ["client_errors"] = s.ClientErrors,
                        ["findings"] = s.Findings,
                        ["observations"] = s.Observations,
                        ["wp_login_posts"] = s.LoginPosts,
                        ["xmlrpc_posts"] = s.XmlrpcPosts,
                        ["sites"] = s.Sites,
                        ["first"] = Iso(s.First),
                        ["last"] = Iso(s.Last),
                        ["network"] = Address(s.Network),
                        ["other_sources_in_network"] = s.Neighbors,
                        ["firewall"] = FirewallMark(blocks, s.Address),
                        ["network_firewall"] = FirewallMark(blocks, s.Network),
                        ["web_block_list"] = WebBlockMark(webBlock, s.Address, whole: false)
                    }).ToArray()),
                    ["truncated"] = sources.Count > limit,
                    ["web_block_list"] = WebBlockWindow(webBlock)
                };
                WebNotes(notes, sites);
                notes.Add(KeptAddresses);
                notes.Add(WebBlockNote);
                notes.Add("Addresses the evidence never counts against (this host, the allow-list, private ranges, proxied sites) are not listed; addresses_never_counted_against counts them.");
            });
        });

    public ToolAnswer WebFindings(string? range = null, int? site = null, string? address = null, int limit = DefaultLimit) =>
        Guard("web_findings", () =>
        {
            var period = ParseWebRange(range, Now);
            CheckSite(site);
            CheckLimit(limit);
            var canonical = address is null ? null : ParseAddress("address", address);
            return Answer("web_findings", period, (store, body, notes) =>
            {
                var web = new WebEvidenceQueries(store);
                var sites = web.Sites();
                var siteId = KnownSite(sites, site);
                body["coverage"] = WebCoverage(web, WebSiteWatch.From(store, Now), sites, period, siteId);
                var found = web.Findings(period.From, period.To, siteId, canonical, limit + 1);
                var pruned = web.Summary(period.From, period.To, siteId).FindingsFrom;
                body["detail"] = DetailStatement(pruned is null);
                body["result"] = new JsonObject
                {
                    ["site_id"] = siteId,
                    ["address"] = canonical,
                    ["findings"] = new JsonArray(found.Take(limit).Select(f => (JsonNode)FindingNode(f, sites)).ToArray()),
                    ["truncated"] = found.Count > limit,
                    ["paths_withheld"] = !access.DetailedRecords
                };
                WebNotes(notes, sites);
                notes.Add("Newest first. live=false marks a line read by the catch-up when the sensor started: history, which nothing that decides ever reads.");
                notes.Add("WEB-OBS-002 and WEB-OBS-003 (POSTs to wp-login.php and xmlrpc.php) are counted, not stored per request: web_summary and web_top_sources have them.");
                if (pruned is { } before)
                    notes.Add($"Findings before {Iso(before)} were pruned from the store; only their hourly counts remain.");
            });
        });

    public ToolAnswer AddressReport(string address, string? range = null) => Guard("address_report", () =>
    {
        var canonical = ParseAddress("address", address);
        var period = ParseWebRange(range, Now, defaultRange: "7d");
        return Answer("address_report", period, (store, body, notes) =>
        {
            var queries = new EvidenceQueries(store);
            var web = new WebEvidenceQueries(store);
            var allowed = access.DetailedRecords;
            body["coverage"] = WithSqlAuditing(store, CoverageStatement(queries.Coverage(period.From, period.To), period,
                [EvidenceWriter.RawSource, EvidenceWriter.SqlServerSource, WebEvidenceWriter.SensorSource]));

            var history = queries.SourceHistory(canonical, period.From, period.To, recent: 0);
            var attempts = history.Timeline.Sum(b => b.Attempts);
            var logons = new JsonObject
            {
                ["in_range"] = attempts,
                ["on_nonexistent_accounts"] = history.Timeline.Sum(b => b.UnknownAccount),
                ["first_seen_ever"] = history.FirstSeen is { } first ? Iso(first) : null,
                ["days_seen_ever"] = history.DaysSeen
            };
            if (history.Detailed) logons["distinct_accounts_tried"] = history.Accounts.Count;
            if (allowed && history.Detailed)
                logons["accounts_tried"] = new JsonArray(history.Accounts.Take(DefaultLimit).Select(a => (JsonNode)new JsonObject
                {
                    ["account"] = Untrusted(a.Account, EvidenceText.MaxAccountLength),
                    ["failed_logons"] = a.Count
                }).ToArray());

            var sites = web.Sites();
            var kept = web.TopSources(period.From, period.To, null, WebEvidenceQueries.MaxSources, includeProtected: true)
                .FirstOrDefault(s => s.Address == canonical);
            var findings = web.Findings(period.From, period.To, null, canonical, DefaultLimit + 1);
            var webNode = new JsonObject
            {
                ["kept"] = kept is not null,
                ["requests"] = kept?.Requests ?? 0,
                ["client_errors"] = kept?.ClientErrors ?? 0,
                ["findings"] = kept?.Findings ?? 0,
                ["observations"] = kept?.Observations ?? 0,
                ["wp_login_posts"] = kept?.LoginPosts ?? 0,
                ["xmlrpc_posts"] = kept?.XmlrpcPosts ?? 0,
                ["sites"] = kept?.Sites ?? 0,
                ["first"] = kept is null ? null : Iso(kept.First),
                ["last"] = kept is null ? null : Iso(kept.Last),
                ["never_counted_against"] = ProtectionNode(kept?.Protection),
                ["rules_and_observations"] = RulesNode(web.RuleCounts(period.From, period.To, null, canonical)),
                ["recent_findings"] = new JsonArray(findings.Take(DefaultLimit).Select(f => (JsonNode)FindingNode(f, sites)).ToArray()),
                ["truncated"] = findings.Count > DefaultLimit,
                // Only of an address the evidence keeps, and only its errors: where it got an answer is in its findings or nowhere.
                ["failing_routes"] = new JsonArray(web.AddressRoutes(period.From, period.To, canonical, limit: RoutesPerAnswer).Select(r => (JsonNode)RouteNode(r)).ToArray())
            };

            var decisions = queries.DecisionsAbout(canonical, period.From, period.To, DefaultLimit + 1);
            var active = queries.ActiveDecisions(Now);
            var inForce = active.For(canonical);
            var options = DefenseOptions.Read(new EvidenceSettings(store));
            var single = AddressRanges.Single(IPAddress.Parse(canonical));
            var allowEntry = options.Allow.Where(n => AddressRanges.Overlaps(n, single)).Select(n => (IPNetwork?)n).FirstOrDefault();
            var privateRange = AddressRanges.PrivateRangeOf(single);
            var blocks = Blocks(store);
            AddFirewallReading(body, notes, blocks);
            var webBlock = ReadWebBlock(store, blocks);
            var webBlockNode = WebBlockWindow(webBlock);
            webBlockNode["this_address"] = WebBlockMark(webBlock, canonical, whole: true);

            body["result"] = new JsonObject
            {
                ["address"] = canonical,
                ["network"] = EvidenceQueries.Network(canonical),
                ["label"] = Labels(store).Find(canonical),
                ["firewall"] = FirewallMark(blocks, canonical),
                ["network_firewall"] = FirewallMark(blocks, EvidenceQueries.Network(canonical)),
                ["seen_in_range"] = new JsonObject
                {
                    ["failed_logons"] = attempts > 0,
                    ["web"] = kept is not null || findings.Count > 0,
                    ["decisions"] = decisions.Count > 0
                },
                ["engine_protection"] = new JsonObject
                {
                    ["allow_list_entry"] = allowEntry is { } entry ? AddressRanges.Text(entry) : null,
                    ["special_address"] = AddressRanges.SpecialKind(single),
                    ["private_range"] = privateRange is { } privateNetwork ? AddressRanges.Text(privateNetwork) : null,
                    ["private_ranges_decided_against"] = options.IncludePrivate
                },
                ["decision_in_force"] = inForce is null ? null : DecisionNode(inForce),
                ["decisions_in_force_known"] = active.CollectorCurrent,
                ["decisions"] = new JsonArray(decisions.Take(DefaultLimit).Select(d => (JsonNode)DecisionNode(d)).ToArray()),
                ["decisions_truncated"] = decisions.Count > DefaultLimit,
                ["failed_logons"] = logons,
                ["web"] = webNode,
                ["web_block_list"] = webBlockNode
            };
            body["detail"] = DetailStatement(history.Detailed);

            notes.Add("One address across every source in the store. A source the coverage section shows as a gap proves nothing about this address in that time.");
            notes.Add("decisions is an audit trail about the address and its /24 or /64, not the current state. decision_in_force is what the engine holds now, and is null whenever decisions_in_force_known is false because the collector is not recording.");
            notes.Add("engine_protection is what the decision engine reads from the store (ADR 0009, section 4). Whether the address is one of this host's own is decided by the collector, and web evidence records it under never_counted_against.");
            notes.Add(WebEvidenceOnly);
            notes.Add(WebBlockNote);
            if (!allowed) notes.Add(WithheldBySetting);
            if (!allowed) notes.Add(SiteDetailWithheld);
            if (!history.Detailed) notes.Add(PrunedFromStore);
            notes.Add("first_seen_ever and days_seen_ever cover everything the store still holds for this address's failed logons, not only this range.");
        });
    });

    // ---------------------------------------------------------------------------------------------
    //  Web helpers
    // ---------------------------------------------------------------------------------------------

    /// <summary>
    /// The ranges <c>wpshield web</c> takes. Web evidence keeps findings for a shorter time than 90 days
    /// and counts requests per hour, so a 90-day answer would be mostly pruned history.
    /// </summary>
    internal static TimeRange ParseWebRange(string? range, DateTimeOffset now, string defaultRange = "24h")
    {
        var name = (range ?? defaultRange).Trim().ToLowerInvariant();
        if (!WebRangeNames.Contains(name, StringComparer.Ordinal))
            throw new ToolArgumentException("range", "range is one of 1h, 6h, 24h, 7d or 30d.", range);
        return ParseRange(name, null, null, now);
    }

    private static void CheckSite(int? site)
    {
        if (site is < 1)
            throw new ToolArgumentException("site", "site is an IIS site ID: a whole number from 1, the number of its W3SVC log folder.",
                site.Value.ToString(CultureInfo.InvariantCulture));
    }

    /// <summary>The site asked about, which the sensor must know: an unknown ID is a mistake to correct, not an empty site.</summary>
    private static long? KnownSite(IReadOnlyList<WebSiteCoverage> sites, int? site)
    {
        if (site is not { } id) return null;
        if (sites.Any(s => s.SiteId == id)) return id;
        throw new ToolArgumentException("site", "The IIS log sensor knows no site with this ID. web_summary lists the IDs it knows.",
            id.ToString(CultureInfo.InvariantCulture));
    }

    /// <summary>Coverage first: the sensor's intervals (or one site's) and every site the sensor knows, with its state.</summary>
    private JsonObject WebCoverage(WebEvidenceQueries web, WebSiteWatch watch, IReadOnlyList<WebSiteCoverage> sites, TimeRange period, long? siteId)
    {
        var source = siteId is { } id ? WebEvidenceWriter.SiteSource(id) : WebEvidenceWriter.SensorSource;
        var coverage = CoverageStatement(web.Coverage(period.From, period.To), period, [source]);
        IReadOnlyList<WebSiteCoverage> listed = siteId is null ? sites : [.. sites.Where(s => s.SiteId == siteId)];
        coverage["sites"] = new JsonObject
        {
            ["known"] = sites.Count,
            // Unknown is never none: without a current reading there is no count of sites not read.
            ["not_read_is_known"] = watch.Known,
            ["why_unknown"] = watch.Unknown is null ? null : Code(watch.Unknown),
            ["read"] = watch.Known ? watch.Read : null,
            ["not_read"] = watch.Known ? watch.NeedYou.Count : null,
            ["not_read_on_purpose"] = watch.OnPurpose,
            ["no_requests_yet"] = watch.Count(WebSiteReading.NoRequestsYet),
            ["ignored_no_http_binding"] = watch.Count(WebSiteReading.NoHttp),
            ["no_longer_in_iis"] = watch.Count(WebSiteReading.Removed),
            ["sites"] = new JsonArray(listed.Take(MaxLimit).Select(s => (JsonNode)SiteNode(s, SiteState(watch, s.SiteId))).ToArray()),
            ["truncated"] = listed.Count > MaxLimit
        };
        return coverage;
    }

    /// <summary>One site's state in the words every web answer uses.</summary>
    private static string SiteState(WebSiteWatch watch, long siteId) => watch.Sites.FirstOrDefault(s => s.Site.SiteId == siteId) switch
    {
        null => "not-known-to-the-web-sensor",
        { Reading: WebSiteReading.Read } => "read",
        { Reading: WebSiteReading.NotRead, OnPurpose: true } => "not-read-on-purpose",
        { Reading: WebSiteReading.NotRead } => "not-read",
        { Reading: WebSiteReading.NoRequestsYet } => "no-requests-yet",
        { Reading: WebSiteReading.Starting } => "not-tried-yet",
        { Reading: WebSiteReading.NoHttp } => "ignored",
        _ => "no-longer-in-iis"
    };

    private JsonObject SiteNode(WebSiteCoverage site, string state)
    {
        var node = new JsonObject
        {
            ["site_id"] = site.SiteId,
            ["state"] = state,
            ["status"] = Code(site.Status),
            ["reason"] = site.Reason is null ? null : Code(site.Reason),
            ["proxied"] = site.Proxied
        };
        if (access.DetailedRecords)
        {
            node["name"] = Untrusted(site.Name, WebEvidenceWriter.MaxSiteNameLength);
            node["remedy"] = site.Remedy is null ? null : Untrusted(site.Remedy, 300);
        }
        return node;
    }

    /// <summary>
    /// The sites that took attack signals, the most attacked first, then those where only a stray PHP file answered: the same query, and so the same numbers, as the
    /// desktop's "Attacks by site". The hour or day of the peak stands for the map, which would be a long answer.
    /// </summary>
    private JsonObject AttackedSites(WebEvidenceQueries web, TimeRange period)
    {
        var map = web.SiteMap(period.From, period.To, daily: period.To - period.From > TimeSpan.FromHours(25));
        var listed = map.Sites.Where(s => s.Signals > 0 || s.Observations > 0).ToArray();
        // A site where a stray PHP file answered is never cut off by twenty noisier ones.
        var shown = listed.Where((s, i) => i < DefaultLimit || s.Observations > 0).Take(MaxSitesListed).ToArray();
        // The observation has its own complete count, so its stored rows are not listed as a second, smaller one.
        var rules = web.SiteRules(period.From, period.To).Where(rule => rule.Id != WebObservationIds.PhpOutsideEntryPoints)
            .ToLookup(rule => rule.SiteId);
        return new JsonObject
        {
            ["signals"] = map.Signals,
            ["sites_with_signals"] = listed.Count(s => s.Signals > 0),
            ["sites"] = new JsonArray(shown.Select(s =>
            {
                var node = new JsonObject
                {
                    ["site_id"] = s.SiteId,
                    ["signals"] = s.Signals,
                    ["share_of_signals"] = s.Signals == 0 ? 0 : Math.Round((double)s.Signals / map.Signals, 3),
                    ["findings"] = s.Findings,
                    ["wp_login_posts"] = s.LoginPosts,
                    ["xmlrpc_posts"] = s.XmlrpcPosts,
                    ["observations"] = s.Observations,
                    ["rules"] = new JsonArray(rules[s.SiteId].Take(RulesPerSite).Select(r => (JsonNode)new JsonObject
                    {
                        ["id"] = Code(r.Id),
                        ["score"] = r.Score,
                        ["requests"] = r.Requests,
                        ["answered_2xx"] = r.Answered
                    }).ToArray()),
                    ["attacking_addresses"] = s.Addresses,
                    ["signals_from_protected_addresses"] = s.ProtectedSignals,
                    ["behind_proxy"] = s.Proxied,
                    ["coverage"] = CoverageWord(s.Coverage),
                    ["peak"] = s.Peak is not { } peak ? null : new JsonObject
                    {
                        ["from"] = Iso(map.Periods[peak].Start),
                        ["to"] = Iso(map.Periods[peak].End),
                        ["signals"] = s.Cells[peak].Signals
                    }
                };
                if (access.DetailedRecords && s.Name is { } name) node["name"] = Untrusted(name, WebEvidenceWriter.MaxSiteNameLength);
                return (JsonNode)node;
            }).ToArray()),
            ["truncated"] = listed.Length > shown.Length || map.Truncated
        };
    }

    private static string CoverageWord(WebCellCoverage coverage) =>
        coverage == WebCellCoverage.Full ? "complete" : coverage == WebCellCoverage.Partial ? "partial" : "not-recorded";

    /// <summary>
    /// The same counts over the window of the same length just before the hours this answer counts, so a reader can tell
    /// what changed (ADR 0010, amendment 16). It ends where those hours start, so no hour is counted twice, and starts on
    /// the hour, so it counts exactly its own length. Hours older than the hourly counts are kept are no data, whatever a
    /// coverage interval that reaches into them says.
    /// </summary>
    private JsonObject PreviousPeriod(EvidenceStore store, WebEvidenceQueries web, TimeRange period, DateTimeOffset countedFrom,
        long? siteId, JsonObject? attacked)
    {
        var length = period.To - (period.RequestedFrom ?? period.From);
        var previous = new TimeRange(countedFrom - length, countedFrom, "previous");
        var kept = Now - TimeSpan.FromDays(new EvidenceSettings(store).Get<int>("retention.aggregate_days"));
        var read = web.Coverage(previous.From, previous.To).Where(c => c.To > kept)
            .Select(c => c.From < kept ? c with { From = kept } : c).ToArray();
        var source = siteId is { } id ? WebEvidenceWriter.SiteSource(id) : WebEvidenceWriter.SensorSource;
        var counts = web.Summary(previous.From, previous.To, siteId);
        var node = new JsonObject
        {
            ["from"] = Iso(previous.From),
            ["to"] = Iso(previous.To),
            ["coverage"] = CoverageStatement(read, previous, [source]),
            ["counts_pruned_before"] = kept > previous.From ? Iso(kept) : null,
            ["requests"] = counts.Requests,
            ["client_errors"] = counts.ClientErrors,
            ["server_errors"] = counts.ServerErrors,
            ["findings"] = counts.Findings,
            ["observations"] = counts.Observations,
            ["wp_login_posts"] = counts.LoginPosts,
            ["xmlrpc_posts"] = counts.XmlrpcPosts,
            ["addresses_kept"] = counts.Sources
        };
        if (attacked is not null) node["attacked_sites"] = PreviousSites(web, previous, attacked);
        return node;
    }

    /// <summary>
    /// The sites of the period before: every site the answer ranks now, attacked then or not, and the most attacked then,
    /// chosen as <see cref="AttackedSites"/> chooses. A site that went quiet is not missing, and one whose log was not read
    /// then says so instead of reading as zero.
    /// </summary>
    private JsonObject PreviousSites(WebEvidenceQueries web, TimeRange previous, JsonObject attacked)
    {
        var ranked = attacked["sites"]!.AsArray().Select(site => (long)site!["site_id"]!).ToHashSet();
        var map = web.SiteMap(previous.From, previous.To, daily: previous.To - previous.From > TimeSpan.FromHours(25), now: Now);
        var listed = map.Sites.Where(s => s.Signals > 0 || s.Observations > 0).ToArray();
        var then = listed.Where((s, i) => i < DefaultLimit || s.Observations > 0).Take(MaxSitesListed).Select(s => s.SiteId).ToHashSet();
        var shown = map.Sites.Where(s => ranked.Contains(s.SiteId) || then.Contains(s.SiteId)).ToArray();
        return new JsonObject
        {
            ["signals"] = map.Signals,
            ["sites_with_signals"] = listed.Count(s => s.Signals > 0),
            ["sites"] = new JsonArray(shown.Select(s =>
            {
                var node = new JsonObject
                {
                    ["site_id"] = s.SiteId,
                    ["signals"] = s.Signals,
                    ["findings"] = s.Findings,
                    ["wp_login_posts"] = s.LoginPosts,
                    ["xmlrpc_posts"] = s.XmlrpcPosts,
                    ["observations"] = s.Observations,
                    ["attacking_addresses"] = s.Addresses,
                    ["behind_proxy"] = s.Proxied,
                    ["coverage"] = CoverageWord(s.Coverage)
                };
                if (access.DetailedRecords && s.Name is { } name) node["name"] = Untrusted(name, WebEvidenceWriter.MaxSiteNameLength);
                return (JsonNode)node;
            }).ToArray()),
            ["truncated"] = listed.Any(s => !ranked.Contains(s.SiteId) && !then.Contains(s.SiteId)) || map.Truncated
        };
    }

    private void AddFailing(JsonNode result, WebEvidenceQueries web, TimeRange period, long? siteId)
    {
        var statuses = web.Statuses(period.From, period.To, siteId);
        var failing = web.FailingRoutes(period.From, period.To, siteId, RoutesPerAnswer);
        result["answered"] = new JsonObject
        {
            ["success_2xx"] = statuses.Success,
            ["redirects_3xx"] = statuses.Redirects,
            ["informational_1xx"] = statuses.Informational,
            ["not_broken_down"] = statuses.NotBrokenDown
        };
        result["error_codes"] = new JsonObject
        {
            ["codes"] = new JsonArray(statuses.Errors.Take(CodesPerAnswer).Select(e => (JsonNode)new JsonObject
            {
                ["code"] = e.Code,
                ["requests"] = e.Requests,
                ["meaning"] = IisStatus.Meaning(e.Status, e.SubStatus)
            }).ToArray()),
            ["truncated"] = statuses.Errors.Count > CodesPerAnswer
        };
        result["failing_routes"] = new JsonObject
        {
            ["server_errors"] = new JsonArray(failing.ServerErrors.Select(r => (JsonNode)RouteNode(r)).ToArray()),
            ["other_server_errors"] = failing.OtherServerErrors,
            ["client_errors"] = new JsonArray(failing.ClientErrors.Select(r => (JsonNode)RouteNode(r)).ToArray()),
            ["other_client_errors"] = failing.OtherClientErrors,
            ["routes_pruned_before"] = failing.RoutesFrom is { } from ? Iso(from) : null,
            ["routes_withheld"] = !access.DetailedRecords
        };
    }

    /// <summary>One failing route. The path leaves only with <c>mcp.detailed_records</c>: it can still name a page or a person.</summary>
    private JsonObject RouteNode(WebRoute route)
    {
        var node = new JsonObject
        {
            ["site_id"] = route.SiteId,
            ["code"] = route.Code,
            ["at_least"] = route.Requests,
            ["last"] = Iso(route.Last)
        };
        if (access.DetailedRecords) node["route"] = Untrusted(route.Path, WebEvidenceWriter.MaxPathLength);
        return node;
    }

    private JsonObject AnsweredFileNode(WebAnsweredFile file, IReadOnlyList<WebSiteCoverage> sites)
    {
        var node = new JsonObject
        {
            ["site_id"] = file.SiteId,
            ["requests"] = file.Requests,
            ["posts"] = file.Posts,
            ["addresses"] = file.Addresses,
            ["address"] = file.Address is { } address ? Address(address) : null,
            ["first"] = Iso(file.First),
            ["last"] = Iso(file.Last)
        };
        if (access.DetailedRecords)
        {
            var name = sites.FirstOrDefault(s => s.SiteId == file.SiteId)?.Name;
            node["site"] = name is null ? null : Untrusted(name, WebEvidenceWriter.MaxSiteNameLength);
            node["path"] = Untrusted(file.Path, WebEvidenceWriter.MaxPathLength);
        }
        return node;
    }

    private JsonObject FindingNode(WebFindingRecord finding, IReadOnlyList<WebSiteCoverage> sites)
    {
        var node = new JsonObject
        {
            ["time"] = Iso(finding.Timestamp),
            ["site_id"] = finding.SiteId,
            ["address"] = Address(finding.Address),
            ["method"] = Code(finding.Method),
            ["status"] = finding.Status,
            ["rules"] = new JsonArray(finding.Hits.Take(MaxLimit).Select(h => (JsonNode)Code(h.Id)).ToArray()),
            ["score"] = finding.Score,
            ["live"] = finding.Live,
            ["proxied"] = finding.Proxied,
            ["never_counted_against"] = ProtectionNode(finding.Protection)
        };
        if (access.DetailedRecords)
        {
            var name = sites.FirstOrDefault(s => s.SiteId == finding.SiteId)?.Name;
            node["site"] = name is null ? null : Untrusted(name, WebEvidenceWriter.MaxSiteNameLength);
            node["path"] = Untrusted(finding.Path, WebEvidenceWriter.MaxPathLength);
            node["user_agent"] = Untrusted(finding.UserAgent, WebEvidenceWriter.MaxUserAgentLength);
        }
        return node;
    }

    private static JsonArray RulesNode(IReadOnlyList<WebRuleCount> rules) =>
        new(rules.Take(MaxLimit).Select(r => (JsonNode)new JsonObject
        {
            ["id"] = Code(r.Id),
            ["requests"] = r.Requests,
            ["kind"] = r.Observation ? "observation" : "rule"
        }).ToArray());

    /// <summary>
    /// Why the evidence never counts against an address, as a stable code. The sensor stores the reason as
    /// a phrase; a phrase it does not write is returned wrapped, like any other unexpected stored text.
    /// </summary>
    private static JsonNode? ProtectionNode(string? protection) => protection switch
    {
        null => null,
        "on the allow-list" => "allow-list",
        "a private range" => "private-range",
        "an address of this host" => "this-host",
        "a loopback address" => "loopback",
        "a link-local address" => "link-local",
        "the unspecified address" => "unspecified",
        _ => Untrusted(protection, 64)
    };

    private void WebNotes(List<string> notes, IReadOnlyList<WebSiteCoverage> sites)
    {
        notes.Add(WebEvidenceOnly);
        notes.Add(WebHours);
        if (sites.Count == 0) notes.Add(NoSiteKnown);
        if (!access.DetailedRecords) notes.Add(SiteDetailWithheld);
    }
}
