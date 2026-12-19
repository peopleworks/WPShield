using System.Globalization;
using System.Net;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using WPShield.Cli.Install;
using WPShield.Evidence;

namespace WPShield.Cli;

/// <summary>
/// <c>wpshield web</c> - what the IIS logs showed (ADR 0011), from the evidence store, read-only. The same
/// store access, exit codes and cleaning as <c>wpshield attacks</c> and <c>decisions</c>.
/// </summary>
/// <remarks>
/// <para>
/// <b>Coverage comes first.</b> A site whose log nobody could read and a quiet site must never look alike,
/// so the answer starts with which sites were read and which were not, and why, before any count.
/// </para>
/// <para>
/// <b>Paths and user agents are attacker-chosen.</b> They were normalized, cleaned and bounded before
/// they were stored; they are cleaned again for the console and labelled as untrusted.
/// </para>
/// </remarks>
internal static class WebCommand
{
    public const string Help = """
        wpshield web - what the IIS logs of this host showed, from the evidence store (ADR 0011). Reads only.

        Usage: wpshield web [--range 1h|6h|24h|7d|30d] [--site <id|name>] [--source <ip>] [--store PATH] [--json|--markdown]

          --range <r>     How far back. Default: 24h. Ranges from 24h up start on a whole hour.
          --site <s>      One IIS site, by ID (the number in its W3SVC log folder) or by name.
          --source <ip>   One address: its counts on every site, where it got errors, and its findings.
          --store <path>  The evidence store.
                          Default: %ProgramData%\WPShield\evidence\wpshield-evidence.db
          --json          One JSON document on stdout. Errors go to stderr.
          --markdown      One site report on stdout, without source addresses. Requires --site;
                          cannot be combined with --json or --source.

        EVIDENCE ONLY. The decision engine decides nothing from web evidence. Only your web block list is
        built from it: wpshield proposals --web.

        What is recorded (the service or foreground validation reads each site's W3C log):
          findings       requests a request-path rule flagged, the same rules the gateway runs
                         (WP-PATH-001 ...), with the normalized path - never the logged one
          WEB-OBS-001    a 2xx answer to a .php file that is not a WordPress entry point: how a
                         webshell answers. An observation: evidence only, never a score
          WEB-OBS-002    a POST to wp-login.php, counted per address and hour
          WEB-OBS-003    a POST to xmlrpc.php, counted per address and hour
          failing routes the busiest routes answered 5xx and 4xx per site and hour, with the IIS
                         status and substatus (500.30). Numbers and identifiers in them are
                         replaced: /orders/{n}/lines. An error that HTTP.sys answers itself, such
                         as some 503s, is not in the IIS log and is not here
        Requests are counted per site and hour, so totals cover the whole hours that overlap the
        range. Addresses are kept per hour only when they were flagged or sent more than 50 client
        errors. The query string, the referer and the user name of a request are never read.

        Exit codes:
          0   answered
          1   an argument was wrong, or the store could not be opened (not elevated, access denied)
          2   the store cannot be read by this build, or the sensor recorded nothing for the range
          3   there is no evidence store
        """;

    internal const int TopShown = 20;
    internal const int FindingsShown = 25;
    internal const int RoutesShown = 15;
    private static readonly string[] Known = ["--range", "--site", "--source", "--store", "--json", "--markdown"];

    public static int Run(CliOptions arguments, TextWriter output, TextWriter error) =>
        Run(arguments, output, error, EvidenceStore.DefaultPath, EvidenceAccess.IsElevated, () => DateTimeOffset.UtcNow);

    internal static int Run(CliOptions arguments, TextWriter output, TextWriter error, string defaultStore,
        Func<bool> elevated, Func<DateTimeOffset> now)
    {
        ArgumentNullException.ThrowIfNull(arguments);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);

        arguments.RejectUnknown(Known);
        arguments.RejectRepeated();
        if (arguments.Get("--json") is not null) throw new CliArgumentException("--json takes no value.");
        if (arguments.Get("--markdown") is not null) throw new CliArgumentException("--markdown takes no value.");
        var markdown = arguments.Has("--markdown");
        if (markdown && !arguments.Has("--site")) throw new CliArgumentException("--markdown requires --site.");
        if (markdown && (arguments.Has("--json") || arguments.Has("--source")))
            throw new CliArgumentException("--markdown cannot be combined with --json or --source.");
        var range = "24h";
        if (arguments.Has("--range"))
        {
            range = arguments.Get("--range")?.Trim().ToLowerInvariant() ?? "";
            if (!EvidenceRanges.IsName(range)) throw new CliArgumentException("--range must be one of 1h, 6h, 24h, 7d or 30d.");
        }
        string? siteText = null;
        if (arguments.Has("--site"))
        {
            siteText = arguments.Get("--site")?.Trim();
            if (string.IsNullOrEmpty(siteText) || siteText.Length > WebEvidenceWriter.MaxSiteNameLength || siteText.Any(char.IsControl))
                throw new CliArgumentException("--site requires a site ID or an IIS site name.");
        }
        string? source = null;
        if (arguments.Has("--source"))
        {
            source = IPAddress.TryParse(arguments.Get("--source")?.Trim(), out var address)
                ? (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString()
                : throw new CliArgumentException("--source must be one IP address, for example 203.0.113.7.");
        }
        var path = AttacksCommand.StorePath(arguments, defaultStore);
        var json = arguments.Has("--json");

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
                var queries = new WebEvidenceQueries(store);
                var sites = queries.Sites();
                WebSiteCoverage? site = null;
                if (siteText is not null)
                {
                    site = long.TryParse(siteText, NumberStyles.None, CultureInfo.InvariantCulture, out var id)
                        ? sites.FirstOrDefault(s => s.SiteId == id)
                        : sites.FirstOrDefault(s => string.Equals(s.Name, siteText, StringComparison.OrdinalIgnoreCase));
                    if (site is null)
                    {
                        error.WriteLine($"ERROR: the sensor knows no site '{NetworkMonitorCommand.ConsoleLabel(siteText)}'. " +
                            "Run without --site to list the sites it knows.");
                        return 1;
                    }
                }
                var window = EvidenceRanges.Window(range, now());
                return markdown && site is not null
                    ? WebMarkdownReport.Write(output, queries, site, window)
                    : Answer(output, path, queries, WebSiteWatch.From(store, now()), sites, site, source, window, json);
            }
            catch (Exception ex) when (ex is SqliteException or InvalidOperationException or InvalidCastException or FormatException)
            {
                error.WriteLine("ERROR: the evidence store could not be read: " + NetworkMonitorCommand.ConsoleLabel(ex.Message));
                return 2;
            }
        }
    }

    private static int Answer(TextWriter output, string path, WebEvidenceQueries queries, WebSiteWatch watch,
        IReadOnlyList<WebSiteCoverage> sites, WebSiteCoverage? site, string? source, EvidenceWindow window, bool json)
    {
        var siteId = site?.SiteId;
        var sourceName = siteId is null ? WebEvidenceWriter.SensorSource : WebEvidenceWriter.SiteSource(siteId.Value);
        var coverage = CoverageReport.Analyse(queries.Coverage(window.From, window.To), window.From, window.To, sourceName);
        var summary = queries.Summary(window.From, window.To, siteId);
        var rules = queries.RuleCounts(window.From, window.To, siteId, source);
        var top = source is null ? queries.TopSources(window.From, window.To, siteId, TopShown + 1) : [];
        var one = source is null ? null
            : queries.TopSources(window.From, window.To, siteId, WebEvidenceQueries.MaxSources, includeProtected: true)
                .FirstOrDefault(s => s.Address == source);
        var findings = queries.Findings(window.From, window.To, siteId, source, FindingsShown + 1);
        var statuses = source is null ? queries.Statuses(window.From, window.To, siteId) : null;
        var failing = source is null ? queries.FailingRoutes(window.From, window.To, siteId, RoutesShown) : null;
        var own = source is null ? [] : queries.AddressRoutes(window.From, window.To, source, siteId, RoutesShown);
        var noData = coverage.State == CoverageReport.None && summary.Requests == 0 && findings.Count == 0;

        if (json)
        {
            output.WriteLine(JsonSerializer.Serialize(new Document(path, window.Name, window.From, window.To, summary.HoursFrom, summary.HoursTo,
                "evidence-only", siteId, source,
                sites.Select(s => new SiteDto(s.SiteId, s.Name, s.Status, s.Reason, s.Remedy, s.Proxied, s.UpdatedAt)).ToArray(),
                new WatchDto(watch.Known, watch.Unknown, watch.Total, watch.Read, watch.Known ? watch.NeedYou.Count : null, watch.OnPurpose,
                    watch.Count(WebSiteReading.NoRequestsYet), watch.Known ? watch.NeedYou.Select(s => s.Site.SiteId).ToArray() : []),
                new CoverageDto(coverage.State, coverage.Gaps.Select(g => new GapDto(g.From, g.To, g.Status, g.Reason)).ToArray(), coverage.Omitted),
                noData ? null : summary, noData ? null : rules, noData ? null : (one is null ? top.Take(TopShown).ToArray() : [one]),
                noData ? null : findings.Take(FindingsShown).Select(FindingDto.From).ToArray(), findings.Count > FindingsShown,
                noData || statuses is null ? null : StatusDto.From(statuses), noData || failing is null ? null : RoutesDto.From(failing),
                noData || source is null ? null : own.Select(RouteDto.From).ToArray()), AttacksCommand.JsonOptions));
            return noData ? 2 : 0;
        }

        output.WriteLine($"Evidence store   {NetworkMonitorCommand.ConsoleLabel(path)} (read-only)");
        output.WriteLine($"Range            {window.Describe()}: {AttacksCommand.Minute(window.From)} to {AttacksCommand.Minute(window.To)} UTC");
        output.WriteLine($"Counted hours    {AttacksCommand.Minute(summary.HoursFrom)} to {AttacksCommand.Minute(summary.HoursTo)} UTC " +
            "(requests are counted per site and hour)");
        output.WriteLine("Mode             evidence only - nothing is decided from web evidence; only your web block list is built from it");
        WriteSites(output, watch, site);
        WriteCoverage(output, coverage, site is null ? "Sensor coverage" : "Site coverage");
        output.WriteLine();

        if (noData)
        {
            output.WriteLine("Requests         no data");
            output.WriteLine();
            output.WriteLine("No data: the IIS log sensor recorded nothing for this range - which is not the same as no requests.");
            output.WriteLine("Check the WPShield service and its IIS read grants. With the service stopped, use 'wpshield evidence collect' elevated to validate.");
            return 2;
        }

        if (source is not null)
        {
            output.WriteLine($"Source           {source}  (network {EvidenceQueries.Network(source)})");
            if (one is null)
                output.WriteLine("                 no hourly counts kept: it was not flagged and sent at most 50 client errors in any hour");
            else
            {
                output.WriteLine($"                 requests {AttacksCommand.Number(one.Requests)}, 4xx {AttacksCommand.Number(one.ClientErrors)}, " +
                    $"findings {AttacksCommand.Number(one.Findings)}, observations {AttacksCommand.Number(one.Observations)}, " +
                    $"wp-login POSTs {AttacksCommand.Number(one.LoginPosts)}, xmlrpc POSTs {AttacksCommand.Number(one.XmlrpcPosts)}, " +
                    $"sites {one.Sites}");
                output.WriteLine($"                 first {AttacksCommand.Minute(one.First)}, last {AttacksCommand.Minute(one.Last)} UTC" +
                    (one.Protection is null ? "" : $"; never counted against it: {NetworkMonitorCommand.ConsoleLabel(one.Protection)}"));
            }
        }
        else
        {
            output.WriteLine($"Requests         {AttacksCommand.Number(summary.Requests)}  (4xx {AttacksCommand.Number(summary.ClientErrors)}, " +
                $"5xx {AttacksCommand.Number(summary.ServerErrors)})");
            output.WriteLine($"Answered         2xx {AttacksCommand.Number(statuses!.Success)}, 3xx {AttacksCommand.Number(statuses.Redirects)}" +
                (statuses.NotBrokenDown > 0 ? $"; {AttacksCommand.Number(statuses.NotBrokenDown)} requests of hours with no status codes are in neither (recorded by an earlier version)" : ""));
            output.WriteLine($"Flagged          findings {AttacksCommand.Number(summary.Findings)}, observations {AttacksCommand.Number(summary.Observations)} " +
                $"(WEB-OBS-001), wp-login POSTs {AttacksCommand.Number(summary.LoginPosts)}, xmlrpc POSTs {AttacksCommand.Number(summary.XmlrpcPosts)}");
            output.WriteLine($"Addresses        {AttacksCommand.Number(summary.Sources)} kept" +
                (summary.ProtectedSources > 0
                    ? $", and {AttacksCommand.Number(summary.ProtectedSources)} the evidence never counts against (this host, the allow-list, private ranges, proxied sites)"
                    : ""));
        }
        if (summary.FindingsFrom is { } pruned)
            output.WriteLine($"                 findings before {AttacksCommand.Minute(pruned)} UTC were pruned; the hourly counts remain");
        output.WriteLine();

        if (rules.Count > 0)
        {
            output.WriteLine("Rules and observations");
            AttacksCommand.WriteTable(output, ["ID", "REQUESTS", "KIND"], rules.Select(r => new[]
            {
                NetworkMonitorCommand.ConsoleLabel(r.Id), AttacksCommand.Number(r.Requests), r.Observation ? "observation (evidence only)" : "rule"
            }).ToArray(), rightAligned: [1]);
            output.WriteLine();
        }

        if (failing is not null) WriteFailing(output, failing, statuses!, siteId is null);
        else if (own.Count > 0)
        {
            output.WriteLine("Where it got an error (at least; only errors are kept, and identifiers are replaced)");
            WriteRoutes(output, own, siteId is null);
            output.WriteLine();
        }

        if (source is null)
        {
            if (top.Count == 0)
                output.WriteLine("No address was flagged or sent more than 50 client errors in an hour" +
                    (coverage.State == CoverageReport.Full ? "." : " in the part of this range that was recorded."));
            else
            {
                output.WriteLine("Addresses (kept per hour when flagged, or with more than 50 client errors)");
                AttacksCommand.WriteTable(output, ["ADDRESS", "REQUESTS", "4XX", "FINDINGS", "OBS", "LOGIN", "XMLRPC", "SITES", "NETWORK", "NEIGHBORS", "LAST (UTC)"],
                    top.Take(TopShown).Select(s => new[]
                    {
                        s.Address, AttacksCommand.Number(s.Requests), AttacksCommand.Number(s.ClientErrors), AttacksCommand.Number(s.Findings),
                        AttacksCommand.Number(s.Observations), AttacksCommand.Number(s.LoginPosts), AttacksCommand.Number(s.XmlrpcPosts),
                        s.Sites.ToString(CultureInfo.InvariantCulture), s.Network, AttacksCommand.Number(s.Neighbors), AttacksCommand.Minute(s.Last)
                    }).ToArray(), rightAligned: [1, 2, 3, 4, 5, 6, 7, 9]);
                if (top.Count > TopShown) output.WriteLine($"Showing the top {TopShown}; name a --source or a --site to narrow.");
            }
            output.WriteLine();
        }

        if (findings.Count == 0)
        {
            output.WriteLine("No finding was stored in this range.");
            return 0;
        }
        output.WriteLine("Recent findings - the paths and agents were chosen by whoever sent the request: untrusted text, cleaned");
        AttacksCommand.WriteTable(output, ["TIME (UTC)", "SITE", "ADDRESS", "METHOD", "STATUS", "RULES", "PATH"],
            findings.Take(FindingsShown).Select(f => new[]
            {
                AttacksCommand.Minute(f.Timestamp), f.SiteId.ToString(CultureInfo.InvariantCulture), f.Address,
                NetworkMonitorCommand.ConsoleLabel(f.Method), f.Status.ToString(CultureInfo.InvariantCulture),
                NetworkMonitorCommand.ConsoleLabel(string.Join(',', f.Hits.Select(h => h.Id))) + (f.Live ? "" : " (history)"),
                NetworkMonitorCommand.ConsoleLabel(Bound(f.Path, 120))
            }).ToArray(), rightAligned: [4]);
        if (findings.Count > FindingsShown) output.WriteLine($"Showing the newest {FindingsShown}; narrow with --site or --source, or use --json.");
        return 0;
    }

    /// <summary>The failing routes, 5xx first. What they do not account for is said, so a short list is never read as the whole.</summary>
    private static void WriteFailing(TextWriter output, WebFailingRoutes failing, WebStatusSplit statuses, bool manySites)
    {
        Section("Failing routes: server errors (5xx)", failing.ServerErrors, failing.OtherServerErrors, server: true);
        Section("Failing routes: client errors (4xx)", failing.ClientErrors, failing.OtherClientErrors, server: false);

        void Section(string title, IReadOnlyList<WebRoute> routes, long other, bool server)
        {
            if (routes.Count == 0 && other == 0) return;
            output.WriteLine(title + " - counts are minimums, identifiers are replaced, and a path is untrusted text");
            if (routes.Count > 0) WriteRoutes(output, routes, manySites);
            if (other > 0)
            {
                var codes = statuses.Errors.Where(e => e.Status >= 500 == server).Take(6).Select(e => $"{e.Code} {AttacksCommand.Number(e.Requests)}");
                output.WriteLine($"{AttacksCommand.Number(other)} more in routes not listed. By status code, all of them: {string.Join(", ", codes)}");
            }
            if (failing.RoutesFrom is { } from) output.WriteLine($"Routes before {AttacksCommand.Minute(from)} UTC were pruned; the counts remain.");
            output.WriteLine();
        }
    }

    private static void WriteRoutes(TextWriter output, IReadOnlyList<WebRoute> routes, bool manySites) =>
        AttacksCommand.WriteTable(output, manySites ? ["REQUESTS", "STATUS", "SITE", "LAST (UTC)", "ROUTE", "MEANING"] : ["REQUESTS", "STATUS", "LAST (UTC)", "ROUTE", "MEANING"],
            routes.Select(r =>
            {
                string[] row = [AttacksCommand.Number(r.Requests), r.Code, r.SiteId.ToString(CultureInfo.InvariantCulture), AttacksCommand.Minute(r.Last),
                    NetworkMonitorCommand.ConsoleLabel(Bound(r.Path, 100)), IisStatus.Meaning(r.Status, r.SubStatus) ?? ""];
                return manySites ? row : [.. row[..2], .. row[3..]];
            }).ToArray(), rightAligned: [0]);

    private static void WriteSites(TextWriter output, WebSiteWatch watch, WebSiteCoverage? site)
    {
        if (watch.Sites.Count == 0)
        {
            output.WriteLine("Sites            none known: the IIS log sensor has not run against this store");
            return;
        }
        if (site is not null)
        {
            output.WriteLine($"Site             {site.SiteId} {NetworkMonitorCommand.ConsoleLabel(site.Name)}: {Describe(site)}");
            if (site.Remedy is not null) output.WriteLine($"                 remedy: {NetworkMonitorCommand.ConsoleLabel(site.Remedy)}");
            return;
        }
        if (!watch.Known)
        {
            output.WriteLine($"Sites            {watch.Sites.Count} known; which of them are being read now is unknown: " + watch.Unknown switch
            {
                WebSiteWatch.NotRecording => "the sensor is not recording",
                WebSiteWatch.ConfigurationUnreadable => "the IIS configuration could not be read",
                WebSiteWatch.CentralLogging => "IIS writes one log for every site, which WPShield does not read",
                var reason => NetworkMonitorCommand.ConsoleLabel(reason!)
            });
            // Such a reason covers every site, and so does its remedy: the rows all carry the same one.
            if (watch.Unknown != WebSiteWatch.NotRecording && watch.Sites.Select(s => s.Site.Remedy).FirstOrDefault(r => r is not null) is { } all)
                output.WriteLine($"                 remedy: {NetworkMonitorCommand.ConsoleLabel(all)}");
            return;
        }
        var needing = watch.NeedYou;
        output.WriteLine($"Sites            {watch.Sites.Count} known: {watch.Read} read, {needing.Count} not read" +
            Also(watch.OnPurpose, "not read on purpose (http.unwatched_sites)") +
            Also(watch.Count(WebSiteReading.NoRequestsYet), "with no requests yet") +
            Also(watch.Count(WebSiteReading.Starting), "not tried yet") +
            Also(watch.Count(WebSiteReading.NoHttp), "ignored (no HTTP binding)") +
            Also(watch.Count(WebSiteReading.Removed), "no longer in IIS"));
        var listed = needing.Concat(watch.Sites.Where(s =>
            !s.NeedsYou && s.Reading is (WebSiteReading.NotRead or WebSiteReading.NoRequestsYet or WebSiteReading.Starting))).ToArray();
        foreach (var (problem, reading, onPurpose) in listed.Take(20))
        {
            output.WriteLine($"                   {problem.SiteId} {NetworkMonitorCommand.ConsoleLabel(Bound(problem.Name, 40))}: {Describe(problem)}" +
                (reading == WebSiteReading.NoRequestsYet ? ", no requests yet" : onPurpose ? ", on purpose" : ""));
            if (reading == WebSiteReading.NotRead && !onPurpose && problem.Remedy is not null)
                output.WriteLine($"                     remedy: {NetworkMonitorCommand.ConsoleLabel(problem.Remedy)}");
        }
        if (listed.Length > 20) output.WriteLine($"                   and {listed.Length - 20} more ('--json' lists them all)");

        if (watch.NeedGrant is not { Count: > 0 } denied) return;
        output.WriteLine();
        output.WriteLine($"{denied.Count} site log folder(s) refuse the service. To let it read them, run these lines yourself in a PowerShell");
        output.WriteLine("opened as administrator. They grant read access to those folders only; WPShield never runs them.");
        foreach (var command in IisReadGrants.ForSites(denied)) output.WriteLine("  " + command);

        static string Also(int count, string what) => count > 0 ? $", {count} {what}" : "";
    }

    private static string Describe(WebSiteCoverage site) =>
        (site.Status == "collected" ? "read" : site.Status == "ignored" ? "ignored" : "not read") +
        (site.Reason is null ? "" : $" ({NetworkMonitorCommand.ConsoleLabel(site.Reason)})") +
        (site.Proxied ? ", behind a proxy (http.proxied_sites)" : "");

    private static void WriteCoverage(TextWriter output, CoverageReport coverage, string label)
    {
        var head = label.PadRight(17);
        switch (coverage.State)
        {
            case CoverageReport.Full:
                output.WriteLine($"{head}recorded for the whole range");
                break;
            case CoverageReport.None:
                output.WriteLine($"{head}none: the sensor recorded no interval in this range" + AttacksCommand.Why(coverage.Gaps[0]));
                break;
            default:
                output.WriteLine($"{head}gaps - these times were not read, which is no data, never zero:");
                foreach (var gap in coverage.Gaps)
                    output.WriteLine($"                   {AttacksCommand.Minute(gap.From)} to {AttacksCommand.Minute(gap.To)} UTC{AttacksCommand.Why(gap)}");
                if (coverage.Omitted > 0) output.WriteLine($"                   and {AttacksCommand.Number(coverage.Omitted)} more gap(s)");
                break;
        }
    }

    private static string Bound(string text, int max) => text.Length <= max ? text : text[..(max - 1)] + "…";

    private sealed record Document(string Store, string Range, DateTimeOffset From, DateTimeOffset To, DateTimeOffset CountedFrom,
        DateTimeOffset CountedTo, string Mode, long? Site, string? Source, IReadOnlyList<SiteDto> Sites, WatchDto Watch, CoverageDto Coverage,
        WebSummary? Summary, IReadOnlyList<WebRuleCount>? Rules, IReadOnlyList<WebSource>? Addresses, IReadOnlyList<FindingDto>? Findings,
        bool FindingsTruncated, StatusDto? Statuses, RoutesDto? FailingRoutes, IReadOnlyList<RouteDto>? AddressRoutes);

    /// <summary>The answers by status, for <c>--json</c>.</summary>
    /// <param name="NotBrokenDown">Requests of hours with no status codes: in no other number here.</param>
    private sealed record StatusDto(long Informational, long Success, long Redirects, long NotBrokenDown, IReadOnlyList<CodeDto> Errors)
    {
        public static StatusDto From(WebStatusSplit split) => new(split.Informational, split.Success, split.Redirects, split.NotBrokenDown,
            split.Errors.Select(e => new CodeDto(e.Code, e.Requests, IisStatus.Meaning(e.Status, e.SubStatus))).ToArray());
    }

    private sealed record CodeDto(string Code, long Requests, string? Meaning);

    private sealed record RoutesDto(IReadOnlyList<RouteDto> ServerErrors, IReadOnlyList<RouteDto> ClientErrors, long OtherServerErrors,
        long OtherClientErrors, DateTimeOffset? RoutesFrom)
    {
        public static RoutesDto From(WebFailingRoutes r) => new(r.ServerErrors.Select(RouteDto.From).ToArray(), r.ClientErrors.Select(RouteDto.From).ToArray(),
            r.OtherServerErrors, r.OtherClientErrors, r.RoutesFrom);
    }

    private sealed record RouteDto(long Site, Untrusted Path, string Code, long RequestsAtLeast, DateTimeOffset Last)
    {
        public static RouteDto From(WebRoute r) => new(r.SiteId, new(r.Path), r.Code, r.Requests, r.Last);
    }

    private sealed record SiteDto(long Id, string Name, string Status, string? Reason, string? Remedy, bool Proxied, DateTimeOffset UpdatedAt);

    /// <param name="NotRead">The sites that need the operator, or <see langword="null"/> when nobody can tell: never zero then.</param>
    private sealed record WatchDto(bool Known, string? Unknown, int Sites, int Read, int? NotRead, int NotReadOnPurpose, int NoRequestsYet,
        IReadOnlyList<long> NotReadSites);

    private sealed record CoverageDto(string State, IReadOnlyList<GapDto> Gaps, int Omitted);

    private sealed record GapDto(DateTimeOffset From, DateTimeOffset To, string? Status, string? Reason);

    /// <summary>A finding as JSON. The path and the agent are wrapped as untrusted: the attacker chose them.</summary>
    private sealed record FindingDto(DateTimeOffset Time, long Site, string Address, string Method, int Status, IReadOnlyList<string> Rules,
        int Score, Untrusted Path, Untrusted UserAgent, bool Live, bool Proxied, string? Protection)
    {
        public static FindingDto From(WebFindingRecord f) => new(f.Timestamp, f.SiteId, f.Address, f.Method, f.Status,
            f.Hits.Select(h => h.Id).ToArray(), f.Score, new(f.Path), new(f.UserAgent), f.Live, f.Proxied, f.Protection);
    }

    private sealed record Untrusted(string Value);
}
