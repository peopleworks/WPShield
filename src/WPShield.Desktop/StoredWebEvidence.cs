using WPShield.Cli;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;

namespace WPShield.Desktop;

internal sealed record StoredWebEvidence(EvidenceWindow Window, long? SiteId, IReadOnlyList<WebSiteCoverage> Sites,
    CoverageReport Coverage, CoverageReport? SiteCoverage, WebSummary Summary, IReadOnlyList<WebSource> Sources,
    IReadOnlyList<WebBucket> Timeline, AddressLabels Labels, bool HasData, WebSiteWatch Watch, OperatorBlockIndex? Blocks = null,
    WebSiteMap? SiteMap = null, WebFailingRoutes? Routes = null, WebStatusSplit? Statuses = null);

internal sealed record StoredWebDetail(IReadOnlyList<WebRuleCount> Counts, IReadOnlyList<WebFindingRecord> Findings,
    IReadOnlyList<WebRoute> Routes);

/// <summary>Each read opens and closes its own read-only connection like the Attacks store.</summary>
/// <param name="firewall">
/// The firewall rules for the web block list, read when the list is read: live in the desktop, as <c>wpshield proposals</c>
/// reads them; synthetic in tests and screenshots, which must never read the machine they run on.
/// </param>
/// <param name="protection">The addresses never listed against, checked the same way.</param>
internal sealed class EvidenceWebStore(string path, Func<bool> elevated, Func<DateTimeOffset> now,
    Func<(IReadOnlyList<FirewallRule>? Rules, string? Problem)> firewall, Func<AddressProtection> protection)
{
    internal const int SourceLimit = 500;
    internal const int DetailLimit = 100;
    internal const int RouteLimit = 200;
    internal const int DetailRouteLimit = 20;

    /// <param name="bySite">Also reads the attack map by site, which only the "Attacks by site" mode shows.</param>
    /// <param name="routes">Also reads the failing routes and the answers by status, which only the "Failing routes" mode shows.</param>
    internal StoredWebEvidence Read(AttackRange range, long? siteId, bool bySite = false, bool routes = false)
    {
        using var store = EvidenceAccess.OpenReadOnly(path, elevated());
        var window = EvidenceRanges.Window(StoredAttackBoard.Name(range), now());
        var bucket = StoredAttackBoard.IsStored(range) ? window.Bucket : AttackBoard.Layout(range).Size;
        var queries = new WebEvidenceQueries(store);
        var sites = queries.Sites();
        var intervals = queries.Coverage(window.From, window.To);
        var source = siteId is long site ? WebEvidenceWriter.SiteSource(site) : WebEvidenceWriter.SensorSource;
        var coverage = CoverageReport.Analyse(intervals, window.From, window.To, source);

        // In the all-sites view the sensor can be running even though it could not read a single log.
        // Use the union of log coverage as well as sensor coverage for the dashboard and its gaps.
        var logIntervals = siteId is not null ? [] : LogIntervals(intervals);
        var logCoverage = siteId is null ? CoverageReport.Analyse(logIntervals, window.From, window.To, source) : null;
        var summary = queries.Summary(window.From, window.To, siteId);
        var hasData = (logCoverage ?? coverage).State != CoverageReport.None || summary.Requests > 0 ||
            summary.Findings > 0 || summary.Observations > 0 ||
            queries.Findings(window.From, window.To, siteId, limit: 1).Count > 0;
        var timeline = queries.Timeline(window.From, window.To, bucket, siteId);
        if (siteId is null)
        {
            var merged = new List<EvidenceCoverage>();
            foreach (var interval in logIntervals)
            {
                if (merged.Count == 0 || interval.From > merged[^1].To) merged.Add(interval);
                else if (interval.To > merged[^1].To) merged[^1] = merged[^1] with { To = interval.To };
            }
            timeline = timeline.Select(b =>
            {
                var end = b.End == window.To ? window.To - EvidenceQueries.CurrentAllowance : b.End;
                if (end < b.Start) end = b.Start;
                return b with { Covered = b.Covered && merged.Any(log => log.From <= b.Start && log.To >= end) };
            }).ToArray();
        }
        return new(window, siteId, sites, coverage, logCoverage, summary,
            queries.TopSources(window.From, window.To, siteId, SourceLimit), timeline, AddressLabels.Read(store), hasData, WebSiteWatch.From(store, now()),
            OperatorBlockIndex.ReadFrom(store, now()),
            bySite ? queries.SiteMap(window.From, window.To, daily: StoredAttackBoard.IsStored(range)) : null,
            routes ? queries.FailingRoutes(window.From, window.To, siteId, RouteLimit) : null,
            routes ? queries.Statuses(window.From, window.To, siteId) : null);
    }

    /// <summary>
    /// The web block list (ADR 0014, amendment 8) and the web rule as the firewall holds it now. Reads the store, the firewall
    /// rules and the Remote Desktop sessions; writes nothing, and runs nothing.
    /// </summary>
    internal ProposalsCommand.WebBlockView ReadBlockList()
    {
        using var store = EvidenceAccess.OpenReadOnly(path, elevated());
        return ProposalsCommand.ReadWeb(store, now(), protection(), firewall());
    }

    internal StoredWebDetail ReadDetail(StoredWebEvidence snapshot, string address)
    {
        using var store = EvidenceAccess.OpenReadOnly(path, elevated());
        var queries = new WebEvidenceQueries(store);
        var (from, to) = (snapshot.Window.From, snapshot.Window.To);
        return new(queries.RuleCounts(from, to, snapshot.SiteId, address),
            queries.Findings(from, to, snapshot.SiteId, address, DetailLimit + 1),
            queries.AddressRoutes(from, to, address, snapshot.SiteId, DetailRouteLimit));
    }

    private static EvidenceCoverage[] LogIntervals(IReadOnlyList<EvidenceCoverage> intervals) => intervals
        .Where(row => row.Source != WebEvidenceWriter.SensorSource && row.Status == "collected")
        .Select(row => row with { Source = WebEvidenceWriter.SensorSource }).OrderBy(row => row.From).ToArray();

    /// <summary>An absence of signals is known only when the sensor and every site's log cover the range.</summary>
    internal static string AllSiteCoverage(EvidenceWindow window, IReadOnlyList<EvidenceCoverage> intervals, IReadOnlyList<WebSiteCoverage> sites)
    {
        var (from, to) = (window.From, window.To);
        var sensor = WebEvidenceWriter.SensorSource;
        var logs = CoverageReport.Analyse(LogIntervals(intervals), from, to, sensor);
        if (logs.State == CoverageReport.None) return CoverageReport.None;
        var bySource = intervals.ToLookup(row => row.Source, StringComparer.Ordinal);
        return logs.State == CoverageReport.Full && sites.Count > 0 &&
            CoverageReport.Analyse(bySource[sensor].ToArray(), from, to, sensor).State == CoverageReport.Full &&
            sites.All(site =>
            {
                var source = WebEvidenceWriter.SiteSource(site.SiteId);
                return CoverageReport.Analyse(bySource[source].ToArray(), from, to, source).State == CoverageReport.Full;
            }) ? CoverageReport.Full : CoverageReport.Partial;
    }
}
