namespace WPShield.Evidence;

/// <summary>What the web sensor's last word on one IIS site means to the operator.</summary>
public enum WebSiteReading
{
    /// <summary>Its log is being read.</summary>
    Read,

    /// <summary>Its log exists or should, and is not being read: an attack on this site is not recorded.</summary>
    NotRead,

    /// <summary>IIS has written no log for it, because it has answered no request. Nothing is missed.</summary>
    NoRequestsYet,

    /// <summary>The sensor has just learned of it and has not tried to read it yet. It settles within seconds.</summary>
    Starting,

    /// <summary>It has no HTTP or HTTPS binding, so there is no log to read.</summary>
    NoHttp,

    /// <summary>It is no longer in the IIS configuration. Its row stays because its evidence does.</summary>
    Removed
}

/// <param name="OnPurpose">
/// The operator named it in <c>http.unwatched_sites</c>. It is still listed as not read, and it stops asking for attention.
/// </param>
public sealed record WebSiteWatched(WebSiteCoverage Site, WebSiteReading Reading, bool OnPurpose)
{
    /// <summary>Not read, and nobody said that is fine.</summary>
    public bool NeedsYou => Reading == WebSiteReading.NotRead && !OnPurpose;
}

/// <summary>
/// Which IIS sites are being read, as one answer for every reader: the desktop, <c>wpshield web</c>, the mail of ADR 0017 and
/// the analyst. Each counting for itself is how a site removed from IIS stayed "not read" for ever.
/// </summary>
/// <param name="Unknown">
/// <see langword="null"/> when the rows below are the state now. Otherwise why nobody can tell: the IIS configuration could not
/// be read, IIS logs every site to one file, or the sensor is not recording. The rows are then the last known state, and a
/// count of sites not read would be a guess: never zero.
/// </param>
/// <param name="Until">How far the sensor's newest interval reaches; <see langword="null"/> when it never recorded.</param>
public sealed record WebSiteWatch(IReadOnlyList<WebSiteWatched> Sites, string? Unknown, DateTimeOffset? Until)
{
    public const string NotRecording = "not-recording";
    public const string ConfigurationUnreadable = "iis-configuration-unreadable";
    public const string CentralLogging = "central-logging-mode";

    public bool Known => Unknown is null;

    /// <summary>The sites IIS serves over HTTP now: the M of "N of M".</summary>
    public int Total => Sites.Count(site => site.Reading is not (WebSiteReading.NoHttp or WebSiteReading.Removed));

    public int Read => Count(WebSiteReading.Read);

    /// <summary>The sites that need the operator. Meaningful only while <see cref="Known"/>.</summary>
    public IReadOnlyList<WebSiteWatched> NeedYou => [.. Sites.Where(site => site.NeedsYou)];

    /// <summary>Sites not read that the operator left so on purpose.</summary>
    public int OnPurpose => Sites.Count(site => site is { Reading: WebSiteReading.NotRead, OnPurpose: true });

    /// <summary>Whether every site has been tried: in the seconds after a start, a count would say fewer than there are.</summary>
    public bool Settled => Count(WebSiteReading.Starting) == 0;

    public int Count(WebSiteReading reading) => Sites.Count(site => site.Reading == reading);

    /// <summary>
    /// The needing sites whose folder refuses the service: the ones a read grant fixes. IDs only, so that the command printed
    /// for them never carries a path or a name out of the store.
    /// </summary>
    public IReadOnlyList<long> NeedGrant => [.. NeedYou.Where(site => site.Site.Reason == "access-denied").Select(site => site.Site.SiteId)];

    public static WebSiteWatch From(EvidenceStore store, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(store);
        var queries = new WebEvidenceQueries(store);
        var sensor = queries.SensorState();
        var unknown = sensor is null || sensor.To < now - EvidenceQueries.CurrentAllowance ? NotRecording
            : sensor.Status == "collected" ? null : sensor.Reason ?? ConfigurationUnreadable;
        var onPurpose = WebSettings.Read(new EvidenceSettings(store), WebSettings.UnwatchedSites);
        return new([.. queries.Sites().Select(site => new WebSiteWatched(site, Reading(site, queries), onPurpose.Contains(site.Name)))],
            unknown, sensor?.To);
    }

    /// <summary>
    /// Whether an interval of one site's log is a time requests may have gone unseen. A site with no log yet had none to see.
    /// </summary>
    public static bool Missed(EvidenceCoverage interval)
    {
        ArgumentNullException.ThrowIfNull(interval);
        return interval.Source != WebEvidenceWriter.SensorSource && interval.Status switch
        {
            "unavailable" => interval.Reason is not ("no-log-folder" or "no-log-file" or "not-read-yet"),
            "limited" => interval.Reason == "catch-up-bound",
            _ => false
        };
    }

    private static WebSiteReading Reading(WebSiteCoverage site, WebEvidenceQueries queries) => site switch
    {
        { Status: "collected" } => WebSiteReading.Read,
        { Status: "ignored" } => WebSiteReading.NoHttp,
        { Reason: "not-in-configuration" } => WebSiteReading.Removed,
        { Reason: "not-read-yet" } => WebSiteReading.Starting,
        // IIS creates the folder at a site's first request. Files go when somebody cleans old logs; the folder of a site that was
        // read before goes when it is moved or its drive is gone, and then its log may be somewhere nobody reads.
        { Reason: "no-log-file" } => WebSiteReading.NoRequestsYet,
        { Reason: "no-log-folder" } => queries.WasRead(site.SiteId) ? WebSiteReading.NotRead : WebSiteReading.NoRequestsYet,
        _ => WebSiteReading.NotRead
    };
}
