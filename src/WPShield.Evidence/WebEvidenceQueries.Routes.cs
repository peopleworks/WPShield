using System.Globalization;

namespace WPShield.Evidence;

/// <summary>How many requests were answered with one status and substatus.</summary>
public sealed record WebStatusCode(int Status, int? SubStatus, long Requests)
{
    /// <summary>As IIS writes it, for example <c>500.30</c>.</summary>
    public string Code => IisStatus.Code(Status, SubStatus);
}

/// <summary>The answers of a range by status, over the whole hours that overlap it.</summary>
/// <param name="Informational">1xx: a WebSocket that was opened is logged as 101.</param>
/// <param name="NotBrokenDown">
/// Requests counted in hours that have no status codes, because an earlier build recorded them. They are in no other number
/// here: unknown, never zero.
/// </param>
/// <param name="Errors">Every 4xx and 5xx code, 5xx first and the most frequent first within each.</param>
public sealed record WebStatusSplit(long Informational, long Success, long Redirects, long NotBrokenDown, IReadOnlyList<WebStatusCode> Errors);

/// <summary>One failing route in a range.</summary>
/// <param name="Path">A route pattern: attacker-influenced text, and for a name an identifier was not recognised in, possibly personal.</param>
/// <param name="Requests">At least this many: an hour keeps only its busiest routes.</param>
public sealed record WebRoute(long SiteId, string Path, int Status, int? SubStatus, long Requests, DateTimeOffset Last)
{
    /// <summary>As IIS writes it, for example <c>500.30</c>.</summary>
    public string Code => IisStatus.Code(Status, SubStatus);
}

/// <summary>The failing routes of a range, 5xx and 4xx apart.</summary>
/// <param name="OtherServerErrors">5xx requests that are in none of <paramref name="ServerErrors"/>: with them the count is whole.</param>
/// <param name="OtherClientErrors">The same for 4xx.</param>
/// <param name="RoutesFrom">Where the kept routes start, when older ones were pruned; <see langword="null"/> when none were.</param>
public sealed record WebFailingRoutes(IReadOnlyList<WebRoute> ServerErrors, IReadOnlyList<WebRoute> ClientErrors,
    long OtherServerErrors, long OtherClientErrors, DateTimeOffset? RoutesFrom);

public sealed partial class WebEvidenceQueries
{
    public const int MaxRoutes = 500;
    internal const string RoutesPrunedBeforeKey = "web_routes_pruned_before";
    private const int MaxStatusCodes = 2000;

    /// <summary>The answers of a range by status and substatus.</summary>
    public WebStatusSplit Statuses(DateTimeOffset from, DateTimeOffset to, long? siteId = null)
    {
        var (fh, th) = Hours(from, to);
        var site = siteId is null ? "" : " AND site_id = $site";
        var total = store.Scalar<long>($"SELECT COALESCE(SUM(requests), 0) FROM web_hourly_sites WHERE hour >= $f AND hour < $t{site};", null,
            ("$f", fh), ("$t", th), ("$site", siteId));
        long informational = 0, success = 0, redirects = 0, counted = 0;
        var errors = new List<WebStatusCode>();
        using var command = store.Command($"""
            SELECT status, substatus, SUM(requests) FROM web_hourly_statuses WHERE hour >= $f AND hour < $t{site}
            GROUP BY status, substatus ORDER BY status >= 500 DESC, SUM(requests) DESC, status, substatus LIMIT $n;
            """, null, ("$f", fh), ("$t", th), ("$site", siteId), ("$n", MaxStatusCodes));
        using var reader = command.ExecuteReader();
        while (reader.Read())
        {
            var (status, requests) = (reader.GetInt32(0), reader.GetInt64(2));
            counted += requests;
            if (status < 200) informational += requests;
            else if (status < 300) success += requests;
            else if (status < 400) redirects += requests;
            else errors.Add(new(status, WebEvidenceWriter.SubStatus(reader.GetInt32(1)), requests));
        }
        return new(informational, success, redirects, Math.Max(0, total - counted), errors);
    }

    /// <summary>The routes that failed most in a range, at most <paramref name="limit"/> for 5xx and for 4xx each.</summary>
    public WebFailingRoutes FailingRoutes(DateTimeOffset from, DateTimeOffset to, long? siteId = null, int limit = 50)
    {
        var (fh, th) = Hours(from, to);
        limit = Math.Clamp(limit, 1, MaxRoutes);
        var site = siteId is null ? "" : " AND site_id = $site";
        (string, object?)[] parameters = [("$f", fh), ("$t", th), ("$site", siteId), ("$n", limit)];
        long client, server;
        using (var command = store.Command($"""
            SELECT COALESCE(SUM(client_errors), 0), COALESCE(SUM(server_errors), 0) FROM web_hourly_sites WHERE hour >= $f AND hour < $t{site};
            """, null, parameters))
        using (var reader = command.ExecuteReader())
        {
            reader.Read();
            (client, server) = (reader.GetInt64(0), reader.GetInt64(1));
        }
        var serverErrors = Routes("web_hourly_routes", site + " AND status >= 500", parameters);
        var clientErrors = Routes("web_hourly_routes", site + " AND status < 500", parameters);
        return new(serverErrors, clientErrors, Math.Max(0, server - serverErrors.Sum(r => r.Requests)),
            Math.Max(0, client - clientErrors.Sum(r => r.Requests)), RoutesFrom(from));
    }

    /// <summary>The routes where one kept address got an error, the most frequent first.</summary>
    public IReadOnlyList<WebRoute> AddressRoutes(DateTimeOffset from, DateTimeOffset to, string address, long? siteId = null, int limit = 50)
    {
        var (fh, th) = Hours(from, to);
        var canonical = Canonical(address) ?? throw new ArgumentException("Not an IP address.", nameof(address));
        return Routes("web_hourly_source_routes", " AND address = $address" + (siteId is null ? "" : " AND site_id = $site"),
            [("$f", fh), ("$t", th), ("$site", siteId), ("$address", canonical), ("$n", Math.Clamp(limit, 1, MaxRoutes))]);
    }

    private List<WebRoute> Routes(string table, string filter, (string, object?)[] parameters)
    {
        using var command = store.Command($"""
            SELECT site_id, path, status, substatus, SUM(requests), MAX(last_ts) FROM {table} WHERE hour >= $f AND hour < $t{filter}
            GROUP BY site_id, path, status, substatus ORDER BY SUM(requests) DESC, MAX(last_ts) DESC, path LIMIT $n;
            """, null, parameters);
        using var reader = command.ExecuteReader();
        var routes = new List<WebRoute>();
        while (reader.Read())
            routes.Add(new(reader.GetInt64(0), reader.GetString(1), reader.GetInt32(2), WebEvidenceWriter.SubStatus(reader.GetInt32(3)),
                reader.GetInt64(4), EvidenceStore.FromMs(reader.GetInt64(5))));
        return routes;
    }

    private DateTimeOffset? RoutesFrom(DateTimeOffset from) => RoutesPrunedBefore(store) is { } pruned && pruned > from ? pruned : null;

    internal static DateTimeOffset? RoutesPrunedBefore(EvidenceStore store) =>
        long.TryParse(store.Scalar<string?>("SELECT value FROM meta WHERE key = $k;", null, ("$k", RoutesPrunedBeforeKey)),
            NumberStyles.Integer, CultureInfo.InvariantCulture, out var ms) ? EvidenceStore.FromMs(ms) : null;
}
