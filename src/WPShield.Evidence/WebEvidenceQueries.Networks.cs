using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace WPShield.Evidence;

public sealed record WebEvidenceNetwork(string Network, long Requests, long ClientErrors, long Findings, long LoginPosts,
    long XmlrpcPosts, long Addresses, long Sites, DateTimeOffset First, DateTimeOffset Last, double Share, double CumulativeShare)
{
    public long Signals => Findings + LoginPosts + XmlrpcPosts;
}

/// <summary>A ranking of unprotected sources over the whole hours that overlap the requested range.</summary>
public sealed record WebEvidenceNetworks(DateTimeOffset HoursFrom, DateTimeOffset HoursTo, long Signals, long RankedSignals,
    long ProtectedSources, long ProtectedSignals, int NetworkCount, int? NetworksFor80Percent, bool ScanTruncated,
    IReadOnlyList<WebEvidenceNetwork> Rows, IReadOnlyList<EvidenceCoverage> Coverage, IReadOnlyList<WebSiteCoverage> Sites)
{
    public bool Truncated => ScanTruncated || NetworkCount > Rows.Count;
}

public sealed record NetworkChannelMatch(string Network, long LogonAttempts, double LogonShare, long WebSignals, double WebShare)
{
    public double CombinedShare => LogonShare + WebShare;
}

/// <summary>Independent channel rankings and their intersection, calculated before applying the display limit.</summary>
/// <param name="InBoth">Networks returned in any of the three rankings with evidence from both channels.</param>
public sealed record NetworkChannelComparison(EvidenceNetworks Logons, WebEvidenceNetworks Web, IReadOnlySet<string> InBoth,
    IReadOnlyList<NetworkChannelMatch> Matches, int MatchCount, double MatchedShare);

public sealed record WebNetworkAddress(string Address, long Signals);

public sealed record WebNetworkAddresses(IReadOnlyList<WebNetworkAddress> Rows, long AddressCount);

public sealed partial class WebEvidenceQueries
{
    /// <summary>Ranks /24 and /64 networks by rule findings plus login and XML-RPC POSTs.</summary>
    public WebEvidenceNetworks TopNetworks(DateTimeOffset from, DateTimeOffset to, int limit = 100)
    {
        using var transaction = store.Connection.BeginTransaction(deferred: true);
        return TopNetworks(from, to, limit, transaction, out _);
    }

    public NetworkChannelComparison CompareNetworks(DateTimeOffset from, DateTimeOffset to, int limit = 100)
    {
        using var transaction = store.Connection.BeginTransaction(deferred: true);
        limit = Math.Clamp(limit, 1, MaxSources);
        var logons = new EvidenceQueries(store).TopNetworks(from, to, limit, transaction, out var logonCounts);
        var web = TopNetworks(from, to, limit, transaction, out var webCounts);
        var matches = new List<NetworkChannelMatch>();
        foreach (var (network, logon) in logonCounts)
        {
            if (!webCounts.TryGetValue(network, out var counts) || counts.Signals == 0) continue;
            matches.Add(new(network, logon.Attempts, (double)logon.Attempts / logons.Attempts,
                counts.Signals, (double)counts.Signals / web.Signals));
        }
        var ranked = matches.OrderByDescending(match => match.CombinedShare).ThenBy(match => match.Network, StringComparer.Ordinal)
            .Take(limit).ToArray();
        var visibleMatches = logons.Rows.Select(row => row.Network).Concat(web.Rows.Select(row => row.Network))
            .Where(network => logonCounts.ContainsKey(network) && webCounts.TryGetValue(network, out var counts) && counts.Signals > 0)
            .Concat(ranked.Select(match => match.Network)).ToHashSet(StringComparer.Ordinal);
        return new(logons, web, visibleMatches, ranked, matches.Count, matches.Sum(match => match.CombinedShare));
    }

    /// <summary>The kept addresses of one network, with the same signal and protection rules as the ranking.</summary>
    public WebNetworkAddresses TopNetworkSources(DateTimeOffset from, DateTimeOffset to, string network, int limit = 100)
    {
        var (f, t) = Hours(from, to);
        var batch = ReadNetworkAddresses(f, t, Math.Clamp(limit, 1, MaxSources), network, null);
        return new(batch.Rows.Select(row => new WebNetworkAddress(row.Address, row.Signals)).ToArray(), batch.Addresses);
    }

    private WebEvidenceNetworks TopNetworks(DateTimeOffset from, DateTimeOffset to, int limit, SqliteTransaction transaction,
        out Dictionary<string, WebNetworkCounts> networks)
    {
        var (f, t) = Hours(from, to);
        limit = Math.Clamp(limit, 1, MaxSources);
        var batch = ReadNetworkAddresses(f, t, MaxNetworkScan, null, transaction);
        networks = new Dictionary<string, WebNetworkCounts>(StringComparer.Ordinal);
        foreach (var address in batch.Rows)
        {
            var network = EvidenceQueries.Network(address.Address);
            if (!networks.TryGetValue(network, out var counts))
                networks.Add(network, counts = new WebNetworkCounts());
            counts.Add(address);
        }

        var ranking = networks.Where(pair => pair.Value.Signals > 0).OrderByDescending(pair => pair.Value.Signals)
            .ThenBy(pair => pair.Key, StringComparer.Ordinal).ToArray();
        var displayed = ranking.Take(limit).Select(pair => pair.Key).ToHashSet(StringComparer.Ordinal);
        var sites = NetworkSites(f, t, batch.Rows.Select(row => row.Address)
            .Where(address => displayed.Contains(EvidenceQueries.Network(address))).ToArray(), transaction);
        var rows = new List<WebEvidenceNetwork>(displayed.Count);
        long cumulative = 0;
        int? threshold = null;
        for (var i = 0; i < ranking.Length; i++)
        {
            var (network, counts) = ranking[i];
            cumulative += counts.Signals;
            if (threshold is null && cumulative >= batch.Signals * 0.8m) threshold = i + 1;
            if (i < limit)
                rows.Add(new(network, counts.Requests, counts.ClientErrors, counts.Findings, counts.LoginPosts, counts.XmlrpcPosts,
                    counts.Addresses, sites.GetValueOrDefault(network), EvidenceStore.FromMs(counts.First), EvidenceStore.FromMs(counts.Last),
                    (double)counts.Signals / batch.Signals, (double)cumulative / batch.Signals));
        }
        var scanTruncated = batch.Addresses > batch.Rows.Count;
        return new(FromHour(f), FromHour(t), batch.Signals, cumulative, batch.Protected, batch.ProtectedSignals, ranking.Length,
            scanTruncated ? null : threshold, scanTruncated, rows, Coverage(from, to, transaction), Sites(transaction));
    }

    private AddressBatch ReadNetworkAddresses(long f, long t, int limit, string? network, SqliteTransaction? transaction)
    {
        EvidenceQueries.RegisterNetworkFunction(store);
        // Protection applies to the entire address in the range, as in TopSources. Window totals
        // run before LIMIT, so an omitted address cannot silently change the denominator.
        using var command = store.Command("""
            WITH addresses AS (
                SELECT address, SUM(requests) AS requests, SUM(client_errors) AS client, SUM(findings) AS findings,
                       SUM(login_posts) AS login, SUM(xmlrpc_posts) AS xmlrpc, MIN(first_ts) AS first_seen,
                       MAX(last_ts) AS last_seen, MAX(protection IS NOT NULL) AS protected
                FROM web_hourly_sources WHERE hour >= $f AND hour < $t
                GROUP BY address HAVING $network IS NULL OR wpshield_network(address) = $network
            )
            SELECT address, requests, client, findings, login, xmlrpc, first_seen, last_seen, protected,
                   COUNT(*) FILTER (WHERE protected = 0) OVER (), SUM(protected) OVER (),
                   COALESCE(SUM(findings + login + xmlrpc) FILTER (WHERE protected = 0) OVER (), 0),
                   COALESCE(SUM(findings + login + xmlrpc) FILTER (WHERE protected = 1) OVER (), 0)
            FROM addresses ORDER BY protected, findings + login + xmlrpc DESC, address LIMIT $limit;
            """, transaction, ("$f", f), ("$t", t), ("$network", network), ("$limit", limit));
        using var reader = command.ExecuteReader();
        var result = new List<AddressCounts>();
        long addresses = 0, protectedSources = 0, signals = 0, protectedSignals = 0;
        while (reader.Read())
        {
            addresses = reader.GetInt64(9);
            protectedSources = reader.GetInt64(10);
            signals = reader.GetInt64(11);
            protectedSignals = reader.GetInt64(12);
            if (reader.GetInt64(8) != 0) break;
            result.Add(new(reader.GetString(0), reader.GetInt64(1), reader.GetInt64(2), reader.GetInt64(3), reader.GetInt64(4),
                reader.GetInt64(5), reader.GetInt64(6), reader.GetInt64(7)));
        }
        return new(result, addresses, protectedSources, signals, protectedSignals);
    }

    private Dictionary<string, long> NetworkSites(long f, long t, string[] addresses, SqliteTransaction transaction)
    {
        var sites = new Dictionary<string, long>(StringComparer.Ordinal);
        if (addresses.Length == 0) return sites;
        using var command = store.Command("""
            SELECT wpshield_network(source.address) AS network, COUNT(DISTINCT source.site_id)
            FROM json_each($addresses) AS a JOIN web_hourly_sources AS source ON source.address = a.value
            WHERE source.hour >= $f AND source.hour < $t GROUP BY network;
            """, transaction, ("$f", f), ("$t", t), ("$addresses", JsonSerializer.Serialize(addresses)));
        using var reader = command.ExecuteReader();
        while (reader.Read()) sites.Add(reader.GetString(0), reader.GetInt64(1));
        return sites;
    }

    private sealed record AddressBatch(List<AddressCounts> Rows, long Addresses, long Protected, long Signals, long ProtectedSignals);

    private sealed record AddressCounts(string Address, long Requests, long ClientErrors, long Findings, long LoginPosts,
        long XmlrpcPosts, long First, long Last)
    {
        internal long Signals => Findings + LoginPosts + XmlrpcPosts;
    }

    private sealed class WebNetworkCounts
    {
        internal long Requests { get; private set; }
        internal long ClientErrors { get; private set; }
        internal long Findings { get; private set; }
        internal long LoginPosts { get; private set; }
        internal long XmlrpcPosts { get; private set; }
        internal long Addresses { get; private set; }
        internal long First { get; private set; } = long.MaxValue;
        internal long Last { get; private set; } = long.MinValue;
        internal long Signals => Findings + LoginPosts + XmlrpcPosts;

        internal void Add(AddressCounts address)
        {
            Requests += address.Requests;
            ClientErrors += address.ClientErrors;
            Findings += address.Findings;
            LoginPosts += address.LoginPosts;
            XmlrpcPosts += address.XmlrpcPosts;
            Addresses++;
            First = Math.Min(First, address.First);
            Last = Math.Max(Last, address.Last);
        }
    }
}
