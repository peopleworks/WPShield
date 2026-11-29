using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace WPShield.Evidence;

public sealed record EvidenceNetwork(string Network, long Attempts, double Share, double CumulativeShare,
    long Addresses, long UnknownAccount, DateTimeOffset First, DateTimeOffset Last, long DaysSeen);

/// <summary>
/// Ranked networks and range totals. Shares use all recorded attempts, including those without an address.
/// When <see cref="ScanTruncated"/> is true, ranking and network counts describe only the addresses scanned.
/// </summary>
public sealed record EvidenceNetworks(long Attempts, long WithoutAddress, long RankedAttempts, int NetworkCount,
    int? NetworksFor80Percent, long TopTenAttempts, bool Detailed, bool ScanTruncated,
    IReadOnlyList<EvidenceNetwork> Rows, IReadOnlyList<EvidenceCoverage> Coverage)
{
    public bool Truncated => ScanTruncated || NetworkCount > Rows.Count;
}

public sealed partial class EvidenceQueries
{
    /// <summary>Ranks failed logons by /24 or /64. Shares are fractions of the range's recorded attempts.</summary>
    public EvidenceNetworks TopNetworks(DateTimeOffset from, DateTimeOffset to, int limit = 100)
    {
        // Pin pruning, counts, active days and coverage to the same read snapshot.
        using var transaction = store.Connection.BeginTransaction(deferred: true);
        return TopNetworks(from, to, limit, transaction, out _);
    }

    internal EvidenceNetworks TopNetworks(DateTimeOffset from, DateTimeOffset to, int limit, SqliteTransaction transaction,
        out Dictionary<string, NetworkCountsByAddress> networks)
    {
        var (f, t) = Range(from, to);
        limit = Math.Clamp(limit, 1, MaxSources);
        var detailed = Detailed(from, transaction);
        networks = new Dictionary<string, NetworkCountsByAddress>(StringComparer.Ordinal);
        long attempts = 0, withoutAddress = 0;
        var scanned = 0;
        var scanTruncated = false;
        using (var command = detailed
            ? store.Command("""
                SELECT address, COUNT(*) AS attempts, SUM(reason = 'unknown-account'), MIN(ts), MAX(ts),
                       SUM(COUNT(*)) OVER (), COALESCE(SUM(COUNT(*)) FILTER (WHERE address IS NULL) OVER (), 0)
                FROM auth_failures WHERE ts >= $f AND ts < $t
                GROUP BY address ORDER BY address IS NULL, attempts DESC, address LIMIT $scan;
                """, transaction, ("$f", f), ("$t", t), ("$scan", MaxNetworkScan + 1))
            : store.Command("""
                SELECT address, SUM(attempts) AS total, SUM(unknown_account), MIN(first_ts), MAX(last_ts),
                       SUM(SUM(attempts)) OVER (), COALESCE(SUM(SUM(attempts)) FILTER (WHERE address = '') OVER (), 0)
                FROM hourly_sources WHERE hour >= $f AND hour < $t
                GROUP BY address ORDER BY address = '', total DESC, address LIMIT $scan;
                """, transaction, ("$f", f / 3_600_000), ("$t", CeilHour(t)), ("$scan", MaxNetworkScan + 1)))
        using (var reader = command.ExecuteReader())
        {
            while (reader.Read())
            {
                attempts = reader.GetInt64(5);
                withoutAddress = reader.GetInt64(6);
                if (reader.IsDBNull(0) || reader.GetString(0).Length == 0) break;
                if (scanned == MaxNetworkScan)
                {
                    scanTruncated = true;
                    break;
                }
                scanned++;
                var network = Network(reader.GetString(0));
                if (!networks.TryGetValue(network, out var counts))
                    networks.Add(network, counts = new NetworkCountsByAddress());
                counts.Add(reader.GetInt64(1), reader.GetInt64(2), reader.GetInt64(3), reader.GetInt64(4));
            }
        }

        var ranked = networks.OrderByDescending(pair => pair.Value.Attempts).ThenBy(pair => pair.Key, StringComparer.Ordinal).ToArray();
        var days = NetworkDays(ranked.Take(limit).Select(pair => pair.Key).ToArray(), f, t, detailed, transaction);
        var rows = new List<EvidenceNetwork>(Math.Min(limit, ranked.Length));
        long cumulative = 0, topTen = 0;
        int? threshold = null;
        for (var i = 0; i < ranked.Length; i++)
        {
            var (network, counts) = ranked[i];
            cumulative += counts.Attempts;
            if (i < 10) topTen = cumulative;
            if (threshold is null && cumulative >= attempts * 0.8m) threshold = i + 1;
            if (i < limit)
                rows.Add(new(network, counts.Attempts, (double)counts.Attempts / attempts, (double)cumulative / attempts,
                    counts.Addresses, counts.Unknown, EvidenceStore.FromMs(counts.First), EvidenceStore.FromMs(counts.Last),
                    days.GetValueOrDefault(network)));
        }
        return new(attempts, withoutAddress, cumulative, ranked.Length, scanTruncated ? null : threshold, topTen,
            detailed, scanTruncated, rows, Coverage(from, to, transaction));
    }

    private Dictionary<string, long> NetworkDays(string[] networks, long f, long t, bool detailed, SqliteTransaction transaction)
    {
        var days = new Dictionary<string, long>(StringComparer.Ordinal);
        if (networks.Length == 0) return days;
        RegisterNetworkFunction(store);
        // For a detailed range, ignore rows wholly outside the range in either of the edge hours.
        using var command = store.Command("""
            SELECT wpshield_network(address) AS network, COUNT(DISTINCT hour / 24)
            FROM hourly_sources WHERE hour >= $fh AND hour < $th AND address <> ''
                AND (NOT $detailed OR (first_ts < $t AND last_ts >= $f))
                AND wpshield_network(address) IN (SELECT value FROM json_each($networks))
            GROUP BY network;
            """, transaction, ("$fh", f / 3_600_000), ("$th", CeilHour(t)), ("$detailed", detailed),
            ("$f", f), ("$t", t), ("$networks", JsonSerializer.Serialize(networks)));
        using var reader = command.ExecuteReader();
        while (reader.Read()) days.Add(reader.GetString(0), reader.GetInt64(1));
        return days;
    }

    internal static void RegisterNetworkFunction(EvidenceStore store) =>
        store.Connection.CreateFunction<string, string>("wpshield_network", Network, isDeterministic: true);

    internal sealed class NetworkCountsByAddress
    {
        internal long Attempts { get; private set; }
        internal long Unknown { get; private set; }
        internal long Addresses { get; private set; }
        internal long First { get; private set; } = long.MaxValue;
        internal long Last { get; private set; } = long.MinValue;

        internal void Add(long attempts, long unknown, long first, long last)
        {
            Attempts += attempts;
            Unknown += unknown;
            Addresses++;
            First = Math.Min(First, first);
            Last = Math.Max(Last, last);
        }
    }
}
