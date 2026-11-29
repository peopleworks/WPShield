using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using WPShield.Evidence.Decisions;

namespace WPShield.Evidence.Proposals;

/// <summary>
/// Builds proposals (ADR 0014) over the would-block decisions the engine already recorded. Fixed, parameterised SQL
/// with bounded results, like every reader of the store.
/// </summary>
/// <remarks>
/// <para>
/// <b>A proposal is not a decision.</b> Nothing here writes to the store, and nothing here reaches the engine: the
/// engine still never sees history (ADR 0009, section 1). What comes out is text a person reads, and a block happens
/// only if that person runs a command.
/// </para>
/// <para>
/// Built over decisions rather than over raw counts, so there is one threshold vocabulary - the engine's - and its
/// protected list and its tuning in Monitor apply here unchanged. Persistence over days is the only thing added.
/// </para>
/// </remarks>
public sealed class ProposalQueries(EvidenceStore store)
{
    /// <summary>The most targets one evaluation lists.</summary>
    public const int MaxTargets = 1_000;

    /// <summary>How far back the start of an observation is looked for. Decisions are kept 400 days by default.</summary>
    public static readonly TimeSpan ObservationHorizon = TimeSpan.FromDays(400);

    private const int MaxAddressScan = 200_000;

    private static readonly string[] BlockingRules =
        [DecisionRules.RepeatedFailures, DecisionRules.NonexistentAccounts, DecisionRules.Network];

    private readonly EvidenceStore store = store ?? throw new ArgumentNullException(nameof(store));

    /// <summary>Evaluates every target with a would-block decision within the lookback.</summary>
    /// <param name="refuse">
    /// Why a target must never be proposed (ADR 0014, section 3), or <see langword="null"/> when it may be. Checked for
    /// candidates and proposals; a fact that cannot be read must return a reason, never <see langword="null"/>.
    /// </param>
    /// <param name="blockedBy">The name of an operator rule that covers a target, or <see langword="null"/>.</param>
    public ProposalSet Build(DateTimeOffset now, ProposalOptions options, Func<IPNetwork, string?> refuse,
        Func<IPNetwork, string?> blockedBy)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(refuse);
        ArgumentNullException.ThrowIfNull(blockedBy);
        var from = now - TimeSpan.FromDays(options.LookbackDays);
        var (decided, decisionsTruncated) = Decided(from, now);
        var (attempts, total, attemptsTruncated) = Attempts(from, now);

        var active = TimeSpan.FromHours(options.StillActiveHours);
        var observe = TimeSpan.FromDays(options.ObserveDays);
        var attackDays = AttackDays(decided.Select(row => AddressRanges.Text(row.Network)), from, now);
        var targets = new List<ProposalTarget>();
        foreach (var row in decided)
        {
            var text = AddressRanges.Text(row.Network);
            var days = attackDays.GetValueOrDefault(text);
            var stillActive = now - row.Last <= active;
            // Amendment 1: a target the engine decided against that attacked on enough distinct days is a returner,
            // proposed whether or not it is active now. The observation path stays for the one that persists in one run.
            string state;
            string? reason = null;
            if (days >= options.ReturnDays)
            {
                state = ProposalStates.Proposed;
                reason = string.Create(System.Globalization.CultureInfo.InvariantCulture, $"came back: attempts on {days} days");
            }
            else if (stillActive)
                state = now - row.First >= observe ? ProposalStates.Proposed : ProposalStates.Candidate;
            else
                state = ProposalStates.Quiet;
            targets.Add(Target(row.Network, state, reason, row.First, row.Last, row.Days, row.Count, row.Rules, attempts, total, [])
                with
            { AttackDays = days });
        }

        targets = RollUp(targets, options.NetworkRollup, attempts, total);
        var rolled = targets.Where(t => t.Network && t.AttackDays == 0).Select(t => t.Target).ToArray();
        if (rolled.Length > 0)
        {
            var networkDays = AttackDays(rolled, from, now);
            targets = [.. targets.Select(t => t.Network && t.AttackDays == 0 ? t with { AttackDays = networkDays.GetValueOrDefault(t.Target) } : t)];
        }

        var judged = targets.Select(target =>
        {
            AddressRanges.TryParseCanonical(target.Target, out var network);
            if (blockedBy(network) is { } rule)
                return target with { State = ProposalStates.Blocked, Reason = "covered by your rule " + EvidenceText.Clean(rule, 120) };
            if (target.State is not (ProposalStates.Proposed or ProposalStates.Candidate)) return target;
            if (Wider(network)) return target with { State = ProposalStates.Refused, Reason = "wider than a /24 or a /64" };
            return refuse(network) is { } reason
                ? target with { State = ProposalStates.Refused, Reason = EvidenceText.Clean(reason, 200) }
                : target;
        });

        var ordered = judged
            .OrderBy(target => IndexOf(target.State))
            .ThenByDescending(target => target.Attempts)
            .ThenBy(target => target.Target, StringComparer.Ordinal)
            .ToArray();
        return new(now, from, options, total, ordered, new EvidenceQueries(store).Coverage(from, now),
            decisionsTruncated || attemptsTruncated);
    }

    private sealed record DecidedTarget(IPNetwork Network, DateTimeOffset First, DateTimeOffset Last, int Days, long Count,
        IReadOnlyList<string> Rules);

    /// <summary>
    /// Targets with a would-block decision within the lookback, each with its first decision over the observation
    /// horizon. Protected, refused, report and expire records are not decisions to block and never count.
    /// </summary>
    private (List<DecidedTarget> Rows, bool Truncated) Decided(DateTimeOffset from, DateTimeOffset now)
    {
        using var command = store.Command("""
            SELECT target, MIN(ts), MAX(ts), COUNT(DISTINCT ts / 86400000), COUNT(*), GROUP_CONCAT(DISTINCT rule_id)
            FROM decisions
            WHERE action = $action AND rule_id IN ($r1, $r2, $r3) AND ts >= $horizon AND ts < $now
            GROUP BY target HAVING MAX(ts) >= $from
            ORDER BY COUNT(*) DESC, target LIMIT $n;
            """, null, ("$action", DecisionActions.WouldBlock), ("$r1", BlockingRules[0]), ("$r2", BlockingRules[1]),
            ("$r3", BlockingRules[2]), ("$horizon", EvidenceStore.ToMs(now - ObservationHorizon)), ("$now", EvidenceStore.ToMs(now)),
            ("$from", EvidenceStore.ToMs(from)), ("$n", MaxTargets + 1));
        using var reader = command.ExecuteReader();
        var rows = new List<DecidedTarget>();
        var truncated = false;
        while (reader.Read())
        {
            if (rows.Count == MaxTargets)
            {
                truncated = true;
                break;
            }
            // A target the engine wrote is canonical; anything else is skipped rather than guessed at.
            if (!AddressRanges.TryParseCanonical(reader.GetString(0), out var network)) continue;
            var rules = (reader.IsDBNull(5) ? "" : reader.GetString(5)).Split(',')
                .Where(id => BlockingRules.Contains(id, StringComparer.Ordinal)).Order(StringComparer.Ordinal).ToArray();
            rows.Add(new(network, EvidenceStore.FromMs(reader.GetInt64(1)), EvidenceStore.FromMs(reader.GetInt64(2)),
                (int)Math.Min(int.MaxValue, reader.GetInt64(3)), reader.GetInt64(4), rules));
        }
        return (rows, truncated);
    }

    /// <summary>
    /// Distinct UTC days with failed logons for each target - an address, or a /24 or /64 as the engine names one - over
    /// the whole hours of the lookback, from the hourly aggregates. Bounded by <see cref="MaxTargets"/> targets.
    /// </summary>
    private Dictionary<string, int> AttackDays(IEnumerable<string> targets, DateTimeOffset from, DateTimeOffset now)
    {
        var fromHour = EvidenceStore.ToMs(from) / 3_600_000;
        var toHour = (EvidenceStore.ToMs(now) + 3_599_999) / 3_600_000;
        var list = targets.Distinct(StringComparer.Ordinal).Take(MaxTargets).ToArray();
        var addresses = list.Where(t => !t.Contains('/', StringComparison.Ordinal)).ToArray();
        var networks = list.Where(t => t.Contains('/', StringComparison.Ordinal)).ToArray();
        var days = new Dictionary<string, int>(StringComparer.Ordinal);
        if (addresses.Length > 0)
        {
            using var command = store.Command("""
                SELECT address, COUNT(DISTINCT hour / 24) FROM hourly_sources
                WHERE hour >= $f AND hour < $t AND address IN (SELECT value FROM json_each($targets))
                GROUP BY address;
                """, null, ("$f", fromHour), ("$t", toHour), ("$targets", JsonSerializer.Serialize(addresses)));
            using var reader = command.ExecuteReader();
            while (reader.Read()) days[reader.GetString(0)] = (int)Math.Min(int.MaxValue, reader.GetInt64(1));
        }
        if (networks.Length > 0)
        {
            EvidenceQueries.RegisterNetworkFunction(store);
            using var command = store.Command("""
                SELECT wpshield_network(address) AS network, COUNT(DISTINCT hour / 24) FROM hourly_sources
                WHERE hour >= $f AND hour < $t AND address <> ''
                  AND wpshield_network(address) IN (SELECT value FROM json_each($targets))
                GROUP BY network;
                """, null, ("$f", fromHour), ("$t", toHour), ("$targets", JsonSerializer.Serialize(networks)));
            using var reader = command.ExecuteReader();
            while (reader.Read()) days[reader.GetString(0)] = (int)Math.Min(int.MaxValue, reader.GetInt64(1));
        }
        return days;
    }

    /// <summary>Failed logons per address within the lookback, over whole hours, and the total with or without one.</summary>
    private (Counts PerTarget, long Total, bool Truncated) Attempts(DateTimeOffset from, DateTimeOffset now)
    {
        var fromHour = EvidenceStore.ToMs(from) / 3_600_000;
        var toHour = (EvidenceStore.ToMs(now) + 3_599_999) / 3_600_000;
        var total = store.Scalar<long>("SELECT COALESCE(SUM(attempts), 0) FROM hourly_sources WHERE hour >= $f AND hour < $t;", null,
            ("$f", fromHour), ("$t", toHour));
        using var command = store.Command("""
            SELECT address, SUM(attempts) FROM hourly_sources WHERE hour >= $f AND hour < $t AND address <> ''
            GROUP BY address ORDER BY SUM(attempts) DESC, address LIMIT $n;
            """, null, ("$f", fromHour), ("$t", toHour), ("$n", MaxAddressScan + 1));
        using var reader = command.ExecuteReader();
        var counts = new Counts();
        var truncated = false;
        while (reader.Read())
        {
            if (counts.Addresses == MaxAddressScan)
            {
                truncated = true;
                break;
            }
            counts.Add(reader.GetString(0), reader.GetInt64(1));
        }
        return (counts, total, truncated);
    }

    /// <summary>
    /// Proposed addresses of one /24 or /64 become one proposal for the network when there are enough of them, and a
    /// network the engine decided against itself takes its addresses in: fewer rules, and closer to how ranges are
    /// rented.
    /// </summary>
    private static List<ProposalTarget> RollUp(List<ProposalTarget> targets, int threshold, Counts attempts, long total)
    {
        var networks = targets.Where(t => t.Network).ToDictionary(t => t.Target, StringComparer.Ordinal);
        var addresses = targets.Where(t => !t.Network && t.State == ProposalStates.Proposed)
            .GroupBy(t => EvidenceQueries.Network(t.Target), StringComparer.Ordinal);
        var absorbed = new HashSet<string>(StringComparer.Ordinal);
        foreach (var group in addresses)
        {
            var members = group.ToArray();
            if (networks.TryGetValue(group.Key, out var existing))
            {
                var upgrade = existing.State != ProposalStates.Proposed && members.Length >= threshold;
                if (existing.State != ProposalStates.Proposed && !upgrade) continue;
                networks[group.Key] = existing with
                {
                    State = ProposalStates.Proposed,
                    Reason = upgrade ? $"rolled up from {members.Length} proposed addresses" : existing.Reason,
                    Members = [.. existing.Members.Concat(members.Select(m => m.Target)).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)]
                };
            }
            else if (members.Length >= threshold && AddressRanges.TryParseCanonical(group.Key, out var network))
            {
                networks[group.Key] = Target(network, ProposalStates.Proposed, $"rolled up from {members.Length} proposed addresses",
                    members.Min(m => m.FirstDecision), members.Max(m => m.LastDecision), members.Max(m => m.DecisionDays),
                    members.Sum(m => m.Decisions), [.. members.SelectMany(m => m.Rules).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)],
                    attempts, total, [.. members.Select(m => m.Target).Order(StringComparer.Ordinal)]);
            }
            else continue;
            foreach (var member in members) absorbed.Add(member.Target);
        }
        return [.. targets.Where(t => !t.Network && !absorbed.Contains(t.Target)), .. networks.Values];
    }

    private static ProposalTarget Target(IPNetwork network, string state, string? reason, DateTimeOffset first, DateTimeOffset last,
        int days, long count, IReadOnlyList<string> rules, Counts attempts, long total, IReadOnlyList<string> members)
    {
        var text = AddressRanges.Text(network);
        var single = network.PrefixLength == (network.BaseAddress.AddressFamily == AddressFamily.InterNetwork ? 32 : 128);
        var made = attempts.For(text);
        return new(text, !single, state, reason, first, last, days, count, rules, made, total == 0 ? 0 : (double)made / total, members);
    }

    /// <summary>Attempts per address and per /24 or /64, summed once so a network target is one lookup.</summary>
    private sealed class Counts
    {
        private readonly Dictionary<string, long> values = new(StringComparer.Ordinal);

        internal int Addresses { get; private set; }

        internal void Add(string address, long attempts)
        {
            Addresses++;
            values[address] = values.GetValueOrDefault(address) + attempts;
            var network = EvidenceQueries.Network(address);
            values[network] = values.GetValueOrDefault(network) + attempts;
        }

        /// <summary>An address's attempts, or a /24 or /64's. The engine names no other kind of network.</summary>
        internal long For(string target) => values.GetValueOrDefault(target);
    }

    private static bool Wider(IPNetwork network) =>
        network.PrefixLength < (network.BaseAddress.AddressFamily == AddressFamily.InterNetwork ? 24 : 64);

    private static int IndexOf(string state)
    {
        for (var i = 0; i < ProposalStates.Order.Count; i++)
            if (ProposalStates.Order[i] == state) return i;
        return ProposalStates.Order.Count;
    }
}
